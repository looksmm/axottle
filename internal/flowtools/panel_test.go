package flowtools

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"github.com/looksmm/axottle/internal/version"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNativeUpdatesKeepSourcePinned(t *testing.T) {
	cases := []struct {
		method, path, body, origin string
		admin                      bool
		want                       int
	}{
		{"GET", "update-config", "", "", true, 200},
		{"GET", "update-config", "", "", false, 403},
		{"PUT", "update-config", `{"channel":"stable"}`, "https://panel.test", true, 200},
		{"PUT", "update-config", `{"channel":"beta"}`, "https://panel.test", true, 400},
		{"PUT", "update-config", `{"channel":"stable","github_owner":"another"}`, "https://panel.test", true, 400},
		{"POST", "upgrade", `{"target_version":"flow-4"}`, "https://unrelated.test", true, 403},
		{"POST", "upgrade", `{"target_version":"flow-4"}`, "https://panel.test", false, 403},
		{"DELETE", "upgrade", "", "", true, 405},
	}
	for _, c := range cases {
		r := httptest.NewRequest(c.method, "https://panel.test/api/v1/panel/"+c.path, strings.NewReader(c.body))
		if c.origin != "" {
			r.Header.Set("Origin", c.origin)
		}
		w := httptest.NewRecorder()
		read := func(_ *http.Request, path string, out any) int {
			if path != "/api/v1/auth/me" {
				t.Fatalf("unexpected Engine route %s", path)
			}
			out.(*session).Admin = c.admin
			return 200
		}
		if !PanelRoute(w, r, read) || w.Code != c.want {
			t.Fatalf("%+v => %d", c, w.Code)
		}
		if c.want == 200 {
			var result struct {
				Config struct {
					Owner string `json:"github_owner"`
					Repo  string `json:"github_repo"`
				}
			}
			if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil || result.Config.Owner+"/"+result.Config.Repo != Repository {
				t.Fatalf("unexpected source %s", w.Body)
			}
		}
	}
}

func TestSignedChannelLifecycle(t *testing.T) {
	dir := t.TempDir()
	oldState, oldRequest, oldURL, oldKey, oldBuild, oldClient := statePath, requestPath, releaseChannelURL, releaseKeyPath, Build, http.DefaultClient
	defer func() {
		statePath, requestPath, releaseChannelURL, releaseKeyPath, Build, http.DefaultClient = oldState, oldRequest, oldURL, oldKey, oldBuild, oldClient
		checks.when = time.Time{}
	}()
	statePath, requestPath, releaseKeyPath, Build = filepath.Join(dir, "status"), filepath.Join(dir, "request"), filepath.Join(dir, "release.pub"), "96"
	writeState := func(status string, latest int) {
		raw, _ := json.Marshal(channelState{Latest: latest, Base: version.Current(), Status: status})
		if err := os.WriteFile(statePath, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err = os.WriteFile(releaseKeyPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub}), 0600); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(releaseManifest{Repository: Repository, Base: version.Current(), Sequence: 97})
	hash := sha256.Sum256(raw)
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, hash[:])
	if err != nil {
		t.Fatal(err)
	}
	var invalid, offline bool
	ch := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case offline:
			w.WriteHeader(503)
		case strings.HasSuffix(r.URL.Path, ".json"):
			w.Write(raw)
		case invalid:
			w.Write([]byte("invalid"))
		default:
			w.Write(sig)
		}
	}))
	defer ch.Close()
	http.DefaultClient = ch.Client()
	releaseChannelURL = ch.URL
	run := func(method, path, body string, want int) string {
		r := httptest.NewRequest(method, "https://panel.test/api/v1/panel/"+path, strings.NewReader(body))
		r.Header.Set("Origin", "https://panel.test")
		w := httptest.NewRecorder()
		PanelRoute(w, r, func(_ *http.Request, _ string, out any) int { out.(*session).Admin = true; return 200 })
		if w.Code != want {
			t.Fatalf("%s %d %s", path, w.Code, w.Body)
		}
		return w.Body.String()
	}
	writeState("current", 96)
	checks.when = time.Time{}
	if !strings.Contains(run("POST", "check", "", 200), `"update_available":true`) {
		t.Fatal("missing update")
	}
	run("POST", "upgrade", `{"target_version":"flow-97"}`, 202)
	if b, e := os.ReadFile(requestPath); e != nil || string(b) != "97" {
		t.Fatal(e, string(b))
	}
	if !strings.Contains(run("GET", "upgrade/status", "", 200), "running") {
		t.Fatal("missing progress")
	}
	os.Remove(requestPath)
	Build = "97"
	writeState("current", 97)
	if !strings.Contains(run("GET", "upgrade/status", "", 200), "succeeded") {
		t.Fatal("missing success")
	}
	if !strings.Contains(run("POST", "check", "", 200), `"update_available":false`) {
		t.Fatal("already current")
	}
	invalid = true
	checks.when = time.Time{}
	run("POST", "check", "", 422)
	offline = true
	checks.when = time.Time{}
	run("POST", "check", "", 502)
}
