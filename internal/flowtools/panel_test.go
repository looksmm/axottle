package flowtools

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/looksmm/axottle/internal/version"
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
					Owner   string `json:"github_owner"`
					Repo    string `json:"github_repo"`
					Mode    string `json:"mode"`
					Channel string `json:"channel"`
				}
				SourceUnpinned *bool `json:"source_unpinned"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			cfg := result.Config
			if cfg.Mode != "github" || cfg.Channel != "stable" || cfg.Owner+"/"+cfg.Repo != Repository || result.SourceUnpinned == nil || *result.SourceUnpinned {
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
	// The shipped Settings card reads "current" on both initial load and Check.
	assertCard := func(raw, installed, latest string, stamped, canApply bool) {
		t.Helper()
		var v struct {
			Current struct {
				Installed string `json:"current_version"`
				Latest    string `json:"latest_version"`
				Stamped   bool   `json:"stamped"`
				Available bool   `json:"update_available"`
				CanApply  bool   `json:"can_apply"`
			}
			LastCheck *struct {
				CreatedAt time.Time `json:"created_at"`
			} `json:"last_check"`
		}
		if err := json.Unmarshal([]byte(raw), &v); err != nil {
			t.Fatal(err)
		}
		if v.Current.Installed != installed || v.Current.Latest != latest || v.Current.Stamped != stamped || v.Current.Available != canApply || v.Current.CanApply != canApply {
			t.Fatalf("unexpected Settings card: %s", raw)
		}
		if latest == "" && v.LastCheck != nil || latest != "" && (v.LastCheck == nil || v.LastCheck.CreatedAt.IsZero()) {
			t.Fatalf("unexpected check timestamp: %s", raw)
		}
	}
	assertCard(run("GET", "version", "", 200), "flow-96", "", true, false)
	run("POST", "check", "", 503)
	writeState("current", 96)
	checks.when = time.Time{}
	assertCard(run("GET", "version", "", 200), "flow-96", "flow-96", true, false)
	assertCard(run("POST", "check", "", 200), "flow-96", "flow-97", true, true)
	assertCard(run("GET", "version", "", 200), "flow-96", "flow-97", true, true)
	run("POST", "upgrade", `{"target_version":"flow-97"}`, 202)
	if b, e := os.ReadFile(requestPath); e != nil || string(b) != "97" {
		t.Fatal(e, string(b))
	}
	if statusBody := run("GET", "upgrade/status", "", 200); !strings.Contains(statusBody, "running") || !strings.Contains(statusBody, "flow-97") {
		t.Fatalf("missing progress/target in upgrade/status: %s", statusBody)
	}
	os.Remove(requestPath)
	// Empty JSON body defaults to the verified latest build.
	run("POST", "upgrade", `{}`, 202)
	if b, e := os.ReadFile(requestPath); e != nil || string(b) != "97" {
		t.Fatal(e, string(b))
	}
	os.Remove(requestPath)
	Build = "97"
	writeState("current", 97)
	if !strings.Contains(run("GET", "upgrade/status", "", 200), "succeeded") {
		t.Fatal("missing success")
	}
	assertCard(run("POST", "check", "", 200), "flow-97", "flow-97", true, false)
	Build = "dev"
	assertCard(run("GET", "version", "", 200), "dev", "flow-97", false, false)
	run("POST", "upgrade", `{"target_version":"flow-97"}`, 409)
	Build = "97"
	invalid = true
	checks.when = time.Time{}
	run("POST", "check", "", 422)
	offline = true
	checks.when = time.Time{}
	run("POST", "check", "", 502)
}
