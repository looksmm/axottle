package coreapi

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSignedAgentCatalog(t *testing.T) {
	dir := t.TempDir()
	const label = "source-123456789abc"
	name := "axottle-" + label + "-agent-linux-arm64"
	data := []byte("test binary")
	manifest := []byte(fmt.Sprintf("%x  %s\n", sha256.Sum256(data), name))
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	public := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	hash := sha256.Sum256(manifest)
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, hash[:])
	if err != nil {
		t.Fatal(err)
	}
	put := func(n string, b []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, n), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	put(name, data)
	put("SHA256SUMS", manifest)
	put("SHA256SUMS.sig", sig)
	release, err := loadAgentRelease(dir, label, public)
	if err != nil {
		t.Fatal(err)
	}
	s := Server{agentRelease: release}
	if s.availableAgent("arm64") != label || s.availableAgent("amd64") != "" {
		t.Fatal("incorrect release availability")
	}
	put(name, []byte("different binary"))
	if _, err := loadAgentRelease(dir, label, public); err == nil {
		t.Fatal("accepted changed binary")
	}
	put(name, data)
	put("SHA256SUMS", append(manifest, ' '))
	if _, err := loadAgentRelease(dir, label, public); err == nil {
		t.Fatal("accepted changed signature input")
	}
}

func TestNodeAgentUpdateLifecycleDB(t *testing.T) {
	s, _ := testCoreDB(t, true)
	check := func(w *httptest.ResponseRecorder, expected int) {
		t.Helper()
		if w.Code != expected {
			t.Fatalf("HTTP %d, want %d: %s", w.Code, expected, w.Body.String())
		}
	}
	check(call(s, "POST", "/api/v1/setup/admin", `{"username":"owner","password":"testing-only-password"}`, "", ""), 201)
	owner, err := s.auth.Login(t.Context(), "owner", "testing-only-password", "")
	if err != nil {
		t.Fatal(err)
	}
	project, err := s.projects.Create(t.Context(), "Lab", "")
	if err != nil {
		t.Fatal(err)
	}
	other, err := s.projects.Create(t.Context(), "Other", "")
	if err != nil {
		t.Fatal(err)
	}
	const from = "source-000000000001"
	const to = "source-000000000002"
	s.agentRelease = &agentRelease{version: to, files: map[string]bool{"axottle-" + to + "-agent-linux-arm64": true}}
	key := "agent_" + strings.Repeat("x", 52)
	key2 := "agent_" + strings.Repeat("y", 52)
	for id, k := range map[string]string{"n": key, "other": key2} {
		hash := sha256.Sum256([]byte(k))
		_, err = s.db.Exec(`INSERT INTO fork_agent_nodes(id,name,project_id,enroll_until,agent_hash,enrolled_at) VALUES($1,$1,$2,now(),$3,now())`, id, project.ID, hash[:])
		if err != nil {
			t.Fatal(err)
		}
	}
	api := func(path, body, k string) *httptest.ResponseRecorder { return call(s, "POST", path, body, k, "") }
	beat := func(v string) { check(api("/agent/v1/heartbeat", `{"version":"`+v+`"}`, key), 204) }
	path := "/api/v1/projects/" + project.ID + "/nodes/n/agent-update"
	payload := `{"from":"` + from + `","target":"` + to + `"}`
	poll := func(k string) *httptest.ResponseRecorder { return api("/agent/v1/update/poll", `{"arch":"arm64"}`, k) }
	beat(from)
	check(api(path, payload, owner.Token), 409)
	check(poll(key), 204)
	check(api(path, payload, ""), 401)
	check(api("/api/v1/projects/"+other.ID+"/nodes/n/agent-update", payload, owner.Token), 404)
	first := api(path, payload, owner.Token)
	check(first, 202)
	second := api(path, payload, owner.Token)
	check(second, 202)
	if first.Body.String() != second.Body.String() {
		t.Fatal("repeat click created a second job")
	}
	check(poll(key2), 204)
	w := poll(key)
	check(w, 200)
	var job updateJob
	if err = json.Unmarshal(w.Body.Bytes(), &job); err != nil || job.Previous != from || job.Target != to {
		t.Fatal("wrong assignment")
	}
	check(poll(key), 200)
	receipt := `{"id":"` + job.ID + `","state":"done","reason":""}`
	check(api("/agent/v1/update/result", receipt, key2), 409)
	check(api("/agent/v1/identity", "{}", key), 204)
	check(api("/agent/v1/update/result", receipt, key), 409)
	beat(to)
	check(api("/agent/v1/update/result", receipt, key), 204)
	check(api("/agent/v1/update/result", receipt, key), 204)
	check(poll(key), 204)
	check(api(path, payload, owner.Token), 409)
}
