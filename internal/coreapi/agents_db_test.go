package coreapi

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestForkAgentLifecycleDB(t *testing.T) {
	s, _ := testCoreDB(t, true)
	check := func(w *httptest.ResponseRecorder, code int) {
		t.Helper()
		if w.Code != code {
			t.Fatalf("HTTP %d, want %d", w.Code, code)
		}
	}
	check(call(s, "POST", "/api/v1/setup/admin", `{"username":"owner","password":"testing-only-password"}`, "", ""), 201)
	owner, err := s.auth.Login(t.Context(), "owner", "testing-only-password", "")
	if err != nil {
		t.Fatal(err)
	}
	pro, err := s.projects.Create(t.Context(), "First", "")
	if err != nil {
		t.Fatal(err)
	}
	other, err := s.projects.Create(t.Context(), "Second", "")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]any{"username": "scoped", "password": "scoped-test-password", "project_ids": []string{other.ID}, "permissions": []string{"nodes.view", "nodes.create", "nodes.delete"}})
	check(call(s, "POST", "/api/v1/auth/accounts", string(body), owner.Token, ""), 201)
	scoped, err := s.auth.Login(t.Context(), "scoped", "scoped-test-password", "")
	if err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/projects/" + pro.ID + "/nodes"
	check(call(s, "GET", path, "", "", ""), 401)
	check(call(s, "GET", path, "", scoped.Token, ""), 404)
	check(call(s, "POST", path, `{"name":"node"}`, scoped.Token, ""), 404)
	w := call(s, "POST", path, `{"name":"Lab"}`, owner.Token, "")
	check(w, 201)
	var invite struct {
		ID    string
		Token string `json:"enrollment_token"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &invite); err != nil || invite.Token == "" || invite.ID == "" {
		t.Fatal("missing invitation")
	}
	first := "agent_" + strings.Repeat("a", 52)
	second := "agent_" + strings.Repeat("b", 52)
	keys := []string{first, second}
	codes := [2]int{}
	var wg sync.WaitGroup
	for i, key := range keys {
		wg.Add(1)
		go func() {
			defer wg.Done()
			body := fmt.Sprintf(`{"agent_key_sha256":"%x"}`, sha256.Sum256([]byte(key)))
			codes[i] = call(s, "POST", "/agent/v1/enroll", body, invite.Token, "").Code
		}()
	}
	wg.Wait()
	if codes[0] == 401 {
		first, second = second, first
	}
	if !((codes[0] == 200 && codes[1] == 401) || (codes[0] == 401 && codes[1] == 200)) {
		t.Fatalf("claim results %v", codes)
	}
	beat := func(key string) *httptest.ResponseRecorder {
		return call(s, "POST", "/agent/v1/heartbeat", `{"version":"test-build"}`, key, "")
	}
	check(beat(second), 401)
	check(beat(first), 204)
	w = call(s, "GET", path, "", owner.Token, "")
	check(w, 200)
	if !strings.Contains(w.Body.String(), `"status":"online"`) || strings.Contains(w.Body.String(), invite.Token) || strings.Contains(w.Body.String(), first) {
		t.Fatal("invalid node projection")
	}
	check(call(s, "DELETE", path+"/"+invite.ID, "", scoped.Token, ""), 404)
	check(call(s, "DELETE", "/api/v1/projects/"+other.ID+"/nodes/"+invite.ID, "", owner.Token, ""), 404)
	check(call(s, "DELETE", path+"/"+invite.ID, "", owner.Token, ""), 204)
	check(beat(first), 401)
}

func TestForkXrayCheckLeaseDB(t *testing.T) {
	s, _ := testCoreDB(t, true)
	if call(s, "POST", "/api/v1/setup/admin", `{"username":"owner","password":"testing-only-password"}`, "", "").Code != 201 {
		t.Fatal("setup failed")
	}
	owner, err := s.auth.Login(t.Context(), "owner", "testing-only-password", "")
	if err != nil {
		t.Fatal(err)
	}
	p, err := s.projects.Create(t.Context(), "Lab", "")
	if err != nil {
		t.Fatal(err)
	}
	other, err := s.projects.Create(t.Context(), "Other", "")
	if err != nil {
		t.Fatal(err)
	}
	key := "agent_" + strings.Repeat("x", 52)
	hash := sha256.Sum256([]byte(key))
	_, err = s.db.Exec(`INSERT INTO fork_agent_nodes(id,name,project_id,enroll_until,agent_hash,enrolled_at)
 VALUES('n','Lab',$1,NOW(),$2,NOW())`, p.ID, hash[:])
	if err != nil {
		t.Fatal(err)
	}
	endpoint := "/api/v1/projects/" + p.ID + "/nodes/n/xray-check"
	code := func(w *httptest.ResponseRecorder, expected int) {
		t.Helper()
		if w.Code != expected {
			t.Fatalf("HTTP %d, want %d", w.Code, expected)
		}
	}
	beat := func(token string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/agent/v1/heartbeat", strings.NewReader(`{"version":"test"}`))
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("X-Axottle-Check", "xray-local-v1")
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	code(call(s, "POST", endpoint, "", owner.Token, ""), 409)
	code(beat(key), 204)
	code(call(s, "POST", "/api/v1/projects/"+other.ID+"/nodes/n/xray-check", "", owner.Token, ""), 404)
	code(call(s, "POST", endpoint, "", owner.Token, ""), 202)
	type assignment struct {
		ID    string `json:"id"`
		Lease string `json:"lease"`
	}
	claim := func() assignment {
		w := beat(key)
		code(w, 200)
		var a assignment
		if json.Unmarshal(w.Body.Bytes(), &a) != nil || a.ID == "" || a.Lease == "" {
			t.Fatal("missing lease")
		}
		return a
	}
	first := claim()
	code(call(s, "POST", endpoint, "", owner.Token, ""), 202)
	code(beat(key), 204)
	if _, err := s.db.Exec("UPDATE fork_agent_xray_checks SET lease_until=NOW()"); err != nil {
		t.Fatal(err)
	}
	second := claim()
	if first.ID != second.ID || first.Lease == second.Lease {
		t.Fatal("failed to renew lost lease")
	}
	finish := func(a assignment, token string) *httptest.ResponseRecorder {
		payload, _ := json.Marshal(map[string]string{"id": a.ID, "lease": a.Lease, "code": "valid", "sha256": strings.Repeat("a", 64)})
		return call(s, "POST", "/agent/v1/xray-check/result", string(payload), token, "")
	}
	code(finish(first, key), 409)
	code(finish(second, "agent_"+strings.Repeat("j", 52)), 409)
	code(finish(second, key), 204)
	code(finish(second, key), 204)
	w := call(s, "GET", "/api/v1/projects/"+p.ID+"/nodes", "", owner.Token, "")
	code(w, 200)
	if !strings.Contains(w.Body.String(), `"result":"valid"`) || strings.Contains(w.Body.String(), second.Lease) {
		t.Fatal("check status or credentials exposed incorrectly")
	}
	code(call(s, "POST", endpoint, "", owner.Token, ""), 202)
	third := claim()
	if second.ID == third.ID {
		t.Fatal("completed check not refreshed")
	}
	code(call(s, "DELETE", "/api/v1/projects/"+p.ID+"/nodes/n", "", owner.Token, ""), 204)
	code(finish(third, key), 409)
	code(beat(key), 401)
}
