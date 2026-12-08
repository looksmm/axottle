package coreapi

import (
	"crypto/sha256"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/looksmm/axottle/internal/networkstatus"
)

func TestNetworkReportProjectAndTime(t *testing.T) {
	s, _ := testCoreDB(t, true)
	check := func(w *httptest.ResponseRecorder, code int) {
		t.Helper()
		if w.Code != code {
			t.Fatalf("%d, want %d", w.Code, code)
		}
	}
	check(call(s, "POST", "/api/v1/setup/admin", `{"username":"owner","password":"testing-only-password"}`, "", ""), 201)
	owner, err := s.auth.Login(t.Context(), "owner", "testing-only-password", "")
	if err != nil {
		t.Fatal(err)
	}
	project, err := s.projects.Create(t.Context(), "Network lab", "")
	if err != nil {
		t.Fatal(err)
	}
	other, err := s.projects.Create(t.Context(), "Other project", "")
	if err != nil {
		t.Fatal(err)
	}
	key := "agent_" + strings.Repeat("n", 50)
	hash := sha256.Sum256([]byte(key))
	if _, err = s.db.Exec("INSERT INTO fork_agent_nodes(id,project_id,name,enroll_until,agent_hash) VALUES('n',$1,'n',now(),$2)", project.ID, hash[:]); err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/projects/" + project.ID + "/nodes/n/network-status"
	if w := call(s, "GET", path, "", owner.Token, ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"report":null`) {
		t.Fatal("empty report", w.Code)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	f := networkstatus.Family{Status: networkstatus.OK, Sockets: []networkstatus.Socket{}}
	report := networkstatus.Report{CheckedAt: now, IPv4: f, IPv6: f, UFW: networkstatus.UFW{Status: networkstatus.Missing}, Egress: networkstatus.Egress{Status: networkstatus.Failed}}
	push := func(credential string, code int) {
		t.Helper()
		raw, _ := json.Marshal(report)
		r := httptest.NewRequest("POST", "/agent/v1/network-status", strings.NewReader(string(raw)))
		r.Header.Set("Authorization", "Bearer "+credential)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		check(w, code)
	}
	push(key+"bad", 401)
	push(key, 204)
	push(key, 204)
	report.CheckedAt = now.Add(-time.Minute)
	push(key, 204)
	report.CheckedAt = now.Add(time.Hour)
	push(key, 422)
	w := call(s, "GET", path, "", owner.Token, "")
	check(w, 200)
	var got struct{ Report networkstatus.Report }
	if json.Unmarshal(w.Body.Bytes(), &got) != nil || !got.Report.CheckedAt.Equal(now) {
		t.Fatal("stale snapshot replaced latest")
	}
	check(call(s, "GET", "/api/v1/projects/"+other.ID+"/nodes/n/network-status", "", owner.Token, ""), 404)
	body, _ := json.Marshal(map[string]any{"username": "viewer", "password": "scoped-test-password", "project_ids": []string{project.ID}, "permissions": []string{"nodes.view"}})
	check(call(s, "POST", "/api/v1/auth/accounts", string(body), owner.Token, ""), 201)
	viewer, err := s.auth.Login(t.Context(), "viewer", "scoped-test-password", "")
	if err != nil {
		t.Fatal(err)
	}
	check(call(s, "GET", path, "", viewer.Token, ""), 403)
}
