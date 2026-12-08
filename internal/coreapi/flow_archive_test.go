package coreapi

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

func TestGraphTopology(t *testing.T) {
	for _, raw := range []string{`{"blocks":[]}`, `{"blocks":[{"id":"a"},{"id":"a"}],"edges":[]}`, `{"blocks":[{"id":"a"}],"edges":[{"id":"e","source_block_id":"a","target_block_id":"b"}]}`} {
		if _, _, err := graphSize([]byte(raw)); err == nil {
			t.Fatal("invalid topology accepted")
		}
	}
}

func TestFlowArchiveDB(t *testing.T) {
	s, _ := testCoreDB(t, true)
	if call(s, "POST", "/api/v1/setup/admin", `{"username":"owner","password":"testing-only-password"}`, "", "").Code != 201 {
		t.Fatal("setup failed")
	}
	owner, err := s.auth.Login(t.Context(), "owner", "testing-only-password", "")
	if err != nil {
		t.Fatal(err)
	}
	p, err := s.projects.Create(t.Context(), "A", "")
	if err != nil {
		t.Fatal(err)
	}
	other, err := s.projects.Create(t.Context(), "B", "")
	if err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/projects/" + p.ID + "/flow-archives"
	check := func(w *httptest.ResponseRecorder, expected int) {
		t.Helper()
		if w.Code != expected {
			t.Fatalf("HTTP %d, want %d: %s", w.Code, expected, w.Body.String())
		}
	}
	save := func(base int, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", path+"?name=Bridge", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+owner.Token)
		r.Header.Set("X-Axottle-Base-Revision", strconv.Itoa(base))
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	raw := "{\n  \"blocks\":[{\"id\":\"in\",\"future\":\"SECRET-CANARY\"},{\"id\":\"out\"}], \"edges\":[{\"id\":\"e\",\"source_block_id\":\"in\",\"target_block_id\":\"out\"}]\n}\n"
	w := save(0, raw)
	check(w, 201)
	var result struct {
		ID       string
		Revision int
	}
	if err = json.Unmarshal(w.Body.Bytes(), &result); err != nil || result.Revision != 1 {
		t.Fatal("missing saved revision")
	}
	check(save(0, raw), 200)
	check(save(0, raw+" "), 409)
	check(save(1, raw+" "), 201)
	resource := "/" + result.ID + "/1"
	w = call(s, "GET", path+resource, "", owner.Token, "")
	check(w, 200)
	if w.Body.String() != raw {
		t.Fatal("round-trip changed the original file")
	}
	check(call(s, "GET", "/api/v1/projects/"+other.ID+"/flow-archives"+resource, "", owner.Token, ""), 404)
	u := fmt.Sprintf(`{"username":"viewer","password":"testing-viewer-password","project_ids":[%q],"permissions":["connection_units.view"]}`, p.ID)
	check(call(s, "POST", "/api/v1/auth/accounts", u, owner.Token, ""), 201)
	viewer, err := s.auth.Login(t.Context(), "viewer", "testing-viewer-password", "")
	if err != nil {
		t.Fatal(err)
	}
	w = call(s, "GET", path, "", viewer.Token, "")
	check(w, 200)
	if strings.Contains(w.Body.String(), "CANARY") || !strings.Contains(w.Body.String(), `"revision":2`) {
		t.Fatal("incorrect public projection")
	}
	check(call(s, "GET", path+resource, "", viewer.Token, ""), 403)
	var stored []byte
	var secret string
	err = s.db.QueryRow(`SELECT s.value_encrypted,s.id FROM secrets s JOIN fork_flow_revisions r ON s.id=r.secret_id WHERE r.flow_id=$1 AND r.revision=1`, result.ID).Scan(&stored, &secret)
	if err != nil || bytes.Contains(stored, []byte("CANARY")) {
		t.Fatal("revision must be encrypted")
	}
	if _, err = s.db.Exec("DELETE FROM admin_projects WHERE project_id=$1", p.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.Exec("DELETE FROM projects WHERE id=$1", p.ID); err != nil {
		t.Fatal(err)
	}
	if err = s.db.QueryRow("SELECT id FROM secrets WHERE id=$1", secret).Scan(&secret); err != sql.ErrNoRows {
		t.Fatal("deleted project left a secret")
	}
}
