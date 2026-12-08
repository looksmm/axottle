package coreapi

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/looksmm/axottle/internal/servicestatus"
)

func TestLatestServicesAreBoundToEnrolledNode(t *testing.T) {
	s, _ := testCoreDB(t, true)
	project, err := s.projects.Create(t.Context(), "Service lab", "")
	if err != nil {
		t.Fatal(err)
	}
	key := "agent_" + strings.Repeat("x", 50)
	hash := sha256.Sum256([]byte(key))
	if _, err = s.db.Exec("INSERT INTO fork_agent_nodes(id,project_id,name,enroll_until,agent_hash) VALUES('n',$1,'n',now(),$2)", project.ID, hash[:]); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	data := servicestatus.Report{CheckedAt: now, Services: []servicestatus.Service{{Name: "docker:remnanode", State: "active", SubState: "running"}}}
	push := func(token string, want int) {
		t.Helper()
		raw, _ := json.Marshal(data)
		r := httptest.NewRequest("POST", "/agent", bytes.NewReader(raw))
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		s.receiveServices(w, r)
		if w.Code != want {
			t.Fatalf("status %d, want %d", w.Code, want)
		}
	}
	push(key+"bad", 401)
	push(key, 204)
	push(key, 204)
	data.CheckedAt = now.Add(-time.Minute)
	data.Services[0].State = "inactive"
	push(key, 204)
	data.Services[0].Name = "unregistered-name.service"
	push(key, 422)
	r := httptest.NewRequest("GET", "/test", nil)
	r.SetPathValue("id", project.ID)
	r.SetPathValue("node", "n")
	w := httptest.NewRecorder()
	s.nodeServices(w, r)
	var got servicestatus.Report
	if w.Code != 200 || json.NewDecoder(w.Body).Decode(&got) != nil || len(got.Services) != 1 || got.Services[0].State != "active" || !got.CheckedAt.Equal(now) {
		t.Fatal("latest report lost", w.Code)
	}
	r.SetPathValue("id", "another-project")
	w = httptest.NewRecorder()
	s.nodeServices(w, r)
	if w.Code != 404 {
		t.Fatal("project boundary", w.Code)
	}
}
