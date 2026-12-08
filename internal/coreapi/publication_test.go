package coreapi

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http/httptest"
	"testing"

	"github.com/looksmm/axottle/internal/auth"
)

func TestRestoreRequiresDedicatedClone(t *testing.T) {
	s, _ := testCoreDB(t, true)
	if _, err := MigrateRestored(context.Background(), s.db.DB, "unused"); err == nil {
		t.Fatal("unmarked database admitted to migration")
	}
}

func TestPendingPublicationReconcilesWithoutWriting(t *testing.T) {
	s, _ := testCoreDB(t, true)
	pj, err := s.projects.Create(t.Context(), "Publication lab", "")
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.db.Exec("INSERT INTO fork_flow_archives(id,project_id,name) VALUES('flow', $1,'lab')", pj.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.secrets.Put(t.Context(), "pending-test", "bridge-profile-plan", []byte("{}"), nil); err != nil {
		t.Fatal(err)
	}
	_, err = s.db.Exec("INSERT INTO fork_profile_plans(id,flow_id,revision,origin,host,profile,secret_id,state) VALUES('p','flow',1,'https://example.invalid','h','a','pending-test','applying')")
	if err != nil {
		t.Fatal(err)
	}
	p := profilePlan{planInfo: planInfo{ID: "p", State: "applying"}, Data: planData{Before: json.RawMessage(`{"a":1}`), After: json.RawMessage(`{ "a": 2 }`)}}
	req := httptest.NewRequest("POST", "/test", nil)
	req = req.WithContext(auth.ContextWithAdmin(req.Context(), &auth.Admin{Username: "owner"}))
	req.SetPathValue("flow", "flow")
	state := func(want string) {
		t.Helper()
		var got string
		if err := s.db.QueryRow("SELECT state FROM fork_profile_plans WHERE id='p'").Scan(&got); err != nil || got != want {
			t.Fatalf("state=%s err=%v, want %s", got, err, want)
		}
	}
	// Empty credentials deliberately make an upstream retry impossible.
	w := httptest.NewRecorder()
	s.runPublication(w, req, bridgeConnection{}, p, "apply", p.Data.Before)
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	state("applying")
	w = httptest.NewRecorder()
	s.runPublication(w, req, bridgeConnection{}, p, "check", json.RawMessage(`{"a":2}`))
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	state("applied")
	_, err = s.db.Exec("UPDATE fork_profile_plans SET state='rolling_back' WHERE id='p'")
	if err != nil {
		t.Fatal(err)
	}
	p.State = "rolling_back"
	w = httptest.NewRecorder()
	s.runPublication(w, req, bridgeConnection{}, p, "check", p.Data.Before)
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	state("rolled_back")
	_, err = s.db.Exec("DELETE FROM fork_flow_archives WHERE id='flow'")
	if err != nil {
		t.Fatal(err)
	}
	var present string
	if err = s.db.QueryRow("SELECT id FROM secrets WHERE id='pending-test'").Scan(&present); err != sql.ErrNoRows {
		t.Fatal("encrypted history not removed with archive", err)
	}
}

func TestPublicationRejectsSupersededPlan(t *testing.T) {
	s, _ := testCoreDB(t, true)
	ctx := t.Context()
	project, err := s.projects.Create(ctx, "Publication lock", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec("INSERT INTO fork_flow_archives(id,project_id,name,revision,bridge_origin,bridge_host) VALUES('f',$1,'lock',1,'origin','host')", project.ID); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"old", "current"} {
		if err := s.secrets.Put(ctx, id, "test-plan", []byte("{}"), nil); err != nil {
			t.Fatal(err)
		}
		if _, err := s.db.Exec("INSERT INTO fork_profile_plans(id,flow_id,revision,origin,host,profile,secret_id,state) VALUES($1,'f',1,'origin','host','profile',$1,'prepared')", id); err != nil {
			t.Fatal(err)
		}
	}
	plan := profilePlan{planInfo: planInfo{ID: "old"}, Revision: 1, Origin: "origin", Host: "host"}
	if s.claimPublication(ctx, "f", plan, "prepared", "applying", false) == nil {
		t.Fatal("superseded plan claimed the profile")
	}
	plan.ID = "current"
	if err := s.claimPublication(ctx, "f", plan, "prepared", "applying", false); err != nil {
		t.Fatal(err)
	}
	if s.claimPublication(ctx, "f", plan, "prepared", "applying", false) == nil {
		t.Fatal("second writer claimed the same plan")
	}
}
