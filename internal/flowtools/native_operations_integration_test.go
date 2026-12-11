package flowtools

import (
	"fmt"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/looksmm/axottle/internal/nativeengine"

	"golang.org/x/crypto/bcrypt"
)

func TestNativeOperationResults(t *testing.T) {
	db := engineFixture(t, `nodes agents node_current_status node_ips node_domains node_groups node_group_members
 node_suppressions health_incident_mutes health_actions health_unit_status agent_tasks node_network_state
 synthetic_probes connection_bundles connection_bundle_nodes core_flow_apply_operations node_config_contributions flow_blocks
 decoy_site_templates decoy_site_deployments geo_asset_assignments security_profiles integrations agent_update_rollouts
 agent_update_rollout_nodes support_settings system_settings abuse_incidents audit_log`)
	api := nativeengine.NewAPIPlane(db, nil)
	call := func(method, path, body string, want int, fragment string) {
		t.Helper()
		w := httptest.NewRecorder()
		if !api.Handle(w, fixtureRequest(method, path, body)) || w.Code != want || !strings.Contains(w.Body.String(), fragment) {
			t.Fatalf("%s %s: %d %s (wanted %d %q)", method, path, w.Code, w.Body.String(), want, fragment)
		}
	}
	fixtureSQL(t, db, `INSERT INTO nodes(id,project_id,name,ip) VALUES('node','project','Entry','192.0.2.1');
 INSERT INTO node_ips(node_id,ip,family,is_primary) VALUES('node','192.0.2.1','v4',true),('node','192.0.2.2','v4',false);
 INSERT INTO node_domains(id,node_id,domain) VALUES('dom','node','example.test');
 INSERT INTO security_profiles(id,name,is_default) VALUES('fixed','Fixed',true),('custom','Custom',false);
 INSERT INTO connection_bundles(id,project_id,name,status) VALUES('flow','project','Flow','applied');
 INSERT INTO decoy_site_templates(id,slug,name) VALUES('template','example-site','Example');
 INSERT INTO decoy_site_deployments(id,template_id,node_id,domain) VALUES('site','template','node','example.test');
 INSERT INTO geo_asset_assignments(node_id,profile_id) VALUES('node','assigned');
 INSERT INTO node_groups(id,name,project_id) VALUES('pool','Pool','project');
 INSERT INTO node_group_members(node_id,group_id) VALUES('node','pool');
 ALTER TABLE node_group_members ADD FOREIGN KEY (node_id) REFERENCES nodes(id);
 INSERT INTO health_actions(id,target_type,target_id,action_type) VALUES('logs','node','node','view_remnanode_logs'),('bad','node','node','unknown');
 CREATE FUNCTION fixture_task() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN
 NEW.status='succeeded';
 CASE NEW.kind
 WHEN 'decoy.verify' THEN
 IF NEW.payload_json NOT IN ('{"slug":"example-site","deployment_id":"site"}'::jsonb,
 jsonb_build_object('slug','example-site','deployment_id','site','domain','example.test','expected_version','v1','expected_index_sha256',repeat('a',64))) THEN RAISE EXCEPTION 'verify payload'; END IF;
 NEW.result_json=jsonb_build_object('slug','example-site','deployment_id','site','active_version','v1','drift_detected',false,'local_index_sha256',repeat('a',64),'public_ok',NEW.payload_json ? 'domain');
 WHEN 'decoy.remove' THEN IF NEW.payload_json <> '{"slug":"example-site","deployment_id":"site"}'::jsonb THEN RAISE EXCEPTION 'remove payload'; END IF; NEW.result_json=jsonb_build_object('slug','example-site','deployment_id','site','removed',false);
 WHEN 'geo.sync' THEN IF NEW.payload_json->'files'->0->>'name'<>'geoip.dat' THEN RAISE EXCEPTION 'geo payload';END IF;NEW.result_json='{"files":[{"name":"geoip.dat","status":"skipped_same_hash"}]}';
 WHEN 'scanner_guard.status' THEN IF NEW.payload_json ? 'action' THEN RAISE EXCEPTION 'scanner payload'; END IF;NEW.result_json='{"state":"disabled"}';
 WHEN 'logs.tail' THEN IF NEW.payload_json <> '{"source":"docker:remnanode","lines":120}'::jsonb THEN RAISE EXCEPTION 'logs payload'; END IF;
 ELSE RAISE EXCEPTION 'unknown task';
 END CASE;
 RETURN NEW; END $$;
 CREATE TRIGGER finish_task BEFORE INSERT ON agent_tasks FOR EACH ROW EXECUTE FUNCTION fixture_task()`)
	call("GET", "health/summary", "", 200, `"open_incidents":1`)
	call("GET", "health/connection-units/analytics", "", 200, `"open_incidents":1`)
	call("POST", "health/incidents/mute", `{"node_id":"node","problem_key":"agent_offline"}`, 200, `"ok":true`)
	call("GET", "health/summary", "", 200, `"open_incidents":0`)
	call("GET", "health/connection-units/analytics", "", 200, `"open_incidents":0`)
	call("GET", "connection-units", "", 200, `"freshness":"unknown"`)
	fixtureSQL(t, db, `INSERT INTO health_unit_status(connection_unit_id,overall_status,last_checked_at) VALUES('flow','healthy',now()-interval '2 hours')`)
	call("GET", "connection-units/flow", "", 200, `"freshness":"stale"`)
	call("GET", "node-groups", "", 200, `"member_count":1`)
	call("PUT", "node-groups/pool/graph", `{"blocks":[{"type":"transit_node","data":{"assigned_node_ids":["missing"]}}]}`, 503, "error")
	call("GET", "node-groups/pool", "", 200, `"member_count":1`)
	call("GET", "nodes/node/geo-asset-state", "", 200, `"profile_id":"assigned"`)
	call("POST", "nodes/node/geo-asset-rollback", "{}", 501, "error")
	call("POST", "nodes/node/geo-asset-sync", `{"files":[{"name":"geoip.dat","url":"https://assets.example/geoip.dat"}]}`, 200, `"ok":true`)
	call("PUT", "nodes/node/scanner-guard", `{"action":"refresh"}`, 200, `"state":"disabled"`)
	call("POST", "decoy/deployments/site/verify", "{}", 200, `"ok":true`)
	var workers sync.WaitGroup
	for range 4 {
		workers.Go(func() {
			w := httptest.NewRecorder()
			if !api.Handle(w, fixtureRequest("POST", "health/actions/logs/execute", "{}")) || w.Code != 200 || (!strings.Contains(w.Body.String(), `"status":"running"`) && !strings.Contains(w.Body.String(), `"status":"succeeded"`)) {
				t.Errorf("concurrent recovery: %d %s", w.Code, w.Body.String())
			}
		})
	}
	workers.Wait()
	call("POST", "health/actions/logs/execute", "{}", 200, `"status":"succeeded"`)
	var count int
	if err := db.QueryRow("SELECT count(*) FROM agent_tasks WHERE kind='logs.tail'").Scan(&count); err != nil || count != 1 {
		t.Fatal(count, err)
	}
	call("POST", "health/actions/bad/execute", "{}", 200, `"status":"failed"`)
	call("DELETE", "nodes/node/network/addresses/192.0.2.1", "", 409, "protected")
	call("DELETE", "nodes/node/network/addresses/192.0.2.2", "", 200, "192.0.2.1")
	call("PATCH", "nodes/node/network/addresses/192.0.2.2", "{}", 404, "error")
	call("DELETE", "security-profiles/fixed", "", 409, "protected")
	call("PATCH", "security-profiles/custom", `{"name":"Edited"}`, 200, `"ok":true`)
	call("DELETE", "security-profiles/custom", "", 200, `"ok":true`)
	call("DELETE", "security-profiles/custom", "", 404, "error")
	call("DELETE", "integrations/cloudflare/absent", "", 404, "error")
	call("GET", "support/settings", "", 200, `"timezone":"UTC"`)
	call("GET", "agent/update-rollouts", "", 200, `"items":[]`)
	call("POST", "abuse/incidents/missing/close", "{", 400, "error")
	call("POST", "abuse/incidents/missing/close", "{}", 404, "error")
	call("PATCH", "settings/general", `{"settings":{"panel.name":"Changed","panel.timezone":"unknown/zone"}}`, 400, "error")
	call("GET", "settings/general", "", 200, `"settings":{}`)
	fixtureSQL(t, db, `ALTER TABLE agent_tasks ADD CHECK(kind<>'decoy.remove')`)
	call("DELETE", "decoy/deployments/site", "", 502, "error")
	fixtureSQL(t, db, `ALTER TABLE agent_tasks DROP CONSTRAINT agent_tasks_kind_check`)
	fixtureSQL(t, db, `CREATE FUNCTION refuse_site_delete() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RAISE EXCEPTION 'fixture failure';END$$;
 CREATE TRIGGER refuse_delete BEFORE DELETE ON decoy_site_deployments FOR EACH ROW EXECUTE FUNCTION refuse_site_delete()`)
	call("DELETE", "decoy/deployments/site", "", 503, "error")
	fixtureSQL(t, db, "DROP TRIGGER refuse_delete ON decoy_site_deployments")
	call("DELETE", "decoy/deployments/site", "", 200, `"ok":true`)
	call("DELETE", "nodes/node/domains/dom", "", 200, `"ok":true`)
	call("DELETE", "nodes/node/domains/dom", "", 404, "error")
	for _, tc := range []struct{ table, path, method, body string }{
		{"health_unit_status", "health/summary", "GET", ""}, {"support_settings", "support/settings", "GET", ""},
		{"agent_update_rollouts", "agent/update-rollouts", "GET", ""}, {"agent_tasks", "nodes/node/network/refresh", "POST", "{}"},
		{"health_incident_mutes", "health/incidents/mute", "DELETE", `{"node_id":"node","problem_key":"agent_offline"}`},
		{"integrations", "integrations/cloudflare/absent", "DELETE", ""},
	} {
		fixtureSQL(t, db, fmt.Sprintf("ALTER TABLE %s RENAME TO %s_unavailable", tc.table, tc.table))
		code := 503
		if tc.table == "agent_tasks" {
			code = 502
		}
		call(tc.method, tc.path, tc.body, code, "error")
	}
}

func TestSessionMutationStorageFailure(t *testing.T) {
	db := engineFixture(t, "")
	api := nativeengine.NewAPIPlane(db, nil)
	old, newPassword := "Previous-Fixture-Password-12", "Replacement-Fixture-Password-34"
	hash, err := bcrypt.GenerateFromPassword([]byte(old), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	fixtureSQL(t, db, `UPDATE admins SET password_hash=$1 WHERE id='operator'`, string(hash))
	fixtureSQL(t, db, `INSERT INTO sessions(id,admin_id,token_hash,expires_at) VALUES('other','operator','another-token',now()+interval '1 hour');
 CREATE FUNCTION reject_delete() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RAISE EXCEPTION 'fixture write failure';END$$;
 CREATE TRIGGER reject_delete BEFORE DELETE ON sessions FOR EACH ROW EXECUTE FUNCTION reject_delete()`)
	call := func(path, body string, want int) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		if !api.Handle(w, fixtureRequest("POST", path, body)) || w.Code != want {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body.String())
		}
		return w
	}
	body := fmt.Sprintf(`{"old_password":%q,"new_password":%q}`, old, newPassword)
	call("auth/change-password", body, 500)
	if w := call("auth/logout", "{}", 500); len(w.Result().Cookies()) != 0 {
		t.Fatal("cleared client state before revocation")
	}
	var saved string
	var count int
	if err := db.QueryRow("SELECT password_hash,(SELECT count(*) FROM sessions) FROM admins WHERE id='operator'").Scan(&saved, &count); err != nil || saved != string(hash) || count != 2 {
		t.Fatal("partial credential update", err, count)
	}
	fixtureSQL(t, db, "DROP TRIGGER reject_delete ON sessions")
	call("auth/change-password", body, 200)
	if err := db.QueryRow("SELECT count(*) FROM sessions").Scan(&count); err != nil || count != 1 {
		t.Fatal("session count after rotation", count, err)
	}
	if w := call("auth/logout", "{}", 200); len(w.Result().Cookies()) != 2 {
		t.Fatal("missing logout cookies")
	}
	if err := db.QueryRow("SELECT count(*) FROM sessions").Scan(&count); err != nil || count != 0 {
		t.Fatal("session count after logout", count, err)
	}
}
