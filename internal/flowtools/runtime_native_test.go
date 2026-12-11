package flowtools

import (
	"encoding/json"
	"io"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/looksmm/axottle/internal/nativeengine"
)

// All data live in an isolated test schema created by the project's engineFixture.
func TestRuntimeNative(t *testing.T) {
	db := engineFixture(t, `nodes agents node_current_status node_ips node_domains node_groups node_group_members
 node_suppressions health_incident_mutes health_actions health_unit_status agent_tasks node_network_state node_netaddr_state
 synthetic_probes connection_bundles connection_bundle_nodes core_flow_apply_operations node_config_contributions flow_blocks
 geo_asset_assignments geo_asset_profiles agent_update_rollouts agent_update_rollout_nodes support_settings system_settings
 abuse_qos_overrides audit_log`)
	fixtureSQL(t, db, `INSERT INTO nodes(id,project_id,name,ip) VALUES('node','project','Entry','192.0.2.1');
 INSERT INTO connection_bundles(id,project_id,name,status) VALUES('flow','project','Test','applied');
 INSERT INTO node_groups(id,name,project_id) VALUES('pool','Pool','project');
 INSERT INTO node_group_members(node_id,group_id) VALUES('node','pool');
 INSERT INTO geo_asset_profiles(id,project_id,name) VALUES('geo1','project','KnownProfile');
 INSERT INTO abuse_qos_overrides(id,user_uuid,node_id,rate_kbps,expires_at) VALUES('qo','11111111-2222-3333-4444-555555555555','node',1000,now()+interval '1 hour');`)
	api := nativeengine.NewAPIPlane(db, nil)
	call := func(t *testing.T, method, path, body string) (int, string) {
		t.Helper()
		w := httptest.NewRecorder()
		if !api.Handle(w, fixtureRequest(method, path, body)) {
			t.Fatalf("unhandled standalone request: %s %s", method, path)
		}
		return w.Code, w.Body.String()
	}
	get := func(t *testing.T, path string) string {
		t.Helper()
		code, raw := call(t, "GET", path, "")
		if code != 200 {
			t.Fatalf("%s HTTP %d: %.160s", path, code, raw)
		}
		return raw
	}
	count := func(t *testing.T, stmt string) int {
		t.Helper()
		var n int
		if err := db.QueryRow(stmt).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	t.Run("UnmeasuredFlow", func(t *testing.T) {
		d := get(t, "health/connection-units/flow")
		if !strings.Contains(d, `"overall_status":"unknown"`) {
			t.Error("applied without a measurement reported as healthy")
		}
	})
	t.Run("CriticalFlow", func(t *testing.T) {
		fixtureSQL(t, db, `insert into health_unit_status(connection_unit_id,overall_status,last_checked_at) values('flow','critical',now())`)
		defer fixtureSQL(t, db, `delete from health_unit_status`)
		var d struct {
			Units []struct {
				Overall string `json:"overall_status"`
				Healthy bool   `json:"routes_healthy"`
			}
		}
		if json.Unmarshal([]byte(get(t, "health/connection-units/analytics")), &d) != nil || len(d.Units) != 1 {
			t.Fatal("missing unit")
		}
		if d.Units[0].Overall != "critical" || d.Units[0].Healthy {
			t.Error("critical Flow has routes_healthy=true")
		}
		var summary struct {
			Units struct{ Critical int } `json:"connection_units"`
		}
		if json.Unmarshal([]byte(get(t, "health/summary")), &summary) != nil || summary.Units.Critical != 1 {
			t.Error("critical Flow not counted as critical")
		}
	})
	t.Run("SelectedFlowIncidents", func(t *testing.T) {
		fixtureSQL(t, db, `INSERT INTO connection_bundles(id,project_id,name,status) VALUES('other','project','Other','applied');
            INSERT INTO connection_bundle_nodes(id,bundle_id,node_id) VALUES('membership','flow','node')`)
		defer fixtureSQL(t, db, "DELETE FROM connection_bundle_nodes; DELETE FROM connection_bundles WHERE id='other'")
		for _, path := range []string{"health/summary", "health/connection-units/analytics"} {
			if !strings.Contains(get(t, path+"?flow_id=flow"), `"open_incidents":1`) || !strings.Contains(get(t, path+"?connection_unit_id=other"), `"open_incidents":0`) {
				t.Fatal(path)
			}
		}
		if strings.Contains(get(t, "health/incidents?flow_id=other"), `"node_id":"node"`) {
			t.Fatal("unrelated incident")
		}
	})
	t.Run("NeverCheckedNetwork", func(t *testing.T) {
		d := get(t, "nodes/node/network")
		if !strings.Contains(d, `"status":"unknown"`) || !strings.Contains(d, `"checked_at":null`) {
			t.Error("no inventory yet, but network reported as ready and ok")
		}
	})
	t.Run("SnapshotTime", func(t *testing.T) {
		fixtureSQL(t, db, `insert into node_network_state(node_id,checked_at,status) values('node',now()-interval '5 hours','ok')`)
		defer fixtureSQL(t, db, `delete from node_network_state`)
		var d struct {
			At time.Time `json:"checked_at"`
		}
		if json.Unmarshal([]byte(get(t, "nodes/node/network")), &d) != nil || d.At.IsZero() {
			t.Fatal("missing timestamp")
		}
		var at time.Time
		if err := db.QueryRow("select checked_at from node_network_state").Scan(&at); err != nil {
			t.Fatal(err)
		}
		if !d.At.Equal(at) {
			t.Errorf("GET advanced checked_at by %s without an observation", d.At.Sub(at).Round(time.Minute))
		}
	})
	t.Run("ReadProfile", func(t *testing.T) {
		if !strings.Contains(get(t, "geo-assets/profiles"), "KnownProfile") {
			t.Error("profile in selected project hidden")
		}
	})
	t.Run("ReadQoS", func(t *testing.T) {
		if !strings.Contains(get(t, "abuse/qos-overrides"), "11111111-2222-3333-4444-555555555555") {
			t.Error("active override hidden")
		}
	})
	t.Run("WriteSupport", func(t *testing.T) {
		c, _ := call(t, "PUT", "support/settings", `{"timezone":"Europe/Moscow"}`)
		if c != 501 || strings.Contains(get(t, "support/settings"), "Europe/Moscow") {
			t.Error("success without saved timezone")
		}
	})
	t.Run("WriteSubscription", func(t *testing.T) {
		const path = "connection-units/flow/subscription"
		c, _ := call(t, "PUT", path, `{"enabled":false,"display_name":"Disabled"}`)
		if c != 501 {
			t.Error("success despite subscription still enabled")
		}
	})
	t.Run("CreateRollout", func(t *testing.T) {
		c, _ := call(t, "POST", "agent/update-rollouts", `{"node_ids":["node"],"max_parallel":1,"canary_size":1}`)
		if c != 501 || count(t, "select count(*) from agent_update_rollouts") != 0 {
			t.Error("success without rollout")
		}
	})
	t.Run("TaskSize", func(t *testing.T) {
		c, _ := call(t, "POST", "nodes/node/agent/tasks", `{"kind":"capabilities.recheck","payload":{"reason":"`+strings.Repeat("x", 70000)+`"}}`)
		if c != 413 || count(t, "select count(*) from agent_tasks where length(payload_json::text)>65536") > 0 {
			t.Error("accepted a task larger than the native agent envelope limit for its kind")
		}
	})
	t.Run("FinishFailure", func(t *testing.T) {
		fixtureSQL(t, db, `insert into health_actions(id,target_type,target_id,action_type) values('drainerr','node','node','drain_node');
   create function fail_finish() returns trigger language plpgsql as $$begin if NEW.status='succeeded' then raise exception 'test'; end if; return new; end$$;
   create trigger testfinish before update on health_actions for each row execute function fail_finish()`)
		const path = "health/actions/drainerr/execute"
		code, _ := call(t, "POST", path, "{}")
		fixtureSQL(t, db, "drop trigger testfinish on health_actions; drop function fail_finish()")
		if code/100 != 5 {
			t.Fatalf("expected a storage error, got HTTP %d", code)
		}
		if count(t, "select count(*) from node_group_members where drained") != 0 || count(t, "select count(*) from health_actions where id='drainerr' and status='proposed'") != 1 {
			t.Fatal("failed commit must roll back both the drain and the claim")
		}
		code, retry := call(t, "POST", path, "{}")
		if code != 200 || !strings.Contains(retry, `"status":"succeeded"`) || count(t, "select count(*) from node_group_members where drained") != 1 {
			t.Fatalf("retry failed: %d %s", code, retry)
		}
	})
	const graph = `{"blocks":[{"type":"transit_node","id":"t1","data":{"assigned_node_ids":["node"]}}]}`
	save := func(t *testing.T) {
		t.Helper()
		if c, _ := call(t, "PUT", "node-groups/pool/graph", graph); c != 200 || count(t, "select count(*) from node_group_members") != 1 {
			t.Fatal("valid graph fixture rejected")
		}
	}
	t.Run("DirectMemberDelete", func(t *testing.T) {
		save(t)
		c, _ := call(t, "DELETE", "node-groups/pool/members/node", "")
		if c/100 != 2 {
			t.Fatalf("delete: HTTP %d", c)
		}
		var stored string
		if err := db.QueryRow("select graph_json::text from node_groups where id='pool'").Scan(&stored); err != nil {
			t.Fatal(err)
		}
		if count(t, "select count(*) from node_group_members") != 0 {
			t.Fatal("member not deleted")
		}
		c, _ = call(t, "PUT", "node-groups/pool/graph", stored)
		if c/100 == 2 && count(t, "select count(*) from node_group_members") > 0 {
			t.Error("resaving the stored graph restored a deleted member")
		}
	})
	t.Run("DirectMemberAdd", func(t *testing.T) {
		save(t)
		if c, _ := call(t, "DELETE", "node-groups/pool/members/node", ""); c != 200 {
			t.Fatal(c)
		}
		if c, _ := call(t, "POST", "node-groups/pool/members", `{"node_id":"node","weight":55}`); c != 200 {
			t.Fatal(c)
		}
		var raw string
		if err := db.QueryRow("select graph_json::text from node_groups where id='pool'").Scan(&raw); err != nil {
			t.Fatal(err)
		}
		if c, _ := call(t, "PUT", "node-groups/pool/graph", raw); c != 200 || count(t, "select count(*) from node_group_members where weight=55") != 1 {
			t.Fatal("new member lost after graph save")
		}
	})
	t.Run("PairedEngineOwnsOperations", func(t *testing.T) {
		api.HasEngine = true
		defer func() { api.HasEngine = false }()
		for _, tc := range [][2]string{{"GET", "geo-assets/profiles"}, {"POST", "geo-assets/profiles"}, {"GET", "nodes/node/geo-asset-state"}, {"POST", "nodes/node/geo-asset-assignment"}, {"POST", "nodes/node/network/plan"}, {"POST", "nodes/node/network/reconcile"}, {"PUT", "support/settings"}, {"GET", "support/settings"}, {"PUT", "connection-units/flow/subscription"}, {"GET", "remnawave/connections/offline/diagnostics"}, {"POST", "remnawave/backups"}, {"GET", "abuse/qos-overrides"}} {
			w := httptest.NewRecorder()
			req := fixtureRequest(tc[0], tc[1], `{"probe":true}`)
			if api.Handle(w, req) || w.Body.Len() != 0 {
				t.Errorf("intercepted %v with %d", tc, w.Code)
			}
			b, err := io.ReadAll(req.Body)
			if err != nil || string(b) != `{"probe":true}` {
				t.Fatalf("request body consumed: %v", tc)
			}
		}
	})
	t.Run("StaleHealth", func(t *testing.T) {
		fixtureSQL(t, db, `insert into health_unit_status(connection_unit_id,overall_status,last_checked_at) values('flow','healthy',now()-interval '2 hours')`)
		defer fixtureSQL(t, db, `delete from health_unit_status`)
		for _, path := range []string{"health/connection-units", "health/connection-units/flow", "health/connection-units/analytics"} {
			d := get(t, path)
			if !strings.Contains(d, `"overall_status":"unknown"`) || strings.Contains(d, `"routes_healthy":true`) {
				t.Fatal(path, d)
			}
		}
	})
	t.Run("LinkedRecovery", func(t *testing.T) {
		fixtureSQL(t, db, `insert into health_actions(id,target_type,target_id,action_type,status,linked_task_id) values('active','node','node','restart_remnanode','running','done');
        insert into agent_tasks(id,node_id,kind,status,error_message) values('done','node','service.restart','failed','example failure')`)
		for range 2 {
			c, b := call(t, "POST", "health/actions/active/execute", "{}")
			if c != 200 || !strings.Contains(b, `"linked_task_id":"done"`) || !strings.Contains(b, `"status":"failed"`) {
				t.Fatal(c, b)
			}
		}
		if count(t, "select count(*) from agent_tasks where kind='service.restart'") != 1 {
			t.Fatal("duplicate restart")
		}
	})
	t.Run("MalformedGraph", func(t *testing.T) {
		save(t)
		fixtureSQL(t, db, "INSERT INTO nodes(id,project_id,name,ip) VALUES('outside','second','outside','192.0.2.50')")
		for _, invalid := range []string{
			`{"graph":{"blocks":"bad"}}`,
			`{"blocks":[{"type":"tranist_node"}]}`,
			`{"blocks":[{"type":"transit_node","data":{"assigned_node_ids":["outside"]}}]}`,
			`{"blocks":[{"type":"transit_node","data":{"assigned_node_ids":null}}]}`,
		} {
			c, _ := call(t, "PUT", "node-groups/pool/graph", invalid)
			if c != 400 || count(t, "select count(*) from node_group_members where node_id='node'") != 1 {
				t.Errorf("invalid graph: %s, HTTP %d", invalid, c)
			}
		}
		if c, _ := call(t, "PUT", "node-groups/pool/graph", `{"blocks":[]}`); c != 200 || count(t, "select count(*) from node_group_members") != 0 {
			t.Fatal("explicit clear failed", c)
		}
	})
}
