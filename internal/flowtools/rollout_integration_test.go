package flowtools

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/looksmm/axottle/internal/nativeengine"
	"github.com/looksmm/axottle/internal/version"
)

func TestForkRolloutUsesPairedSchedule(t *testing.T) {
	db := engineFixture(t, "nodes agents agent_update_rollouts agent_update_rollout_nodes audit_log")
	fixtureSQL(t, db, `INSERT INTO nodes(id,project_id,name,ip)
 SELECT id,'project',id,'192.0.2.'||ord FROM unnest(ARRAY['one','two','three']) WITH ORDINALITY AS n(id,ord);
 INSERT INTO agents(id,node_id,auth_token_hash,auth_token_prefix,agent_version,status,last_heartbeat_at)
 SELECT 'ag_'||id,id,'fixture','testprefix12','looksmm-bbbbbbbbbbbb','online',now() FROM nodes`)
	old, rev := Build, version.Commit
	Build, version.Commit = "102", strings.Repeat("a", 40)
	t.Cleanup(func() { Build, version.Commit = old, rev })
	const target = "looksmm-aaaaaaaaaaaa"
	dir := t.TempDir()
	api := nativeengine.NewAPIPlane(db, nil)
	policies := &AgentPolicies{Dir: dir, Rollout: api.PollRollout}
	api.RolloutPolicy = policies
	const base = "agent/update-rollouts"
	request := func(method, path, body string, want int) map[string]any {
		t.Helper()
		w := httptest.NewRecorder()
		if !api.Handle(w, fixtureRequest(method, path, body)) || w.Code != want {
			t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body)
		}
		var data map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &data); err != nil {
			t.Fatal(err)
		}
		return data
	}
	poll := func(node, state string) string {
		t.Helper()
		key := enrollmentHandle("ag_"+node, node, "testprefix12")
		req := httptest.NewRequest("GET", "https://panel.test/agent-policy/v1/"+key, nil)
		req.Header.Set("X-Axottle-Update-Proof", pollProof("ag_"+node, node, "testprefix12"))
		req.Header.Set("X-Axottle-Manager-Version", "2026.12.12")
		req.Header.Set("X-Axottle-Update-State", state)
		w := httptest.NewRecorder()
		policies.Serve(w, req, nil)
		var d map[string]any
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &d) != nil {
			t.Fatal(w.Code, w.Body)
		}
		if d["source_version"] == nil {
			return ""
		}
		if d["source_version"] != target || d["source_tag"] != "flow-102" {
			t.Fatal(d)
		}
		attempt, _ := d["source_attempt"].(string)
		if len(attempt) != 16 {
			t.Fatal("missing order")
		}
		return attempt
	}
	request("GET", base+"/fork_missing", "", 404)
	fixtureSQL(t, db, `INSERT INTO nodes(id,project_id,name,ip) VALUES('outside','second','outside','192.0.2.10');
 INSERT INTO agent_update_rollouts(id,requested_version,target_version,release_json,status,max_parallel,canary_size)
 SELECT id,'v1','v1','{}','succeeded',1,1 FROM unnest(ARRAY['local','external','mixed']) AS t(id);
 INSERT INTO agent_update_rollout_nodes(rollout_id,node_id,ordinal)
 VALUES ('local','one',1),('external','outside',1),('mixed','one',1),('mixed','outside',2)`)
	request("GET", base+"/external", "", 404)
	request("GET", base+"/mixed", "", 404)
	request("GET", base+"/local", "", 200)
	if list := request("GET", base, "", 200)["items"].([]any); len(list) != 1 || list[0].(map[string]any)["id"] != "local" {
		t.Fatalf("unscoped history: %v", list)
	}
	body := `{"node_ids":["one","two","three"],"canary_size":1,"max_parallel":1}`
	request("POST", base, `{"node_ids":["one","missing"]}`, 409)
	request("POST", base, `{"node_ids":["one","one"]}`, 400)
	request("POST", base, `{"node_ids":["one"],"version":"flow-10"}`, 409)
	job := request("POST", base, body, 201)
	path := base + "/" + job["id"].(string)
	if job["status"] != "canary" || poll("two", "checking") != "" {
		t.Fatal("rollout bypassed canary")
	}
	request("POST", base, body, 409)
	first := poll("one", "checking")
	if first == "" || request("GET", path, "", 200)["status"] != "canary" {
		t.Fatal("dispatch is not confirmation")
	}
	policies = &AgentPolicies{Dir: dir, Rollout: api.PollRollout}
	api.RolloutPolicy = policies
	if poll("one", "checking") != first {
		t.Fatal("lost order across restart")
	}
	fixtureSQL(t, db, "UPDATE agents SET agent_version=$1 WHERE node_id='one'", target)
	if poll("one", "current") != "" || poll("two", "checking") != first || poll("three", "checking") != "" {
		t.Fatal("incorrect rolling batch")
	}
	poll("two", "restored")
	if request("GET", path, "", 200)["status"] != "failed" || poll("three", "checking") != "" {
		t.Fatal("rollback must block remaining nodes")
	}
	retry := request("POST", base, body, 201)
	if next := poll("two", "checking"); next == first || next == "" {
		t.Fatal("retry needs a new attempt")
	}
	fixtureSQL(t, db, "UPDATE agents SET agent_version=$1 WHERE node_id='two'", target)
	if poll("three", "checking") == "" {
		t.Fatal("last node not dispatched")
	}
	fixtureSQL(t, db, "UPDATE agents SET agent_version=$1 WHERE node_id='three'", target)
	if request("GET", base+"/"+retry["id"].(string), "", 200)["status"] != "succeeded" {
		t.Fatal("missing confirmed result")
	}
	if list := request("GET", base, "", 200)["items"].([]any); len(list) != 3 || list[0].(map[string]any)["id"] != retry["id"] {
		t.Fatalf("history: %v", list)
	}
}
