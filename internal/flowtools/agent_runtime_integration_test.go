package flowtools

import (
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/looksmm/axottle/internal/nativeengine"
	"golang.org/x/crypto/bcrypt"
)

// Exercise the actual agent protocol. No trigger supplies the task result.
func TestNativeAgentReports(t *testing.T) {
	db := engineFixture(t, "nodes agents node_current_status node_network_state node_ips agent_tasks abuse_qos_overrides")
	const token = "test-node-registered-agent"
	hash, err := bcrypt.GenerateFromPassword([]byte(token), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	fixtureSQL(t, db, `INSERT INTO nodes(id,project_id,name,ip) VALUES('node','project','Entry','192.0.2.1')`)
	fixtureSQL(t, db, `INSERT INTO agents(id,node_id,auth_token_hash,auth_token_prefix) VALUES('a','node',$1,$2)`, string(hash), token[:12])
	plane := nativeengine.NewAgentPlane(db, nil)
	call := func(method, path, data string, status int) string {
		t.Helper()
		r := httptest.NewRequest(method, "http://panel.test/agent/v1/"+path, strings.NewReader(data))
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		if !plane.Handle(w, r) || w.Code != status {
			t.Fatalf("%s HTTP %d: %.200s", path, w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	check := func(query string, want string) {
		t.Helper()
		var got string
		if err := db.QueryRow(query).Scan(&got); err != nil || got != want {
			t.Fatalf("expected %q, got %q: %v", want, got, err)
		}
	}
	call("POST", "heartbeat", `{"can_collect_logs":true,"has_docker":true,"has_systemd":false,"decoy_verify_multi_endpoint":false,"capabilities":{"decoy_shared_subscription_route":true,"decoy_shared_statuspage_route":false}}`, 200)
	check("select (capabilities_json->>'has_systemd')||'/'||(capabilities_json->>'decoy_shared_subscription_route')||'/'||(capabilities_json->>'decoy_verify_multi_endpoint') from agents", "false/true/false")
	fixtureSQL(t, db, `INSERT INTO abuse_qos_overrides(id,user_uuid,node_id,rate_kbps,expires_at) VALUES
 ('mine','user1','node',1000,now()+interval '1 hour'),('other','user2','node2',2000,NULL),('expired','user3','node',500,now()-interval '1 hour')`)
	overrides := call("GET", "qos-overrides", "", 200)
	if !strings.Contains(overrides, "mine") || strings.Contains(overrides, "other") || strings.Contains(overrides, "expired") {
		t.Fatal(overrides)
	}
	fixtureSQL(t, db, `INSERT INTO agent_tasks(id,node_id,kind,payload_json,status) VALUES('big','node','capabilities.recheck',jsonb_build_object('reason',repeat('x',70000)),'pending')`)
	call("GET", "tasks/poll?wait=0", "", 204)
	check("select status from agent_tasks where id='big'", "failed")
	for i, tc := range []struct{ report, status string }{
		{`{"status":"unsupported","reason":"iproute2 missing","addresses":[]}`, "failed"},
		{`{"status":"ok","checked_at":"2026-01-03T00:00:00Z","addresses":[],"interfaces":[],"routes":[],"rules":[]}`, "succeeded"},
		{`{"status":"ok","checked_at":"2026-01-02T00:00:00Z","addresses":[],"interfaces":[],"routes":[],"rules":[]}`, "failed"},
		{`{"status":"partial","checked_at":"2026-01-04T00:00:00Z","addresses":[],"reason":"rules missing"}`, "succeeded"},
	} {
		id := fmt.Sprintf("net%d", i)
		fixtureSQL(t, db, `insert into agent_tasks(id,node_id,kind,payload_json,status) values($1,'node','netaddr.inventory','{}','pending')`, id)
		if body := call("GET", "tasks/poll?wait=0", "", 200); !strings.Contains(body, id) {
			t.Fatal(body)
		}
		call("POST", "tasks/"+id+"/result", `{"status":"succeeded","result":`+tc.report+`}`, 200)
		check("select status from agent_tasks where id='"+id+"'", tc.status)
		if i == 0 {
			check("select count(*)::text from node_network_state", "0")
		}
		if i == 2 {
			check("select to_char(checked_at at time zone 'UTC','YYYY-MM-DD') from node_network_state", "2026-01-03")
		}
	}
	check("select status||'/'||reason from node_network_state", "partial/rules missing")
}
