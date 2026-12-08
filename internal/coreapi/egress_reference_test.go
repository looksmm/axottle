package coreapi

import (
	"encoding/json"
	"testing"

	"github.com/looksmm/axottle/internal/networkstatus"
)

func TestGuardRuleComparison(t *testing.T) {
	const payload = `{"node_id":"n","version":4,"rules":[{"enabled":true,"ports":[25,587],"protocol":"tcp","action":"reject"},{"enabled":false},{"enabled":true,"ports":[53],"protocol":"udp","action":"drop"}]}`
	version, rules := parseReference("n", []byte(payload))
	if version != 4 || len(rules) != 2 {
		t.Fatal("expected two enabled rules")
	}
	ref := guardReference{Version: version, Rules: rules}
	present := true
	observed := networkstatus.Egress{Status: networkstatus.OK, Present: &present, OutputHook: true, Rules: []networkstatus.PortRule{
		{Protocol: "tcp", Action: "reject", Ports: []uint16{587, 25}},
		{Protocol: "udp", Action: "drop", Ports: []uint16{53}},
	}}
	if compareGuard(observed, ref) != "match" {
		t.Fatal("equivalent port sets differ")
	}
	observed.Rules[0], observed.Rules[1] = observed.Rules[1], observed.Rules[0]
	if compareGuard(observed, ref) != "different" {
		t.Fatal("rule order was ignored")
	}
	observed.Status = networkstatus.Partial
	if compareGuard(observed, ref) != "unverified" {
		t.Fatal("partial observations cannot establish a difference")
	}
	present = false
	observed = networkstatus.Egress{Status: networkstatus.OK, Present: &present}
	if compareGuard(observed, ref) != "no_chain" {
		t.Fatal("missing chain was not detected")
	}
	for _, raw := range []string{
		`{"node_id":"n","rules":[]}`,
		`{"node_id":"other","version":4,"rules":[]}`,
		`{"node_id":"n","version":4,"direction":"in","rules":[]}`,
		`{"node_id":"n","version":4,"rules":[{"enabled":true,"action":"drop","protocol":"tcp","ports":[25],"source":"private"}]}`,
	} {
		if _, rules := parseReference("n", []byte(raw)); rules != nil {
			t.Fatal("unsupported intent counted as comparable")
		}
	}
}

func TestBackfillLatestGuardRequest(t *testing.T) {
	s, _ := testCoreDB(t, true)
	ctx := t.Context()
	p, err := s.projects.Create(ctx, "Reference test", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.ExecContext(ctx, `INSERT INTO fork_agent_nodes(id,project_id,name,enroll_until) VALUES('n',$1,'n',now())`, p.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.ExecContext(ctx, `CREATE TABLE agent_tasks(id text,node_id text,kind text,created_at timestamptz,payload_json jsonb);
	INSERT INTO agent_tasks VALUES
	('1','n','egress_guard.status',now()-interval '1 day','{"node_id":"n","version":1,"rules":[]}'),
	('2','n','egress_guard.apply',now(),'{"node_id":"n","version":2,"rules":[{"id":"r","enabled":true,"protocol":"udp","ports":[53],"action":"drop"}]}'),
	('3','n','ufw.status',now(),'{}')`); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err = importGuardReference(ctx, s.db.DB); err != nil {
			t.Fatal(err)
		}
	}
	var v, n int
	var raw []byte
	if err = s.db.QueryRowContext(ctx, `SELECT version,rules FROM fork_node_egress_reference WHERE node_id='n'`).Scan(&v, &raw); err != nil {
		t.Fatal(err)
	}
	var result []networkstatus.PortRule
	if json.Unmarshal(raw, &result) != nil || v != 2 || len(result) != 1 || result[0].Action != "drop" {
		t.Fatal("incorrect reference")
	}
	if err = s.db.QueryRowContext(ctx, "SELECT count(*) FROM fork_node_network").Scan(&n); err != nil || n != 0 {
		t.Fatal("import produced an observation")
	}
}
