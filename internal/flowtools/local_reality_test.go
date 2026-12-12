package flowtools

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const realityFixture = `{"id":"plan","revision":"rev","version_id":"draft","project_id":"project","bundle_id":"flow","status":"failed","issues":[{"code":"flow.reality_target_preflight_failed","severity":"error","field":"reality.dest","block_id":"outer","params":{"probe_source":"panel","status":"tcp_failed","target":"[::1]:2053"}}],"dns_preflight":{"status":"ready"},"firewall_preflight":{"status":"ready"},"reality_preflight":{"status":"blocked","targets":[{"target":"[::1]:2053","server_name":"node.example","fingerprint":"firefox","status":"tcp_failed","block_ids":["outer"]},{"target":"node.example:443","server_name":"node.example","fingerprint":"firefox","status":"ready","server_record_limit_bytes":8192}]},"profiles":[{"inbound_block_ids":{"a":"outer","b":"inner"},"inbound_node_ids":{"a":["node"],"b":["node"]},"body":{"inbounds":[{"tag":"a","listen":"2001:db8::1","port":2053,"protocol":"vless","streamSettings":{"security":"reality","network":"raw","realitySettings":{"target":"[::1]:2053","serverNames":["node.example"]}}},{"tag":"b","listen":"::1","port":2053,"protocol":"vless","streamSettings":{"security":"reality","network":"raw","realitySettings":{"target":"node.example:443","serverNames":["node.example"]}}}]}}]}`

func TestSingleEntryNoticeDoesNotExcuseOtherIssues(t *testing.T) {
	const notice = `{"code":"balanced.single_entry","severity":"info"}`
	for _, extra := range []string{
		`{"code":"balanced.single_entry","severity":"error"}`,
		`{"code":"balanced.single_entry"}`,
		`{"code":"lint.critical","severity":"error"}`,
		`{"code":"unknown","severity":"info"}`,
	} {
		var p realityPlan
		if err := json.Unmarshal([]byte(strings.Replace(realityFixture, `"issues":[`, `"issues":[`+notice+","+extra+",", 1)), &p); err != nil {
			t.Fatal(err)
		}
		if _, ok := p.selections(); ok {
			t.Errorf("accepted unrelated issue %s", extra)
		}
	}
}

func TestLocalTargetRejectsUnrelatedFailures(t *testing.T) {
	for _, c := range []struct {
		from, to string
		ok       bool
	}{
		{"xxx", "xxx", true}, {"[::1]:2053", "10.0.0.1:2053", false}, {`"b":["node"]`, `"b":["other"]`, false}, {`"dns_preflight":{"status":"ready"`, `"dns_preflight":{"status":"blocked"`, false}, {`"probe_source":"panel"`, `"probe_source":"node"`, false}, {`"issues":[`, `"issues":[{"code":"other"},`, false}, {`"target":"node.example:443","server_name"`, `"target":"different.example:443","server_name"`, false}, {`"fingerprint":"firefox"`, `"fingerprint":"unsupported"`, false},
	} {
		var p realityPlan
		if err := json.Unmarshal([]byte(strings.ReplaceAll(realityFixture, c.from, c.to)), &p); err != nil {
			t.Fatal(err)
		}
		_, ok := p.selections()
		if ok != c.ok {
			t.Fatal(c.from, ok)
		}
	}
}
func TestLocalRealityCheckedApply(t *testing.T) {
	plan := realityFixture
	appliedRev := "older"
	db := func(_ *http.Request, path string, out any) int {
		docs := map[string]string{"/api/v1/auth/me": `{"is_admin":true,"permissions":["nodes.operate","connection_units.apply"]}`, "/api/v1/connection-units/flow/compile-plan": plan, "/api/v1/nodes/node": `{"id":"node","name":"NE"}`, "/api/v1/nodes/node/agent": `{"agent":{"id":"agent","node_id":"node"}}`, "/api/v1/connection-units/flow": `{"active_version_id":"old","draft_version_id":"draft","state":{"applied":{"transition":"idle"},"desired":{"has_unapplied_changes":true}}}`, "/api/v1/connection-units/flow/versions/old": `{"normalized_model":{"compile_revision":"` + appliedRev + `"}}`}
		doc, ok := docs[path]
		if !ok {
			return 404
		}
		if out != nil && json.Unmarshal([]byte(doc), out) != nil {
			t.Fatal(path)
		}
		return 200
	}
	var s LocalReality
	count := 0
	native := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count++
		var fields map[string]any
		if r.URL.Path != "/api/v1/connection-units/flow/apply" || json.NewDecoder(r.Body).Decode(&fields) != nil || len(fields) != 4 || fields["enable_remnawave_serve_json_at_base_subscription"] != true || r.Header.Get(LocalProofHeader) != "" || fields["expected_compile_plan_id"] != "plan" || fields["expected_compile_revision"] != "rev" || fields["force_apply"] != true {
			t.Fatal("unbound apply")
		}
		w.WriteHeader(200)
	})
	panel := func(method, path, data string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "/api/v1/flow-tools/local-reality/flow/"+path, strings.NewReader(data))
		r.Header.Set("X-Axottle-Project", "project")
		r.Header.Set("X-Axottle-Action", "flow-tools")
		w := httptest.NewRecorder()
		s.Panel(w, r, db)
		return w
	}
	agent := func(data string, auth bool) int {
		r := httptest.NewRequest("POST", "/agent-policy/v1/local-reality/agent", strings.NewReader(data))
		r.Header.Set("Authorization", "Bearer valid-test-token")
		w := httptest.NewRecorder()
		s.Agent(w, r, func(_ context.Context, a, n, p, t string) bool {
			return auth && a == "agent" && n == "node" && p == "project"
		})
		return w.Code
	}
	check := func() localJob {
		w := panel("POST", "check", `{"plan":"plan","revision":"rev"}`)
		var j localJob
		if w.Code != 202 || json.Unmarshal(w.Body.Bytes(), &j) != nil || j.ID == "" {
			t.Fatal(w.Code, w.Body.String())
		}
		return j
	}
	apply := func(j localJob) int {
		r := httptest.NewRequest("POST", "/api/v1/connection-units/flow/apply", strings.NewReader(`{"expected_compile_plan_id":"plan","expected_compile_revision":"rev","force_apply":false,"enable_remnawave_serve_json_at_base_subscription":true}`))
		r.Header.Set("X-Axottle-Project", "project")
		r.Header.Set("X-Axottle-Action", "flow-tools")
		r.Header.Set(LocalProofHeader, j.ID)
		w := httptest.NewRecorder()
		s.Apply(w, r, db, native)
		return w.Code
	}
	review := func(j localJob) *httptest.ResponseRecorder { return panel("GET", "review?job="+j.ID, "") }
	complete := func(j localJob, status string, size int, auth bool) int {
		b, _ := json.Marshal(map[string]any{"id": j.ID, "status": status, "largest": size})
		return agent(string(b), auth)
	}
	j := check()
	if review(j).Code != 409 || apply(j) != 409 || complete(j, "ready", 3450, false) != 401 || complete(j, "ready", 9999, true) != 422 || complete(j, "tcp_failed", 0, true) != 204 || apply(j) != 409 {
		t.Fatal("failed evidence accepted")
	}
	j = check()
	if complete(j, "planned_ready", 3450, true) != 204 || !strings.Contains(review(j).Body.String(), "node_draft") {
		t.Fatal("verified first deployment")
	}

	// Even a successful fix and repeated previews must leave Engine untouched.
	for i := 0; i < 2; i++ {
		w := review(j)
		var view realityPlan
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &view) != nil || view.Status != "compiled" || view.ID != "plan" || view.Revision != "rev" || len(view.Issues) != 0 || view.Reality.Status != "ready" || view.Reality.Targets[0].Status != "ready" || len(view.Profiles) != 1 || w.Header().Get("X-Axottle-Review-Ms") == "" || count != 0 {
			t.Fatal("read-only preview", w.Code)
		}
	}
	if panel("POST", "apply", `{"plan":"plan","revision":"rev","job":"`+j.ID+`"}`).Code != 405 || count != 0 {
		t.Fatal("legacy auto-apply still enabled")
	}
	plan = strings.Replace(realityFixture, `"id":"plan"`, `"id":"new"`, 1)
	if apply(j) != 409 {
		t.Fatal("stale plan")
	}
	plan = strings.Replace(realityFixture, `"version_id":"draft"`, `"version_id":"stale"`, 1)
	if apply(j) != 409 {
		t.Fatal("stale draft version")
	}
	plan = realityFixture
	appliedRev = "rev"
	if apply(j) != 409 {
		t.Fatal("already active")
	}
	appliedRev = "older"
	s.jobs[j.ID].expires = time.Now().Add(-time.Second)
	if review(j).Code != 409 || apply(j) != 409 {
		t.Fatal("expired")
	}
	j = check()
	if complete(j, "ready", 3450, true) != 204 || apply(j) != 200 || apply(j) != 409 || count != 1 {
		t.Fatal("replay", count)
	}
}

func TestEachPhysicalNodeRequiresItsOwnLoopbackProof(t *testing.T) {
	var plan, second realityPlan
	if err := json.Unmarshal([]byte(realityFixture), &plan); err != nil {
		t.Fatal(err)
	}
	next := strings.NewReplacer("node.example", "second.example", `"node"`, `"second"`, `"outer"`, `"outer2"`, `"inner"`, `"inner2"`).Replace(realityFixture)
	if err := json.Unmarshal([]byte(next), &second); err != nil {
		t.Fatal(err)
	}
	plan.Issues = append(plan.Issues, second.Issues...)
	plan.Profiles = append(plan.Profiles, second.Profiles...)
	plan.Reality.Targets = append(plan.Reality.Targets, second.Reality.Targets...)
	targets, ok := plan.selections()
	if !ok || len(targets) != 2 {
		t.Fatal("missing node-local checks", targets)
	}
	state := LocalReality{jobs: map[string]*localJob{}}
	for i := range targets {
		s := &targets[i]
		s.Changed = true
		state.jobs[s.Node] = &localJob{State: "ready", project: plan.Project, flow: plan.Flow, plan: plan.ID, revision: plan.Revision, node: s.Node, Block: s.Block, siteIP: s.SiteIP, Target: s.Target, Changed: true}
	}
	for _, tc := range []struct {
		ids string
		ok  bool
	}{{"node,second", true}, {"second,node", true}, {"node", false}, {"node,node", false}, {"node,unknown", false}} {
		if _, ok := state.proofs(tc.ids, plan, targets); ok != tc.ok {
			t.Error(tc)
		}
	}
	plan.Issues[1].Code = "warp.config_invalid"
	if _, ok := plan.selections(); ok {
		t.Fatal("unrelated failure allowed")
	}
}

func TestGroupChecksAtomicAndIdempotent(t *testing.T) {
	s := LocalReality{}
	p := realityPlan{Project: "project", Flow: "flow", ID: "plan", Revision: "revision"}
	targets := []localSelection{{Node: "a", Agent: "one", Block: "first"}, {Node: "b", Agent: "two", Block: "second"}}
	now := time.Now()
	first, code := s.queueChecks(p, targets, now)
	if code != 202 || len(first) != 2 {
		t.Fatal("missing group")
	}
	again, code := s.queueChecks(p, targets, now)
	if code != 202 || again[0].ID != first[0].ID || again[1].ID != first[1].ID || len(s.jobs) != 2 {
		t.Fatal("duplicate jobs")
	}
	other := p
	other.Revision = "new"
	if _, code := s.queueChecks(other, []localSelection{{Node: "c", Agent: "three", Block: "third"}, targets[1]}, now); code != 409 || len(s.jobs) != 2 {
		t.Fatal("partially queued conflicting group")
	}
}

func TestPoolResultsMatchJobOnSharedAgent(t *testing.T) {
	var s LocalReality
	p := realityPlan{Project: "project", Flow: "flow", ID: "plan", Revision: "rev"}
	var targets []localSelection
	for _, block := range []string{"east/pool/node", "west/pool/node", "third/pool/node"} {
		targets = append(targets, localSelection{Node: "node", Agent: "agent", Block: block, Target: localTarget{Limit: 8192}})
	}
	jobs, code := s.queueChecks(p, targets, time.Now())
	if code != 202 || len(jobs) != len(targets) {
		t.Fatal("could not queue grouped checks")
	}
	post := func(agent string, id string, status string) int {
		raw, _ := json.Marshal(map[string]any{"id": id, "status": status, "largest": 2000})
		r := httptest.NewRequest("POST", "/agent-policy/v1/local-reality/"+agent, strings.NewReader(string(raw)))
		r.Header.Set("Authorization", "Bearer fixture-agent-token")
		w := httptest.NewRecorder()
		s.Agent(w, r, func(_ context.Context, a, n, p, _ string) bool { return a == agent && n == "node" && p == "project" })
		return w.Code
	}
	if post("unrelated", jobs[2].ID, "ready") == 204 || s.jobs[jobs[2].ID].State != "pending" {
		t.Fatal("accepted a result from a different agent")
	}
	for _, i := range []int{2, 0, 1} {
		state := []string{"ready", "tls_failed", "listener_missing"}[i]
		if code := post("agent", jobs[i].ID, state); code != 204 || s.jobs[jobs[i].ID].State != state {
			t.Fatalf("result for %s not recorded: %d", targets[i].Block, code)
		}
	}
}

func TestPendingFirewallAllowsLocalDiagnosisOnly(t *testing.T) {
	var p realityPlan
	if err := json.Unmarshal([]byte(realityFixture), &p); err != nil {
		t.Fatal(err)
	}
	p.Firewall.Status = "changes_required"
	ts, ok := p.selections()
	if !ok || len(ts) != 1 {
		t.Fatal("diagnosis hidden by unrelated firewall preflight")
	}
	s := LocalReality{jobs: make(map[string]*localJob)}
	ts[0].Changed = true
	j, c := s.queueChecks(p, ts, time.Now())
	if c != 202 {
		t.Fatal(c)
	}
	j[0].State = "ready"
	if _, ok := s.proofs(j[0].ID, p, ts); ok {
		t.Fatal("firewall requirement lost during review")
	}
	p.Firewall.Status = "ready"
	if _, ok := s.proofs(j[0].ID, p, ts); !ok {
		t.Fatal("ready plan blocked")
	}
}

func TestIndependentIssueStillAllowsNodeDiagnosis(t *testing.T) {
	var plan realityPlan
	if err := json.Unmarshal([]byte(strings.Replace(realityFixture, `"issues":[`, `"issues":[{"code":"warp.config_invalid"},`, 1)), &plan); err != nil {
		t.Fatal(err)
	}
	nodes := plan.diagnosticSelections()
	if len(nodes) != 1 || nodes[0].Block != "outer" {
		t.Fatal("expected exactly the local target")
	}
	if _, ok := plan.selections(); ok {
		t.Fatal("independent blocker accepted for apply")
	}
}

func TestMultiHopAndCrossFlowLoopbackForks(t *testing.T) {
	// 1. Entry-node xhttp + reality fork on port 443 via [::1]:443 (peer Flow owns inner).
	entryPlanJSON := `{"id":"plan","revision":"rev","version_id":"draft","project_id":"project","bundle_id":"flow1","status":"failed","issues":[{"code":"flow.reality_target_preflight_failed","severity":"error","field":"reality.dest","block_id":"entry1","params":{"probe_source":"panel","status":"tcp_failed","target":"[::1]:443"}}],"dns_preflight":{"status":"ready"},"firewall_preflight":{"status":"ready"},"reality_preflight":{"status":"blocked","targets":[{"target":"[::1]:443","server_name":"ru1.example","fingerprint":"firefox","status":"tcp_failed","block_ids":["entry1"]}]},"profiles":[{"inbound_block_ids":{"e1":"entry1"},"inbound_node_ids":{"e1":["ru5"]},"body":{"inbounds":[{"tag":"e1","listen":"45.144.179.78","port":443,"protocol":"vless","streamSettings":{"security":"reality","network":"xhttp","realitySettings":{"target":"[::1]:443","serverNames":["ru1.example"]}}}]}}]}`
	var ep realityPlan
	if err := json.Unmarshal([]byte(entryPlanJSON), &ep); err != nil {
		t.Fatal(err)
	}
	ep.peerInbounds = map[string][]peerInbound{
		"ru5": {{Listen: "::1", Port: 443, Protocol: "vless", Network: "xhttp", Security: "reality", Target: "ru1.example:8443", Names: []string{"ru1.example"}}},
	}
	targets, ok := ep.selections()
	if !ok || len(targets) != 1 || targets[0].Target.Address != "[::1]:443" || targets[0].Target.Limit != 8192 {
		t.Fatalf("expected xhttp cross-flow fork on 443 to pass, got ok=%v targets=%+v", ok, targets)
	}

	// 2. Multi-hop transit fork across 127.0.0.1:2053 -> 127.0.0.2:2053 -> node.example:443.
	transitPlanJSON := `{"id":"plan","revision":"rev","version_id":"draft","project_id":"project","bundle_id":"flow1","status":"failed","issues":[{"code":"flow.reality_target_preflight_failed","severity":"error","field":"reality.dest","block_id":"outer","params":{"probe_source":"panel","status":"tcp_failed","target":"[::1]:2053"}},{"code":"flow.reality_target_preflight_failed","severity":"error","field":"reality.dest","block_id":"mid","params":{"probe_source":"panel","status":"tcp_failed","target":"127.0.0.2:2053"}}],"dns_preflight":{"status":"ready"},"firewall_preflight":{"status":"ready"},"reality_preflight":{"status":"blocked","targets":[{"target":"[::1]:2053","server_name":"node.example","fingerprint":"firefox","status":"tcp_failed","block_ids":["outer"]},{"target":"127.0.0.2:2053","server_name":"node.example","fingerprint":"firefox","status":"tcp_failed","block_ids":["mid"]}]},"profiles":[{"inbound_block_ids":{"a":"outer","b":"mid"},"inbound_node_ids":{"a":["ne1"],"b":["ne1"]},"body":{"inbounds":[{"tag":"a","listen":"2001:db8::1","port":2053,"protocol":"vless","streamSettings":{"security":"reality","network":"raw","realitySettings":{"target":"[::1]:2053","serverNames":["node.example"]}}},{"tag":"b","listen":"::1","port":2053,"protocol":"vless","streamSettings":{"security":"reality","network":"raw","realitySettings":{"target":"127.0.0.2:2053","serverNames":["node.example"]}}}]}}]}`
	var tp realityPlan
	if err := json.Unmarshal([]byte(transitPlanJSON), &tp); err != nil {
		t.Fatal(err)
	}
	tp.peerInbounds = map[string][]peerInbound{
		"ne1": {
			{Listen: "127.0.0.2", Port: 2053, Protocol: "vless", Network: "raw", Security: "reality", Target: "127.0.0.3:2053", Names: []string{"node.example"}},
			{Listen: "127.0.0.3", Port: 2053, Protocol: "vless", Network: "raw", Security: "reality", Target: "node.example:443", Names: []string{"node.example"}},
		},
	}
	targets, ok = tp.selections()
	if !ok || len(targets) != 2 {
		t.Fatalf("expected 2 multi-hop loopback targets on ne1, got ok=%v targets=%+v", ok, targets)
	}

	// 3. Cycle detection: 127.0.0.2 -> 127.0.0.3 -> 127.0.0.2 must be rejected.
	tp.peerInbounds["ne1"][1].Target = "127.0.0.2:2053"
	if _, ok := tp.selections(); ok {
		t.Fatal("expected loopback cycle to be rejected")
	}
}
