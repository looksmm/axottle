package flowtools

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func threeNodePlan(t *testing.T) string {
	t.Helper()
	var combined map[string]any
	if err := json.Unmarshal([]byte(realityFixture), &combined); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ge4", "ne2"} {
		var other map[string]any
		raw := strings.NewReplacer("node.example", name+".example", `"node"`, fmt.Sprintf("%q", name), `"outer"`, fmt.Sprintf("%q", "outer"+name), `"inner"`, fmt.Sprintf("%q", "inner"+name)).Replace(realityFixture)
		if err := json.Unmarshal([]byte(raw), &other); err != nil {
			t.Fatal(err)
		}
		for _, k := range []string{"issues", "profiles"} {
			combined[k] = append(combined[k].([]any), other[k].([]any)...)
		}
		pre := combined["reality_preflight"].(map[string]any)
		pre["targets"] = append(pre["targets"].([]any), other["reality_preflight"].(map[string]any)["targets"].([]any)...)
	}
	out, err := json.Marshal(combined)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

type testPreflight struct {
	raw     string
	missing string
	denied  bool
}

func (db *testPreflight) read(_ *http.Request, path string, out any) int {
	var value string
	switch path {
	case "/api/v1/auth/me":
		if db.denied {
			return 403
		}
		value = `{"permissions":["nodes.operate","connection_units.apply"]}`
	case "/api/v1/connection-units/flow/compile-plan":
		value = db.raw
	case "/api/v1/connection-units/flow/graph":
		value = `{"id":"graph","bundle_id":"flow","version_id":"draft","updated_at":"stamp","blocks":[]}`
	case "/api/v1/connection-units/flow":
		value = `{"draft_version_id":"draft","state":{"applied":{"transition":"idle"},"desired":{"has_unapplied_changes":true}}}`
	default:
		part := strings.Split(strings.TrimPrefix(path, "/api/v1/nodes/"), "/")
		if len(part) == 1 {
			value = fmt.Sprintf(`{"id":%q,"name":%q}`, part[0], part[0])
		} else if len(part) == 2 && part[1] == "agent" {
			if part[0] == db.missing {
				value = `{"agent":null}`
			} else {
				value = fmt.Sprintf(`{"agent":{"id":%q,"node_id":%q}}`, part[0], part[0])
			}
		} else {
			return 404
		}
	}
	if out != nil && json.Unmarshal([]byte(value), out) != nil {
		return 502
	}
	return 200
}
func (db *testPreflight) compile(t *testing.T, s *LocalReality, method string) realityPlan {
	t.Helper()
	action := "compile"
	if method == "GET" {
		action = "compile-plan"
	}
	r := httptest.NewRequest(method, "https://panel.test/api/v1/connection-units/flow/"+action, nil)
	r.Header.Set("X-Axottle-Project", "project")
	r.Header.Set("Content-Type", "application/json")
	resp := &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(db.raw)), Header: http.Header{}}
	if err := s.CompileResponse(r, resp, db.read); err != nil {
		t.Error(err)
		return realityPlan{}
	}
	defer resp.Body.Close()
	var p realityPlan
	if err := json.NewDecoder(resp.Body).Decode(&p); err != nil {
		t.Error(err)
	}
	return p
}
func answerNode(t *testing.T, s *LocalReality, agent, state string) localTarget {
	t.Helper()
	path := "/agent-policy/v1/local-reality/" + agent
	call := func(method, input string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(input))
		r.Header.Set("Authorization", "Bearer fixture-agent-token")
		w := httptest.NewRecorder()
		s.Agent(w, r, func(_ context.Context, a, n, p, _ string) bool { return a == agent && n == agent && p == "project" })
		return w
	}
	until := time.Now().Add(4 * time.Second)
	for time.Now().Before(until) {
		w := call("GET", "")
		if w.Code == 204 {
			time.Sleep(time.Millisecond)
			continue
		}
		var job struct {
			ID     string
			Target localTarget
		}
		if w.Code != 200 || json.NewDecoder(w.Body).Decode(&job) != nil || job.ID == "" {
			t.Fatalf("agent GET: %d", w.Code)
		}
		w = call("POST", fmt.Sprintf(`{"id":%q,"status":%q,"largest":3000}`, job.ID, state))
		if w.Code != 204 {
			t.Fatalf("agent POST: %d", w.Code)
		}
		return job.Target
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var states []string
	for _, j := range s.jobs {
		states = append(states, j.agent+"="+j.State)
	}
	for _, run := range s.previews {
		select {
		case <-run.done:
			for _, v := range run.results {
				states = append(states, v.target.Node+":"+v.state)
			}
		default:
		}
	}
	t.Fatalf("agent %s never received a job: %v", agent, states)
	return localTarget{}
}

func TestNativeCompileFinishesOnceAndNormalApplyConsumesExactPlan(t *testing.T) {
	var s LocalReality
	db := testPreflight{raw: threeNodePlan(t)}
	first := db.compile(t, &s, "GET")
	if first.Status != "failed" || len(s.jobs) != 0 || first.Issues[0].Params.Status != "node_check_required" {
		t.Fatal("read started a probe")
	}
	done := make(chan realityPlan, 3)
	for range 3 {
		go func() { done <- db.compile(t, &s, "POST") }()
	}
	for i, node := range []string{"node", "ge4", "ne2"} {
		answerNode(t, &s, node, []string{"ready", "planned_ready", "planned_ready"}[i])
	}
	for range 3 {
		p := <-done
		if p.Status != "compiled" || p.Reality.Status != "ready" || len(p.Issues) != 0 {
			t.Fatal("local failures remained", p.Status, p.Issues)
		}
	}
	for range 10 {
		p := db.compile(t, &s, "GET")
		if p.Status != "compiled" {
			t.Fatal("lost compile result")
		}
	}
	if len(s.jobs) != 3 {
		t.Fatal("repeat compile or GET enqueued duplicate jobs", len(s.jobs))
	}
	const body = `{"expected_compile_plan_id":"plan","expected_compile_revision":"rev","force_apply":false}`
	calls := 0
	apply := func() int {
		r := httptest.NewRequest("POST", "https://panel.test/api/v1/connection-units/flow/apply", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Axottle-Project", "project")
		w := httptest.NewRecorder()
		if !s.ApplyPreview(w, r, db.read, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls++; w.WriteHeader(200) })) {
			t.Fatal("expected native apply path")
		}
		return w.Code
	}
	if code := apply(); code != 200 || apply() != 409 || calls != 1 {
		t.Fatalf("expected one dispatch, first=%d calls=%d", code, calls)
	}
}
func TestNativeCompileKeepsOnlyGenuineBlockers(t *testing.T) {
	for _, tc := range []struct {
		name, missing, state, firewall string
		want                           string
	}{
		{"agent failure", "", "certificate", "ready", "flow.node_reality_check_failed"},
		{"no agent", "ne2", "", "ready", "flow.node_reality_check_failed"},
		{"firewall", "", "ready", "changes_required", "flow.firewall_preflight_failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := testPreflight{raw: strings.Replace(threeNodePlan(t), `"firewall_preflight":{"status":"ready"}`, fmt.Sprintf(`"firewall_preflight":{"status":%q}`, tc.firewall), 1), missing: tc.missing}
			var s LocalReality
			done := make(chan realityPlan, 1)
			go func() { done <- db.compile(t, &s, "POST") }()
			answerNode(t, &s, "ge4", "planned_ready")
			answerNode(t, &s, "node", "ready")
			if tc.missing == "" {
				answerNode(t, &s, "ne2", tc.state)
			}
			p := <-done
			if p.Status != "failed" || len(p.Issues) != 1 || p.Issues[0].Code != tc.want {
				t.Fatal("wrong blockers", p.Status, p.Issues)
			}
			if tc.want == "flow.node_reality_check_failed" && (p.Issues[0].Block != "outerne2" || p.Issues[0].Params.Source != "node") {
				t.Fatal("failure on wrong node")
			}
			if tc.firewall == "changes_required" && p.Reality.Status != "ready" {
				t.Fatal("firewall classified as a TLS failure")
			}
		})
	}
}
func TestProbeDeadlineOnlyFailsTheUnresponsiveNode(t *testing.T) {
	var s LocalReality
	db := testPreflight{raw: threeNodePlan(t)}
	var p realityPlan
	if err := json.Unmarshal([]byte(db.raw), &p); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := httptest.NewRequest("POST", "https://panel.test/api/v1/connection-units/flow/compile", nil).WithContext(ctx)
	done := make(chan []nodeResult, 1)
	go func() { done <- s.probePlan(r, db.read, p, p.diagnosticSelections()) }()
	answerNode(t, &s, "node", "ready")
	answerNode(t, &s, "ge4", "planned_ready")
	cancel()
	results := <-done
	for _, v := range results {
		if (v.target.Node == "ne2") != (v.state == "node_timeout") {
			t.Fatal(v.target.Node, v.state)
		}
	}
}

func TestNativePreflightPreservesExternalIssuesAndAccess(t *testing.T) {
	mixed := strings.Replace(realityFixture, `"issues":[`, `"issues":[{"severity":"error","code":"lint.critical","field":"inbounds[0].port","block_id":"other"},`, 1)
	db := testPreflight{raw: mixed}
	var s LocalReality
	done := make(chan realityPlan, 1)
	go func() { done <- db.compile(t, &s, "POST") }()
	answerNode(t, &s, "node", "ready")
	p := <-done
	if p.Status != "failed" || p.Reality.Status != "ready" || len(p.Issues) != 1 || p.Issues[0].Code != "lint.critical" {
		t.Fatal(p.Status, p.Issues)
	}
	s2 := new(LocalReality)
	db.denied = true
	p = db.compile(t, s2, "POST")
	if len(s2.jobs) != 0 || p.Status != "failed" || len(p.Issues) != 2 {
		t.Fatal("unprivileged compile ran node work")
	}
	db.denied = false
	db.raw = strings.ReplaceAll(realityFixture, "[::1]:2053", "remote.example:2053")
	p = db.compile(t, s2, "POST")
	if len(s2.jobs) != 0 || p.Issues[0].Params.Source != "panel" {
		t.Fatal("external target was projected as local")
	}
}

func TestPlanResultCannotAuthorizeAnotherDraftAfterCompile(t *testing.T) {
	db := testPreflight{raw: realityFixture}
	var s LocalReality
	done := make(chan realityPlan, 1)
	go func() { done <- db.compile(t, &s, "POST") }()
	answerNode(t, &s, "node", "ready")
	<-done
	edited := func(r *http.Request, path string, out any) int {
		if path == "/api/v1/connection-units/flow/graph" {
			if json.Unmarshal([]byte(`{"id":"graph","bundle_id":"flow","version_id":"draft","updated_at":"edited-stamp","blocks":[]}`), out) != nil {
				return 502
			}
			return 200
		}
		return db.read(r, path, out)
	}
	r := httptest.NewRequest("POST", "https://panel.test/api/v1/connection-units/flow/apply", strings.NewReader(`{"expected_compile_plan_id":"plan","expected_compile_revision":"rev"}`))
	r.Header.Set("X-Axottle-Project", "project")
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	if !s.ApplyPreview(w, r, edited, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("dispatched stale plan") })) || w.Code != 409 {
		t.Fatal(w.Code)
	}
}

func TestIndependentDNSFailureDoesNotTurnLoopbackIntoPanelTarget(t *testing.T) {
	doc := strings.Replace(realityFixture, `"dns_preflight":{"status":"ready"}`, `"dns_preflight":{"status":"blocked"}`, 1)
	doc = strings.Replace(doc, `"issues":[`, `"issues":[{"severity":"error","code":"dns.unresolved","block_id":"another"},`, 1)
	db := testPreflight{raw: doc}
	var s LocalReality
	done := make(chan realityPlan, 1)
	go func() { done <- db.compile(t, &s, "POST") }()
	answerNode(t, &s, "node", "ready")
	p := <-done
	if p.Status != "failed" || p.DNS.Status != "blocked" || p.Reality.Status != "ready" || len(p.Issues) != 1 || p.Issues[0].Code != "dns.unresolved" {
		t.Fatal(p.Status, p.Issues)
	}
}

func TestReadingOldDecisionDoesNotRestartChecksAndApplyRenewsOnce(t *testing.T) {
	db := testPreflight{raw: realityFixture}
	var s LocalReality
	done := make(chan realityPlan, 1)
	go func() { done <- db.compile(t, &s, "POST") }()
	answerNode(t, &s, "node", "ready")
	<-done
	s.mu.Lock()
	for _, run := range s.previews {
		run.refresh = time.Now().Add(-time.Hour)
		run.created = time.Now().Add(-24 * time.Hour)
	}
	for _, j := range s.jobs {
		j.expires = time.Now().Add(-time.Hour)
	}
	s.mu.Unlock()
	if p := db.compile(t, &s, "GET"); p.Status != "compiled" || len(s.jobs) != 1 {
		t.Fatal("read lost last decision or started another probe")
	}
	r := httptest.NewRequest("POST", "https://panel.test/api/v1/connection-units/flow/apply", strings.NewReader(`{"expected_compile_plan_id":"plan","expected_compile_revision":"rev"}`))
	r.Header.Set("X-Axottle-Project", "project")
	r.Header.Set("Content-Type", "application/json")
	code := make(chan int, 1)
	go func() {
		w := httptest.NewRecorder()
		if !s.ApplyPreview(w, r, db.read, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("dispatched after renewed check failed") })) {
			t.Error("apply was not intercepted")
		}
		code <- w.Code
	}()
	answerNode(t, &s, "node", "tcp_failed")
	if <-code != 409 {
		t.Fatal("expired proof authorized apply")
	}
}

func TestNodeCanFinishProbeWhileAnotherBindingIsSlow(t *testing.T) {
	db := testPreflight{raw: threeNodePlan(t)}
	var p realityPlan
	if err := json.Unmarshal([]byte(db.raw), &p); err != nil {
		t.Fatal(err)
	}
	var s LocalReality
	r := httptest.NewRequest("POST", "/api/v1/connection-units/flow/compile", nil)
	blocked, release := make(chan struct{}), make(chan struct{})
	// The slow binding ultimately refuses access. It must not receive a probe.
	read := func(r *http.Request, path string, out any) int {
		if path == "/api/v1/nodes/ge4/agent" {
			close(blocked)
			<-release
			return 403
		}
		return db.read(r, path, out)
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	done := make(chan []nodeResult, 1)
	go func() { done <- s.probePlan(r.WithContext(ctx), read, p, p.diagnosticSelections()) }()
	<-blocked
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	answerNode(t, &s, "node", "ready")
	answerNode(t, &s, "ne2", "planned_ready")
	close(release)
	results := <-done
	if len(results) != 3 || results[0].state != "ready" || results[1].state != "agent_unavailable" || results[1].job != "" || results[2].state != "planned_ready" {
		t.Fatal(results)
	}
}

func TestBindRealityVersionToleratesNonActiveTransitionsAndRetriesTransient(t *testing.T) {
	for _, tc := range []struct {
		name       string
		transition string
		failFirst  bool
		wantCode   int
		wantReason string
	}{
		{"empty transition", "", false, 200, ""},
		{"failed transition", "failed", false, 200, ""},
		{"partial transition", "partial", false, 200, ""},
		{"transient 503 recovers", "idle", true, 200, ""},
		{"active applying blocks with distinct reason", "applying", false, 409, "apply_in_progress"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			attempts := 0
			read := func(_ *http.Request, path string, out any) int {
				if path == "/api/v1/connection-units/flow" {
					attempts++
					if tc.failFirst && attempts == 1 {
						return 503
					}
					raw := fmt.Sprintf(`{"draft_version_id":"draft","state":{"applied":{"transition":%q},"desired":{"has_unapplied_changes":true}}}`, tc.transition)
					if json.Unmarshal([]byte(raw), out) != nil {
						return 502
					}
					return 200
				}
				return 404
			}
			p := realityPlan{Flow: "flow", Draft: "draft", Revision: "rev"}
			selected := []localSelection{{Node: "node"}}
			code, reason := bindRealityVersionDetail(httptest.NewRequest("POST", "/", nil), read, &p, selected)
			if code != tc.wantCode || reason != tc.wantReason {
				t.Fatalf("got (%d, %q), want (%d, %q)", code, reason, tc.wantCode, tc.wantReason)
			}
		})
	}
}

func TestRejectedApplyReleasesSubmittedLock(t *testing.T) {
	db := testPreflight{raw: realityFixture}
	var s LocalReality
	done := make(chan realityPlan, 1)
	go func() { done <- db.compile(t, &s, "POST") }()
	answerNode(t, &s, "node", "ready")
	<-done

	const body = `{"expected_compile_plan_id":"plan","expected_compile_revision":"rev","force_apply":false}`
	attempt := 0
	send := func(status int) int {
		attempt++
		r := httptest.NewRequest("POST", "https://panel.test/api/v1/connection-units/flow/apply", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Axottle-Project", "project")
		w := httptest.NewRecorder()
		if !s.ApplyPreview(w, r, db.read, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
		})) {
			t.Fatal("apply was not intercepted")
		}
		return w.Code
	}
	if code := send(422); code != 422 {
		t.Fatalf("first apply=%d, want 422", code)
	}
	// After a 422 rejection, the submitted lock must be cleared so a fresh probe + retry works immediately.
	s.mu.Lock()
	remaining := len(s.jobs)
	s.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("submitted lock leaked after 422 rejection: %d jobs left", remaining)
	}
}
