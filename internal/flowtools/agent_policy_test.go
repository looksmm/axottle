package flowtools

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/looksmm/axottle/internal/version"
	"github.com/looksmm/axottle/packaging/agentupdates"
)

func TestAgentOptInIsBoundToOneEnrollment(t *testing.T) {
	store := &AgentPolicies{Dir: t.TempDir()}
	read := func(r *http.Request, path string, out any) int {
		var item any
		switch path {
		case "/api/v1/auth/me":
			item = map[string]any{"permissions": []string{"nodes.operate"}}
		case "/api/v1/nodes/one/agent", "/api/v1/nodes/two/agent":
			node := strings.Split(path, "/")[4]
			if r.Header.Get("X-Axottle-Project") != "project" {
				return 403
			}
			item = map[string]any{"agent": map[string]string{"id": "ag_" + node, "node_id": node, "auth_token_prefix": "testprefix12", "agent_version": "v1.3.23"}}
		default:
			return 404
		}
		b, _ := json.Marshal(item)
		if json.Unmarshal(b, out) != nil {
			t.Fatal("test response shape")
		}
		return 200
	}
	req := func(method, path, project, body, proof string) (int, map[string]any) {
		r := httptest.NewRequest(method, "https://panel.test"+path, strings.NewReader(body))
		r.Header.Set("X-Axottle-Action", "flow-tools")
		r.Header.Set("X-Axottle-Project", project)
		r.Header.Set("X-Axottle-Update-Proof", proof)
		if !strings.HasSuffix(path, "?legacy") {
			r.Header.Set("X-Axottle-Manager-Version", "2026.12.6")
		}
		w := httptest.NewRecorder()
		store.Serve(w, r, read)
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}
	const route = "/api/v1/flow-tools/agent-policy/"
	public := "/agent-policy/v1/" + enrollmentHandle("ag_one", "one", "testprefix12")
	proof := pollProof("ag_one", "one", "testprefix12")
	const enable = `{"agent":"ag_one","expected":false,"enabled":true}`
	if c, _ := req("PUT", route+"one", "other", enable, ""); c != 403 {
		t.Fatal(c)
	}
	if c, _ := req("PUT", route+"two", "project", enable, ""); c != 409 {
		t.Fatal(c)
	}
	if c, _ := req("PUT", route+"one", "project", enable, ""); c != 200 {
		t.Fatal(c)
	}
	if c, _ := req("PUT", route+"one", "project", enable, ""); c != 409 {
		t.Fatal(c)
	}
	if _, d := req("GET", public, "", "", ""); d["enabled"] != false {
		t.Fatal("unauthenticated poll")
	}
	if _, d := req("GET", public, "", "", proof); d["enabled"] != true || d["baseline"] != "v1.3.23" {
		t.Fatal(d)
	}
	if _, d := req("GET", route+"two", "project", "", ""); d["enabled"] != false {
		t.Fatal("other enrollment changed")
	}
	if _, d := req("GET", public+"?legacy", "", "", proof); d["enabled"] != false || d["manager_target"] != nil {
		t.Fatal("legacy timer followed upstream", d)
	}
	if _, d := req("GET", public, "", "", proof); d["manager_target"] != agentupdates.Release.Version {
		t.Fatal("fork release missing", d)
	}
	if _, d := req("GET", route+"one", "project", "", ""); d["installed_manager"] != "2026.12.6" || d["runtime_version"] != "v1.3.23" {
		t.Fatal("confused actual and available versions", d)
	}
	if c, _ := req("PUT", route+"two", "project", `{"agent":"ag_one","manager_target":"`+agentupdates.Release.Version+`","installed_manager":"2026.12.6"}`, ""); c != 409 {
		t.Fatal("wrong enrollment")
	}
	if c, _ := req("PUT", route+"one", "project", `{"agent":"ag_one","manager_target":"`+agentupdates.Release.Version+`","installed_manager":"2026.12.6"}`, ""); c != 200 {
		t.Fatal("manual update", c)
	}
	after := AgentPolicies{Dir: store.Dir}
	store = &after
	if _, d := req("GET", route+"one", "project", "", ""); d["enabled"] != true {
		t.Fatal("lost after restart")
	}
	store.Revoke("other", "one")
	if _, d := req("GET", public, "", "", proof); d["enabled"] != true {
		t.Fatal("other project revoked consent")
	}
	store.Revoke("project", "one")
	if _, d := req("GET", public, "", "", proof); d["enabled"] != false {
		t.Fatal("deleted node retained consent")
	}
}

func TestManagerOrderSurvivesRestartAndConfirmsOnlyNewInterpreter(t *testing.T) {
	now := time.Now().UTC()
	p := nodePolicy{Requested: "2026.12.12", Changed: now, Installed: "2026.12.10"}
	if !p.bindLegacyOrder() || p.RequestedTag != "flow-30" || !p.RequestedAt.Equal(now) {
		t.Fatal("legacy order lost its release or timestamp")
	}
	store := AgentPolicies{Dir: t.TempDir()}
	if !p.recordUpdate(now.Add(time.Minute), p.Installed, "manager_staged") {
		t.Fatal("missing staged receipt")
	}
	if err := store.store("test", p); err != nil {
		t.Fatal(err)
	}
	restarted := AgentPolicies{Dir: store.Dir}
	p, err := restarted.load("test")
	if err != nil {
		t.Fatal(err)
	}
	if p.recordUpdate(now.Add(2*time.Minute), p.Installed, "checking") || p.Delivery != "manager_staged" || p.Requested == "" {
		t.Fatal("old interpreter erased the staged receipt")
	}
	if !p.recordUpdate(now.Add(3*time.Minute), p.Requested, "checking") || p.Delivery != "confirmed" || p.Requested != "" || p.RequestedTag != "" {
		t.Fatal("new interpreter did not complete the exact order")
	}
}

func TestManagerErrorsAndRetriesAreReported(t *testing.T) {
	now := time.Now().UTC()
	p := nodePolicy{Requested: "2026.12.11", RequestedTag: "flow-25"}
	for _, state := range []string{"checking", "network_error", "checking", "integrity"} {
		if !p.recordUpdate(now, "2026.12.10", state) || p.Delivery != state || p.Requested != "2026.12.11" {
			t.Fatalf("lost %s or retargeted requested package", state)
		}
	}
}

func TestSourceAgentUpdateGoesOnlyToSelectedEnrollment(t *testing.T) {
	before, commit := Build, version.Commit
	Build = "35"
	version.Commit = strings.Repeat("a", 40)
	t.Cleanup(func() { Build = before; version.Commit = commit })
	current := "looksmm-bbbbbbbbbbbb"
	repo := &AgentPolicies{Dir: t.TempDir()}
	read := func(r *http.Request, path string, out any) int {
		var item any = map[string]any{"permissions": []string{"nodes.operate"}}
		if path != "/api/v1/auth/me" {
			n := strings.Split(path, "/")[4]
			item = map[string]any{"agent": map[string]string{"id": "ag_" + n, "node_id": n, "auth_token_prefix": "testprefix12", "agent_version": current}}
		}
		b, _ := json.Marshal(item)
		if err := json.Unmarshal(b, out); err != nil {
			t.Fatal(err)
		}
		return 200
	}
	req := func(method, node, body string, agent bool) (int, map[string]any) {
		path := "/api/v1/flow-tools/agent-policy/" + node
		if agent {
			path = "/agent-policy/v1/" + enrollmentHandle("ag_"+node, node, "testprefix12")
		}
		r := httptest.NewRequest(method, "https://panel.test"+path, strings.NewReader(body))
		r.Header.Set("X-Axottle-Project", "project")
		r.Header.Set("X-Axottle-Action", "flow-tools")
		r.Header.Set("X-Axottle-Update-Proof", pollProof("ag_"+node, node, "testprefix12"))
		r.Header.Set("X-Axottle-Manager-Version", "2026.12.12")
		w := httptest.NewRecorder()
		repo.Serve(w, r, read)
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}
	target := availableSourceAgent()
	for _, n := range []string{"one", "two"} {
		if c, _ := req("GET", n, "", false); c != 200 {
			t.Fatal(c)
		}
	}
	order := `{"agent":"ag_one","source_target":"` + target + `"}`
	if c, _ := req("PUT", "two", order, false); c != 409 {
		t.Fatal("cross-node order", c)
	}
	if c, _ := req("PUT", "one", order, false); c != 200 {
		t.Fatal(c)
	}
	if _, b := req("GET", "one", "", true); b["source_tag"] != "flow-35" || b["source_version"] != target || b["source_attempt"] == nil {
		t.Fatal(b)
	}
	if _, b := req("GET", "two", "", true); b["source_tag"] != nil {
		t.Fatal("unselected agent received order", b)
	}
	current = target
	if c, b := req("PUT", "one", order, false); c != 200 || b["runtime_version"] != target || b["source_target"] != "" {
		t.Fatalf("already installed in the GET/PUT interval: %d %#v", c, b)
	}
	if _, b := req("GET", "one", "", false); b["source_target"] != "" {
		t.Fatal("order not acknowledged", b)
	}
	if _, b := req("GET", "one", "", true); b["source_tag"] != nil {
		t.Fatal("completed order still being delivered", b)
	}
	current = "v1.3.23"
	if c, _ := req("PUT", "one", order, false); c != 409 {
		t.Fatal("upstream agent accepted source order", c)
	}
}
