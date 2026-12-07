package flowtools

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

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
