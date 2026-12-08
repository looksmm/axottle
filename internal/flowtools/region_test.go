package flowtools

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRegionCheckBoundToEnrollmentAndRequest(t *testing.T) {
	var s RegionChecks
	read := func(r *http.Request, path string, out any) int {
		raw := `{"is_bootstrap_superuser":true}`
		if path != "/api/v1/auth/me" {
			if path != "/api/v1/nodes/test/agent" {
				return 404
			}
			raw = `{"agent":{"id":"ag_test","node_id":"test"}}`
		}
		if json.Unmarshal([]byte(raw), out) != nil {
			t.Fatal("fixture")
		}
		return 200
	}
	panel := func(method, project, action string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "/api/v1/flow-tools/region/test", nil)
		r.Header.Set("X-Axottle-Project", project)
		r.Header.Set("X-Axottle-Action", action)
		w := httptest.NewRecorder()
		s.Panel(w, r, read)
		return w
	}
	if panel("POST", "pr", "").Code != 403 {
		t.Fatal("missing action accepted")
	}
	w := panel("POST", "pr", "flow-tools")
	var first regionJob
	if w.Code != 200 || json.NewDecoder(w.Body).Decode(&first) != nil || first.State != "pending" {
		t.Fatal(w)
	}
	var second regionJob
	w = panel("POST", "pr", "flow-tools")
	_ = json.NewDecoder(w.Body).Decode(&second)
	if second.ID != first.ID || panel("GET", "other", "").Code != 409 {
		t.Fatal("enrollment mismatch")
	}
	worker := func(method, token, body string) int {
		r := httptest.NewRequest(method, "/agent-policy/v1/region/ag_test", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		s.Agent(w, r, func(ctx context.Context, id, node, project, cred string) bool {
			return id == "ag_test" && node == "test" && project == "pr" && cred == "example-node-token"
		})
		return w.Code
	}
	if worker("GET", "incorrect-example", "") != 401 || worker("GET", "example-node-token", "") != 200 {
		t.Fatal("agent authentication")
	}
	report := `{"id":"` + first.ID + `","rows":[{"mode":"direct","cloudflare":"NL","google":"Russia"},{"mode":"warp"},{"mode":"psiphon","youtube":"DE"}]}`
	if worker("POST", "example-node-token", strings.Replace(report, first.ID, "stale", 1)) != 409 {
		t.Fatal("accepted stale job")
	}
	if worker("POST", "example-node-token", strings.Replace(report, `"mode":"warp"`, `"mode":"warp","warp":"off","google":"Germany"`, 1)) != 400 {
		t.Fatal("unverified WARP")
	}
	if worker("POST", "example-node-token", report) != 204 {
		t.Fatal("report failed")
	}
	w = panel("GET", "pr", "")
	if !strings.Contains(w.Body.String(), `"state":"done"`) {
		t.Fatal(w)
	}
}

func TestRegionIssuesDoNotOverrideMeasurements(t *testing.T) {
	rows := []regionRow{{Mode: "direct", IP: "194.87.24.221", Google: "Russia", YouTube: "RU", Cloudflare: "DE"},
		{Mode: "warp", Warp: "on", YouTube: "RU"}, {Mode: "psiphon", GoogleIssue: "consent", YouTube: "US", Cloudflare: "DE"}}
	if !validRegionRows(rows) {
		t.Fatal("valid independent measurements rejected")
	}
	rows[2].Google = "Germany"
	if validRegionRows(rows) {
		t.Fatal("both a country and an error accepted")
	}
	rows[2].Google = ""
	for _, issue := range []string{"http_200", "warp_unconfirmed", "https://anything.example/"} {
		rows[2].GoogleIssue = issue
		if validRegionRows(rows) {
			t.Fatalf("invalid issue %q accepted", issue)
		}
	}
}
