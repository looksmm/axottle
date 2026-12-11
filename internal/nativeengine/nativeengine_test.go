package nativeengine

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/looksmm/axottle/internal/auth"
)

func TestAgentPlaneNotifyAndTaskDoneWakeup(t *testing.T) {
	p := &AgentPlane{
		authCache: make(map[[32]byte]AgentIdentity),
		waiters:   make(map[string][]chan struct{}),
		taskDone:  make(map[string][]chan struct{}),
	}

	ch, unsub := p.subscribeTarget("node-ru5")
	defer unsub()
	p.NotifyTarget("node-ru5")
	select {
	case <-ch:
	case <-time.After(time.Second):
		t.Fatal("NotifyTarget did not wake subscriber")
	}

	doneCh, unsubDone := p.SubscribeTaskDone("tk_12345")
	defer unsubDone()
	p.notifyTaskDone("tk_12345")
	select {
	case <-doneCh:
	case <-time.After(time.Second):
		t.Fatal("notifyTaskDone did not wake subscriber")
	}
}

func TestAgentPlaneRejectsUnauthorizedRequests(t *testing.T) {
	// Use a dummy non-nil sql.DB pointer check only for routes that reject before DB access.
	p := NewAgentPlane(&sql.DB{}, nil)

	for _, tc := range []struct {
		method, path, body string
		wantCode           int
	}{
		{http.MethodPost, "/agent/v1/heartbeat", `{}`, http.StatusUnauthorized},
		{http.MethodGet, "/agent/v1/tasks/poll?wait=0", ``, http.StatusUnauthorized},
		{http.MethodPost, "/agent/v1/tasks/tk_abc/result", `{"status":"succeeded"}`, http.StatusUnauthorized},
		{http.MethodPost, "/agent/v1/metrics", `{}`, http.StatusUnauthorized},
		{http.MethodPost, "/agent/v1/services", `{}`, http.StatusUnauthorized},
		{http.MethodPost, "/agent/v1/identity", `{}`, http.StatusUnauthorized},
		{http.MethodGet, "/agent/v1/qos-overrides", ``, http.StatusUnauthorized},
		{http.MethodPost, "/agent/v1/enroll", `{"enrollment_token":"bad"}`, http.StatusUnauthorized},
	} {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		rec := httptest.NewRecorder()
		if !p.Handle(rec, req) {
			t.Fatalf("%s %s was not handled by AgentPlane", tc.method, tc.path)
		}
		if rec.Code != tc.wantCode {
			t.Fatalf("%s %s: got HTTP %d, want %d", tc.method, tc.path, rec.Code, tc.wantCode)
		}
	}

	// Unrelated paths must return false so fallback handlers run.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/nodes", nil)
	rec := httptest.NewRecorder()
	if p.Handle(rec, req) {
		t.Fatal("AgentPlane should not handle /api/v1/nodes")
	}
}

func TestOperatorPermissionsAndProjectAccess(t *testing.T) {
	super := &Operator{ID: "adm_1", Role: "admin", IsBootstrapSuperuser: true, Permissions: []string{"*"}}
	if !super.Can("nodes.operate") || !super.CanAccessProject("project_any") {
		t.Fatal("bootstrap superuser should have full access")
	}

	scoped := &Operator{
		ID:          "adm_2",
		Role:        "operator",
		Permissions: []string{"nodes.view"},
		ProjectIDs:  []string{"proj_a"},
	}
	if !scoped.Can("nodes.view") || scoped.Can("nodes.operate") {
		t.Fatal("scoped operator permission check failed")
	}
	if !scoped.CanAccessProject("proj_a") || scoped.CanAccessProject("proj_b") {
		t.Fatal("scoped operator project check failed")
	}
}

func TestNativePermissionModel(t *testing.T) {
	for _, op := range []Operator{{Role: "admin"}, {Permissions: []string{"*"}}, {Permissions: []string{"global.admin"}}, {IsBootstrapSuperuser: true, Permissions: []string{"*"}}} {
		a := auth.Admin{Permissions: op.Permissions, IsBootstrapSuperuser: op.IsBootstrapSuperuser}
		for _, group := range auth.PermissionRegistry() {
			for _, p := range group.Permissions {
				if op.Can(string(p)) != a.Can(p) {
					t.Fatalf("role %s grants %v: %s", op.Role, op.Permissions, p)
				}
			}
		}
	}
}

func TestExtractOperatorTokenAndSameOriginCSRF(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "https://ui.hidenet.xyz/api/v1/nodes/n1/agent/tasks", nil)
	r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "cookie_tok_123"})
	tok, viaCookie := extractOperatorToken(r)
	if tok != "cookie_tok_123" || !viaCookie {
		t.Fatalf("expected cookie token, got tok=%q viaCookie=%v", tok, viaCookie)
	}
	if sameOriginWrite(r) {
		t.Fatal("missing Origin/Referer must fail CSRF check")
	}

	r.Header.Set("Origin", "https://evil.example")
	if sameOriginWrite(r) {
		t.Fatal("cross-origin request must be blocked")
	}

	r.Header.Set("Origin", "https://ui.hidenet.xyz")
	if !sameOriginWrite(r) {
		t.Fatal("same-origin request should pass CSRF check")
	}

	r.Header.Set("Authorization", "Bearer bearer_tok_456")
	tok, viaCookie = extractOperatorToken(r)
	if tok != "bearer_tok_456" || viaCookie {
		t.Fatalf("expected Bearer precedence over cookie, got tok=%q viaCookie=%v", tok, viaCookie)
	}

	r.Header.Set(nativeSessionHeader, "native_tok_789")
	tok, viaCookie = extractOperatorToken(r)
	if tok != "native_tok_789" || viaCookie {
		t.Fatalf("expected X-Axottle-Session precedence, got tok=%q viaCookie=%v", tok, viaCookie)
	}
}

func TestAPIPlaneHandlesTargetRoutesOnly(t *testing.T) {
	a := NewAPIPlane(&sql.DB{}, nil)
	for _, tc := range []struct {
		method, path string
		wantHandled  bool
	}{
		{http.MethodGet, "/api/v1/auth/me", true},
		{http.MethodPost, "/api/v1/auth/logout", true},
		{http.MethodGet, "/api/v1/projects", true},
		{http.MethodGet, "/api/v1/projects/proj_1", true},
		{http.MethodGet, "/api/v1/nodes/node1/agent", true},
		{http.MethodGet, "/api/v1/nodes/node1/agent/tasks", true},
		{http.MethodPost, "/api/v1/nodes/node1/agent/tasks", true},
		{http.MethodPost, "/api/v1/nodes/node1/agent/tasks/sync", true},
		{http.MethodGet, "/api/v1/nodes/node1/agent/tasks/tk_123", true},
		{http.MethodGet, "/api/v1/nodes/node1/services", true},
		{http.MethodGet, "/api/v1/nodes/node1/metrics", true},
		{http.MethodGet, "/api/v1/nodes/node1/agent/services", true},
		{http.MethodGet, "/api/v1/nodes/node1/agent/metrics", true},
		{http.MethodGet, "/api/v1/nodes/node1/agent/host", true},
		{http.MethodGet, "/api/v1/nodes/node1/events", true},
		{http.MethodGet, "/api/v1/nodes/node1/suppression", true},
		{http.MethodGet, "/api/v1/agent/releases/latest", true},
		{http.MethodGet, "/api/v1/connection-units/haproxy-park/bindings", true},
		{http.MethodGet, "/api/v1/telegram-proxies", true},
		{http.MethodGet, "/api/v1/providers/accounts", true},
		{http.MethodGet, "/api/v1/support/proxies", true},
		{http.MethodGet, "/api/v1/nodes", true},
		{http.MethodGet, "/api/v1/nodes/node1", true},
		{http.MethodPatch, "/api/v1/nodes/node1", true},
		{http.MethodDelete, "/api/v1/nodes/node1", true},
		{http.MethodGet, "/api/v1/nodes/node1/network", true},
		{http.MethodGet, "/api/v1/nodes/node1/domains", true},
		{http.MethodGet, "/api/v1/nodes/node1/recipes/latest", true},
		{http.MethodGet, "/api/v1/nodes/node1/selfsteal", true},
		{http.MethodGet, "/api/v1/node-groups", true},
		{http.MethodPost, "/api/v1/node-groups", true},
		{http.MethodGet, "/api/v1/node-groups/pool1", true},
		{http.MethodPut, "/api/v1/node-groups/pool1/graph", true},
		{http.MethodGet, "/api/v1/connection-units", true},
		{http.MethodPost, "/api/v1/connection-units", true},
		{http.MethodGet, "/api/v1/connection-units/node-occupancies", true},
		{http.MethodGet, "/api/v1/connection-units/flow1", true},
		{http.MethodGet, "/api/v1/connection-units/flow1/graph", true},
		{http.MethodPut, "/api/v1/connection-units/flow1/graph", true},
		{http.MethodGet, "/api/v1/connection-units/flow1/versions", true},
		{http.MethodGet, "/api/v1/health/summary", true},
		{http.MethodGet, "/api/v1/health/incidents", true},
		{http.MethodGet, "/api/v1/health/nodes", true},
		{http.MethodGet, "/api/v1/health/nodes/node1", true},
		{http.MethodGet, "/api/v1/remnawave/connections", true},
		{http.MethodGet, "/api/v1/remnawave/internal-squads", true},
		{http.MethodGet, "/api/v1/remnawave/nodes", true},
		{http.MethodGet, "/api/v1/remnawave/config-profiles", true},
		{http.MethodPost, "/api/v1/remnawave/test", true},
		{http.MethodGet, "/api/v1/connection-units/proxy-park", true},
		{http.MethodGet, "/api/v1/connection-units/import/remnawave", true},
		{http.MethodGet, "/api/v1/health/connection-units/analytics", true},
		{http.MethodPost, "/api/v1/health/recheck", true},
		{http.MethodGet, "/api/v1/health/actions", true},
		{http.MethodGet, "/api/v1/backups/restore-status", false},
		{http.MethodGet, "/api/v1/auth/totp", false},
		{http.MethodGet, "/api/v1/auth/telegram", true},
		{http.MethodGet, "/api/v1/auth/accounts", false},
		{http.MethodGet, "/api/v1/search", true},
		{http.MethodGet, "/api/v1/panel/version", false},
		{http.MethodGet, "/api/v1/panel/check", false},
		{http.MethodPost, "/api/v1/node-groups/pool1/members", true},
		{http.MethodGet, "/api/v1/geo-assets/profiles/default", true},
		{http.MethodGet, "/api/v1/support/tickets", true},
		{http.MethodGet, "/api/v1/telepurte/setup", true},
		{http.MethodGet, "/api/v1/onboarding/subscription", true},
		// flow-92 real DB / agent / Remnawave operational routes
		{http.MethodGet, "/api/v1/projects/proj_1/nodes", true},
		{http.MethodPost, "/api/v1/nodes/node1/events", true},
		{http.MethodGet, "/api/v1/nodes/node1/geo-asset-state", true},
		{http.MethodPost, "/api/v1/nodes/node1/geo-asset-sync", true},
		{http.MethodPost, "/api/v1/nodes/node1/domains/dom1/check", true},
		{http.MethodPost, "/api/v1/nodes/node1/domains/dom1/certificate/inspect", true},
		{http.MethodPost, "/api/v1/nodes/node1/domains/dom1/certificate/issue", true},
		{http.MethodPost, "/api/v1/nodes/node1/network/addresses", true},
		{http.MethodGet, "/api/v1/nodes/node1/agent/enrollment-tokens", true},
		{http.MethodGet, "/api/v1/nodes/node1/agent/queue", true},
		{http.MethodGet, "/api/v1/nodes/node1/security-services/compliance", true},
		{http.MethodPost, "/api/v1/nodes/node1/security-services/compliance", true},
		{http.MethodPost, "/api/v1/nodes/node1/selfsteal/deploy", true},
		{http.MethodPost, "/api/v1/decoy/deployments/dep1/verify", true},
		{http.MethodDelete, "/api/v1/decoy/deployments/dep1", true},
		{http.MethodGet, "/api/v1/security-profiles", true},
		{http.MethodPost, "/api/v1/security-profiles", true},
		{http.MethodGet, "/api/v1/security/detectors/status", true},
		{http.MethodGet, "/api/v1/security/egress/status", true},
		{http.MethodGet, "/api/v1/security/dangerous-ports/catalog", true},
		{http.MethodGet, "/api/v1/integrations/cloudflare", true},
		{http.MethodPost, "/api/v1/integrations/cloudflare", true},
		{http.MethodGet, "/api/v1/health/settings", true},
		{http.MethodPatch, "/api/v1/health/settings", true},
		{http.MethodGet, "/api/v1/abuse/policy", true},
		{http.MethodPut, "/api/v1/abuse/policy", true},
		{http.MethodGet, "/api/v1/abuse/incidents", true},
		{http.MethodGet, "/api/v1/abuse/incidents/inc1", true},
		{http.MethodPost, "/api/v1/abuse/incidents/inc1/close", true},
		{http.MethodGet, "/api/v1/abuse/signals", true},
		{http.MethodGet, "/api/v1/abuse/service-identities", true},
		{http.MethodGet, "/api/v1/abuse/summary", true},
		{http.MethodGet, "/api/v1/providers/bundles", true},
		{http.MethodGet, "/api/v1/agent/update-rollouts", true},
		{http.MethodGet, "/api/v1/agent/update-rollouts/roll1", true},
		{http.MethodGet, "/api/v1/support/settings", true},
		{http.MethodGet, "/api/v1/health/actions/act1", true},
		{http.MethodPost, "/api/v1/health/actions/act1/dismiss", true},
		{http.MethodPost, "/api/v1/health/actions/act1/execute", true},
		{http.MethodGet, "/api/v1/health/destination-failures", true},
		{http.MethodGet, "/api/v1/health/connection-units/flow1/destination-failures", true},
		{http.MethodGet, "/api/v1/health/connection-units/flow1/diagnostics", true},
		{http.MethodGet, "/api/v1/health/connection-units/flow1/timeline", true},
		{http.MethodGet, "/api/v1/health/connection-units/flow1/bscheck-reports", true},
		{http.MethodGet, "/api/v1/connection-units/flow1/components", true},
		{http.MethodPost, "/api/v1/connection-units/flow1/discard-draft", true},
		{http.MethodPost, "/api/v1/connection-units/flow1/rollback", true},
		{http.MethodPost, "/api/v1/remnawave/connections/rw1/sync", true},
		// Compile & apply remain delegated to DirectCompile & SharedTransitApply.
		{http.MethodPost, "/api/v1/connection-units/flow1/compile", false},
		{http.MethodGet, "/api/v1/connection-units/flow1/compile-plan", false},
		{http.MethodPost, "/api/v1/connection-units/flow1/apply", false},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		rec := httptest.NewRecorder()
		got := a.Handle(rec, req)
		if got != tc.wantHandled {
			t.Fatalf("%s %s: handled=%v want=%v", tc.method, tc.path, got, tc.wantHandled)
		}
		if got && rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s without session: got HTTP %d, want 401", tc.method, tc.path, rec.Code)
		}
	}
}

func TestParseSinceDuration(t *testing.T) {
	if d := parseSinceDuration("24h", time.Hour); d != 24*time.Hour {
		t.Fatalf("24h => %v", d)
	}
	if d := parseSinceDuration("7d", time.Hour); d != 7*24*time.Hour {
		t.Fatalf("7d => %v", d)
	}
	if d := parseSinceDuration("365d", time.Hour); d != 90*24*time.Hour {
		t.Fatalf("365d should cap at 90d, got %v", d)
	}
	if d := parseSinceDuration("invalid", 6*time.Hour); d != 6*time.Hour {
		t.Fatalf("invalid should fallback to default, got %v", d)
	}
}

func TestNodeProviderCountryAndScoreEnrichment(t *testing.T) {
	// 1. All 5 requested providers must be recognized and present in customHostingProviders
	for _, tc := range []struct {
		name     string
		wantID   string
		wantName string
	}{
		{"Germany-ge5 [QWINS]", "qwins-hoster", "QWINS hoster"},
		{"Frankfurt-ageda1 [DHOST]", "dhost-su", "dhost.su"},
		{"Moscow [REG.RU]", "reg-ru", "REG.RU / Рег.ру"},
		{"Germany-ge4 [SERV.HOST]", "serv-host", "Serv.Host"},
		{"Finland-fi1 [AEZA]", "aeza", "Aeza"},
	} {
		id, disp, logo := inferProviderFromName(tc.name)
		if id != tc.wantID || disp != tc.wantName || logo == "" {
			t.Fatalf("inferProviderFromName(%q) = (%q, %q, %q), want (%q, %q, non-empty)", tc.name, id, disp, logo, tc.wantID, tc.wantName)
		}
	}

	// 2. Country + flag auto-inference
	for _, tc := range []struct {
		name     string
		wantCC   string
		wantFlag string
	}{
		{"RU-5", "RU", "🇷🇺"},
		{"GE-4", "DE", "🇩🇪"},
		{"NE-1", "NL", "🇳🇱"},
		{"PO-1", "PL", "🇵🇱"},
		{"Finland-fi1 [AEZA]", "FI", "🇫🇮"},
		{"Sweden-sw2 [QWINS]", "SE", "🇸🇪"},
		{"Turkey1 [SERV.HOST]", "TR", "🇹🇷"},
	} {
		cc := inferCountryFromName(tc.name)
		if cc != tc.wantCC || countryCodeToFlag(cc) != tc.wantFlag || countryCodeToName(cc) == "" {
			t.Fatalf("country inference for %q => cc=%q flag=%q name=%q", tc.name, cc, countryCodeToFlag(cc), countryCodeToName(cc))
		}
	}

	// 3. Connected/managed nodes receive score object (sorted to top); passive imported nodes get nil
	scOnline := computeNodeScore("active", "online", "connected", "healthy", "active", true, false, 12, 40, 25)
	if scOnline == nil || scOnline["score"] != 100 || scOnline["grade"] != "ok" {
		t.Fatalf("expected score 100/ok for healthy connected node, got %#v", scOnline)
	}
	if comps, ok := scOnline["components"].([]map[string]any); !ok || len(comps) != 4 {
		t.Fatalf("expected 4 score components, got %#v", scOnline["components"])
	}
	scImported := computeNodeScore("imported", "not_installed", "connected", "unknown", "active", false, false, 0, 0, 0)
	if scImported != nil {
		t.Fatalf("expected nil score for unmanaged imported node so connected nodes float above it, got %#v", scImported)
	}
}

// Supply the traffic-related columns of nodeSelectColumns to the row reader
// shared by GET /nodes and GET /nodes/{id}.
type nodeTrafficTestRow struct {
	stored, activeFlows, snapshot string
	drained                       bool
}

func (r nodeTrafficTestRow) Scan(dest ...any) error {
	*dest[8].(*string) = r.stored
	*dest[56].(*string) = "online" // agent status
	*dest[67].(*string) = r.snapshot
	*dest[68].(*string) = r.activeFlows
	*dest[69].(*bool) = r.drained
	return nil
}

func TestNodeSummaryTrafficStatus(t *testing.T) {
	const applied = `[{"id":"flow1","name":"Applied flow","role":"entry"}]`
	const connected = `{"isConnected":true}`
	const bound = `{"isConnected":true,"configProfile":{"activeConfigProfileUuid":"p1","activeInbounds":["in1"]}}`
	for _, tc := range []struct {
		name   string
		row    nodeTrafficTestRow
		want   string
		inUse  bool
		detail string
	}{
		{"applied flow", nodeTrafficTestRow{stored: "standby", activeFlows: applied}, "active", true, "В трафике"},
		{"bound inbound", nodeTrafficTestRow{stored: "standby", snapshot: bound}, "active", true, "В трафике"},
		{"empty inbound references", nodeTrafficTestRow{stored: "standby", snapshot: `{"isConnected":true,"configProfile":{"activeInbounds":[null," ",{},{"uuid":""}]}}`}, "standby", false, "В резерве"},
		{"online without applied configuration", nodeTrafficTestRow{stored: "standby", activeFlows: "[]", snapshot: connected}, "standby", false, "В резерве"},
		{"last assignment removed", nodeTrafficTestRow{stored: "active", activeFlows: "[]", snapshot: connected}, "standby", false, "В резерве"},
		{"drained pool member", nodeTrafficTestRow{stored: "standby", activeFlows: applied, drained: true}, "draining", true, "Выводится"},
		{"disabled in Remnawave", nodeTrafficTestRow{stored: "standby", activeFlows: applied, snapshot: `{"isDisabled":true}`}, "disabled", true, "Отключена"},
		{"explicit drain", nodeTrafficTestRow{stored: "draining", activeFlows: applied}, "draining", true, "Выводится"},
		{"explicit disable", nodeTrafficTestRow{stored: "disabled", snapshot: bound}, "disabled", true, "Отключена"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			node, err := (&APIPlane{}).scanNodeSummaryRow(tc.row)
			if err != nil {
				t.Fatal(err)
			}
			if node["traffic_status"] != tc.want || node["in_use"] != tc.inUse {
				t.Errorf("traffic_status=%v in_use=%v, want %s and %t", node["traffic_status"], node["in_use"], tc.want, tc.inUse)
			}
			components := node["score"].(map[string]any)["components"].([]map[string]any)
			for _, c := range components {
				if c["key"] == "flows" {
					if c["detail"] != tc.detail {
						t.Errorf("flow detail=%v, want %s", c["detail"], tc.detail)
					}
					return
				}
			}
			t.Error("missing flows score component")
		})
	}
}
