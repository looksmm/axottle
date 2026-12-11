package coreapi

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/looksmm/axottle/internal/core"
	"github.com/looksmm/axottle/internal/flowtools"
	"golang.org/x/crypto/bcrypt"
)

type nativeTestPanel struct {
	app   *Server
	http  *core.Server
	owner string
}

func openNativePanel(t *testing.T) nativeTestPanel {
	t.Helper()
	app, cfg := standaloneDB(t)
	h, err := core.New(core.Config{Version: "test", DatabaseURL: cfg.DatabaseURL, Application: app, Secrets: app.secrets})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.Close)
	body := `{"username":"owner","password":"panel-test-password"}`
	r := httptest.NewRequest("POST", "/api/v1/setup/admin", strings.NewReader(body))
	r.Header.Set("X-Axottle-Setup-Token", app.setupTokenForTest())
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusCreated {
		t.Fatalf("setup: %d %s", w.Code, w.Body)
	}
	return nativeTestPanel{app, h, panelLogin(t, h, body)}
}

func panelLogin(t *testing.T, h http.Handler, body string) string {
	t.Helper()
	w := call(h, "POST", "/api/v1/auth/login", body, "", "")
	if w.Code != http.StatusOK {
		t.Fatalf("login: %d %s", w.Code, w.Body)
	}
	for _, c := range w.Result().Cookies() {
		if c.Name == "axo_session" {
			return c.Value
		}
	}
	t.Fatal("missing session cookie")
	return ""
}

func TestNativeProjectConnectionScopeDB(t *testing.T) {
	p := openNativePanel(t)
	_, err := p.app.db.Exec(`INSERT INTO projects(id,name) VALUES ('pa','A'),('pb','B');
	CREATE TABLE remnawave_connections (id text PRIMARY KEY, name text, project_id text, api_url text, api_token_encrypted text, status text, last_test_at timestamptz, last_sync_at timestamptz, created_at timestamptz DEFAULT now());
	INSERT INTO remnawave_connections(id,name,project_id,api_url,status) VALUES ('ca','A','pa','','unknown'),('cb','B','pb','','unknown')`)
	if err != nil {
		t.Fatal(err)
	}
	w := call(p.http, "POST", "/api/v1/auth/accounts", `{"username":"scoped","password":"scoped-test-password","project_ids":["pa"],"permissions":["remnawave.view","remnawave.manage"]}`, p.owner, "")
	if w.Code != 201 {
		t.Fatalf("account: %d %s", w.Code, w.Body)
	}
	token := panelLogin(t, p.http, `{"username":"scoped","password":"scoped-test-password"}`)
	checkList := func(token, project, wantID string, status int) {
		t.Helper()
		w := call(p.http, "GET", "/api/v1/remnawave/connections?project_id="+project, "", token, "")
		if w.Code != status {
			t.Fatalf("list: %d %s", w.Code, w.Body)
		}
		if status == 200 {
			var v struct{ Connections []struct{ ID string } }
			if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil || len(v.Connections) != 1 || v.Connections[0].ID != wantID {
				t.Fatalf("connections: %s", w.Body)
			}
		}
	}
	checkList(p.owner, "pb", "cb", 200)
	checkList(token, "pa", "ca", 200)
	w = call(p.http, "PATCH", "/api/v1/remnawave/connections/cb?project_id=pa", `{"name":"new"}`, token, "")
	if w.Code != 404 {
		t.Fatalf("scope: %d %s", w.Code, w.Body)
	}
	var names string
	if err := p.app.db.QueryRow("SELECT string_agg(name,',' ORDER BY id) FROM remnawave_connections").Scan(&names); err != nil || names != "A,B" {
		t.Fatalf("names=%q err=%v", names, err)
	}
	if _, err := p.app.db.Exec("DELETE FROM admin_projects WHERE project_id='pa'"); err != nil {
		t.Fatal(err)
	}
	checkList(token, "", "", 403)
}

func TestNativeProjectListStandaloneAndInventoryDB(t *testing.T) {
	p := openNativePanel(t)
	w := call(p.http, "POST", "/api/v1/projects", `{"name":"First"}`, p.owner, "")
	if w.Code != http.StatusOK {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	check := func(want int) {
		t.Helper()
		w := call(p.http, "GET", "/api/v1/projects", "", p.owner, "")
		var result struct {
			Projects []struct {
				Name  string
				Count *int `json:"node_count"`
			}
		}
		if err := json.Unmarshal(w.Body.Bytes(), &result); w.Code != 200 || err != nil || len(result.Projects) != 1 || result.Projects[0].Name != "First" || result.Projects[0].Count == nil || *result.Projects[0].Count != want {
			t.Fatalf("want First with %d nodes, got %d %s", want, w.Code, w.Body)
		}
	}
	check(0)
	if _, err := p.app.db.Exec(`CREATE TABLE nodes(project_id text, status text); INSERT INTO nodes SELECT id,'active' FROM projects; INSERT INTO nodes SELECT id,'removed' FROM projects`); err != nil {
		t.Fatal(err)
	}
	check(1)
}

func TestNativeTOTPLoginDB(t *testing.T) {
	p := openNativePanel(t)
	password := "panel-test-password"
	w := call(p.http, "POST", "/api/v1/auth/totp/setup", `{"password":"panel-test-password"}`, p.owner, "")
	var setup struct{ Secret string }
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &setup) != nil || setup.Secret == "" {
		t.Fatal("TOTP setup failed", w.Code)
	}
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(setup.Secret)
	if err != nil {
		t.Fatal(err)
	}
	code := func(counter int64) string {
		h := hmac.New(sha1.New, key)
		h.Write(binary.BigEndian.AppendUint64(nil, uint64(counter)))
		v := h.Sum(nil)
		index := v[len(v)-1] & 15
		return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(v[index:])&0x7fffffff)%1000000)
	}
	counter := time.Now().Unix() / 30
	w = call(p.http, "POST", "/api/v1/auth/totp/confirm", fmt.Sprintf(`{"password":%q,"code":%q}`, password, code(counter-1)), p.owner, "")
	if w.Code != 200 {
		t.Fatal("TOTP confirmation failed", w.Code)
	}
	var before, after int
	if err := p.app.db.QueryRow("SELECT count(*) FROM sessions").Scan(&before); err != nil {
		t.Fatal(err)
	}
	for _, otp := range []string{"", "invalid"} {
		w = call(p.http, "POST", "/api/v1/auth/login", fmt.Sprintf(`{"username":"owner","password":%q,"totp_code":%q}`, password, otp), "", "")
		if w.Code != 401 {
			t.Fatalf("challenge status %d", w.Code)
		}
	}
	if err := p.app.db.QueryRow("SELECT count(*) FROM sessions").Scan(&after); err != nil || after != before {
		t.Fatal("unexpected session after failed challenge")
	}
	panelLogin(t, p.http, fmt.Sprintf(`{"username":"owner","password":%q,"totp_code":%q}`, password, code(counter)))
}

func TestNativeAccountGrantsDB(t *testing.T) {
	p := openNativePanel(t)
	if _, err := p.app.db.Exec("INSERT INTO projects(id,name) VALUES ('pa','A'),('pb','B')"); err != nil {
		t.Fatal(err)
	}
	w := call(p.http, "GET", "/api/v1/auth/permissions", "", p.owner, "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"groups"`) {
		t.Fatal("permission registry missing")
	}
	w = call(p.http, "POST", "/api/v1/auth/accounts", `{"username":"guest","password":"guest-test-password","project_ids":["pa"],"permissions":["nodes.view"]}`, p.owner, "")
	var account struct {
		ID       string
		Projects []string `json:"project_ids"`
	}
	if w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &account) != nil || len(account.Projects) != 1 || account.Projects[0] != "pa" {
		t.Fatal("account creation failed", w.Code)
	}
	route := "/api/v1/auth/accounts/" + account.ID
	for _, projects := range [][]string{{"pa", "pb"}, {"pb"}, {}} {
		body, _ := json.Marshal(map[string]any{"project_ids": projects})
		w = call(p.http, "PATCH", route, string(body), p.owner, "")
		if w.Code != 200 {
			t.Fatalf("update: %d %s", w.Code, w.Body)
		}
		w = call(p.http, "GET", route, "", p.owner, "")
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &account) != nil || account.Projects == nil || strings.Join(account.Projects, ",") != strings.Join(projects, ",") {
			t.Fatalf("read: %d %s", w.Code, w.Body)
		}
	}
}

func TestNativeRemnawaveCredentialMigrationDB(t *testing.T) {
	p := openNativePanel(t)
	_, err := p.app.db.Exec(`CREATE TABLE remnawave_connections (id text PRIMARY KEY, name text, project_id text, api_url text, api_token_encrypted text, status text, last_test_at timestamptz, last_sync_at timestamptz, created_at timestamptz DEFAULT now());
	INSERT INTO projects(id,name) VALUES ('pa','A'); INSERT INTO remnawave_connections(id,name,project_id,api_url,api_token_encrypted,status) VALUES ('old','Old','pa','http://example.invalid','fixture-old','unknown')`)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := p.app.secrets.MigrateRemnawave(t.Context(), p.app.db.DB); err != nil {
			t.Fatal(err)
		}
	}
	check := func(id, want string) {
		t.Helper()
		var stored string
		var ciphertext []byte
		if err := p.app.db.QueryRow("SELECT api_token_encrypted,value_encrypted FROM remnawave_connections c JOIN secrets s ON s.id=c.api_token_encrypted WHERE c.id=$1", id).Scan(&stored, &ciphertext); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(stored, want) || strings.Contains(string(ciphertext), want) {
			t.Fatal("credential was stored in clear")
		}
		got, err := p.app.secrets.RemnawaveToken(t.Context(), id, stored)
		if err != nil || got != want {
			t.Fatal("stored credential is unreadable", err)
		}
	}
	check("old", "fixture-old")
	w := call(p.http, "POST", "/api/v1/remnawave/connections", `{"name":"new","api_url":"http://example.invalid","api_token":"fixture-new"}`, p.owner, "")
	var v struct{ ID string }
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &v) != nil || v.ID == "" {
		t.Fatalf("create HTTP %d", w.Code)
	}
	check(v.ID, "fixture-new")
	w = call(p.http, "PATCH", "/api/v1/remnawave/connections/"+v.ID, `{"api_token":"fixture-changed"}`, p.owner, "")
	if w.Code != 200 {
		t.Fatal("rotate HTTP", w.Code)
	}
	check(v.ID, "fixture-changed")
}

func TestNativeRemnawaveSyncDB(t *testing.T) {
	p := openNativePanel(t)
	mode := "ok"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if mode == "outage" || (mode == "partial" && r.URL.Path == "/api/internal-squads") {
			w.WriteHeader(503)
			return
		}
		switch r.URL.Path {
		case "/api/nodes":
			io.WriteString(w, `{"response":[{"uuid":"n1","isConnected":true}]}`)
		case "/api/config-profiles":
			io.WriteString(w, `{"response":{"configProfiles":[]}}`)
		case "/api/internal-squads":
			io.WriteString(w, `{"response":{"internalSquads":[]}}`)
		}
	}))
	defer upstream.Close()
	_, err := p.app.db.Exec(`INSERT INTO projects(id,name) VALUES ('pa','A'); CREATE TABLE remnawave_connections(id text primary key, project_id text, api_url text,api_token_encrypted text,status text,last_sync_at timestamptz,last_test_at timestamptz,created_at timestamptz default now());
	CREATE TABLE remnawave_nodes_snapshot(id text,connection_id text,remnawave_node_id text,name text,status text,raw_json jsonb,updated_at timestamptz);
	CREATE TABLE nodes(id text,project_id text,remnawave_node_id text,connection_id text); CREATE TABLE node_current_status(node_id text, remnawave_status text,updated_at timestamptz);`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.app.db.Exec("INSERT INTO remnawave_connections(id,project_id,api_url,api_token_encrypted) VALUES ('first','pa','http://example.invalid','fixture'),('selected','pa',$1,'fixture')", upstream.URL); err != nil {
		t.Fatal(err)
	}
	var last string
	for _, tc := range []struct {
		mode, status string
		code         int
	}{{"ok", "connected", 200}, {"partial", "partial", 502}, {"outage", "error", 502}} {
		mode = tc.mode
		w := call(p.http, "POST", "/api/v1/remnawave/connections/selected/sync", "{}", p.owner, "")
		var out struct {
			Status string
			Synced string `json:"synced_at"`
			Squads *int   `json:"squads_count"`
		}
		if w.Code != tc.code || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Status != tc.status {
			t.Fatalf("sync: %d %s", w.Code, w.Body)
		}
		if mode == "ok" {
			last = out.Synced
			if last == "" || out.Squads == nil || *out.Squads != 0 {
				t.Fatal("missing empty result")
			}
		} else if out.Synced != last || out.Squads != nil {
			t.Fatal("incorrect partial/failed result")
		}
	}
	var conn string
	if err := p.app.db.QueryRow("SELECT connection_id FROM remnawave_nodes_snapshot WHERE remnawave_node_id='n1'").Scan(&conn); err != nil || conn != "selected" {
		t.Fatal(conn, err)
	}
}

func TestNativeSystemdSnapshotDB(t *testing.T) {
	p := openNativePanel(t)
	_, err := p.app.db.Exec(`INSERT INTO projects(id,name) VALUES ('pa','A'); CREATE TABLE nodes(id text,project_id text,status text);
	INSERT INTO nodes VALUES ('n1','pa','active'); CREATE TABLE agent_tasks(node_id text,kind text,payload_json jsonb,status text,finished_at timestamptz,result_json jsonb);
	INSERT INTO agent_tasks VALUES ('n1','systemd.inspect','{}','succeeded',now(),'{"captured_at":"2026-12-10T12:00:00Z","units":[{"name":"nginx.service","active_state":"active","sub_state":"running"},{"name":"caddy.service","active_state":"failed","sub_state":"failed"}]}');
	CREATE TABLE node_services(node_id text,name text,state text,sub_state text,detail text,ts timestamptz);
	INSERT INTO node_services VALUES ('n1','nginx','active','running','',now());`)
	if err != nil {
		t.Fatal(err)
	}
	w := call(p.http, "GET", "/api/v1/nodes/n1/agent/systemd", "", p.owner, "")
	var report struct {
		Captured time.Time `json:"captured_at"`
		Units    []struct {
			State string `json:"active_state"`
		}
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &report) != nil || report.Captured.IsZero() || len(report.Units) != 2 || report.Units[0].State != "active" || report.Units[1].State != "failed" {
		t.Fatalf("systemd: %d %s", w.Code, w.Body)
	}
	w = call(p.http, "GET", "/api/v1/nodes/n1/agent/services", "", p.owner, "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"services"`) || !strings.Contains(w.Body.String(), "nginx") {
		t.Fatalf("summary: %d %s", w.Code, w.Body)
	}
}

func graphPanel(t *testing.T) nativeTestPanel {
	t.Helper()
	p := openNativePanel(t)
	_, err := p.app.db.Exec(`INSERT INTO projects(id,name) VALUES ('pa','A');
	CREATE TABLE connection_bundles(id text primary key,name text,display_name text,description text,server_description text,status text,work_state text,mode text,ownership text,active_version_id text,draft_version_id text,internal_squad_id text,project_id text, metadata_json jsonb,balancer_settings_json jsonb,created_at timestamptz default now(),updated_at timestamptz default now());
	CREATE TABLE connection_bundle_versions(id text primary key,bundle_id text,graph_snapshot_json jsonb,version_number int default 1,version_type text,status text,normalized_model_json jsonb,created_by text,message text);
 CREATE TABLE connection_bundle_nodes(bundle_id text,node_id text);
 CREATE TABLE node_config_contributions(bundle_id text,node_id text,status text);
 CREATE TABLE health_unit_status(connection_unit_id text,overall_status text,last_checked_at timestamptz);
	CREATE TABLE flow_graphs(id text primary key,bundle_id text,version_id text,status text,layout_json jsonb,created_at timestamptz default now(),updated_at timestamptz default now());
	CREATE TABLE flow_blocks(id text primary key,bundle_id text,graph_id text,type text,position_x float8,position_y float8,data_json jsonb,status text,created_at timestamptz,updated_at timestamptz);
	CREATE TABLE flow_edges(id text primary key,bundle_id text,graph_id text,source_block_id text,target_block_id text,edge_type text,priority int,condition_json jsonb,created_at timestamptz,updated_at timestamptz);
	INSERT INTO connection_bundles(id,name,draft_version_id,project_id) VALUES ('flow','Test','draft','pa');
	INSERT INTO connection_bundle_versions VALUES ('draft','flow','{}');
	INSERT INTO flow_graphs(id,bundle_id,version_id) VALUES ('graph','flow','draft')`)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestGraphConcurrentSaveDB(t *testing.T) {
	p := graphPanel(t)
	const route = "/api/v1/connection-units/flow/graph?project_id=pa"
	get := func() string {
		w := call(p.http, "GET", route, "", p.owner, "")
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body)
		}
		return w.Header().Get("X-Axottle-Graph-Stamp")
	}
	put := func(stamp string, x int) *httptest.ResponseRecorder {
		doc := fmt.Sprintf(`{"layout":{"zoom":2},"blocks":[{"id":"a","type":"test","position_x":%d},{"id":"b","type":"test"}],"edges":[{"id":"e","source_block_id":"a","target_block_id":"b","condition":{"priority":3}}]}`, x)
		req := httptest.NewRequest("PUT", route, strings.NewReader(doc))
		req.Header.Set("Authorization", "Bearer "+p.owner)
		req.Header.Set("X-Axottle-Graph-Stamp", stamp)
		w := httptest.NewRecorder()
		p.http.ServeHTTP(w, req)
		return w
	}
	base := get()
	if base == "" {
		t.Fatal("missing stamp")
	}
	if w := put("", 1); w.Code != 428 {
		t.Fatal(w.Code, w.Body)
	}
	first := put(base, 7)
	if first.Code != 200 {
		t.Fatal(first.Code, first.Body)
	}
	if w := put(base, 9); w.Code != 409 {
		t.Fatal(w.Code, w.Body)
	}
	w := call(p.http, "GET", route, "", p.owner, "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"position_x":7`) || !strings.Contains(w.Body.String(), `"target_block_id":"b"`) {
		t.Fatal(w.Code, w.Body)
	}
	if w := put(get(), 9); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
}

func TestGraphRestoreReplacesCompilerDraftDB(t *testing.T) {
	p := graphPanel(t)
	_, err := p.app.db.Exec(`UPDATE connection_bundles SET active_version_id='active';
	INSERT INTO connection_bundle_versions VALUES
	('active','flow','{"layout":{"zoom":2},"blocks":[{"id":"a","type":"entry","data":{"port":443}}],"edges":[]}'),
	('older','flow','{"layout":{"zoom":3},"blocks":[{"id":"a","type":"entry","data":{"port":8443}}],"edges":[]}')`)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ path, body, src, port string }{{"discard-draft", "{}", "active", "443"}, {"rollback", `{"version_id":"older"}`, "older", "8443"}} {
		w := call(p.http, "POST", "/api/v1/connection-units/flow/"+c.path+"?project_id=pa", c.body, p.owner, "")
		if w.Code != 200 || !strings.Contains(w.Body.String(), `"port":`+c.port) {
			t.Fatal(c.path, w.Code, w.Body)
		}
		var matches bool
		err = p.app.db.QueryRow(`SELECT d.graph_snapshot_json=s.graph_snapshot_json AND g.layout_json=s.graph_snapshot_json->'layout' FROM connection_bundle_versions d,connection_bundle_versions s,flow_graphs g WHERE d.id=(SELECT draft_version_id FROM connection_bundles WHERE id='flow') AND g.version_id=d.id AND s.id=$1 AND g.id='graph'`, c.src).Scan(&matches)
		if err != nil || !matches {
			t.Fatal(c.path, matches, err)
		}
	}
}

func TestPublicPointJSONRouteDB(t *testing.T) {
	p := graphPanel(t)
	_, err := p.app.db.Exec(`CREATE TABLE remnawave_connections(id text primary key,name text,project_id text,api_url text,api_token_encrypted text,status text,last_test_at timestamptz,last_sync_at timestamptz,created_at timestamptz default now());
	CREATE TABLE flow_generated_resources(resource_id text,bundle_id text,version_id text,resource_type text,ownership text,metadata_json jsonb)`)
	if err != nil {
		t.Fatal(err)
	}
	const pointID = "aaaaaaaa-0000-4000-8000-000000000001"
	const templateID = "bbbbbbbb-0000-4000-8000-000000000002"
	const route = "/api/v1/connection-units/flow/xray-json"
	panel := func(method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("X-Axottle-Project", "pa")
		r.Header.Set("Authorization", "Bearer "+p.owner)
		r.Header.Set("X-Axottle-Action", "flow-tools")
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		p.http.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body)
		}
		return w
	}
	if w := panel("GET", route, ""); !strings.Contains(w.Body.String(), `"points":[]`) {
		t.Fatal(w.Body)
	}
	tmpl := map[string]any{"uuid": templateID, "templateType": "XRAY_JSON", "name": "Default", "templateJson": map[string]any{"log": map[string]string{"loglevel": "warning"}}}
	host := map[string]string{"uuid": pointID, "remark": "Fixture", "xrayJsonTemplateUuid": ""}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fixture" {
			w.WriteHeader(401)
			return
		}
		var data any
		switch r.Method + " " + r.URL.Path {
		case "GET /api/hosts/" + pointID:
			data = host
		case "GET /api/subscription-templates":
			data = map[string]any{"templates": []any{tmpl}}
		case "GET /api/subscription-templates/" + templateID:
			data = tmpl
		case "PATCH /api/hosts":
			var body struct {
				Template string `json:"xrayJsonTemplateUuid"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				w.WriteHeader(400)
				return
			}
			host["xrayJsonTemplateUuid"] = body.Template
			data = host
		default:
			http.NotFound(w, r)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"response": data})
	}))
	defer up.Close()
	if _, err := p.app.db.Exec("INSERT INTO remnawave_connections(id,name,project_id,api_url,api_token_encrypted) VALUES ('rw','Fixture','pa',$1,'fixture')", up.URL); err != nil {
		t.Fatal(err)
	}
	if _, err := p.app.db.Exec(`UPDATE connection_bundles SET active_version_id='draft' WHERE id='flow';
	INSERT INTO flow_generated_resources VALUES ('aaaaaaaa-0000-4000-8000-000000000001','flow','draft','remnawave_host','managed_by_flow_builder','{"connection_id":"rw","local_ref":"block","role":"standard","name":"Fixture"}')`); err != nil {
		t.Fatal(err)
	}
	if w := panel("GET", route, ""); !strings.Contains(w.Body.String(), pointID) {
		t.Fatal(w.Body)
	}
	path := route + "/" + pointID
	read := func() map[string]any {
		var ed map[string]any
		if err := json.Unmarshal(panel("GET", path, "").Body.Bytes(), &ed); err != nil {
			t.Fatal(err)
		}
		return ed
	}
	ed := read()
	if ed["source"] != templateID || ed["document"] == nil {
		t.Fatal(ed)
	}
	body, _ := json.Marshal(map[string]any{"mode": "bind", "revision": ed["revision"], "template": templateID})
	panel("PUT", path, string(body))
	ed = read()
	if ed["actual"] != templateID || ed["pinned"] != templateID {
		t.Fatal(ed)
	}
}

func TestAgentInventoryAndExpiredTaskDB(t *testing.T) {
	p := openNativePanel(t)
	_, err := p.app.db.Exec(`CREATE TABLE agents(id text,node_id text,role text,remnawave_connection_id text,auth_token_hash text,auth_token_prefix text);
	CREATE TABLE agent_tasks(id text primary key,kind text,status text,node_id text,remnawave_connection_id text,agent_id text,result_json jsonb,error_message text,finished_at timestamptz,updated_at timestamptz);
	CREATE TABLE nodes(id text,project_id text,status text,ip text);
	INSERT INTO nodes VALUES ('n','pa','active','192.0.2.1');
	CREATE TABLE node_ips(node_id text,ip text,family text,iface text,is_primary boolean NOT NULL DEFAULT false,present boolean,last_seen_at timestamptz,updated_at timestamptz,
	prefix_len integer NOT NULL DEFAULT 0,managed boolean NOT NULL DEFAULT false,standby boolean DEFAULT false,gateway text,source text,role text,primary key(node_id,ip));
	CREATE TABLE node_network_state(node_id text PRIMARY KEY,status text,reason text,interfaces_json jsonb,routes_json jsonb,rules_json jsonb,checked_at timestamptz);
	INSERT INTO node_ips(node_id,ip,is_primary,present) VALUES ('n','192.0.2.1',true,true);
	INSERT INTO node_ips(node_id,ip,managed,prefix_len,present) VALUES ('n','192.0.2.2',true,27,true)`)
	if err != nil {
		t.Fatal(err)
	}
	const token = "agent-inventory-test-token"
	hash, _ := bcrypt.GenerateFromPassword([]byte(token), bcrypt.MinCost)
	if _, err = p.app.db.Exec("INSERT INTO agents VALUES ('a','n','node',null,$1,$2)", string(hash), token[:12]); err != nil {
		t.Fatal(err)
	}
	type address struct {
		IP, Family, Iface string
		Prefix            int  `json:"prefix_len"`
		Primary           bool `json:"is_primary"`
		Present           bool
	}
	for i, tc := range []struct {
		status, report string
		present        bool
	}{
		{"succeeded", `{"status":"ok","addresses":[{"iface":"eth0","ip":"192.0.2.1","prefix_len":24},{"iface":"eth1","ip":"2001:db8::1","prefix_len":64},{"iface":"eth0","ip":"192.0.2.2","prefix_len":24}],"interfaces":[],"routes":[],"rules":[]}`, true},
		{"succeeded", `{"status":"partial","addresses":[{"interface":"eth0","ip":"192.0.2.1"}]}`, true},
		{"succeeded", `{"status":"ok","addresses":[{"iface":"eth0","ip":"192.0.2.1","prefix_len":33}],"interfaces":[],"routes":[],"rules":[]}`, true},
		{"succeeded", `{"status":"partial","addresses":[]}`, true},
		{"failed", `{"status":"ok","addresses":[],"interfaces":[],"routes":[],"rules":[]}`, true},
		{"succeeded", `{"status":"ok","addresses":[],"interfaces":[],"routes":[],"rules":[]}`, false},
	} {
		id := fmt.Sprintf("task%d", i)
		if _, err = p.app.db.Exec("INSERT INTO agent_tasks(id,node_id,kind,status) VALUES($1,'n','netaddr.inventory','running')", id); err != nil {
			t.Fatal(err)
		}
		body := fmt.Sprintf(`{"status":"%s","result":%s}`, tc.status, tc.report)
		w := call(p.http, "POST", "/agent/v1/tasks/"+id+"/result", body, token, "")
		if w.Code != 200 {
			t.Fatal(i, w.Code, w.Body)
		}
		w = call(p.http, "GET", "/api/v1/nodes/n/network?project_id=pa", "", p.owner, "")
		var network struct{ Addresses []address }
		want := map[string]address{
			"192.0.2.1":   {"192.0.2.1", "v4", "eth0", 24, true, tc.present},
			"192.0.2.2":   {"192.0.2.2", "v4", "eth0", 27, false, tc.present},
			"2001:db8::1": {"2001:db8::1", "v6", "eth1", 64, false, tc.present},
		}
		if err := json.Unmarshal(w.Body.Bytes(), &network); w.Code != 200 || err != nil || len(network.Addresses) != len(want) {
			t.Fatalf("report %d: HTTP %d %s", i, w.Code, w.Body)
		}
		for _, addr := range network.Addresses {
			if addr != want[addr.IP] {
				t.Fatalf("report %d: got %+v, want %+v", i, addr, want[addr.IP])
			}
			delete(want, addr.IP)
		}
	}
	if w := call(p.http, "POST", "/agent/v1/tasks/gone/result", `{"status":"succeeded"}`, token, ""); w.Code != 410 {
		t.Fatal(w.Code, w.Body)
	}
}

func TestHealthPolicyWriteFailureDB(t *testing.T) {
	p := openNativePanel(t)
	const route = "/api/v1/health/settings"
	first := call(p.http, "PATCH", route, `{"metrics_retention_days":5}`, p.owner, "")
	if first.Code != 200 {
		t.Fatal(first.Code, first.Body)
	}
	if _, err := p.app.db.Exec(`ALTER TABLE system_settings ADD CHECK(key<>'health.settings' OR (value_json->>'metrics_retention_days')::int<10)`); err != nil {
		t.Fatal(err)
	}
	w := call(p.http, "PATCH", route, `{"metrics_retention_days":15}`, p.owner, "")
	if w.Code != 503 {
		t.Fatal(w.Code, w.Body)
	}
	w = call(p.http, "GET", route, "", p.owner, "")
	var want, got map[string]any
	if e := json.Unmarshal(first.Body.Bytes(), &want); e != nil {
		t.Fatal(e)
	}
	if e := json.Unmarshal(w.Body.Bytes(), &got); e != nil || w.Code != 200 || !reflect.DeepEqual(got, want) {
		t.Fatal(w.Code, w.Body, e)
	}
	var n int
	if err := p.app.db.QueryRow("SELECT count(*) FROM audit_log WHERE action='health.settings.update' AND status='ok'").Scan(&n); err != nil || n != 1 {
		t.Fatal(n, err)
	}
}

func TestPublicNodeTrafficListAndDetailDB(t *testing.T) {
	p := openNativePanel(t)
	_, err := p.app.db.Exec(`CREATE TABLE nodes(id text, name text, display_name text, ip text, domain text, remnawave_node_id text, connection_id text, status text,
	traffic_status text, source text, management_mode text, runtime_mode text, node_type text, country_code text, country_name text, city text,
	location_json jsonb, ssh_port int, ssh_user text, ssh_auth_mode text, node_port int, config_profile_uuid text, dns_mode text, cert_mode
	text, domain_source text, domain_config_json jsonb, security_profile_id text, monitoring_config_json jsonb, recovery_config_json jsonb,
	custom_geo_files jsonb, weight int, priority int, uplink_mbps int, provider_plugin_id text, provider_instance_id text, provisioning_mode
	text, provider_bundle_id text, provider_account_id text, provider_resource_id text, provider_plan_code text, notes text, tags_json jsonb,
	pools_json jsonb, cert_issuer text, cert_not_after timestamptz, cert_days_left int, cert_source text, cert_checked_at timestamptz,
	cert_last_error text, last_security_check_status text, last_security_check_error text, last_security_services_overall text,
	last_security_services_report_json jsonb, project_id text, created_at timestamptz default now(), updated_at timestamptz default now(),
	agent_status text, os_family text, os_distro text, os_version text, kernel_version text, arch text, capabilities_json jsonb, health_status
	text, last_seen_at timestamptz);
	CREATE TABLE agents(node_id text,status text,agent_version text,os_family text,os_distro text,os_version text,kernel_version text,arch
	text,capabilities_json jsonb,last_heartbeat_at timestamptz);
	CREATE TABLE node_current_status(node_id text,agent_status text,remnawave_status text,health_status text,services_json jsonb,cpu_percent
	numeric,mem_percent numeric,disk_percent numeric,load_avg_1 numeric,uptime_seconds int,last_heartbeat_at timestamptz);
	CREATE TABLE remnawave_nodes_snapshot(connection_id text,remnawave_node_id text,status text,raw_json jsonb,updated_at timestamptz);
	CREATE TABLE remnawave_connections(id text,project_id text);
	CREATE TABLE node_group_members(node_id text,drained boolean,enabled boolean);
	CREATE TABLE node_suppressions(node_id text,state text,expires_at timestamptz);
	CREATE TABLE connection_bundles(id text,name text);
	CREATE TABLE node_config_contributions(node_id text,bundle_id text,profile_role text,status text);
	INSERT INTO projects(id,name) VALUES ('pa','A');
	INSERT INTO nodes(id,project_id,name,status,traffic_status,agent_status,location_json)
	VALUES ('applied','pa','Applied','active','standby','online','{"provider":"dhost.su","provider_id":"dhost-su"}'),
	('draft','pa','Draft','active','standby','online','{"provider":"QWINS","provider_id":"qwins-hoster"}'),
	('bound','pa','Bound','active','standby','offline','{}');
	INSERT INTO remnawave_connections VALUES ('rw','pa');
	UPDATE nodes SET remnawave_node_id='bound-rw', connection_id='rw' WHERE id='bound';
	INSERT INTO remnawave_nodes_snapshot VALUES ('rw','bound-rw','disconnected',
	'{"isConnected":false,"configProfile":{"activeConfigProfileUuid":"p1","activeInbounds":[{"uuid":"in1"}]}}',now());
	INSERT INTO connection_bundles VALUES ('flow','Flow');
	INSERT INTO node_config_contributions VALUES ('applied','flow','entry','active'),('draft','flow','entry','draft')`)
	if err != nil {
		t.Fatal(err)
	}
	type node struct {
		ID       string
		Traffic  string `json:"traffic_status"`
		InUse    bool   `json:"in_use"`
		Remna    string `json:"remnawave_status"`
		Location map[string]any
	}
	w := call(p.http, "GET", "/api/v1/nodes?project_id=pa", "", p.owner, "")
	var list struct{ Nodes []node }
	if err = json.Unmarshal(w.Body.Bytes(), &list); err != nil || w.Code != 200 || len(list.Nodes) != 3 {
		t.Fatal(w.Code, w.Body, err)
	}
	expected := map[string]struct{ traffic, domain string }{
		"applied": {"active", "dhost.su"},
		"draft":   {"standby", "qwins.co"},
		"bound":   {"active", ""},
	}
	for _, n := range list.Nodes {
		want, ok := expected[n.ID]
		if !ok {
			t.Fatalf("unexpected node %q", n.ID)
		}
		delete(expected, n.ID)
		w = call(p.http, "GET", "/api/v1/nodes/"+n.ID+"?project_id=pa", "", p.owner, "")
		var detail node
		if err = json.Unmarshal(w.Body.Bytes(), &detail); err != nil || w.Code != 200 || n.Traffic != want.traffic || detail.Traffic != want.traffic || n.InUse != (want.traffic == "active") || detail.InUse != n.InUse {
			t.Fatal(n.ID, n.Traffic, detail.Traffic, n.InUse, detail.InUse, w.Code, err)
		}
		if n.ID == "bound" && (n.Remna != "disconnected" || detail.Remna != n.Remna) {
			t.Fatal("bound node connectivity", n.Remna, detail.Remna)
		}
		if want.domain != "" && detail.Location["provider_logo_url"] != "/axottle-assets/provider-icon?domain="+want.domain {
			t.Fatal(n.ID, detail.Location)
		}
	}
}

func TestPublicPanelVersionWithNativeAPI(t *testing.T) {
	panel := openNativePanel(t)
	oldBuild := flowtools.Build
	flowtools.Build = "96"
	t.Cleanup(func() { flowtools.Build = oldBuild })
	w := call(panel.http, "GET", "/api/v1/panel/version", "", panel.owner, "")
	var payload struct {
		Current struct {
			Version string `json:"current_version"`
			Stamped bool
		}
	}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &payload) != nil || payload.Current.Version != "flow-96" || !payload.Current.Stamped {
		t.Fatalf("Settings cannot identify the installed Core: HTTP %d %s", w.Code, w.Body)
	}
	w = call(panel.http, "GET", "/api/v1/panel/check", "", panel.owner, "")
	if w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != "POST" {
		t.Fatalf("unexpected check handler: HTTP %d %s", w.Code, w.Body)
	}
}
