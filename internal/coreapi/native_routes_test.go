package coreapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/looksmm/axottle/internal/core"
)

type nativeTestPanel struct {
	app   *Server
	http  *core.Server
	owner string
}

func openNativePanel(t *testing.T) nativeTestPanel {
	t.Helper()
	app, cfg := standaloneDB(t)
	h, err := core.New(core.Config{Version: "test", DatabaseURL: cfg.DatabaseURL, Application: app})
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
