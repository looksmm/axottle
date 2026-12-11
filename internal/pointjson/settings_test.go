package pointjson

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

func TestTemplateTargets(t *testing.T) {
	for _, tc := range []struct {
		doc string
		ok  bool
	}{
		{`{"outbounds":[{"tag":"DIRECT","protocol":"freedom"}],"routing":{"rules":[{"outboundTag":"DIRECT"},{"outboundTag":"proxy"}]}}`, true},
		{`{"routing":{"rules":[{"balancerTag":"lost"}]}}`, false},
		{`{"routing":{"rules":[{"outboundTag":"missing"}]}}`, false},
		{`{"remnawave":{"injectHosts":[{"tagPrefix":"eu"}]},"routing":{"rules":[{"outboundTag":"eu-1"}]}}`, true},
		{`{"routing":{"balancers":[{"tag":"eu","selector":["proxy"]}],"rules":[{"balancerTag":"eu"}]}}`, true},
		{`{"routing":{"rules":[{"balancerTag":"x","outboundTag":"proxy"}]}}`, false},
	} {
		_, err := validate([]byte(tc.doc))
		if (err == nil) != tc.ok {
			t.Errorf("%s: %v", tc.doc, err)
		}
	}
}

// Run against an isolated PostgreSQL schema. The remote API is a local TLS
// fixture, so the complete edit/bind/recreate sequence never touches a real host.
func TestEditorLifecycle(t *testing.T) {
	dsn := os.Getenv("POINTJSON_TEST_DSN")
	if dsn == "" {
		t.Skip("POINTJSON_TEST_DSN is not configured")
	}
	parent, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	schema := fmt.Sprintf("pointjson_test_%d", time.Now().UnixNano())
	if _, err = parent.Exec("CREATE SCHEMA " + schema); err != nil {
		t.Fatal(err)
	}
	defer parent.Exec("DROP SCHEMA " + schema + " CASCADE")
	u, _ := url.Parse(dsn)
	qs := u.Query()
	qs.Set("search_path", schema)
	u.RawQuery = qs.Encode()
	db, err := sql.Open("pgx", u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	exec := func(query string, args ...any) {
		if _, e := db.Exec(query, args...); e != nil {
			t.Fatal(e)
		}
	}
	exec(`CREATE TABLE connection_bundles(id text primary key, project_id text,active_version_id text,work_state text);
 CREATE TABLE remnawave_connections(id text primary key,project_id text,api_url text,api_token_encrypted text);
 CREATE TABLE connection_bundle_versions(id text primary key,bundle_id text,graph_snapshot_json jsonb);
 CREATE TABLE flow_generated_resources(resource_id text,bundle_id text,version_id text,resource_type text,ownership text,metadata_json jsonb)`)
	const pointID = "aaaaaaaa-0000-4000-8000-000000000001"
	const second = "aaaaaaaa-0000-4000-8000-000000000002"
	const rebuilt = "aaaaaaaa-0000-4000-8000-000000000003"
	const global = "cccccccc-0000-4000-8000-000000000001"
	templates := map[string]template{global: {ID: global, Type: "XRAY_JSON", Name: "Default", Document: json.RawMessage(`{"outbounds":[{"tag":"direct","protocol":"freedom"}]}`)}}
	hs := map[string]host{pointID: {ID: pointID, Template: global, Name: "Test"}, second: {ID: second, Template: global, Name: "Other"}}
	creates := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fixture" {
			w.WriteHeader(401)
			return
		}
		var data any
		switch {
		case r.URL.Path == "/api/hosts" && r.Method == "GET":
			all := []host{}
			for _, h := range hs {
				all = append(all, h)
			}
			data = all
		case strings.HasPrefix(r.URL.Path, "/api/hosts/"):
			h, ok := hs[strings.TrimPrefix(r.URL.Path, "/api/hosts/")]
			if !ok {
				w.WriteHeader(404)
				return
			}
			data = h
		case r.URL.Path == "/api/hosts" && r.Method == "PATCH":
			var in host
			json.NewDecoder(r.Body).Decode(&in)
			h := hs[in.ID]
			h.Template = in.Template
			hs[h.ID] = h
			data = h
		case r.URL.Path == "/api/subscription-templates" && r.Method == "GET":
			list := []template{}
			for _, tt := range templates {
				list = append(list, tt)
			}
			data = map[string]any{"templates": list}
		case strings.HasPrefix(r.URL.Path, "/api/subscription-templates/"):
			data = templates[strings.TrimPrefix(r.URL.Path, "/api/subscription-templates/")]
		case r.URL.Path == "/api/subscription-templates" && r.Method == "POST":
			var tt template
			json.NewDecoder(r.Body).Decode(&tt)
			creates++
			tt.ID = fmt.Sprintf("dddddddd-0000-4000-8000-%012d", creates)
			tt.Document = json.RawMessage("{}")
			templates[tt.ID] = tt
			data = tt
		case r.URL.Path == "/api/subscription-templates" && r.Method == "PATCH":
			var in template
			json.NewDecoder(r.Body).Decode(&in)
			if in.ID == global {
				t.Error("shared Default overwritten")
			}
			tt := templates[in.ID]
			tt.Document = in.Document
			templates[in.ID] = tt
			data = tt
		default:
			t.Errorf("unexpected upstream %s %s", r.Method, r.URL.Path)
			w.WriteHeader(404)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"response": data})
	}))
	defer server.Close()
	prior := client
	client = server.Client()
	defer func() { client = prior }()
	exec("insert into connection_bundles values('f','p','v1','applied')")
	exec("insert into remnawave_connections values('c','p',$1,'fixture')", server.URL)
	resource := func(id, v, role string) {
		exec(`insert into flow_generated_resources values($1,'f',$2,'remnawave_host','managed_by_flow_builder',jsonb_build_object('name','Test','role',$3::text,'connection_id','c','local_ref','node','inbound_tag','in'))`, id, v, role)
	}
	resource(pointID, "v1", "standard")
	resource(second, "v1", "health_probe")
	s := &Service{db: db}
	ctx := context.Background()
	if err = s.init(ctx); err != nil {
		t.Fatal(err)
	}
	list, err := s.points(ctx, db, "p", "f")
	if err != nil || len(list) != 1 {
		t.Fatalf("point scope: %v %v", list, err)
	}
	other, err := s.points(ctx, db, "other", "f")
	if err != nil || len(other) != 0 {
		t.Fatal("cross-project read", err)
	}
	p := list[0]
	exec(`insert into connection_bundle_versions values('v1','f','{"blocks":[{"id":"e","type":"entry_node"},{"id":"t","type":"transit_node","data":{"node_group_id":"g"}},{"id":"i","type":"internet"}],"edges":[{"source_block_id":"e","target_block_id":"t"},{"source_block_id":"t","target_block_id":"i"}]}')`)
	public, err := s.choices(ctx, p)
	if err != nil || len(public) != 1 || public[0].ID != pointID {
		t.Fatal("public choices", public, err)
	}
	groups, err := s.transit(ctx, p, public, func(string) string { return "Pool" })
	if err != nil || len(groups) != 1 || len(groups[0].Points) != 1 || groups[0].Points[0] != pointID {
		t.Fatal("public route to pool", groups, err)
	}
	exec(`update connection_bundle_versions set graph_snapshot_json=jsonb_set(graph_snapshot_json,'{edges}',(graph_snapshot_json->'edges') || '[{"source_block_id":"e","target_block_id":"i"}]'::jsonb) where id='v1'`)
	groups, err = s.transit(ctx, p, public, func(string) string { return "Pool" })
	if err != nil || len(groups) != 0 {
		t.Fatal("alternative path bypasses pool", groups, err)
	}

	load := func(p point) editor {
		v, e := p.load(ctx, db)
		if e != nil {
			t.Fatal(e)
		}
		ed, e := view(ctx, p, v, "")
		if e != nil {
			t.Fatal(e)
		}
		return ed
	}
	ed := load(p)
	if ed.Actual != global || ed.Pinned != "" {
		t.Fatal("initial", ed.Actual, ed.Pinned)
	}
	edit := func(ed editor, doc string) change {
		return change{Mode: "edit", Template: ed.Source, Revision: ed.Revision, Document: json.RawMessage(doc)}
	}
	one := edit(ed, `{"routing":{"rules":[{"outboundTag":"proxy","domain":["domain:example.org"]}]}}`)
	if err = s.update(ctx, p, one); err != nil {
		t.Fatal(err)
	}
	first := hs[p.ID].Template
	if first == global || hs[second].Template != global || creates != 1 {
		t.Fatal("private copy or isolation failed")
	}
	if err = s.update(ctx, p, one); err == nil {
		t.Fatal("stale revision accepted")
	}
	if err = s.update(ctx, p, edit(load(p), `{"dns":{"queryStrategy":"UseIPv4"}}`)); err != nil || creates != 1 {
		t.Fatal("reusing exclusive copy", err)
	}
	h := hs[second]
	h.Template = first
	hs[second] = h
	if err = s.update(ctx, p, edit(load(p), `{"log":{"loglevel":"warning"}}`)); err != nil || creates != 2 || hs[second].Template != first {
		t.Fatal("shared copy isolation", err)
	}
	target := hs[p.ID].Template
	hs[rebuilt] = host{ID: rebuilt, Name: "Test", Template: global}
	exec("update connection_bundles set active_version_id='v2'")
	resource(rebuilt, "v2", "standard")
	if err = s.reconcile(ctx); err != nil || hs[rebuilt].Template != target {
		t.Fatal("restore after Flow recreate", err)
	}
	list, _ = s.points(ctx, db, "p", "f")
	ed = load(list[0])
	if err = s.update(ctx, list[0], change{Mode: "release", Template: ed.Source, Revision: ed.Revision}); err != nil || hs[rebuilt].Template != "" {
		t.Fatal("release", err)
	}
}
