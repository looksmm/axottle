package flowtools

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/looksmm/axottle/internal/flowconfig"
	"github.com/looksmm/axottle/internal/nativeengine"
)

// TEST_ENGINE_DATABASE_URL supplies the Engine v2.0.5 schema. Copy only table
// definitions into a private schema. Fixtures and requests never use public data.
func engineFixture(t *testing.T, tables string) *sql.DB {
	t.Helper()
	dsn := os.Getenv("TEST_ENGINE_DATABASE_URL")
	if dsn == "" {
		t.Skip("requires migrated Engine schema")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	admin := stdlib.OpenDB(*cfg)
	schema := fmt.Sprintf("flow_test_%d", time.Now().UnixNano())
	if _, err := admin.Exec("CREATE SCHEMA " + schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, err := admin.Exec("DROP SCHEMA " + schema + " CASCADE")
		admin.Close()
		if err != nil {
			t.Error(err)
		}
	})
	cfg.RuntimeParams["search_path"] = schema
	db := stdlib.OpenDB(*cfg)
	t.Cleanup(func() { db.Close() })
	for _, table := range strings.Fields("admins admin_projects admin_totp sessions projects " + tables) {
		if _, err := db.Exec("CREATE TABLE " + table + " (LIKE public." + table + " INCLUDING ALL)"); err != nil {
			t.Fatal(err)
		}
	}
	fixtureSQL(t, db, `INSERT INTO admins(id,username,permissions,global_projects) VALUES('operator','fixture','["global.admin"]',true);
 INSERT INTO projects(id,name) VALUES('project','Fixture')`)
	fixtureSQL(t, db, `INSERT INTO sessions(id,admin_id,token_hash,expires_at) VALUES('session','operator',$1,now()+interval '1 hour')`, fmt.Sprintf("%x", sha256.Sum256([]byte("fixture-session"))))
	return db
}
func fixtureSQL(t *testing.T, db *sql.DB, query string, args ...any) {
	t.Helper()
	if _, err := db.Exec(query, args...); err != nil {
		t.Fatal(err)
	}
}
func fixtureRequest(method, path, body string) *http.Request {
	req := httptest.NewRequest(method, "http://panel.test/api/v1/"+path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer fixture-session")
	req.Header.Set("X-Axottle-Project", "project")
	req.Header.Set("Origin", "http://panel.test")
	return req
}

func TestRestoreCompileAndApply(t *testing.T) {
	db := engineFixture(t, "connection_bundles connection_bundle_versions connection_bundle_nodes flow_graphs flow_blocks flow_edges flow_compile_plans core_flow_apply_operations health_unit_status nodes node_ips node_config_contributions flow_generated_resources audit_log remnawave_connections")
	api := nativeengine.NewAPIPlane(db, nil)
	service := LocalReality{Database: db}
	var observedPort atomic.Int32
	var hostPositionNow atomic.Int32
	var mutations atomic.Int32
	var disconnect atomic.Pointer[context.CancelFunc]
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			mutations.Add(1)
		}
		var result any = map[string]any{}
		switch r.Method + " " + r.URL.Path {
		case "GET /api/internal-squads":
			result = map[string]any{"internalSquads": []map[string]string{{"uuid": "selected"}, {"uuid": "other"}}}
		case "GET /api/internal-squads/selected":
			result = map[string]any{"uuid": "selected", "inbounds": []map[string]string{{"uuid": "inbound"}}}
		case "GET /api/config-profiles", "GET /api/nodes/remote", "PATCH /api/nodes", "GET /api/subscription-templates", "PATCH /api/subscription-templates":
		case "POST /api/subscription-templates":
			result = map[string]any{"uuid": "template"}
		case "POST /api/config-profiles":
			var input struct {
				Config struct{ Inbounds []struct{ Tag string } }
			}
			if err := json.NewDecoder(r.Body).Decode(&input); err != nil || len(input.Config.Inbounds) != 1 {
				t.Errorf("profile %v", err)
				w.WriteHeader(400)
				return
			}
			result = map[string]any{"uuid": "profile", "inbounds": []map[string]string{{"uuid": "inbound", "tag": input.Config.Inbounds[0].Tag}}}
		case "GET /api/hosts":
			result = []any{}
			if pos := hostPositionNow.Load(); pos != 0 {
				result = []any{map[string]any{"uuid": "host", "viewPosition": pos}, map[string]any{"uuid": "other", "viewPosition": 2}}
			}
		case "POST /api/hosts/actions/reorder":
			var body struct{ Hosts []hostPosition }
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body.Hosts) != 1 || body.Hosts[0] != (hostPosition{"host", 1}) {
				t.Error("must restore just the manually ordered host")
				w.WriteHeader(400)
				return
			}
			hostPositionNow.Store(1)
			result = map[string]bool{"isUpdated": true}
		case "POST /api/hosts", "PATCH /api/hosts":
			var host struct {
				Port           int
				Fingerprint    string
				InternalSquads json.RawMessage
				ViewPosition   json.RawMessage
			}
			if err := json.NewDecoder(r.Body).Decode(&host); err != nil {
				t.Error(err)
			}
			if host.Fingerprint != "edge" {
				t.Errorf("wrong published fingerprint %q", host.Fingerprint)
			}
			if host.ViewPosition != nil {
				t.Error("order is not a host write property")
			}
			if r.Method == "POST" {
				if host.InternalSquads != nil {
					t.Error("unexpected filter for unassigned Flow")
				}
				if !hostPositionNow.CompareAndSwap(0, 1) {
					t.Error("existing host was recreated")
				}
			} else {
				var squads struct {
					Mode   string
					Squads []string
				}
				if err := json.Unmarshal(host.InternalSquads, &squads); err != nil || squads.Mode != "ALLOW_ONLY" || len(squads.Squads) != 1 || squads.Squads[0] != "selected" {
					t.Error("host update must only allow the selected squad")
				}
				// Simulate Remnawave moving an existing host to the end on save.
				hostPositionNow.Store(298)
			}
			observedPort.Store(int32(host.Port))
			// Remnawave has the host but the original browser request ends
			// just before Core commits the Flow version.
			if cancel := disconnect.Swap(nil); cancel != nil {
				(*cancel)()
			}
			result = map[string]string{"uuid": "host"}
		default:
			t.Errorf("unexpected Remnawave request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(404)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"response": result})
	}))
	defer mock.Close()
	fixtureSQL(t, db, `INSERT INTO remnawave_connections(id,name,api_url,api_token_encrypted,project_id) VALUES('conn','local',$1,'fixture','project')`, mock.URL)
	fixtureSQL(t, db, `INSERT INTO nodes(id,project_id,name,ip,domain,remnawave_node_id) VALUES('node','project','Entry','192.0.2.1','entry.example','remote');
 INSERT INTO connection_bundles(id,name,project_id,draft_version_id,active_version_id) VALUES('flow','Fixture','project','draft','active');
 INSERT INTO flow_graphs(id,bundle_id,version_id) VALUES('graph','flow','draft');
 INSERT INTO flow_compile_plans(id,bundle_id,version_id,summary_json) VALUES('obsolete','flow','draft','{"id":"obsolete"}')`)
	for i, id := range []string{"older", "active", "draft"} {
		port := []int{9443, 8443, 443}[i]
		snapshot := fmt.Sprintf(`{"layout":{"x":%d},"blocks":[{"id":"entry","type":"entry_node","position_x":%d,"data":{"assigned_node_ids":["node"],"advanced":{"port":%d},"reality":{"dest":"entry.example:443","serverNames":["entry.example"]}}},{"id":"out","type":"internet","data":{}}],"edges":[{"id":"edge","source_block_id":"entry","target_block_id":"out"}]}`, port, port, port)
		fixtureSQL(t, db, `INSERT INTO connection_bundle_versions(id,bundle_id,version_number,version_type,graph_snapshot_json) VALUES($1,'flow',$2,'fixture',$3::jsonb)`, id, i+1, snapshot)
	}
	// Existing installations have the mode-only schema. Both URLs must
	// preserve that mode when the fingerprint is edited independently.
	fixtureSQL(t, db, `CREATE TABLE axottle_flow_configurator(bundle_id text PRIMARY KEY,mode text NOT NULL,updated_at timestamptz NOT NULL DEFAULT now());
	INSERT INTO axottle_flow_configurator(bundle_id,mode) VALUES('flow','server_balancer')`)
	config := func(url, method, body string, want int) flowconfig.Settings {
		t.Helper()
		w := httptest.NewRecorder()
		if !api.Handle(w, fixtureRequest(method, url, body)) || w.Code != want {
			t.Fatalf("%s %s: %d %s", method, url, w.Code, w.Body)
		}
		var result flowconfig.Settings
		if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	const native = "connection-units/flow/configurator"
	const alias = "flow-tools/configurator/flow"
	if got := config(native, "GET", "", 200); got.Mode != ConfiguratorModeServerBalancer || got.Fingerprint != "" {
		t.Fatal(got)
	}
	config(native, "PUT", `{"fingerprint":"unknown"}`, 400)
	if got := config(alias, "PUT", `{"fingerprint":"Safari"}`, 200); got.Fingerprint != "safari" || got.Mode != ConfiguratorModeServerBalancer {
		t.Fatal(got)
	}
	if got := config(native, "PUT", `{"mode":"server_balancer"}`, 200); got.Fingerprint != "safari" {
		t.Fatal(got)
	}
	if got := config(alias, "GET", "", 200); got.Fingerprint != "safari" {
		t.Fatal(got)
	}
	config(native, "PUT", `{"fingerprint":""}`, 200)
	read := func(r *http.Request, path string, out any) int { code, _ := api.TryReadJSON(r, path, out); return code }
	for _, tc := range []struct {
		path, body string
		port       int
	}{{"discard-draft", "{}", 8443}, {"rollback", `{"version_id":"older"}`, 9443}} {
		root := "connection-units/flow/"
		if tc.path == "rollback" {
			fixtureSQL(t, db, "UPDATE connection_bundles SET internal_squad_id='selected' WHERE id='flow'")
		}
		w := httptest.NewRecorder()
		if !api.Handle(w, fixtureRequest("POST", root+tc.path, tc.body)) || w.Code != 200 {
			t.Fatalf("%s: %d %s", tc.path, w.Code, w.Body.String())
		}
		var x, layout int
		if err := db.QueryRow(`SELECT b.position_x,(g.layout_json->>'x')::int FROM flow_blocks b JOIN flow_graphs g ON b.graph_id=g.id WHERE b.id='entry'`).Scan(&x, &layout); err != nil || x != tc.port || layout != tc.port {
			t.Fatalf("restored graph %d/%d: %v", x, layout, err)
		}
		w = httptest.NewRecorder()
		if !service.DirectCompile(w, fixtureRequest("GET", root+"compile-plan", ""), read) || w.Code != 200 {
			t.Fatal("compile-plan", w.Code, w.Body.String())
		}
		var plan struct{ ID, Revision, Status string }
		if err := json.Unmarshal(w.Body.Bytes(), &plan); err != nil || plan.ID == "obsolete" || plan.Status != "compiled" {
			t.Fatal("plan", w.Body.String())
		}
		payload, _ := json.Marshal(map[string]string{"expected_compile_plan_id": plan.ID, "expected_compile_revision": plan.Revision})
		if tc.path == "discard-draft" {
			before := mutations.Load()
			config(native, "PUT", `{"fingerprint":"edge"}`, 200)
			w = httptest.NewRecorder()
			service.SharedTransitApply(w, fixtureRequest("POST", root+"apply", string(payload)), read, http.NotFoundHandler())
			if w.Code != 409 || mutations.Load() != before {
				t.Fatalf("stale plan applied: %d %s", w.Code, w.Body)
			}
			oldRevision := plan.Revision
			w = httptest.NewRecorder()
			if !service.DirectCompile(w, fixtureRequest("GET", root+"compile-plan", ""), read) || w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &plan) != nil || plan.Revision == oldRevision {
				t.Fatal("cached plan retained after fingerprint change")
			}
			payload, _ = json.Marshal(map[string]string{"expected_compile_plan_id": plan.ID, "expected_compile_revision": plan.Revision})
		}
		for _, failure := range []struct{ table, column, message string }{
			{"axottle_flow_configurator", "mode", "read flow configurator"},
			{"node_config_contributions", "body_fragment_json", "load active transit inbounds"},
		} {
			before := mutations.Load()
			fixtureSQL(t, db, "ALTER TABLE "+failure.table+" RENAME COLUMN "+failure.column+" TO unavailable")
			w = httptest.NewRecorder()
			service.SharedTransitApply(w, fixtureRequest("POST", root+"apply", string(payload)), read, http.NotFoundHandler())
			if w.Code < 400 || !strings.Contains(w.Body.String(), failure.message) || mutations.Load() != before {
				t.Fatalf("apply with unavailable %s: %d %s, remote mutations %d", failure.table, w.Code, w.Body.String(), mutations.Load()-before)
			}
			fixtureSQL(t, db, "ALTER TABLE "+failure.table+" RENAME COLUMN unavailable TO "+failure.column)
		}
		w = httptest.NewRecorder()
		req := fixtureRequest("POST", root+"apply", string(payload))
		ctx, cancel := context.WithCancel(req.Context())
		disconnect.Store(&cancel)
		service.SharedTransitApply(w, req.WithContext(ctx), read, http.NotFoundHandler())
		disconnected := ctx.Err() != nil
		cancel()
		if !disconnected || w.Code != 200 || int(observedPort.Load()) != tc.port || hostPositionNow.Load() != 1 {
			t.Fatalf("apply after %s: %d port=%d %s", tc.path, w.Code, observedPort.Load(), w.Body.String())
		}
		// The client saw a disconnect. Retrying the same plan must recover
		// its receipt without publishing or disabling hosts again.
		beforeRetry := mutations.Load()
		w = httptest.NewRecorder()
		service.SharedTransitApply(w, fixtureRequest("POST", root+"apply", string(payload)), read, http.NotFoundHandler())
		if w.Code != 200 || w.Header().Get("X-Axottle-Apply-Receipt") != "verified" || mutations.Load() != beforeRetry {
			t.Fatalf("retry was not idempotent: %d %s", w.Code, w.Body)
		}
		var committed int
		if err := db.QueryRow(`SELECT (v.graph_snapshot_json->'blocks'->0->'data'->'advanced'->>'port')::int FROM connection_bundle_versions v JOIN connection_bundles b ON b.active_version_id=v.id WHERE b.id='flow'`).Scan(&committed); err != nil || committed != tc.port {
			t.Fatalf("committed port %d: %v", committed, err)
		}
	}
}
