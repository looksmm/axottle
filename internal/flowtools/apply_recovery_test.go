package flowtools

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/looksmm/axottle/internal/coredata"
)

func TestApplyReconcilesAfterExternalWriteDB(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("requires PostgreSQL")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	admin := stdlib.OpenDB(*cfg)
	defer admin.Close()
	schema := fmt.Sprintf("apply_recovery_%d", time.Now().UnixNano())
	if _, err = admin.Exec("CREATE SCHEMA " + schema); err != nil {
		t.Fatal(err)
	}
	defer admin.Exec("DROP SCHEMA " + schema + " CASCADE")
	cfg.RuntimeParams["search_path"] = schema
	db := stdlib.OpenDB(*cfg)
	defer db.Close()
	ctx := context.Background()
	if err = coredata.Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	execSQL := func(q string) {
		t.Helper()
		if _, e := db.Exec(q); e != nil {
			t.Fatal(e)
		}
	}
	execSQL(`CREATE TABLE connection_bundles(id text,project_id text,status text,draft_version_id text,active_version_id text,work_state text,updated_at timestamptz);
 CREATE TABLE connection_bundle_versions(id text primary key,bundle_id text, version_number int,version_type text,status text,graph_snapshot_json jsonb,normalized_model_json jsonb,compile_plan_id text,applied_at timestamptz,created_by text,message text);
 CREATE TABLE node_config_contributions(bundle_id text,status text,updated_at timestamptz);
 INSERT INTO connection_bundles VALUES('f','p','draft','draft','old','dirty',now());
 INSERT INTO connection_bundle_versions(id,bundle_id,version_number,graph_snapshot_json) VALUES('draft','f',1,'{"port":443}');
 ALTER TABLE connection_bundles ADD CONSTRAINT simulate_storage_failure CHECK(active_version_id='old')`)
	hosts := []map[string]any{}
	countCreates := 0
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/hosts" {
			http.NotFound(w, r)
			return
		}
		switch r.Method {
		case "GET":
			json.NewEncoder(w).Encode(map[string]any{"response": hosts})
		case "POST", "PATCH":
			var h map[string]any
			if json.NewDecoder(r.Body).Decode(&h) != nil {
				w.WriteHeader(400)
				return
			}
			if r.Method == "POST" {
				countCreates++
				h["uuid"] = "host1"
				hosts = append(hosts, h)
			} else {
				hosts[0] = h
			}
			json.NewEncoder(w).Encode(map[string]string{"uuid": "host1"})
		}
	}))
	defer mock.Close()
	rw := remnawaveClient{base: mock.URL, http: mock.Client()}
	params := commitParams{Project: "p", Flow: "f", PlanID: "plan", Revision: "revision", DraftID: "draft", DraftGraph: `{"port":443}`}
	apply := func() (string, error) {
		var e error
		params.DraftID, params.DraftGraph, e = recordApplyIntent(ctx, db, "p", "f", "plan", "revision", params.DraftID, params.DraftGraph)
		if e != nil {
			return "", e
		}
		_, e = rw.upsertHost(ctx, "", hostUpsertParams{Remark: "entry", Address: "example.test", Port: 443, ProfileUUID: "profile", InboundUUID: "inbound"})
		if e != nil {
			return "", e
		}
		id, _, e := commitSharedTransitApply(ctx, db, params)
		return id, e
	}
	assertState := func(status, active string) {
		t.Helper()
		var journal, actual string
		err := db.QueryRow(`SELECT o.status,b.active_version_id FROM core_flow_apply_operations o JOIN connection_bundles b ON b.project_id=o.project_id AND b.id=o.flow_id WHERE o.plan_id='plan'`).Scan(&journal, &actual)
		if err != nil || journal != status || actual != active {
			t.Fatal(journal, actual, err)
		}
	}
	if _, err := apply(); err == nil {
		t.Fatal("expected interrupted commit")
	}
	assertState("reconciliation_required", "old")
	if countCreates != 1 {
		t.Fatal("first attempt did not change Remnawave")
	}
	execSQL("ALTER TABLE connection_bundles DROP CONSTRAINT simulate_storage_failure")
	id, err := apply()
	if err != nil {
		t.Fatal(err)
	}
	assertState("applied", id)
	if countCreates != 1 || len(hosts) != 1 || hosts[0]["address"] != "example.test" || hosts[0]["port"] != float64(443) {
		t.Fatalf("external hosts: %+v", hosts)
	}
	var versions int
	if e := db.QueryRow("SELECT count(*) FROM connection_bundle_versions WHERE status='applied'").Scan(&versions); e != nil || versions != 1 {
		t.Fatal(versions, e)
	}
}
