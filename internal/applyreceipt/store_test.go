package applyreceipt

import (
	"context"
	"database/sql"
	"os"
	"reflect"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib"
)

// The temporary tables are visible only to this fixture's connection.
func TestFinalAuditRecord(t *testing.T) {
	dsn := os.Getenv("APPLY_RECEIPT_TEST_DSN")
	if dsn == "" {
		t.Skip("requires PostgreSQL")
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	_, err = db.Exec(`CREATE TEMP TABLE connection_bundles(id text,project_id text);
 CREATE TEMP TABLE connection_bundle_versions(id text,bundle_id text,version_number integer,compile_plan_id text,status text,applied_at timestamptz);
 CREATE TEMP TABLE flow_generated_resources(bundle_id text,version_id text,resource_type text,metadata_json jsonb);
 CREATE TEMP TABLE audit_log(request_id text,created_at timestamptz,path text,action text,method text,resource_type text,resource_id text,metadata_json jsonb);
 INSERT INTO connection_bundles VALUES('f','p');
 INSERT INTO connection_bundle_versions VALUES('v','f',37,'new-plan','applied',now());
 INSERT INTO audit_log VALUES('request',now(),'/api/v1/connection-units/f/apply','connection_unit.apply_post_checks','POST','connection_unit','f',
 '{"correlation_id":"request","operation_kind":"apply","bundle_id":"f","project_id":"p","apply_version_id":"v","compile_plan_id":"new-plan","status":"partial","errors":["Remnawave: users: context deadline exceeded"],"post_checks":{"status":"degraded","checks":[{"key":"panel_bindings","status":"failed","evidence":{"private":"must not be returned"}}]}}')`)
	if err != nil {
		t.Fatal(err)
	}
	get := Store(db)
	for _, tc := range []struct {
		p, f, r, v string
		found      bool
	}{
		{"p", "f", "request", "", true}, {"p", "f", "", "v", true}, {"other", "f", "request", "", false}, {"p", "other", "", "v", false}, {"p", "f", "other", "", false}, {"p", "f", "", "other", false},
	} {
		got, err := get(context.Background(), tc.p, tc.f, tc.r, tc.v)
		if err != nil || (got != nil) != tc.found {
			t.Fatalf("%v: %v %v", tc, got, err)
		}
		if got != nil && (got.Number != 37 || got.Status != "partial" || got.Plan != "new-plan" || !reflect.DeepEqual(got.Issues, []string{"panel_bindings", "remnawave_sync_timeout"})) {
			t.Fatal(got)
		}
	}
	_, err = db.Exec(`UPDATE audit_log SET metadata_json=jsonb_set(metadata_json,'{post_checks,checks,0,evidence,missing_inbounds}','["in1"]');
	INSERT INTO flow_generated_resources VALUES ('f','v','remnawave_transit_host','{"role":"cu_transit","inbound_uuid":"in1"}')`)
	if err != nil {
		t.Fatal(err)
	}
	transit, err := get(context.Background(), "p", "f", "", "v")
	if err != nil || transit == nil || transit.Issues[0] != "transit_squad_check" {
		t.Fatal(transit, err)
	}
	_, err = db.Exec(`INSERT INTO flow_generated_resources VALUES ('f','v','remnawave_host','{"inbound_uuid":"in1"}')`)
	if err != nil {
		t.Fatal(err)
	}
	mixed, err := get(context.Background(), "p", "f", "", "v")
	if err != nil || mixed == nil || mixed.Issues[0] != "panel_bindings" {
		t.Fatal(mixed, err)
	}

	_, err = db.Exec(`UPDATE audit_log SET metadata_json=metadata_json || '{"status":"applied","errors":[],"post_checks":{"status":"healthy","checks":[]}}'::jsonb`)
	if err != nil {
		t.Fatal(err)
	}
	got, err := get(context.Background(), "p", "f", "request", "")
	if err != nil || got == nil || got.Status != "applied" {
		t.Fatal(got, err)
	}
	_, err = db.Exec(`UPDATE connection_bundle_versions SET compile_plan_id='other'`)
	if err != nil {
		t.Fatal(err)
	}
	got, err = get(context.Background(), "p", "f", "", "v")
	if err != nil || got != nil {
		t.Fatal(got, err)
	}
}
