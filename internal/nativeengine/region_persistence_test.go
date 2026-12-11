package nativeengine

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestTableInitializationRetryAndLateRegionTimeout(t *testing.T) {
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
	schema := fmt.Sprintf("region_test_%d", time.Now().UnixNano())
	if _, err := admin.Exec("CREATE SCHEMA " + schema); err != nil {
		t.Fatal(err)
	}
	defer admin.Exec("DROP SCHEMA " + schema + " CASCADE")
	cfg.RuntimeParams["search_path"] = schema
	db := stdlib.OpenDB(*cfg)
	defer db.Close()
	api := NewAPIPlane(db, nil)
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	for _, ensure := range []func(context.Context) error{api.ensureRegionTable, api.ensureConfiguratorTable} {
		if err := ensure(canceled); err == nil {
			t.Fatal("canceled initialization succeeded")
		}
		if err := ensure(t.Context()); err != nil {
			t.Fatal("initialization did not recover", err)
		}
	}
	if _, err := db.Exec("CREATE TABLE agents(id text,node_id text,status text);INSERT INTO agents VALUES ('agent','node','online')"); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	older := now.Add(-3 * time.Minute)
	api.persistRegionJobState("node", "agent", "project", "first", "pending", nil, &older, nil)
	api.persistRegionJobState("node", "agent", "project", "second", "pending", nil, &now, nil)
	api.persistRegionJobState("node", "agent", "project", "first", "timeout", nil, &older, nil)
	restored := NewAPIPlane(db, nil).loadNodeRegionCheck(t.Context(), "node")
	if restored.ID != "second" || restored.State != "pending" {
		t.Fatalf("restored job: %+v", restored)
	}
}
