package main

import (
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestLocalDatabaseKeepsPublishedFallback(t *testing.T) {
	const original = "postgres://panel:p%40ss@127.0.0.1:5454/panel?sslmode=disable&connect_timeout=3"
	dsn, err := localDatabaseURL(original, "172.30.251.2:5432")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := pgconn.ParseConfig(dsn)
	if err != nil || cfg.Host != "172.30.251.2" || cfg.Port != 5432 || cfg.Password != "p@ss" || len(cfg.Fallbacks) != 1 || cfg.Fallbacks[0].Host != "127.0.0.1" || cfg.Fallbacks[0].Port != 5454 {
		t.Fatal("direct and fallback must use the same credentials and database")
	}
	for _, s := range []string{"postgres://me@remote/db?sslmode=disable", original + "&host=other", "postgres://me@localhost/db?sslmode=verify-full"} {
		if _, err := localDatabaseURL(s, "172.30.251.2:5432"); err == nil {
			t.Fatal("unsafe override accepted")
		}
	}
}
