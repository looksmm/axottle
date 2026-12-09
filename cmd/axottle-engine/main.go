// The fork's Engine listens only on the private Unix socket supervised by Core.
package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"syscall"
	"time"

	"github.com/looksmm/axottle/internal/coreapi"
	"github.com/looksmm/axottle/internal/coreui"
	"github.com/looksmm/axottle/internal/enginebridge"
	"github.com/looksmm/axottle/internal/version"
)

func main() {
	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(50)
	}
	if len(os.Args) == 2 && os.Args[1] == "migrate-restored" {
		d, err := sql.Open("pgx", os.Getenv("AXOTTLE_DB_URL"))
		if err != nil {
			log.Fatal(err)
		}
		defer d.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		r, err := coreapi.MigrateRestored(ctx, d, os.Getenv("AXOTTLE_SECRET_KEY"))
		if err != nil {
			log.Fatal(err)
		}
		if err = json.NewEncoder(os.Stdout).Encode(r); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "prepare-bridge-transit" {
		if err := prepareTransit(); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) >= 2 && os.Args[1] == "preview-bridge" {
		if err := previewBridge(os.Args[2:]); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "version" {
		fmt.Println(version.Current())
		return
	}
	if len(os.Args) != 2 || os.Args[1] != "serve" {
		log.Fatal("usage: axottle-engine serve | version")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := serve(ctx); err != nil {
		log.Fatal(err)
	}
}

func serve(ctx context.Context) error {
	socket := os.Getenv("AXOTTLE_ENGINE_SOCKET")
	data := os.Getenv("AXOTTLE_DATA_DIR")
	dsn := os.Getenv("AXOTTLE_DB_URL")
	key := os.Getenv("AXOTTLE_SECRET_KEY")
	if !filepath.IsAbs(socket) || !filepath.IsAbs(data) || dsn == "" || len(key) < 32 {
		return errors.New("set an absolute AXOTTLE_DATA_DIR, private AXOTTLE_ENGINE_SOCKET, AXOTTLE_DB_URL and a persistent AXOTTLE_SECRET_KEY of at least 32 characters")
	}
	// Only the service account may replace the listener, including after a crash.
	dir := filepath.Dir(socket)
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(owner.Uid) != os.Geteuid() || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return errors.New("engine socket directory must be private and owned by the service account")
	}
	listener, err := enginebridge.ListenUnix(socket)
	if err != nil {
		return err
	}
	defer listener.Close()
	app, err := coreapi.Open(ctx, coreapi.Config{SourceEngine: true, DatabaseURL: dsn, DataDir: data, SecretKey: key, PublicURL: os.Getenv("AXOTTLE_PUBLIC_URL"), UI: coreui.Handler()})
	if err != nil {
		return err
	}
	defer app.Close()
	mux := http.NewServeMux()
	identity := enginebridge.IdentityHandler(version.Current())
	mux.HandleFunc(enginebridge.IdentityPath, func(w http.ResponseWriter, r *http.Request) {
		probe, cancel := context.WithTimeout(r.Context(), time.Second)
		defer cancel()
		if err := app.Ready(probe); err != nil {
			http.Error(w, "database unavailable", 503)
			return
		}
		identity.ServeHTTP(w, r)
	})
	mux.Handle("/", enginebridge.RestorePeer(app))
	srv := http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32768}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(listener) }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	return srv.Shutdown(shutdown)
}
