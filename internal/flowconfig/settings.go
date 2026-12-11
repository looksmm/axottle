// Package flowconfig shares per-Flow delivery settings between the compiler and both HTTP routes.
package flowconfig

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	ConfiguratorModeInjectHosts       = "inject_hosts"
	ConfiguratorModeInjectHostsRelays = "inject_hosts_relays"
	ConfiguratorModeServerBalancer    = "server_balancer"
)

var validConfiguratorModes = []string{
	ConfiguratorModeInjectHosts,
	ConfiguratorModeInjectHostsRelays,
	ConfiguratorModeServerBalancer,
}

type configuratorModeOption struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Description string `json:"description"`
	Recommended bool   `json:"recommended,omitempty"`
}

func configuratorModeCatalog() []configuratorModeOption {
	return []configuratorModeOption{
		{
			ID:          ConfiguratorModeInjectHosts,
			Title:       "injectHosts · Прямые выходы + RU-мосты",
			Description: "Открытый мульти-серверный конфиг: прямые EU-выходы (в протоколе входа Flow, например XHTTP+REALITY) + RU-мосты в резерве, клиентский балансер, DoH DNS и прямой РФ-трафик.",
			Recommended: true,
		},
		{
			ID:          ConfiguratorModeInjectHostsRelays,
			Title:       "injectHosts · Только RU-мосты",
			Description: "Открытый мульти-серверный конфиг каскадов через РФ: каждый EU- и AI-выход получает свой vlessRouteId через входные RU-ноды (без прямых EU-подключений), клиент сам выбирает лучший каскад и направляет нейросети в AI-пул.",
		},
		{
			ID:          ConfiguratorModeServerBalancer,
			Title:       "Серверный балансер (RU-5 / burstObservatory)",
			Description: "Лёгкий клиентский конфиг с 1 точкой входа (proxy); всю балансировку по vlessRoute и burstObservatory выполняет Xray на входной ноде.",
		},
	}
}

// Empty Fingerprint preserves block-specific settings for existing flows.
type Settings struct {
	Mode        string `json:"mode"`
	Fingerprint string `json:"fingerprint"`
}

var fingerprints = []string{"chrome", "firefox", "safari", "ios", "edge", "android"}

var schema struct {
	sync.Mutex
	db *sql.DB
}

func Ensure(ctx context.Context, db *sql.DB) error {
	if db == nil {
		return errors.New("configurator unavailable")
	}
	schema.Lock()
	defer schema.Unlock()
	if schema.db == db {
		return nil
	}
	_, err := db.ExecContext(ctx, `
 CREATE TABLE IF NOT EXISTS axottle_flow_configurator (
 bundle_id text PRIMARY KEY, mode text NOT NULL DEFAULT 'inject_hosts',
 fingerprint text NOT NULL DEFAULT '', updated_at timestamptz NOT NULL DEFAULT now());
 ALTER TABLE axottle_flow_configurator ADD COLUMN IF NOT EXISTS fingerprint text NOT NULL DEFAULT ''`)
	if err == nil {
		schema.db = db
	}
	return err
}

func Load(ctx context.Context, db *sql.DB, flow string) (Settings, time.Time, error) {
	var cfg Settings
	var at time.Time
	if err := Ensure(ctx, db); err != nil {
		return cfg, at, err
	}
	err := db.QueryRowContext(ctx, `SELECT mode,fingerprint,updated_at FROM axottle_flow_configurator WHERE bundle_id=$1`, flow).Scan(&cfg.Mode, &cfg.Fingerprint, &at)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	if !slices.Contains(validConfiguratorModes, cfg.Mode) {
		cfg.Mode = ConfiguratorModeInjectHosts
	}
	if cfg.Fingerprint != "" && !slices.Contains(fingerprints, cfg.Fingerprint) {
		return cfg, at, errors.New("invalid configured fingerprint")
	}
	return cfg, at, err
}

var errInvalid = errors.New("Проверьте режим конфигуратора и fingerprint.")

// Omitted fields keep their current values, including for older mode-only clients.
// Setting fingerprint to the empty string explicitly restores per-block defaults.
func Save(ctx context.Context, db *sql.DB, flow string, mode, fp *string) (Settings, time.Time, error) {
	var cfg Settings
	var at time.Time
	if mode == nil && fp == nil {
		return cfg, at, errInvalid
	}
	if mode != nil {
		m := strings.ToLower(strings.TrimSpace(*mode))
		if !slices.Contains(validConfiguratorModes, m) {
			return cfg, at, errInvalid
		}
		mode = &m
	}
	if fp != nil {
		f := strings.ToLower(strings.TrimSpace(*fp))
		if f != "" && !slices.Contains(fingerprints, f) {
			return cfg, at, errInvalid
		}
		fp = &f
	}
	if err := Ensure(ctx, db); err != nil {
		return cfg, at, err
	}
	err := db.QueryRowContext(ctx, `
 INSERT INTO axottle_flow_configurator AS c (bundle_id,mode,fingerprint)
 VALUES($1,coalesce($2::text,'inject_hosts'),coalesce($3::text,''))
 ON CONFLICT(bundle_id) DO UPDATE SET mode=coalesce($2,c.mode),
 fingerprint=coalesce($3,c.fingerprint),updated_at=now()
 RETURNING mode,fingerprint,updated_at`, flow, mode, fp).Scan(&cfg.Mode, &cfg.Fingerprint, &at)
	return cfg, at, err
}

// Serve is called only after checking method, operator and Flow access.
func Serve(w http.ResponseWriter, r *http.Request, db *sql.DB, flow string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "private, no-store")
	var cfg Settings
	var at time.Time
	var err error
	if r.Method == http.MethodGet {
		cfg, at, err = Load(r.Context(), db, flow)
	} else {
		var body struct {
			Mode        *string `json:"mode"`
			Fingerprint *string `json:"fingerprint"`
		}
		raw, readErr := io.ReadAll(http.MaxBytesReader(w, r.Body, 8<<10))
		if readErr != nil || json.Unmarshal(raw, &body) != nil {
			err = errInvalid
		} else {
			cfg, at, err = Save(r.Context(), db, flow, body.Mode, body.Fingerprint)
		}
	}
	if err != nil {
		status, msg := http.StatusServiceUnavailable, "Настройки конфигуратора недоступны."
		if errors.Is(err, errInvalid) {
			status, msg = http.StatusBadRequest, err.Error()
		}
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
		return
	}
	result := map[string]any{"flow_id": flow, "mode": cfg.Mode, "fingerprint": cfg.Fingerprint, "fingerprints": fingerprints, "modes": configuratorModeCatalog()}
	if !at.IsZero() {
		result["updated_at"] = at.UTC().Format(time.RFC3339Nano)
	}
	_ = json.NewEncoder(w).Encode(result)
}
