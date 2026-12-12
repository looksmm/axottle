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
 ALTER TABLE axottle_flow_configurator ADD COLUMN IF NOT EXISTS fingerprint text NOT NULL DEFAULT '';
 CREATE TABLE IF NOT EXISTS axottle_flow_presets (
 project_id text NOT NULL, name text NOT NULL, mode text NOT NULL, fingerprint text NOT NULL,
 balancer_settings jsonb NOT NULL, PRIMARY KEY(project_id,name))`)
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
func Save(ctx context.Context, db *sql.DB, project, flow string, mode, fp *string) (Settings, time.Time, error) {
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
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return cfg, at, err
	}
	defer tx.Rollback()
	var lockedID string
	if err = tx.QueryRowContext(ctx, `SELECT id FROM connection_bundles WHERE id=$1 AND project_id=$2 FOR UPDATE`, flow, project).Scan(&lockedID); err != nil {
		return cfg, at, err
	}
	cfg, at, err = saveLocked(ctx, tx, flow, mode, fp, nil)
	if err != nil {
		return cfg, at, err
	}
	return cfg, at, tx.Commit()
}

// The caller holds the bundle row lock. Mark a previously applied Flow dirty
// only when delivery settings actually change. A preset and a field edit use
// the same write path, with no intermediate state visible to compilation.
func saveLocked(ctx context.Context, tx *sql.Tx, flow string, mode, fp *string, balancer json.RawMessage) (Settings, time.Time, error) {
	var before Settings
	err := tx.QueryRowContext(ctx, `SELECT mode,fingerprint FROM axottle_flow_configurator WHERE bundle_id=$1`, flow).Scan(&before.Mode, &before.Fingerprint)
	if errors.Is(err, sql.ErrNoRows) {
		before.Mode = ConfiguratorModeInjectHosts
	} else if err != nil {
		return Settings{}, time.Time{}, err
	}
	cfg := before
	if mode != nil {
		cfg.Mode = *mode
	}
	if fp != nil {
		cfg.Fingerprint = *fp
	}
	var at time.Time
	err = tx.QueryRowContext(ctx, `INSERT INTO axottle_flow_configurator(bundle_id,mode,fingerprint)
 VALUES($1,$2,$3) ON CONFLICT(bundle_id) DO UPDATE SET mode=excluded.mode,
 fingerprint=excluded.fingerprint,updated_at=now() RETURNING updated_at`, flow, cfg.Mode, cfg.Fingerprint).Scan(&at)
	if err != nil {
		return cfg, at, err
	}
	_, err = tx.ExecContext(ctx, `UPDATE connection_bundles SET
 balancer_settings_json=coalesce($2::jsonb,balancer_settings_json),
 status=CASE WHEN status='applied' THEN 'ready_to_apply' ELSE status END,
 work_state=CASE WHEN work_state='applied' THEN 'dirty' ELSE work_state END, updated_at=now()
 WHERE id=$1 AND ($3 OR ($2::jsonb IS NOT NULL AND balancer_settings_json IS DISTINCT FROM $2::jsonb))`, flow, []byte(balancer), cfg != before)
	return cfg, at, err
}

// Serve is called only after checking method, operator and Flow access.
func Serve(w http.ResponseWriter, r *http.Request, db *sql.DB, project, flow string, canEdit bool) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "private, no-store")
	var cfg Settings
	var at time.Time
	var err error
	if r.Method == http.MethodGet {
		cfg, at, err = Load(r.Context(), db, flow)
	} else {
		var body struct {
			Mode        *string        `json:"mode"`
			Fingerprint *string        `json:"fingerprint"`
			Preset      *presetRequest `json:"preset"`
		}
		raw, readErr := io.ReadAll(http.MaxBytesReader(w, r.Body, 8<<10))
		if readErr != nil || json.Unmarshal(raw, &body) != nil {
			err = errInvalid
		} else if body.Preset != nil {
			if !canEdit {
				err = errPresetDenied
			} else if body.Mode != nil || body.Fingerprint != nil {
				err = errPresetInvalid
			} else if err = changePreset(r.Context(), db, project, flow, *body.Preset); err == nil {
				cfg, at, err = Load(r.Context(), db, flow)
			}
		} else {
			cfg, at, err = Save(r.Context(), db, project, flow, body.Mode, body.Fingerprint)
		}
	}
	var presets []preset
	var bal json.RawMessage
	if err == nil && canEdit {
		presets, err = listPresets(r.Context(), db, project)
		if err == nil {
			err = db.QueryRowContext(r.Context(), `SELECT coalesce(balancer_settings_json,'{}'::jsonb) FROM connection_bundles WHERE project_id=$1 AND id=$2`, project, flow).Scan(&bal)
		}
	}
	if err != nil {
		status, msg := http.StatusServiceUnavailable, "Настройки конфигуратора недоступны."
		switch err {
		case errInvalid, errPresetInvalid:
			status, msg = http.StatusBadRequest, err.Error()
		case errPresetDenied:
			status, msg = http.StatusForbidden, err.Error()
		case errPresetMissing:
			status, msg = http.StatusNotFound, err.Error()
		case errPresetExists:
			status, msg = http.StatusConflict, err.Error()
		}
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
		return
	}
	result := map[string]any{"flow_id": flow, "mode": cfg.Mode, "fingerprint": cfg.Fingerprint, "fingerprints": fingerprints, "modes": configuratorModeCatalog()}
	if canEdit {
		result["presets"] = presets
		result["recommended"] = recommended
		result["balancer_settings"] = bal
	}
	if !at.IsZero() {
		result["updated_at"] = at.UTC().Format(time.RFC3339Nano)
	}
	_ = json.NewEncoder(w).Encode(result)
}
