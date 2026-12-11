package flowtools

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

func normalizeConfiguratorMode(raw string) string {
	s := strings.TrimSpace(strings.ToLower(raw))
	if slices.Contains(validConfiguratorModes, s) {
		return s
	}
	return ConfiguratorModeInjectHosts
}

var (
	configuratorTableMu sync.Mutex
	configuratorTableDB *sql.DB
)

func ensureConfiguratorTable(ctx context.Context, db *sql.DB) error {
	if db == nil {
		return nil
	}
	configuratorTableMu.Lock()
	defer configuratorTableMu.Unlock()
	if configuratorTableDB == db {
		return nil
	}
	_, err := db.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS axottle_flow_configurator (
			bundle_id TEXT PRIMARY KEY,
			mode TEXT NOT NULL DEFAULT 'inject_hosts',
			updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
		)`)
	if err == nil {
		configuratorTableDB = db
	}
	return err
}

func loadFlowConfiguratorMode(ctx context.Context, db *sql.DB, flowID string) (string, time.Time, error) {
	if db == nil || flowID == "" {
		return "", time.Time{}, errors.New("configurator unavailable")
	}
	if err := ensureConfiguratorTable(ctx, db); err != nil {
		return "", time.Time{}, err
	}
	var mode string
	var updated time.Time
	err := db.QueryRowContext(ctx, `SELECT mode, updated_at FROM axottle_flow_configurator WHERE bundle_id=$1`, flowID).Scan(&mode, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return ConfiguratorModeInjectHosts, time.Time{}, nil
	}
	if err != nil {
		return "", time.Time{}, err
	}
	return normalizeConfiguratorMode(mode), updated, nil
}

func saveFlowConfiguratorMode(ctx context.Context, db *sql.DB, flowID, mode string) (string, time.Time, error) {
	if db == nil {
		return "", time.Time{}, errors.New("database is unavailable")
	}
	mode = strings.TrimSpace(strings.ToLower(mode))
	if !slices.Contains(validConfiguratorModes, mode) {
		return "", time.Time{}, errors.New("неизвестный режим конфигуратора")
	}
	if err := ensureConfiguratorTable(ctx, db); err != nil {
		return "", time.Time{}, err
	}
	var updated time.Time
	err := db.QueryRowContext(ctx, `
		INSERT INTO axottle_flow_configurator (bundle_id, mode, updated_at)
		VALUES ($1, $2, now())
		ON CONFLICT (bundle_id) DO UPDATE SET mode = EXCLUDED.mode, updated_at = now()
		RETURNING updated_at`, flowID, mode).Scan(&updated)
	return mode, updated, err
}

// FlowConfigurator serves GET/PUT /api/v1/flow-tools/configurator/<flowID> so
// operators can choose between client-side Remnawave injectHosts and server-side
// burstObservatory per Flow directly from the panel UI.
func FlowConfigurator(w http.ResponseWriter, r *http.Request, read Reader, db *sql.DB) {
	flow := strings.TrimPrefix(r.URL.Path, "/api/v1/flow-tools/configurator/")
	project := r.Header.Get("X-Axottle-Project")
	if flow == "" || strings.Contains(flow, "/") || !identifier.MatchString(flow) || !identifier.MatchString(project) {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPut {
		w.Header().Set("Allow", "GET, PUT")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if r.Method == http.MethodPut && !sameSite(r) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if c := authorize(r, read, "remnawave.manage"); c != http.StatusOK {
		if c2 := authorize(r, read, "connection_units.apply"); c2 != http.StatusOK {
			w.WriteHeader(c)
			return
		}
	}
	var u struct {
		ID      string `json:"id"`
		Project string `json:"project_id"`
	}
	if c := read(r, "/api/v1/connection-units/"+flow, &u); c != http.StatusOK {
		w.WriteHeader(c)
		return
	}
	if u.ID != flow || u.Project != project {
		http.NotFound(w, r)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "private, no-store")

	if r.Method == http.MethodGet {
		mode, updated, err := loadFlowConfiguratorMode(r.Context(), db, flow)
		if err != nil {
			response(w, 503, map[string]string{"error": "configurator unavailable"})
			return
		}
		resp := map[string]any{
			"flow_id": flow,
			"mode":    mode,
			"modes":   configuratorModeCatalog(),
		}
		if !updated.IsZero() {
			resp["updated_at"] = updated.UTC().Format(time.RFC3339)
		}
		_ = json.NewEncoder(w).Encode(resp)
		return
	}

	raw, err := io.ReadAll(io.LimitReader(r.Body, 8<<10))
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": "Не удалось прочитать запрос."})
		return
	}
	var body struct {
		Mode string `json:"mode"`
	}
	if json.Unmarshal(raw, &body) != nil || !slices.Contains(validConfiguratorModes, strings.TrimSpace(strings.ToLower(body.Mode))) {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": "Выберите корректный режим конфигуратора."})
		return
	}
	savedMode, updated, err := saveFlowConfiguratorMode(r.Context(), db, flow, body.Mode)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"flow_id":    flow,
		"mode":       savedMode,
		"updated_at": updated.UTC().Format(time.RFC3339),
		"modes":      configuratorModeCatalog(),
	})
}
