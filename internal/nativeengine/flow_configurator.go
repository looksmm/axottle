package nativeengine

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"slices"
	"strings"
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

type ConfiguratorModeOption struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Description string `json:"description"`
	Recommended bool   `json:"recommended,omitempty"`
}

func configuratorCatalog() []ConfiguratorModeOption {
	return []ConfiguratorModeOption{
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

func (a *APIPlane) ensureConfiguratorTable(ctx context.Context) error {
	if a == nil || a.db == nil {
		return nil
	}
	a.cfgTableMu.Lock()
	defer a.cfgTableMu.Unlock()
	if a.cfgTableReady {
		return nil
	}
	_, err := a.db.ExecContext(ctx, `
			CREATE TABLE IF NOT EXISTS axottle_flow_configurator (
				bundle_id TEXT PRIMARY KEY,
				mode TEXT NOT NULL DEFAULT 'inject_hosts',
				updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
			)`)
	a.cfgTableReady = err == nil
	return err
}

// HandleFlowConfigurator serves GET/PUT /api/v1/connection-units/{id}/configurator
// and the legacy alias /api/v1/flow-tools/configurator/{id}.
func (a *APIPlane) HandleFlowConfigurator(w http.ResponseWriter, r *http.Request, flowID string) {
	if r.Method != http.MethodGet && r.Method != http.MethodPut {
		w.Header().Set("Allow", "GET, PUT")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("remnawave.manage") && !op.Can("connection_units.apply") && !op.Can("connection_units.view") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission required"})
		return
	}
	if r.Method == http.MethodPut && !op.Can("remnawave.manage") && !op.Can("connection_units.apply") && !op.Can("connection_units.edit") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission required"})
		return
	}
	_, projID, err := a.loadFlowDoc(r.Context(), flowID)
	if errors.Is(err, sql.ErrNoRows) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "flow not found"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "flow lookup failed"})
		return
	}
	if projID != "" && !op.CanAccessProject(projID) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "project access denied"})
		return
	}
	if err := a.ensureConfiguratorTable(r.Context()); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "configurator storage unavailable"})
		return
	}

	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Axottle-Engine", "native-go")

	if r.Method == http.MethodGet {
		mode := ConfiguratorModeInjectHosts
		var updated time.Time
		if err := a.db.QueryRowContext(r.Context(), `SELECT mode, updated_at FROM axottle_flow_configurator WHERE bundle_id = $1`, flowID).Scan(&mode, &updated); err == nil {
			mode = strings.TrimSpace(strings.ToLower(mode))
			if !slices.Contains(validConfiguratorModes, mode) {
				mode = ConfiguratorModeInjectHosts
			}
		} else if !errors.Is(err, sql.ErrNoRows) {
			storageFailure(w)
			return
		}
		resp := map[string]any{
			"flow_id": flowID,
			"mode":    mode,
			"modes":   configuratorCatalog(),
		}
		if !updated.IsZero() {
			resp["updated_at"] = updated.UTC().Format(time.RFC3339)
		}
		writeJSON(w, http.StatusOK, resp)
		return
	}

	var body struct {
		Mode string `json:"mode"`
	}
	if err := decodeJSONLimit(r, &body, 8<<10); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Не удалось прочитать запрос."})
		return
	}
	mode := strings.TrimSpace(strings.ToLower(body.Mode))
	if !slices.Contains(validConfiguratorModes, mode) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Выберите корректный режим конфигуратора."})
		return
	}
	var updated time.Time
	err = a.db.QueryRowContext(r.Context(), `
		INSERT INTO axottle_flow_configurator (bundle_id, mode, updated_at)
		VALUES ($1, $2, now())
		ON CONFLICT (bundle_id) DO UPDATE SET mode = EXCLUDED.mode, updated_at = now()
		RETURNING updated_at`, flowID, mode).Scan(&updated)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Не удалось сохранить режим конфигуратора."})
		return
	}
	a.recordAudit(r.Context(), op, "connection_unit.configurator", "connection_unit", flowID, flowID, "Режим конфигуратора: "+mode, true)
	writeJSON(w, http.StatusOK, map[string]any{
		"flow_id":    flowID,
		"mode":       mode,
		"updated_at": updated.UTC().Format(time.RFC3339),
		"modes":      configuratorCatalog(),
	})
}
