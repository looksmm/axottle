package nativeengine

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/looksmm/axottle/internal/version"
)

func (a *APIPlane) handleExtraReads(w http.ResponseWriter, r *http.Request) bool {
	p := r.URL.Path
	switch {
	case r.Method == http.MethodPost && p == "/api/v1/client-events":
		w.Header().Set("X-Axottle-Engine", "native-go")
		w.WriteHeader(http.StatusNoContent)
		return true
	case r.Method == http.MethodGet && p == "/api/v1/agent/releases/latest":
		a.handleAgentReleaseLatest(w, r)
		return true
	case r.Method == http.MethodGet && p == "/api/v1/connection-units/haproxy-park/bindings":
		if _, ok := a.requireOperator(w, r); !ok {
			return true
		}
		w.Header().Set("X-Axottle-Engine", "native-go")
		writeJSON(w, http.StatusOK, map[string]any{"bindings": []any{}, "items": []any{}})
		return true
	case r.Method == http.MethodGet && p == "/api/v1/telegram-proxies":
		if _, ok := a.requireOperator(w, r); !ok {
			return true
		}
		w.Header().Set("X-Axottle-Engine", "native-go")
		writeJSON(w, http.StatusOK, map[string]any{"proxies": []any{}, "items": []any{}})
		return true
	case r.Method == http.MethodGet && p == "/api/v1/providers/accounts":
		if _, ok := a.requireOperator(w, r); !ok {
			return true
		}
		w.Header().Set("X-Axottle-Engine", "native-go")
		writeJSON(w, http.StatusOK, map[string]any{"accounts": []any{}, "items": []any{}})
		return true
	case r.Method == http.MethodGet && p == "/api/v1/support/proxies":
		if _, ok := a.requireOperator(w, r); !ok {
			return true
		}
		w.Header().Set("X-Axottle-Engine", "native-go")
		writeJSON(w, http.StatusOK, []any{})
		return true
	case r.Method == http.MethodGet && p == "/api/v1/telepurte/inventory/status":
		if _, ok := a.requireOperator(w, r); !ok {
			return true
		}
		w.Header().Set("X-Axottle-Engine", "native-go")
		writeJSON(w, http.StatusOK, map[string]any{"installed": false, "status": "not_configured"})
		return true
	case r.Method == http.MethodGet && p == "/api/v1/onboarding":
		if _, ok := a.requireOperator(w, r); !ok {
			return true
		}
		w.Header().Set("X-Axottle-Engine", "native-go")
		writeJSON(w, http.StatusOK, map[string]any{"completed": true, "steps": []any{}})
		return true
	case r.Method == http.MethodPost && p == "/api/v1/auth/telegram-channel-invite/claim":
		if _, ok := a.requireOperator(w, r); !ok {
			return true
		}
		w.Header().Set("X-Axottle-Engine", "native-go")
		writeJSON(w, http.StatusOK, map[string]any{"claimed": true})
		return true
	case r.Method == http.MethodGet && (p == "/api/v1/geo-assets/profiles" || p == "/api/v1/transit-pool-policies" || p == "/api/v1/abuse/qos-overrides" || p == "/api/v1/connection-units/reality-target-scans" || p == "/api/v1/connection-units/reality-target-candidates"):
		if _, ok := a.requireOperator(w, r); !ok {
			return true
		}
		w.Header().Set("X-Axottle-Engine", "native-go")
		writeJSON(w, http.StatusOK, map[string]any{"items": []any{}, "profiles": []any{}, "policies": []any{}, "incidents": []any{}, "overrides": []any{}, "scans": []any{}, "candidates": []any{}})
		return true
	case r.Method == http.MethodGet && (p == "/api/v1/agent/cloud-init-campaign" || p == "/api/v1/agent/fleet-enrollment"):
		if _, ok := a.requireOperator(w, r); !ok {
			return true
		}
		w.Header().Set("X-Axottle-Engine", "native-go")
		writeJSON(w, http.StatusOK, map[string]any{"enabled": false, "configured": false, "active": false, "campaign": nil, "enrollment": nil})
		return true
	}

	if rest, ok := strings.CutPrefix(p, "/api/v1/nodes/"); ok && r.Method == http.MethodGet {
		parts := strings.Split(rest, "/")
		if len(parts) < 2 || !agentIDPattern.MatchString(parts[0]) {
			return false
		}
		nodeID := parts[0]
		switch {
		case len(parts) == 2 && parts[1] == "events":
			a.handleGetNodeEvents(w, r, nodeID)
			return true
		case len(parts) == 2 && parts[1] == "suppression":
			a.handleGetNodeSuppression(w, r, nodeID)
			return true
		case len(parts) == 2 && parts[1] == "scanner-guard":
			if _, ok := a.requireOperator(w, r); !ok {
				return true
			}
			w.Header().Set("X-Axottle-Engine", "native-go")
			writeJSON(w, http.StatusOK, map[string]any{"enabled": false, "state": "disabled", "ipv4": 0, "ipv6": 0})
			return true
		case len(parts) == 3 && parts[1] == "agent" && parts[2] == "metrics":
			a.handleGetNodeMetrics(w, r, nodeID)
			return true
		case len(parts) == 3 && parts[1] == "agent" && parts[2] == "services":
			a.handleGetNodeServices(w, r, nodeID)
			return true
		case len(parts) == 3 && parts[1] == "agent" && parts[2] == "systemd":
			a.handleSystemd(w, r, nodeID, false)
			return true
		case len(parts) == 4 && parts[1] == "agent" && parts[2] == "systemd" && parts[3] == "journal":
			a.handleSystemd(w, r, nodeID, true)
			return true
		case len(parts) == 3 && parts[1] == "agent" && parts[2] == "host":
			a.handleGetNodeAgentHost(w, r, nodeID)
			return true
		}
	}
	return false
}

func (a *APIPlane) handleSystemd(w http.ResponseWriter, r *http.Request, nodeID string, journal bool) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("nodes.view") || journal && !op.Can("nodes.operate") {
		writeJSON(w, 403, map[string]string{"error": "permission required"})
		return
	}
	if _, code := a.verifyNodeAccess(r.Context(), op, r, nodeID); code != 200 {
		writeJSON(w, code, map[string]string{"error": "node unavailable"})
		return
	}
	unit := strings.TrimSpace(r.URL.Query().Get("unit"))
	payload := map[string]any{}
	kind := "systemd.inspect"
	if unit != "" {
		payload["unit"] = unit
	}
	if journal {
		if unit == "" {
			writeJSON(w, 400, map[string]string{"error": "service name required"})
			return
		}
		kind = "systemd.journal"
		lines := 100
		if raw := r.URL.Query().Get("lines"); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil || n < 1 || n > 300 {
				writeJSON(w, 400, map[string]string{"error": "invalid journal length"})
				return
			}
			lines = n
		}
		since, priority := r.URL.Query().Get("since"), r.URL.Query().Get("priority")
		if since == "" {
			since = "1h"
		}
		if priority == "" {
			priority = "all"
		}
		payload = map[string]any{"unit": unit, "since": since, "priority": priority, "lines": lines}
	}
	var report map[string]any
	if unit == "" {
		var raw []byte
		err := a.db.QueryRowContext(r.Context(), `SELECT result_json FROM agent_tasks WHERE node_id=$1 AND kind='systemd.inspect'
			AND coalesce(payload_json->>'unit','')='' AND status='succeeded' AND finished_at>now()-interval '15 seconds'
			ORDER BY finished_at DESC LIMIT 1`, nodeID).Scan(&raw)
		if err == nil {
			_ = json.Unmarshal(raw, &report)
		} else if !errors.Is(err, sql.ErrNoRows) {
			writeJSON(w, 500, map[string]string{"error": "systemd snapshot lookup failed"})
			return
		}
	}
	if report == nil {
		var online bool
		err := a.db.QueryRowContext(r.Context(), `SELECT EXISTS(SELECT 1 FROM agents WHERE node_id=$1 AND status='online')`, nodeID).Scan(&online)
		if err != nil || !online {
			writeJSON(w, 503, map[string]string{"error": "Снимок systemd недоступен. Проверьте связь с агентом."})
			return
		}
		_, result, message, err := a.runAgentTaskSync(r.Context(), nodeID, kind, payload, op.Username, 15*time.Second)
		if err != nil || message != "" || result == nil {
			writeJSON(w, 502, map[string]string{"error": "Агент не смог получить данные systemd."})
			return
		}
		report = result
	}
	ts, err := time.Parse(time.RFC3339, strField(report, "captured_at"))
	if err != nil || ts.IsZero() {
		writeJSON(w, 502, map[string]string{"error": "Некорректная дата снимка systemd."})
		return
	}
	if journal {
		if _, ok := report["entries"].([]any); !ok {
			writeJSON(w, 502, map[string]string{"error": "В ответе агента отсутствует журнал службы."})
			return
		}
	} else if unit == "" {
		if _, ok := report["units"].([]any); !ok {
			writeJSON(w, 502, map[string]string{"error": "В снимке systemd отсутствует список служб."})
			return
		}
	}
	writeJSON(w, 200, report)
}

func (a *APIPlane) handleAgentReleaseLatest(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireOperator(w, r); !ok {
		return
	}
	cur := version.Current()
	rev := version.CurrentCommit()
	agentVer := cur
	if len(rev) >= 12 {
		agentVer = "looksmm-" + rev[:12]
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{
		"version":    agentVer,
		"tag_name":   agentVer,
		"repository": "looksmm/axottle",
		"source":     "fork",
		"checked_at": time.Now().UTC().Format(time.RFC3339),
	})
}

func (a *APIPlane) handleGetNodeEvents(w http.ResponseWriter, r *http.Request, nodeID string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("nodes.view") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission required"})
		return
	}
	if _, code := a.verifyNodeAccess(r.Context(), op, r, nodeID); code != http.StatusOK {
		writeJSON(w, code, map[string]string{"error": "node unavailable"})
		return
	}
	limit := 50
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil {
			limit = max(1, min(200, n))
		}
	}
	rows, err := a.db.QueryContext(r.Context(), `
		SELECT id, coalesce(agent_id,''), kind, severity, coalesce(message,''), coalesce(details_json::text,'{}'), created_at
		FROM node_events
		WHERE node_id = $1
		ORDER BY created_at DESC
		LIMIT $2`, nodeID, limit)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "events unavailable"})
		return
	}
	defer rows.Close()
	list := make([]map[string]any, 0)
	for rows.Next() {
		var id int64
		var agentID, kind, sev, msg, detRaw string
		var created time.Time
		if rows.Scan(&id, &agentID, &kind, &sev, &msg, &detRaw, &created) == nil {
			det := map[string]any{}
			_ = json.Unmarshal([]byte(detRaw), &det)
			list = append(list, map[string]any{
				"id":         id,
				"node_id":    nodeID,
				"agent_id":   agentID,
				"kind":       kind,
				"severity":   sev,
				"message":    msg,
				"details":    det,
				"created_at": created,
			})
		}
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{"events": list})
}

func (a *APIPlane) handleGetNodeSuppression(w http.ResponseWriter, r *http.Request, nodeID string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("nodes.view") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission required"})
		return
	}
	if _, code := a.verifyNodeAccess(r.Context(), op, r, nodeID); code != http.StatusOK {
		writeJSON(w, code, map[string]string{"error": "node unavailable"})
		return
	}

	var id, reason, createdBy, state string
	var supHealth, supCU, supAbuse, supTg bool
	var expiresAt sql.NullTime
	var createdAt, updatedAt time.Time
	err := a.db.QueryRowContext(r.Context(), `
		SELECT id, suppress_health, suppress_cu, suppress_abuse, suppress_telegram,
		       coalesce(reason,''), expires_at, coalesce(created_by,''), created_at, updated_at, state
		FROM node_suppressions
		WHERE node_id = $1 AND state = 'active' AND (expires_at IS NULL OR expires_at > now())
		ORDER BY created_at DESC LIMIT 1`, nodeID,
	).Scan(&id, &supHealth, &supCU, &supAbuse, &supTg, &reason, &expiresAt, &createdBy, &createdAt, &updatedAt, &state)

	w.Header().Set("X-Axottle-Engine", "native-go")
	if errors.Is(err, sql.ErrNoRows) {
		writeJSON(w, http.StatusOK, map[string]any{
			"suppressed":  false,
			"active":      false,
			"suppression": nil,
		})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "suppression lookup failed"})
		return
	}
	obj := map[string]any{
		"id":                id,
		"node_id":           nodeID,
		"suppress_health":   supHealth,
		"suppress_cu":       supCU,
		"suppress_abuse":    supAbuse,
		"suppress_telegram": supTg,
		"reason":            reason,
		"created_by":        createdBy,
		"created_at":        createdAt,
		"updated_at":        updatedAt,
		"state":             state,
	}
	if expiresAt.Valid {
		obj["expires_at"] = expiresAt.Time
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"suppressed":  true,
		"active":      true,
		"suppression": obj,
	})
}

func (a *APIPlane) handleGetNodeAgentHost(w http.ResponseWriter, r *http.Request, nodeID string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("nodes.view") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission required"})
		return
	}
	if _, code := a.verifyNodeAccess(r.Context(), op, r, nodeID); code != http.StatusOK {
		writeJSON(w, code, map[string]string{"error": "node unavailable"})
		return
	}

	var hostname, osFam, osDistro, osVer, kernel, arch, agentVer, status string
	var lastHB sql.NullTime
	_ = a.db.QueryRowContext(r.Context(), `
		SELECT coalesce(hostname,''), coalesce(os_family,''), coalesce(os_distro,''),
		       coalesce(os_version,''), coalesce(kernel_version,''), coalesce(arch,''),
		       coalesce(agent_version,''), coalesce(status,'offline'), last_heartbeat_at
		FROM agents WHERE node_id = $1`, nodeID,
	).Scan(&hostname, &osFam, &osDistro, &osVer, &kernel, &arch, &agentVer, &status, &lastHB)

	var cpu, l1, l5, l15, rxBps, txBps float64
	var memT, memU, swT, swU, dT, dU, up int64
	var metTS sql.NullTime
	_ = a.db.QueryRowContext(r.Context(), `
		SELECT ts, cpu_percent, load_avg_1, load_avg_5, load_avg_15,
		       mem_total_bytes, mem_used_bytes, swap_total_bytes, swap_used_bytes,
		       disk_total_bytes, disk_used_bytes, net_rx_bps, net_tx_bps, uptime_seconds
		FROM node_metrics WHERE node_id = $1 ORDER BY ts DESC LIMIT 1`, nodeID,
	).Scan(&metTS, &cpu, &l1, &l5, &l15, &memT, &memU, &swT, &swU, &dT, &dU, &rxBps, &txBps, &up)

	host := map[string]any{
		"node_id":          nodeID,
		"hostname":         hostname,
		"os_family":        osFam,
		"os_distro":        osDistro,
		"os_version":       osVer,
		"kernel_version":   kernel,
		"arch":             arch,
		"agent_version":    agentVer,
		"agent_status":     status,
		"cpu_percent":      cpu,
		"load_avg_1":       l1,
		"load_avg_5":       l5,
		"load_avg_15":      l15,
		"mem_total_bytes":  memT,
		"mem_used_bytes":   memU,
		"swap_total_bytes": swT,
		"swap_used_bytes":  swU,
		"disk_total_bytes": dT,
		"disk_used_bytes":  dU,
		"net_rx_bps":       rxBps,
		"net_tx_bps":       txBps,
		"uptime_seconds":   up,
	}
	if lastHB.Valid {
		host["last_heartbeat_at"] = lastHB.Time
	}
	if metTS.Valid {
		host["metrics_at"] = metTS.Time
	}

	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{
		"host": host,
	})
}
