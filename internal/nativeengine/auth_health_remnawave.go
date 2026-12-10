package nativeengine

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

func (a *APIPlane) handleAuthHealthRemnawave(w http.ResponseWriter, r *http.Request) bool {
	p := r.URL.Path
	switch {
	case r.Method == http.MethodPost && p == "/api/v1/auth/login":
		return a.handleLogin(w, r)
	case r.Method == http.MethodGet && p == "/api/v1/auth/permissions":
		a.handleAuthPermissions(w, r)
		return true
	case r.Method == http.MethodGet && p == "/api/v1/settings/general":
		a.handleGetSettings(w, r)
		return true
	case r.Method == http.MethodPatch && p == "/api/v1/settings/general":
		a.handleUpdateSettings(w, r)
		return true
	case r.Method == http.MethodGet && (p == "/api/v1/audit" || p == "/api/v1/audit-log"):
		a.handleListAudit(w, r)
		return true
	case r.Method == http.MethodGet && p == "/api/v1/health/summary":
		a.handleHealthSummary(w, r)
		return true
	case r.Method == http.MethodGet && p == "/api/v1/health/incidents":
		a.handleHealthIncidents(w, r)
		return true
	case r.Method == http.MethodGet && p == "/api/v1/health/nodes":
		a.handleHealthNodes(w, r)
		return true
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/api/v1/health/nodes/"):
		id := strings.TrimPrefix(p, "/api/v1/health/nodes/")
		if !strings.Contains(id, "/") && agentIDPattern.MatchString(id) {
			a.handleHealthNodeOne(w, r, id)
			return true
		}
	case r.Method == http.MethodGet && p == "/api/v1/health/connection-units":
		a.handleHealthConnectionUnits(w, r)
		return true
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/api/v1/health/connection-units/"):
		id := strings.TrimPrefix(p, "/api/v1/health/connection-units/")
		if !strings.Contains(id, "/") && agentIDPattern.MatchString(id) && id != "analytics" {
			a.handleHealthConnectionUnitOne(w, r, id)
			return true
		}
	case r.Method == http.MethodGet && p == "/api/v1/remnawave/connections":
		a.handleListRemnawaveConnections(w, r)
		return true
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/api/v1/remnawave/connections/"):
		rest := strings.TrimPrefix(p, "/api/v1/remnawave/connections/")
		parts := strings.Split(rest, "/")
		if len(parts) == 1 && agentIDPattern.MatchString(parts[0]) {
			a.handleGetRemnawaveConnection(w, r, parts[0])
			return true
		}
		if len(parts) == 2 && agentIDPattern.MatchString(parts[0]) {
			switch parts[1] {
			case "runtime":
				a.handleRemnawaveRuntime(w, r, parts[0])
				return true
			case "user-sync":
				a.handleRemnawaveUserSync(w, r, parts[0])
				return true
			}
		}
	}
	return false
}

func (a *APIPlane) handleLogin(w http.ResponseWriter, r *http.Request) bool {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		TOTPCode string `json:"totp_code"`
	}
	if err := decodeJSONLimit(r, &req, 16<<10); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return true
	}
	username := strings.TrimSpace(req.Username)
	if username == "" || req.Password == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "username and password are required"})
		return true
	}

	ctx := r.Context()
	var adminID, passwordHash, status string
	var totpEnabled bool
	err := a.db.QueryRowContext(ctx, `
		SELECT a.id, coalesce(a.password_hash,''), coalesce(a.status,'active'),
		       EXISTS(SELECT 1 FROM admin_totp t WHERE t.admin_id = a.id AND t.confirmed_at IS NOT NULL)
		FROM admins a WHERE lower(a.username) = lower($1) LIMIT 1`, username,
	).Scan(&adminID, &passwordHash, &status, &totpEnabled)
	if errors.Is(err, sql.ErrNoRows) || passwordHash == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid credentials"})
		return true
	}
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "database unavailable"})
		return true
	}
	if status != "" && status != "active" {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "account is disabled"})
		return true
	}
	if bcrypt.CompareHashAndPassword([]byte(passwordHash), []byte(req.Password)) != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid credentials"})
		return true
	}
	if totpEnabled {
		// If TOTP is active and no code was supplied, return standard TOTP_REQUIRED;
		// if a code was supplied, return false so legacy/secretstore verifier handles it while present.
		if strings.TrimSpace(req.TOTPCode) == "" {
			writeJSON(w, http.StatusUnauthorized, map[string]string{
				"error": "two-factor authentication required",
				"code":  "TOTP_REQUIRED",
			})
			return true
		}
		return false
	}

	rawToken := "axs_" + randomHex(32)
	sum := sha256.Sum256([]byte(rawToken))
	tokHash := hex.EncodeToString(sum[:])
	sessID := "sess_" + randomHex(12)
	expiresAt := time.Now().UTC().Add(7 * 24 * time.Hour)

	if _, err := a.db.ExecContext(ctx, `
		INSERT INTO sessions (id, admin_id, token_hash, expires_at, created_at)
		VALUES ($1, $2, $3, $4, now())`,
		sessID, adminID, tokHash, expiresAt,
	); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to create session"})
		return true
	}
	_, _ = a.db.ExecContext(ctx, `UPDATE admins SET last_login_at = now() WHERE id = $1`, adminID)

	secure := r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    rawToken,
		Path:     "/",
		Expires:  expiresAt,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})
	http.SetCookie(w, &http.Cookie{
		Name:     authFlagCookieName,
		Value:    "1",
		Path:     "/",
		Expires:  expiresAt,
		HttpOnly: false,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})

	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{
		"expires_at": expiresAt,
	})
	return true
}

func (a *APIPlane) handleAuthPermissions(w http.ResponseWriter, r *http.Request) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{
		"permissions":            op.Permissions,
		"is_admin":               op.IsAdmin,
		"is_bootstrap_superuser": op.IsBootstrapSuperuser,
	})
}

var allowedSettingKeys = map[string]int{
	"panel.name":     120,
	"panel.language": 16,
	"panel.timezone": 80,
}

func (a *APIPlane) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("settings.view") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission required"})
		return
	}
	rows, err := a.db.QueryContext(r.Context(), `
		SELECT key, value_json FROM system_settings
		WHERE key IN ('panel.name','panel.language','panel.timezone') ORDER BY key`)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "settings unavailable"})
		return
	}
	defer rows.Close()
	values := map[string]json.RawMessage{}
	for rows.Next() {
		var k string
		var v []byte
		if rows.Scan(&k, &v) == nil {
			values[k] = append([]byte(nil), v...)
		}
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{"settings": values})
}

func (a *APIPlane) handleUpdateSettings(w http.ResponseWriter, r *http.Request) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("settings.manage") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission required"})
		return
	}
	var req struct {
		Settings map[string]string `json:"settings"`
	}
	if err := decodeJSONLimit(r, &req, 16<<10); err != nil || len(req.Settings) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid settings payload"})
		return
	}
	for k, v := range req.Settings {
		limit, ok := allowedSettingKeys[k]
		if !ok || len(v) > limit {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unsupported or invalid setting"})
			return
		}
		raw, _ := json.Marshal(v)
		_, _ = a.db.ExecContext(r.Context(), `
			INSERT INTO system_settings (key, value_json, updated_at)
			VALUES ($1, $2::jsonb, now())
			ON CONFLICT (key) DO UPDATE SET value_json = EXCLUDED.value_json, updated_at = now()`,
			k, string(raw),
		)
	}
	a.handleGetSettings(w, r)
}

func (a *APIPlane) handleListAudit(w http.ResponseWriter, r *http.Request) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("audit.view") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission required"})
		return
	}
	q := r.URL.Query()
	limit := 100
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			limit = min(n, 300)
		}
	}
	offset := 0
	if raw := strings.TrimSpace(q.Get("offset")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= 0 {
			offset = n
		}
	}
	category := strings.TrimSpace(q.Get("category"))
	if category == "all" {
		category = ""
	}
	resTypeFilter := strings.TrimSpace(q.Get("resource_type"))
	resIDFilter := strings.TrimSpace(q.Get("resource_id"))
	if resIDFilter == "" {
		resIDFilter = strings.TrimSpace(q.Get("node_id"))
	}
	statusFilter := strings.TrimSpace(q.Get("status"))
	if statusFilter == "all" {
		statusFilter = ""
	}
	search := strings.TrimSpace(q.Get("q"))
	if search == "" {
		search = strings.TrimSpace(q.Get("search"))
	}
	searchLike := ""
	if search != "" {
		searchLike = "%" + search + "%"
	}
	isGlobal := op.IsBootstrapSuperuser || op.GlobalProjects

	var total int
	_ = a.db.QueryRowContext(r.Context(), `
		SELECT count(*)
		FROM audit_log
		WHERE ($1 OR metadata_json->>'project_id' IN (SELECT project_id FROM admin_projects WHERE admin_id = $2))
		  AND ($3 = '' OR coalesce(category,'') = $3)
		  AND ($4 = '' OR coalesce(resource_type,'') = $4)
		  AND ($5 = '' OR coalesce(resource_id,'') = $5)
		  AND ($6 = '' OR coalesce(status,'ok') = $6)
		  AND ($7 = '' OR coalesce(action,'') ILIKE $7 OR coalesce(summary,'') ILIKE $7 OR coalesce(resource_name,'') ILIKE $7 OR coalesce(actor_id,'') ILIKE $7)`,
		isGlobal, op.ID, category, resTypeFilter, resIDFilter, statusFilter, searchLike,
	).Scan(&total)

	rows, err := a.db.QueryContext(r.Context(), `
		SELECT id, coalesce(actor_type,''), coalesce(actor_id,''), coalesce(action,''),
		       coalesce(category,''), coalesce(resource_type,''), coalesce(resource_id,''),
		       coalesce(resource_name,''), coalesce(summary,''), coalesce(status,'ok'),
		       coalesce(method,''), coalesce(path,''), coalesce(ip,''), created_at
		FROM audit_log
		WHERE ($1 OR metadata_json->>'project_id' IN (SELECT project_id FROM admin_projects WHERE admin_id = $2))
		  AND ($3 = '' OR coalesce(category,'') = $3)
		  AND ($4 = '' OR coalesce(resource_type,'') = $4)
		  AND ($5 = '' OR coalesce(resource_id,'') = $5)
		  AND ($6 = '' OR coalesce(status,'ok') = $6)
		  AND ($7 = '' OR coalesce(action,'') ILIKE $7 OR coalesce(summary,'') ILIKE $7 OR coalesce(resource_name,'') ILIKE $7 OR coalesce(actor_id,'') ILIKE $7)
		ORDER BY id DESC LIMIT $8 OFFSET $9`,
		isGlobal, op.ID, category, resTypeFilter, resIDFilter, statusFilter, searchLike, limit, offset,
	)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "audit unavailable"})
		return
	}
	defer rows.Close()
	entries := make([]map[string]any, 0)
	for rows.Next() {
		var id int64
		var actorType, actorID, action, cat, resType, resID, resName, summary, status, method, path, ip string
		var created time.Time
		if rows.Scan(&id, &actorType, &actorID, &action, &cat, &resType, &resID, &resName, &summary, &status, &method, &path, &ip, &created) == nil {
			entries = append(entries, map[string]any{
				"id":            id,
				"actor_type":    actorType,
				"actor_id":      actorID,
				"action":        action,
				"category":      cat,
				"resource_type": resType,
				"resource_id":   resID,
				"resource_name": resName,
				"summary":       summary,
				"status":        status,
				"method":        method,
				"path":          path,
				"ip":            ip,
				"created_at":    created,
			})
		}
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{
		"entries":  entries,
		"items":    entries,
		"total":    total,
		"limit":    limit,
		"offset":   offset,
		"has_more": offset+len(entries) < total,
	})
}

func (a *APIPlane) requestProjectID(ctx context.Context, op *Operator, r *http.Request) (string, bool) {
	pid := strings.TrimSpace(r.Header.Get("X-Axottle-Project"))
	if pid == "" {
		pid = strings.TrimSpace(r.URL.Query().Get("project_id"))
	}
	if pid != "" {
		if !op.CanAccessProject(pid) {
			return "", false
		}
		return pid, true
	}
	if op.IsBootstrapSuperuser || op.GlobalProjects {
		var first string
		err := a.db.QueryRowContext(ctx, `SELECT id FROM projects ORDER BY created_at, id LIMIT 1`).Scan(&first)
		return first, err == nil
	}
	if len(op.ProjectIDs) > 0 {
		return op.ProjectIDs[0], true
	}
	return "", false
}

func (a *APIPlane) requireProject(w http.ResponseWriter, r *http.Request, op *Operator) (string, bool) {
	pid, ok := a.requestProjectID(r.Context(), op, r)
	if !ok {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "project access denied"})
	}
	return pid, ok
}

func (a *APIPlane) handleHealthSummary(w http.ResponseWriter, r *http.Request) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	pid, allowed := a.requestProjectID(r.Context(), op, r)
	if !allowed {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "project access denied"})
		return
	}
	ctx := r.Context()

	var totalNodes, onlineNodes, offlineNodes, healthyNodes, degradedNodes int
	rows, err := a.db.QueryContext(ctx, `
		SELECT coalesce(a.status, ncs.agent_status, 'offline') AS agent_st,
		       coalesce(ncs.health_status, n.health_status, 'unknown') AS health_st,
		       EXISTS(SELECT 1 FROM node_suppressions ns WHERE ns.node_id = n.id AND ns.state = 'active' AND (ns.expires_at IS NULL OR ns.expires_at > now())) AS suppressed
		FROM nodes n
		LEFT JOIN agents a ON a.node_id = n.id
		LEFT JOIN node_current_status ncs ON ncs.node_id = n.id
		WHERE n.status <> 'removed' AND ($1 = '' OR n.project_id = $1)`, pid)
	if err == nil {
		for rows.Next() {
			var agSt, hSt string
			var sup bool
			if rows.Scan(&agSt, &hSt, &sup) == nil {
				totalNodes++
				if agSt == "online" {
					onlineNodes++
					if hSt == "ok" || hSt == "healthy" || hSt == "unknown" {
						healthyNodes++
					} else if !sup {
						degradedNodes++
					}
				} else {
					offlineNodes++
					if !sup {
						degradedNodes++
					}
				}
			}
		}
		_ = rows.Close()
	}

	var totalUnits, healthyUnits, degradedUnits int
	uRows, err := a.db.QueryContext(ctx, `
		SELECT coalesce(hus.overall_status, CASE WHEN cb.status = 'applied' THEN 'healthy' ELSE 'unknown' END)
		FROM connection_bundles cb
		LEFT JOIN health_unit_status hus ON hus.connection_unit_id = cb.id
		WHERE ($1 = '' OR cb.project_id = $1)`, pid)
	if err == nil {
		for uRows.Next() {
			var st string
			if uRows.Scan(&st) == nil {
				totalUnits++
				if st == "healthy" || st == "ok" {
					healthyUnits++
				} else if st == "degraded" || st == "critical" || st == "down" {
					degradedUnits++
				}
			}
		}
		_ = uRows.Close()
	}

	overall := "healthy"
	if degradedNodes > 0 || degradedUnits > 0 {
		overall = "degraded"
	}
	incidentsCount := degradedNodes + degradedUnits

	nodesSummary := map[string]any{
		"total":    totalNodes,
		"online":   onlineNodes,
		"offline":  offlineNodes,
		"healthy":  healthyNodes,
		"degraded": degradedNodes,
		"critical": 0,
		"unknown":  max(0, totalNodes-healthyNodes-degradedNodes),
	}
	agentsSummary := map[string]any{
		"total":    totalNodes,
		"healthy":  onlineNodes,
		"online":   onlineNodes,
		"offline":  offlineNodes,
		"degraded": 0,
		"critical": offlineNodes,
		"unknown":  0,
	}
	unitsSummary := map[string]any{
		"total":    totalUnits,
		"healthy":  healthyUnits,
		"degraded": degradedUnits,
		"critical": 0,
		"unknown":  max(0, totalUnits-healthyUnits-degradedUnits),
	}
	warpSummary := map[string]any{
		"total":    0,
		"healthy":  0,
		"degraded": 0,
		"critical": 0,
		"unknown":  0,
	}
	score := 100
	if totalNodes > 0 {
		score = (onlineNodes * 100) / totalNodes
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{
		"overall_status":   overall,
		"status":           overall,
		"score":            score,
		"active_incidents": incidentsCount,
		"incidents_count":  incidentsCount,
		"open_incidents":   incidentsCount,
		"nodes":            nodesSummary,
		"agents":           agentsSummary,
		"routes":           unitsSummary,
		"warp":             warpSummary,
		"connection_units": unitsSummary,
		"nodes_total":      totalNodes,
		"nodes_online":     onlineNodes,
		"nodes_offline":    offlineNodes,
		"nodes_healthy":    healthyNodes,
		"nodes_degraded":   degradedNodes,
		"units_total":      totalUnits,
		"units_healthy":    healthyUnits,
		"units_degraded":   degradedUnits,
		"summary": map[string]any{
			"overall_status":     overall,
			"score":              score,
			"open_incidents":     incidentsCount,
			"active_incidents":   incidentsCount,
			"critical_incidents": 0,
			"warning_incidents":  incidentsCount,
			"nodes":              nodesSummary,
			"agents":             agentsSummary,
			"routes":             unitsSummary,
			"warp":               warpSummary,
			"connection_units":   unitsSummary,
			"nodes_total":        totalNodes,
			"nodes_online":       onlineNodes,
			"nodes_offline":      offlineNodes,
			"nodes_healthy":      healthyNodes,
			"nodes_degraded":     degradedNodes,
			"units_total":        totalUnits,
			"units_healthy":      healthyUnits,
			"units_degraded":     degradedUnits,
		},
		"checked_at": time.Now().UTC().Format(time.RFC3339),
	})
}

func (a *APIPlane) handleHealthIncidents(w http.ResponseWriter, r *http.Request) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	pid, allowed := a.requestProjectID(r.Context(), op, r)
	if !allowed {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "project access denied"})
		return
	}
	incidents := make([]map[string]any, 0)
	rows, err := a.db.QueryContext(r.Context(), `
		SELECT n.id, n.name, coalesce(a.status, 'offline'), a.last_heartbeat_at
		FROM nodes n
		LEFT JOIN agents a ON a.node_id = n.id
		WHERE n.status <> 'removed'
		  AND ($1 = '' OR n.project_id = $1)
		  AND coalesce(a.status, 'offline') <> 'online'
		  AND NOT EXISTS(SELECT 1 FROM node_suppressions ns WHERE ns.node_id = n.id AND ns.state = 'active' AND ns.suppress_health AND (ns.expires_at IS NULL OR ns.expires_at > now()))
		  AND NOT EXISTS(SELECT 1 FROM health_incident_mutes m WHERE m.node_id = n.id AND m.problem_key = 'agent_offline')
		ORDER BY n.name ASC`, pid)
	if err == nil {
		for rows.Next() {
			var nid, name, agSt string
			var lastHB sql.NullTime
			if rows.Scan(&nid, &name, &agSt, &lastHB) == nil {
				ts := time.Now().UTC()
				if lastHB.Valid {
					ts = lastHB.Time
				}
				incidents = append(incidents, map[string]any{
					"id":            "inc_agent_" + nid,
					"problem_key":   "agent_offline",
					"severity":      "warning",
					"status":        "open",
					"resource_type": "node",
					"resource_id":   nid,
					"resource_name": name,
					"node_id":       nid,
					"node_name":     name,
					"title":         "Агент не на связи: " + name,
					"message":       "Агент на ноде " + name + " в статусе " + agSt,
					"created_at":    ts,
					"updated_at":    ts,
				})
			}
		}
		_ = rows.Close()
	}

	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{
		"incidents": incidents,
		"items":     incidents,
		"total":     len(incidents),
	})
}

func (a *APIPlane) handleHealthNodes(w http.ResponseWriter, r *http.Request) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	pid, allowed := a.requestProjectID(r.Context(), op, r)
	if !allowed {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "project access denied"})
		return
	}
	rows, err := a.db.QueryContext(r.Context(), `
		SELECT n.id, n.name, coalesce(a.status, ncs.agent_status, 'offline'),
		       coalesce(ncs.health_status, n.health_status, 'unknown'),
		       coalesce(ncs.cpu_percent, 0), coalesce(ncs.mem_percent, 0), coalesce(ncs.disk_percent, 0),
		       coalesce(ncs.load_avg_1, 0), coalesce(ncs.uptime_seconds, 0),
		       coalesce(ext.reachability_status, 'unknown'), coalesce(ext.services_status, 'unknown'),
		       coalesce(ext.warp_status, 'unknown'), coalesce(ext.failure_cause, ''),
		       coalesce(a.last_heartbeat_at, ncs.last_heartbeat_at)
		FROM nodes n
		LEFT JOIN agents a ON a.node_id = n.id
		LEFT JOIN node_current_status ncs ON ncs.node_id = n.id
		LEFT JOIN health_node_status_ext ext ON ext.node_id = n.id
		WHERE n.status <> 'removed' AND ($1 = '' OR n.project_id = $1)
		ORDER BY n.name ASC`, pid)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "health nodes unavailable"})
		return
	}
	defer rows.Close()
	list := make([]map[string]any, 0)
	for rows.Next() {
		var nid, name, agSt, hSt, reach, svcSt, warpSt, cause string
		var cpu, mem, disk, l1 float64
		var up int64
		var lastHB sql.NullTime
		if rows.Scan(&nid, &name, &agSt, &hSt, &cpu, &mem, &disk, &l1, &up, &reach, &svcSt, &warpSt, &cause, &lastHB) == nil {
			item := map[string]any{
				"node_id":             nid,
				"name":                name,
				"agent_status":        agSt,
				"health_status":       hSt,
				"status":              hSt,
				"cpu_percent":         cpu,
				"mem_percent":         mem,
				"disk_percent":        disk,
				"load_avg_1":          l1,
				"uptime_seconds":      up,
				"reachability_status": reach,
				"services_status":     svcSt,
				"warp_status":         warpSt,
				"failure_cause":       cause,
			}
			if lastHB.Valid {
				item["last_heartbeat_at"] = lastHB.Time
			}
			list = append(list, item)
		}
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{"nodes": list, "items": list})
}

func (a *APIPlane) handleHealthNodeOne(w http.ResponseWriter, r *http.Request, nodeID string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if _, code := a.verifyNodeAccess(r.Context(), op, r, nodeID); code != http.StatusOK {
		writeJSON(w, code, map[string]string{"error": "node unavailable"})
		return
	}
	var name, agSt, hSt, reach, svcSt, warpSt, cause, servicesJSON string
	var cpu, mem, disk, l1 float64
	var up int64
	var lastHB sql.NullTime
	err := a.db.QueryRowContext(r.Context(), `
		SELECT n.name, coalesce(a.status, ncs.agent_status, 'offline'),
		       coalesce(ncs.health_status, n.health_status, 'unknown'),
		       coalesce(ncs.cpu_percent, 0), coalesce(ncs.mem_percent, 0), coalesce(ncs.disk_percent, 0),
		       coalesce(ncs.load_avg_1, 0), coalesce(ncs.uptime_seconds, 0),
		       coalesce(ncs.services_json::text, '{}'),
		       coalesce(ext.reachability_status, 'unknown'), coalesce(ext.services_status, 'unknown'),
		       coalesce(ext.warp_status, 'unknown'), coalesce(ext.failure_cause, ''),
		       coalesce(a.last_heartbeat_at, ncs.last_heartbeat_at)
		FROM nodes n
		LEFT JOIN agents a ON a.node_id = n.id
		LEFT JOIN node_current_status ncs ON ncs.node_id = n.id
		LEFT JOIN health_node_status_ext ext ON ext.node_id = n.id
		WHERE n.id = $1`, nodeID,
	).Scan(&name, &agSt, &hSt, &cpu, &mem, &disk, &l1, &up, &servicesJSON, &reach, &svcSt, &warpSt, &cause, &lastHB)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "node not found"})
		return
	}
	svcs := map[string]any{}
	_ = json.Unmarshal([]byte(servicesJSON), &svcs)
	out := map[string]any{
		"node_id":             nodeID,
		"name":                name,
		"agent_status":        agSt,
		"health_status":       hSt,
		"status":              hSt,
		"cpu_percent":         cpu,
		"mem_percent":         mem,
		"disk_percent":        disk,
		"load_avg_1":          l1,
		"uptime_seconds":      up,
		"services":            svcs,
		"reachability_status": reach,
		"services_status":     svcSt,
		"warp_status":         warpSt,
		"failure_cause":       cause,
	}
	if lastHB.Valid {
		out["last_heartbeat_at"] = lastHB.Time
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, out)
}

func (a *APIPlane) handleHealthConnectionUnits(w http.ResponseWriter, r *http.Request) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	pid, allowed := a.requestProjectID(r.Context(), op, r)
	if !allowed {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "project access denied"})
		return
	}
	rows, err := a.db.QueryContext(r.Context(), `
		SELECT cb.id, cb.name, coalesce(hus.overall_status, CASE WHEN cb.status = 'applied' THEN 'healthy' ELSE 'unknown' END),
		       coalesce(hus.components_json::text, '{}'), coalesce(hus.last_failure_cause, ''),
		       coalesce(hus.last_failure_message, ''), coalesce(hus.failure_streak, 0), hus.last_checked_at
		FROM connection_bundles cb
		LEFT JOIN health_unit_status hus ON hus.connection_unit_id = cb.id
		WHERE ($1 = '' OR cb.project_id = $1)
		ORDER BY cb.name ASC`, pid)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unit health unavailable"})
		return
	}
	defer rows.Close()
	list := make([]map[string]any, 0)
	for rows.Next() {
		var id, name, overall, compRaw, cause, msg string
		var streak int
		var checked sql.NullTime
		if rows.Scan(&id, &name, &overall, &compRaw, &cause, &msg, &streak, &checked) == nil {
			comp := map[string]any{}
			_ = json.Unmarshal([]byte(compRaw), &comp)
			item := map[string]any{
				"connection_unit_id":   id,
				"name":                 name,
				"overall_status":       overall,
				"components":           comp,
				"last_failure_cause":   cause,
				"last_failure_message": msg,
				"failure_streak":       streak,
			}
			if checked.Valid {
				item["last_checked_at"] = checked.Time
			}
			list = append(list, item)
		}
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{"units": list, "items": list})
}

func (a *APIPlane) handleHealthConnectionUnitOne(w http.ResponseWriter, r *http.Request, unitID string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	pid, allowed := a.requestProjectID(r.Context(), op, r)
	if !allowed {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "project access denied"})
		return
	}
	var name, overall, compRaw, cause, msg string
	var streak int
	var checked sql.NullTime
	err := a.db.QueryRowContext(r.Context(), `
		SELECT cb.name, coalesce(hus.overall_status, CASE WHEN cb.status = 'applied' THEN 'healthy' ELSE 'unknown' END),
		       coalesce(hus.components_json::text, '{}'), coalesce(hus.last_failure_cause, ''),
		       coalesce(hus.last_failure_message, ''), coalesce(hus.failure_streak, 0), hus.last_checked_at
		FROM connection_bundles cb
		LEFT JOIN health_unit_status hus ON hus.connection_unit_id = cb.id
		WHERE cb.id = $1 AND ($2 = '' OR cb.project_id = $2)`, unitID, pid,
	).Scan(&name, &overall, &compRaw, &cause, &msg, &streak, &checked)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "flow not found"})
		return
	}
	comp := map[string]any{}
	_ = json.Unmarshal([]byte(compRaw), &comp)
	out := map[string]any{
		"connection_unit_id":   unitID,
		"name":                 name,
		"overall_status":       overall,
		"components":           comp,
		"last_failure_cause":   cause,
		"last_failure_message": msg,
		"failure_streak":       streak,
	}
	if checked.Valid {
		out["last_checked_at"] = checked.Time
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, out)
}

func (a *APIPlane) handleListRemnawaveConnections(w http.ResponseWriter, r *http.Request) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("remnawave.view") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission required"})
		return
	}
	pid, allowed := a.requestProjectID(r.Context(), op, r)
	if !allowed {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "project access denied"})
		return
	}
	rows, err := a.db.QueryContext(r.Context(), `
		SELECT id, name, api_url, coalesce(status,'unknown'), last_test_at, last_sync_at, created_at, coalesce(project_id,'')
		FROM remnawave_connections
		WHERE ($1 = '' OR project_id = $1)
		ORDER BY created_at ASC`, pid)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "connections unavailable"})
		return
	}
	defer rows.Close()
	list := make([]map[string]any, 0)
	for rows.Next() {
		var id, name, apiURL, status, projID string
		var lastTest, lastSync sql.NullTime
		var created time.Time
		if rows.Scan(&id, &name, &apiURL, &status, &lastTest, &lastSync, &created, &projID) == nil {
			item := map[string]any{
				"id":         id,
				"name":       name,
				"api_url":    apiURL,
				"status":     status,
				"project_id": projID,
				"created_at": created,
			}
			if lastTest.Valid {
				item["last_test_at"] = lastTest.Time
			}
			if lastSync.Valid {
				item["last_sync_at"] = lastSync.Time
			}
			list = append(list, item)
		}
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{"connections": list, "items": list})
}

func (a *APIPlane) handleGetRemnawaveConnection(w http.ResponseWriter, r *http.Request, connID string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("remnawave.view") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission required"})
		return
	}
	var name, apiURL, status, projID string
	var lastTest, lastSync sql.NullTime
	var created time.Time
	err := a.db.QueryRowContext(r.Context(), `
		SELECT name, api_url, coalesce(status,'unknown'), last_test_at, last_sync_at, created_at, coalesce(project_id,'')
		FROM remnawave_connections WHERE id = $1`, connID,
	).Scan(&name, &apiURL, &status, &lastTest, &lastSync, &created, &projID)
	if errors.Is(err, sql.ErrNoRows) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "connection not found"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "connection lookup failed"})
		return
	}
	if !op.allowsResource(r, projID) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "project access denied"})
		return
	}
	out := map[string]any{
		"id":         connID,
		"name":       name,
		"api_url":    apiURL,
		"status":     status,
		"project_id": projID,
		"created_at": created,
	}
	if lastTest.Valid {
		out["last_test_at"] = lastTest.Time
	}
	if lastSync.Valid {
		out["last_sync_at"] = lastSync.Time
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, out)
}

func (a *APIPlane) requireConnectionRead(w http.ResponseWriter, r *http.Request, id string) bool {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return false
	}
	if !op.Can("remnawave.view") {
		writeJSON(w, 403, map[string]string{"error": "permission required"})
		return false
	}
	var projectID string
	if err := a.db.QueryRowContext(r.Context(), `SELECT coalesce(project_id,'') FROM remnawave_connections WHERE id=$1`, id).Scan(&projectID); err != nil || !op.allowsResource(r, projectID) {
		writeJSON(w, 404, map[string]string{"error": "connection unavailable"})
		return false
	}
	return true
}
func (a *APIPlane) handleRemnawaveRuntime(w http.ResponseWriter, r *http.Request, connID string) {
	if !a.requireConnectionRead(w, r, connID) {
		return
	}
	var execMode, st, composeFile, projDir, projName, pgCont, pgDB, pgUser, pgHost, dbSrc, appRaw, lastErr string
	var pgPort int
	var discAt sql.NullTime
	err := a.db.QueryRowContext(r.Context(), `
		SELECT coalesce(execution_mode,''), coalesce(status,'unknown'), coalesce(compose_file,''),
		       coalesce(project_dir,''), coalesce(project_name,''), coalesce(postgres_container,''),
		       coalesce(postgres_database,''), coalesce(postgres_username,''), coalesce(postgres_host,''),
		       coalesce(postgres_port,5432), coalesce(database_source_container,''),
		       coalesce(app_containers_json::text,'[]'), discovered_at, coalesce(last_error,'')
		FROM remnawave_runtimes WHERE connection_id = $1`, connID,
	).Scan(&execMode, &st, &composeFile, &projDir, &projName, &pgCont, &pgDB, &pgUser, &pgHost, &pgPort, &dbSrc, &appRaw, &discAt, &lastErr)
	w.Header().Set("X-Axottle-Engine", "native-go")
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"connection_id":  connID,
			"status":         "connected",
			"execution_mode": "api",
			"app_containers": []any{},
		})
		return
	}
	apps := []any{}
	_ = json.Unmarshal([]byte(appRaw), &apps)
	out := map[string]any{
		"connection_id":             connID,
		"execution_mode":            execMode,
		"status":                    st,
		"compose_file":              composeFile,
		"project_dir":               projDir,
		"project_name":              projName,
		"postgres_container":        pgCont,
		"postgres_database":         pgDB,
		"postgres_username":         pgUser,
		"postgres_host":             pgHost,
		"postgres_port":             pgPort,
		"database_source_container": dbSrc,
		"app_containers":            apps,
		"last_error":                lastErr,
	}
	if discAt.Valid {
		out["discovered_at"] = discAt.Time
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *APIPlane) handleRemnawaveUserSync(w http.ResponseWriter, r *http.Request, connID string) {
	if !a.requireConnectionRead(w, r, connID) {
		return
	}
	var fullInt, actInt, totalUsers, activeUsers int
	var partialEn bool
	var totAt, actAt, listAt, attAt sql.NullTime
	var lastErr string
	err := a.db.QueryRowContext(r.Context(), `
		SELECT full_interval_hours, partial_enabled, active_interval_hours,
		       total_users, active_users, total_synced_at, active_synced_at,
		       list_synced_at, coalesce(last_error,''), last_attempt_at
		FROM remnawave_user_sync WHERE connection_id = $1`, connID,
	).Scan(&fullInt, &partialEn, &actInt, &totalUsers, &activeUsers, &totAt, &actAt, &listAt, &lastErr, &attAt)
	if err != nil {
		_ = a.db.QueryRowContext(r.Context(), `SELECT count(*) FROM remnawave_users_snapshot WHERE connection_id = $1`, connID).Scan(&totalUsers)
		w.Header().Set("X-Axottle-Engine", "native-go")
		writeJSON(w, http.StatusOK, map[string]any{
			"connection_id": connID,
			"total_users":   totalUsers,
			"users_count":   totalUsers,
			"active_users":  0,
			"status":        "idle",
		})
		return
	}
	out := map[string]any{
		"connection_id":         connID,
		"full_interval_hours":   fullInt,
		"partial_enabled":       partialEn,
		"active_interval_hours": actInt,
		"total_users":           totalUsers,
		"users_count":           totalUsers,
		"active_users":          activeUsers,
		"last_error":            lastErr,
		"status":                "idle",
	}
	if totAt.Valid {
		out["total_synced_at"] = totAt.Time
	}
	if actAt.Valid {
		out["active_synced_at"] = actAt.Time
	}
	if listAt.Valid {
		out["list_synced_at"] = listAt.Time
	}
	if attAt.Valid {
		out["last_attempt_at"] = attAt.Time
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, out)
}
