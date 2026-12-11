package nativeengine

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strings"
	"time"
)

// handleRealDBSubsystems serves real Postgres-backed data and mutations for
// security profiles, detectors, egress guard, Cloudflare & Telegram integrations,
// anti-abuse policy/incidents/signals/identities, provider bundles, agent update
// rollouts, persisted health settings, support settings, and telepurte state.
func (a *APIPlane) handleRealDBSubsystems(w http.ResponseWriter, r *http.Request) bool {
	p := r.URL.Path
	switch {
	// --- Security Profiles (real 3 rows in security_profiles) ---
	case p == "/api/v1/security-profiles":
		if r.Method == http.MethodGet {
			a.handleListSecurityProfiles(w, r)
			return true
		}
		if r.Method == http.MethodPost {
			a.handleCreateSecurityProfile(w, r)
			return true
		}
	case strings.HasPrefix(p, "/api/v1/security-profiles/"):
		id := strings.TrimPrefix(p, "/api/v1/security-profiles/")
		if !strings.Contains(id, "/") && agentIDPattern.MatchString(id) {
			if r.Method == http.MethodPatch || r.Method == http.MethodPut {
				a.handleUpdateSecurityProfile(w, r, id)
				return true
			}
			if r.Method == http.MethodDelete {
				a.handleDeleteSecurityProfile(w, r, id)
				return true
			}
		}

	// --- Security Detectors & Egress (real 162 + 28 rows) ---
	case r.Method == http.MethodGet && p == "/api/v1/security/detectors/status":
		a.handleListSecurityDetectors(w, r)
		return true
	case r.Method == http.MethodGet && p == "/api/v1/security/egress/status":
		a.handleListSecurityEgressStatus(w, r)
		return true
	case r.Method == http.MethodGet && p == "/api/v1/security/dangerous-ports/catalog":
		a.handleDangerousPortsCatalog(w, r)
		return true

	// --- Cloudflare Integrations (real 4 verified zones in integrations table) ---
	case p == "/api/v1/integrations/cloudflare":
		if r.Method == http.MethodGet {
			a.handleListCloudflareIntegrations(w, r)
			return true
		}
		if r.Method == http.MethodPost {
			a.handleCreateCloudflareIntegration(w, r)
			return true
		}
	case strings.HasPrefix(p, "/api/v1/integrations/cloudflare/"):
		rest := strings.TrimPrefix(p, "/api/v1/integrations/cloudflare/")
		parts := strings.Split(rest, "/")
		if len(parts) == 1 && agentIDPattern.MatchString(parts[0]) && r.Method == http.MethodDelete {
			a.handleDeleteCloudflareIntegration(w, r, parts[0])
			return true
		}

	// --- Persisted Health Settings (system_settings key='health.settings') ---
	case p == "/api/v1/health/settings":
		if r.Method == http.MethodGet {
			a.handleGetHealthSettings(w, r)
			return true
		}
		if r.Method == http.MethodPatch || r.Method == http.MethodPut {
			a.handleUpdateHealthSettings(w, r)
			return true
		}

	// --- Anti-Abuse (real abuse_policy, abuse_incidents, abuse_signals, service_identities) ---
	case p == "/api/v1/abuse/policy":
		if r.Method == http.MethodGet {
			a.handleGetAbusePolicy(w, r)
			return true
		}
		if r.Method == http.MethodPut || r.Method == http.MethodPatch {
			a.handleUpdateAbusePolicy(w, r)
			return true
		}
	case r.Method == http.MethodGet && p == "/api/v1/abuse/incidents":
		a.handleListAbuseIncidents(w, r)
		return true
	case strings.HasPrefix(p, "/api/v1/abuse/incidents/"):
		rest := strings.TrimPrefix(p, "/api/v1/abuse/incidents/")
		parts := strings.Split(rest, "/")
		if len(parts) >= 1 && agentIDPattern.MatchString(parts[0]) {
			if len(parts) == 1 && r.Method == http.MethodGet {
				a.handleGetAbuseIncident(w, r, parts[0])
				return true
			}
			if (len(parts) == 1 && (r.Method == http.MethodPatch || r.Method == http.MethodPut)) ||
				(len(parts) == 2 && r.Method == http.MethodPost && (parts[1] == "close" || parts[1] == "dismiss" || parts[1] == "resolve")) {
				a.handleCloseAbuseIncident(w, r, parts[0])
				return true
			}
		}
	case r.Method == http.MethodGet && p == "/api/v1/abuse/signals":
		a.handleListAbuseSignals(w, r)
		return true
	case r.Method == http.MethodGet && p == "/api/v1/abuse/service-identities":
		a.handleListServiceIdentities(w, r)
		return true
	case r.Method == http.MethodGet && p == "/api/v1/abuse/summary":
		a.handleAbuseSummary(w, r)
		return true

	// --- Provider Bundles (real 47 rows in provider_bundles) ---
	case r.Method == http.MethodGet && p == "/api/v1/providers/bundles":
		a.handleListProviderBundles(w, r)
		return true

	// Fork rollouts use the signed node schedule, separately from Engine jobs.
	case r.Method == http.MethodPost && p == "/api/v1/agent/update-rollouts":
		a.createRollout(w, r)
		return true
	case r.Method == http.MethodGet && p == "/api/v1/agent/update-rollouts":
		a.handleListAgentRollouts(w, r)
		return true
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/api/v1/agent/update-rollouts/"):
		rid := strings.TrimPrefix(p, "/api/v1/agent/update-rollouts/")
		if !strings.Contains(rid, "/") && agentIDPattern.MatchString(rid) {
			a.handleGetAgentRollout(w, r, rid)
			return true
		}

	// --- Real Telepurte & Support Settings from Postgres ---
	case r.Method == http.MethodGet && (p == "/api/v1/telepurte/installation" || p == "/api/v1/telepurte/setup"):
		a.handleGetTelepurteState(w, r)
		return true
	case p == "/api/v1/support/settings":
		if a.HasEngine {
			return false
		}
		if r.Method == http.MethodGet {
			a.handleGetSupportSettings(w, r)
			return true
		}
	}
	return false
}

func (a *APIPlane) handleListSecurityProfiles(w http.ResponseWriter, r *http.Request) {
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
		SELECT id, name, coalesce(description,''), is_default, coalesce(builtin_key,''), coalesce(modules_json::text,'{}'), created_at, updated_at
		FROM security_profiles
		WHERE ($1 = '' OR project_id IS NULL OR project_id = '' OR project_id = $1)
		ORDER BY is_default DESC, name ASC`, pid)
	list := make([]map[string]any, 0)
	if err == nil {
		for rows.Next() {
			var id, name, desc, bkey, modRaw string
			var isDef bool
			var cr, up time.Time
			if rows.Scan(&id, &name, &desc, &isDef, &bkey, &modRaw, &cr, &up) == nil {
				mods := map[string]any{}
				_ = json.Unmarshal([]byte(modRaw), &mods)
				list = append(list, map[string]any{
					"id": id, "name": name, "description": desc, "is_default": isDef,
					"builtin_key": bkey, "modules": mods, "created_at": cr, "updated_at": up,
				})
			}
		}
		_ = rows.Close()
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{"profiles": list, "items": list, "count": len(list)})
}

func (a *APIPlane) handleCreateSecurityProfile(w http.ResponseWriter, r *http.Request) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("settings.manage") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission required"})
		return
	}
	pid, allowed := a.requireProject(w, r, op)
	if !allowed {
		return
	}
	var req struct {
		Name        string         `json:"name"`
		Description string         `json:"description"`
		Modules     map[string]any `json:"modules"`
	}
	if err := decodeJSONLimit(r, &req, 64<<10); err != nil || strings.TrimSpace(req.Name) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "name is required"})
		return
	}
	id := randomHex(8)
	modBytes, _ := json.Marshal(req.Modules)
	if len(modBytes) == 0 || string(modBytes) == "null" {
		modBytes = []byte("{}")
	}
	_, err := a.db.ExecContext(r.Context(), `
		INSERT INTO security_profiles (id, name, description, is_default, modules_json, project_id, created_at, updated_at)
		VALUES ($1, $2, $3, false, $4::jsonb, NULLIF($5,''), now(), now())`,
		id, strings.TrimSpace(req.Name), req.Description, string(modBytes), pid)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "create profile failed"})
		return
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusCreated, map[string]any{"id": id, "name": strings.TrimSpace(req.Name), "description": req.Description, "modules": req.Modules})
}

func (a *APIPlane) handleUpdateSecurityProfile(w http.ResponseWriter, r *http.Request, id string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("settings.manage") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission required"})
		return
	}
	var body map[string]any
	if err := decodeJSONLimit(r, &body, 64<<10); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
		return
	}
	var modRaw string
	if m, ok := body["modules"].(map[string]any); ok {
		b, _ := json.Marshal(m)
		modRaw = string(b)
	}
	result, err := a.db.ExecContext(r.Context(), `
		UPDATE security_profiles
		SET name = CASE WHEN $2 <> '' THEN $2 ELSE name END,
		    description = CASE WHEN $3 THEN $4 ELSE description END,
		    modules_json = CASE WHEN $5 <> '' THEN $5::jsonb ELSE modules_json END,
		    updated_at = now()
		WHERE id = $1`, id, strField(body, "name"), hasKey(body, "description"), strField(body, "description"), modRaw)
	if !changedRow(w, result, err) {
		return
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id})
}

func (a *APIPlane) handleDeleteSecurityProfile(w http.ResponseWriter, r *http.Request, id string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("settings.manage") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission required"})
		return
	}
	var protected bool
	err := a.db.QueryRowContext(r.Context(), `WITH target AS (SELECT is_default AS protected FROM security_profiles WHERE id=$1 FOR UPDATE),
 removed AS (DELETE FROM security_profiles WHERE id=$1 AND NOT (SELECT protected FROM target) RETURNING 1)
 SELECT protected FROM target WHERE protected OR EXISTS(SELECT 1 FROM removed)`, id).Scan(&protected)
	if errors.Is(err, sql.ErrNoRows) {
		writeJSON(w, 404, map[string]string{"error": "resource not found"})
		return
	}
	if err != nil {
		storageFailure(w)
		return
	}
	if protected {
		writeJSON(w, 409, map[string]string{"error": "default profile is protected"})
		return
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id})
}

func (a *APIPlane) handleListSecurityDetectors(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireOperator(w, r); !ok {
		return
	}
	nodeID := strings.TrimSpace(r.URL.Query().Get("node_id"))
	rows, err := a.db.QueryContext(r.Context(), `
		SELECT d.node_id, coalesce(n.name,''), d.detector_id, coalesce(d.status,'unknown'), coalesce(d.reason,''),
		       coalesce(d.required_capabilities::text,'[]'), coalesce(d.present_capabilities::text,'[]'),
		       d.last_sample_at, coalesce(d.last_error,''), d.updated_at
		FROM security_detector_status d
		LEFT JOIN nodes n ON n.id = d.node_id
		WHERE ($1 = '' OR d.node_id = $1)
		ORDER BY n.name ASC, d.detector_id ASC LIMIT 300`, nodeID)
	list := make([]map[string]any, 0)
	if err == nil {
		for rows.Next() {
			var nid, nname, detID, st, reason, reqRaw, presRaw, lastErr string
			var sampleAt sql.NullTime
			var up time.Time
			if rows.Scan(&nid, &nname, &detID, &st, &reason, &reqRaw, &presRaw, &sampleAt, &lastErr, &up) == nil {
				reqC := []any{}
				presC := []any{}
				_ = json.Unmarshal([]byte(reqRaw), &reqC)
				_ = json.Unmarshal([]byte(presRaw), &presC)
				item := map[string]any{
					"node_id": nid, "node_name": nname, "detector_id": detID, "status": st,
					"reason": reason, "required_capabilities": reqC, "present_capabilities": presC,
					"last_error": lastErr, "updated_at": up,
				}
				if sampleAt.Valid {
					item["last_sample_at"] = sampleAt.Time
				}
				list = append(list, item)
			}
		}
		_ = rows.Close()
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{"detectors": list, "items": list, "count": len(list)})
}

func (a *APIPlane) handleListSecurityEgressStatus(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireOperator(w, r); !ok {
		return
	}
	rows, err := a.db.QueryContext(r.Context(), `
		SELECT s.node_id, coalesce(n.name,''), s.protection, s.capability, s.configured, s.live,
		       coalesce(s.status,'unknown'), coalesce(s.reason,''), coalesce(s.details_json::text,'{}'), s.checked_at
		FROM security_apply_state s
		LEFT JOIN nodes n ON n.id = s.node_id
		WHERE s.protection = 'egress_guard'
		ORDER BY n.name ASC`)
	list := make([]map[string]any, 0)
	if err == nil {
		for rows.Next() {
			var nid, nname, prot, st, reason, detRaw string
			var capOK, cfgOK, liveOK bool
			var ts sql.NullTime
			if rows.Scan(&nid, &nname, &prot, &capOK, &cfgOK, &liveOK, &st, &reason, &detRaw, &ts) == nil {
				det := map[string]any{}
				_ = json.Unmarshal([]byte(detRaw), &det)
				item := map[string]any{
					"node_id": nid, "node_name": nname, "protection": prot,
					"capability": capOK, "configured": cfgOK, "live": liveOK,
					"status": st, "reason": reason, "details": det,
				}
				if ts.Valid {
					item["checked_at"] = ts.Time
				}
				list = append(list, item)
			}
		}
		_ = rows.Close()
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{"nodes": list, "items": list, "status": "ok"})
}

func (a *APIPlane) handleDangerousPortsCatalog(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireOperator(w, r); !ok {
		return
	}
	ports := []map[string]any{
		{"port": 25, "protocol": "tcp", "service": "SMTP", "risk": "high", "description": "Outgoing spam / mail relay"},
		{"port": 465, "protocol": "tcp", "service": "SMTPS", "risk": "medium", "description": "Encrypted SMTP submission"},
		{"port": 587, "protocol": "tcp", "service": "SMTP Submission", "risk": "medium", "description": "Mail submission"},
		{"port": 2525, "protocol": "tcp", "service": "Alt SMTP", "risk": "medium", "description": "Alternate mail relay"},
		{"port": 23, "protocol": "tcp", "service": "Telnet", "risk": "high", "description": "Cleartext remote shell"},
		{"port": 445, "protocol": "tcp", "service": "SMB", "risk": "high", "description": "Windows file sharing"},
		{"port": 3389, "protocol": "tcp", "service": "RDP", "risk": "medium", "description": "Remote Desktop"},
		{"port": 19, "protocol": "udp", "service": "Chargen", "risk": "high", "description": "UDP amplification vector"},
		{"port": 1900, "protocol": "udp", "service": "SSDP", "risk": "high", "description": "UDP amplification vector"},
		{"port": 11211, "protocol": "udp", "service": "Memcached", "risk": "high", "description": "UDP amplification vector"},
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{"ports": ports, "items": ports})
}

func (a *APIPlane) handleListCloudflareIntegrations(w http.ResponseWriter, r *http.Request) {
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
		SELECT id, name, coalesce(status,'unknown'), coalesce(root_domain,''), coalesce(zone_id,''),
		       coalesce(config_json::text,'{}'), last_tested_at, coalesce(last_test_message,''), created_at, updated_at
		FROM integrations
		WHERE type = 'cloudflare' AND ($1 = '' OR project_id IS NULL OR project_id = '' OR project_id = $1)
		ORDER BY created_at ASC`, pid)
	list := make([]map[string]any, 0)
	if err == nil {
		for rows.Next() {
			var id, name, st, rdom, zid, cfgRaw, msg string
			var tested sql.NullTime
			var cr, up time.Time
			if rows.Scan(&id, &name, &st, &rdom, &zid, &cfgRaw, &tested, &msg, &cr, &up) == nil {
				cfg := map[string]any{}
				_ = json.Unmarshal([]byte(cfgRaw), &cfg)
				item := map[string]any{
					"id": id, "type": "cloudflare", "name": name, "status": st,
					"root_domain": rdom, "zone_id": zid, "config": cfg,
					"last_test_message": msg, "created_at": cr, "updated_at": up,
				}
				if tested.Valid {
					item["last_tested_at"] = tested.Time
				}
				list = append(list, item)
			}
		}
		_ = rows.Close()
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{
		"configured":   len(list) > 0,
		"enabled":      len(list) > 0,
		"integrations": list,
		"zones":        list,
		"items":        list,
		"count":        len(list),
	})
}

func (a *APIPlane) handleCreateCloudflareIntegration(w http.ResponseWriter, r *http.Request) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("settings.manage") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission required"})
		return
	}
	pid, allowed := a.requireProject(w, r, op)
	if !allowed {
		return
	}
	var req struct {
		Name       string `json:"name"`
		RootDomain string `json:"root_domain"`
		ZoneID     string `json:"zone_id"`
	}
	if err := decodeJSONLimit(r, &req, 32<<10); err != nil || strings.TrimSpace(req.RootDomain) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "root_domain is required"})
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = strings.TrimSpace(req.RootDomain)
	}
	id := "cf_" + randomHex(12)
	cfg, _ := json.Marshal(map[string]any{"root_domain": strings.TrimSpace(req.RootDomain), "zone_id": strings.TrimSpace(req.ZoneID)})
	_, err := a.db.ExecContext(r.Context(), `
		INSERT INTO integrations (id, type, name, config_json, status, root_domain, zone_id, project_id, created_at, updated_at)
		VALUES ($1, 'cloudflare', $2, $3::jsonb, 'configured', $4, $5, NULLIF($6,''), now(), now())`,
		id, name, string(cfg), strings.TrimSpace(req.RootDomain), strings.TrimSpace(req.ZoneID), pid)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "save integration failed"})
		return
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusCreated, map[string]any{"id": id, "name": name, "root_domain": req.RootDomain, "zone_id": req.ZoneID, "status": "configured"})
}

func (a *APIPlane) handleDeleteCloudflareIntegration(w http.ResponseWriter, r *http.Request, id string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("settings.manage") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission required"})
		return
	}
	result, err := a.db.ExecContext(r.Context(), `DELETE FROM integrations WHERE id = $1 AND type = 'cloudflare'`, id)
	if !changedRow(w, result, err) {
		return
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id})
}

func defaultHealthSettings() map[string]any {
	return map[string]any{
		"enabled":                    true,
		"scheduler_enabled":          true,
		"node_reachability_interval": 60,
		"node_service_interval":      120,
		"unit_synthetic_interval":    300,
		"ai_trigger_policy":          "disabled",
		"metrics_retention_days":     7,
		"notification_channels":      []any{},
	}
}

func (a *APIPlane) handleGetHealthSettings(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireOperator(w, r); !ok {
		return
	}
	out := defaultHealthSettings()
	var raw []byte
	err := a.db.QueryRowContext(r.Context(), `SELECT value_json FROM system_settings WHERE key='health.settings'`).Scan(&raw)
	if err == nil {
		err = json.Unmarshal(raw, &out)
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		writeJSON(w, 503, map[string]string{"error": "health settings unavailable"})
		return
	}
	if _, ok := out["notification_channels"].([]any); !ok {
		out["notification_channels"] = []any{}
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, out)
}

func (a *APIPlane) handleUpdateHealthSettings(w http.ResponseWriter, r *http.Request) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("settings.manage") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission required"})
		return
	}
	var body map[string]any
	if err := decodeJSONLimit(r, &body, 32<<10); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
		return
	}
	if body == nil {
		writeJSON(w, 400, map[string]string{"error": "expected settings object"})
		return
	}
	if channels, exists := body["notification_channels"]; exists {
		if _, ok := channels.([]any); !ok {
			writeJSON(w, 400, map[string]string{"error": "notification_channels must be an array"})
			return
		}
	}
	defaults, _ := json.Marshal(defaultHealthSettings())
	patch, _ := json.Marshal(body)
	var saved json.RawMessage
	ctx := r.Context()
	err := a.db.QueryRowContext(ctx, `WITH saved AS (
		INSERT INTO system_settings(key,value_json,updated_at) VALUES('health.settings',$1::jsonb||$2::jsonb,now())
		ON CONFLICT(key) DO UPDATE SET value_json=$1::jsonb||system_settings.value_json||$2::jsonb,updated_at=now() RETURNING value_json
	), audited AS (
		INSERT INTO audit_log(actor_type,actor_id,action,resource_type,resource_id,resource_name,summary,status,metadata_json)
		SELECT 'admin',$3,'health.settings.update','settings','health.settings','Health-политика','Обновлена политика проверок здоровья','ok','{}'::jsonb FROM saved
	) SELECT value_json FROM saved`, string(defaults), string(patch), op.Username).Scan(&saved)
	if err != nil {
		writeJSON(w, 503, map[string]string{"error": "failed to persist health settings"})
		return
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, 200, saved)
}

func (a *APIPlane) handleGetAbusePolicy(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireOperator(w, r); !ok {
		return
	}
	pol := map[string]any{
		"mode":                                         "require_confirmation",
		"gc_idle_sec":                                  14400,
		"evidence_retention_days":                      30,
		"telegram_alerts_enabled":                      false,
		"auto_limit_enabled":                           false,
		"auto_quarantine_enabled":                      false,
		"auto_disable_user_enabled":                    false,
		"max_auto_slowdown_minutes":                    240,
		"min_allowed_rate_kbps":                        512,
		"detector_interval_sec":                        86400,
		"e_agent_report_enabled":                       false,
		"require_confirmation_for_destructive_actions": true,
		"forbidden_actions":                            []string{"disable_user", "revoke_subscription"},
		"require_confirmation":                         []string{"temporary_slowdown", "soft_quarantine"},
		"bandwidth_thresholds":                         map[string]any{"spike_bps": 200000000, "window_sec": 300, "sustained_bps": 800000000},
		"conntrack_thresholds":                         map[string]any{"count": 5000},
		"signal_collector":                             map[string]any{"enabled": false, "privacy_mode": true, "evidence_retention_days": 30, "collection_window_seconds": 300, "max_unique_ports_per_window": 100, "max_new_connections_per_minute": 600, "max_unique_destinations_per_window": 250},
		"smtp_lockdown":                                map[string]any{"scope": "all_users", "action": "block", "enabled": false, "blocked_ports": []int{25, 465, 587, 2525}, "exceptions_users": []string{}, "exceptions_squads": []string{}},
		"port_scan_detection":                          map[string]any{"action": "temporary_slowdown", "enabled": false, "window_seconds": 300, "severity_threshold": "high", "unique_ips_threshold": 250, "unique_ports_threshold": 100, "new_connections_threshold": 600},
		"amplification_protection":                     map[string]any{"action": "temporary_slowdown", "enabled": false, "blocked_udp_ports": []int{19, 53, 123, 1900, 11211}, "udp_fanout_threshold": 300, "packet_rate_threshold": 10000, "unique_destination_threshold": 500},
		"botnet_detection":                             map[string]any{"action": "temporary_slowdown", "enabled": false, "score_threshold": 75, "threat_categories": []string{"mining_pool", "beacon", "malware_c2"}, "suspicious_port_patterns": []int{3333, 4444, 5555, 7777, 14444}, "suspicious_domain_patterns": []string{}},
		"proxy_resale_detection":                       map[string]any{"action": "request_e_report", "enabled": false, "max_asn_per_day": 6, "max_devices_per_user": 5, "max_countries_per_day": 4, "max_concurrent_ips_per_user": 8, "traffic_pattern_score_threshold": 80},
	}
	var raw []byte
	if err := a.db.QueryRowContext(r.Context(), `SELECT policy_json FROM abuse_policy ORDER BY id ASC LIMIT 1`).Scan(&raw); err == nil {
		saved := map[string]any{}
		if json.Unmarshal(raw, &saved) == nil {
			for k, v := range saved {
				pol[k] = v
			}
		}
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, pol)
}

func (a *APIPlane) handleUpdateAbusePolicy(w http.ResponseWriter, r *http.Request) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("settings.manage") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission required"})
		return
	}
	var body map[string]any
	if err := decodeJSONLimit(r, &body, 64<<10); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid abuse policy"})
		return
	}
	raw, _ := json.Marshal(body)
	_, err := a.db.ExecContext(r.Context(), `
		INSERT INTO abuse_policy (id, policy_json, updated_at, updated_by)
		VALUES (1, $1::jsonb, now(), $2)
		ON CONFLICT (id) DO UPDATE SET policy_json = EXCLUDED.policy_json, updated_at = now(), updated_by = EXCLUDED.updated_by`,
		string(raw), op.Username)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "save abuse policy failed"})
		return
	}
	a.recordAudit(r.Context(), op, "abuse.policy.update", "settings", "abuse_policy", "Anti-abuse", "Обновлена политика Anti-abuse", true)
	a.handleGetAbusePolicy(w, r)
}

func (a *APIPlane) handleListAbuseIncidents(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireOperator(w, r); !ok {
		return
	}
	stFilter := strings.TrimSpace(r.URL.Query().Get("status"))
	nodeFilter := strings.TrimSpace(r.URL.Query().Get("node"))
	if nodeFilter == "" {
		nodeFilter = strings.TrimSpace(r.URL.Query().Get("node_id"))
	}
	rows, err := a.db.QueryContext(r.Context(), `
		SELECT id, status, severity, coalesce(user_uuid,''), coalesce(user_username,''),
		       coalesce(node_id,''), coalesce(connection_unit_id,''), coalesce(title,''),
		       coalesce(summary,''), coalesce(trigger_type,''), coalesce(detected_by,''),
		       coalesce(evidence_json::text,'{}'), opened_at, resolved_at, updated_at
		FROM abuse_incidents
		WHERE ($1 = '' OR $1 = 'all' OR status = $1)
		  AND ($2 = '' OR node_id = $2)
		ORDER BY opened_at DESC LIMIT 100`, stFilter, nodeFilter)
	list := make([]map[string]any, 0)
	if err == nil {
		for rows.Next() {
			var id, st, sev, uUUID, uName, nid, cuID, title, summ, trig, detBy, evRaw string
			var opened, updated time.Time
			var resolved sql.NullTime
			if rows.Scan(&id, &st, &sev, &uUUID, &uName, &nid, &cuID, &title, &summ, &trig, &detBy, &evRaw, &opened, &resolved, &updated) == nil {
				ev := map[string]any{}
				_ = json.Unmarshal([]byte(evRaw), &ev)
				item := map[string]any{
					"id": id, "status": st, "severity": sev, "user_uuid": uUUID, "user_username": uName,
					"node_id": nid, "connection_unit_id": cuID, "title": title, "summary": summ,
					"trigger_type": trig, "detected_by": detBy, "evidence": ev,
					"opened_at": opened, "updated_at": updated,
				}
				if resolved.Valid {
					item["resolved_at"] = resolved.Time
				}
				list = append(list, item)
			}
		}
		_ = rows.Close()
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{"incidents": list, "items": list, "total": len(list)})
}

func (a *APIPlane) handleGetAbuseIncident(w http.ResponseWriter, r *http.Request, id string) {
	if _, ok := a.requireOperator(w, r); !ok {
		return
	}
	var st, sev, title, summ, trig, evRaw string
	var opened, updated time.Time
	err := a.db.QueryRowContext(r.Context(), `
		SELECT status, severity, coalesce(title,''), coalesce(summary,''), coalesce(trigger_type,''),
		       coalesce(evidence_json::text,'{}'), opened_at, updated_at
		FROM abuse_incidents WHERE id = $1`, id,
	).Scan(&st, &sev, &title, &summ, &trig, &evRaw, &opened, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "incident not found"})
		return
	}
	if err != nil {
		storageFailure(w)
		return
	}
	ev := map[string]any{}
	_ = json.Unmarshal([]byte(evRaw), &ev)
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{
		"id": id, "status": st, "severity": sev, "title": title, "summary": summ,
		"trigger_type": trig, "evidence": ev, "opened_at": opened, "updated_at": updated,
	})
}

func (a *APIPlane) handleCloseAbuseIncident(w http.ResponseWriter, r *http.Request, id string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	var body struct {
		Status string `json:"status"`
		Reason string `json:"reason"`
	}
	if r.ContentLength != 0 {
		if err := decodeJSONLimit(r, &body, 8<<10); err != nil {
			writeJSON(w, 400, map[string]string{"error": "invalid incident body"})
			return
		}
	}
	st := strings.TrimSpace(body.Status)
	if st == "" {
		st = "resolved"
	}
	result, err := a.db.ExecContext(r.Context(), `
		UPDATE abuse_incidents SET status = $2, closed_reason = $3, closed_by = $4, resolved_at = now(), updated_at = now()
		WHERE id = $1`, id, st, body.Reason, op.Username)
	if !changedRow(w, result, err) {
		return
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id, "status": st})
}

func (a *APIPlane) handleListAbuseSignals(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireOperator(w, r); !ok {
		return
	}
	rows, err := a.db.QueryContext(r.Context(), `
		SELECT id, detected_at, coalesce(source,''), coalesce(user_username,''), coalesce(node_id,''),
		       coalesce(signal_type,''), coalesce(severity,''), coalesce(metric_json::text,'{}'), coalesce(incident_id,'')
		FROM abuse_signals ORDER BY detected_at DESC LIMIT 100`)
	list := make([]map[string]any, 0)
	if err == nil {
		for rows.Next() {
			var id int64
			var dt time.Time
			var src, uname, nid, stype, sev, metRaw, incID string
			if rows.Scan(&id, &dt, &src, &uname, &nid, &stype, &sev, &metRaw, &incID) == nil {
				met := map[string]any{}
				_ = json.Unmarshal([]byte(metRaw), &met)
				list = append(list, map[string]any{
					"id": id, "detected_at": dt, "source": src, "user_username": uname,
					"node_id": nid, "signal_type": stype, "severity": sev, "metric": met, "incident_id": incID,
				})
			}
		}
		_ = rows.Close()
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{"signals": list, "items": list, "total": len(list)})
}

func (a *APIPlane) handleListServiceIdentities(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireOperator(w, r); !ok {
		return
	}
	rows, err := a.db.QueryContext(r.Context(), `
		SELECT id, coalesce(user_uuid,''), coalesce(username,''), coalesce(identity_class,''),
		       coalesce(service_role,''), coalesce(internal_squad_name,''), protected_from_auto_actions,
		       coalesce(status,'active'), created_at
		FROM service_identities ORDER BY created_at DESC LIMIT 100`)
	list := make([]map[string]any, 0)
	if err == nil {
		for rows.Next() {
			var id, uUUID, uname, cls, role, squad, st string
			var prot bool
			var cr time.Time
			if rows.Scan(&id, &uUUID, &uname, &cls, &role, &squad, &prot, &st, &cr) == nil {
				list = append(list, map[string]any{
					"id": id, "user_uuid": uUUID, "username": uname, "identity_class": cls,
					"service_role": role, "internal_squad_name": squad, "protected_from_auto_actions": prot,
					"status": st, "created_at": cr,
				})
			}
		}
		_ = rows.Close()
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{"identities": list, "service_identities": list, "items": list})
}

func (a *APIPlane) handleAbuseSummary(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireOperator(w, r); !ok {
		return
	}
	var openInc, totalInc, totalSig int
	_ = a.db.QueryRowContext(r.Context(), `SELECT count(*) FILTER (WHERE status = 'open'), count(*) FROM abuse_incidents`).Scan(&openInc, &totalInc)
	_ = a.db.QueryRowContext(r.Context(), `SELECT count(*) FROM abuse_signals`).Scan(&totalSig)
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{
		"open_incidents":  openInc,
		"total_incidents": totalInc,
		"signals_count":   totalSig,
		"summary":         map[string]any{"open": openInc, "total": totalInc, "signals": totalSig},
	})
}

func (a *APIPlane) handleListProviderBundles(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireOperator(w, r); !ok {
		return
	}
	rows, err := a.db.QueryContext(r.Context(), `
		SELECT id, name, coalesce(version,'1.0.0'), coalesce(author,''), coalesce(type,'provider'),
		       coalesce(capabilities_json::text,'{}'), coalesce(icon_url,''), coalesce(docs_url,''),
		       coalesce(status,'available'), coalesce(description,'')
		FROM provider_bundles ORDER BY name ASC`)
	list := make([]map[string]any, 0)
	seen := map[string]bool{}
	if err == nil {
		for rows.Next() {
			var id, name, ver, auth, typ, capsRaw, icon, docs, st, desc string
			if rows.Scan(&id, &name, &ver, &auth, &typ, &capsRaw, &icon, &docs, &st, &desc) == nil {
				caps := map[string]any{}
				_ = json.Unmarshal([]byte(capsRaw), &caps)
				seen[strings.ToLower(id)] = true
				list = append(list, map[string]any{
					"id": id, "name": name, "version": ver, "author": auth, "type": typ,
					"capabilities": caps, "icon_url": icon, "docs_url": docs, "status": st, "description": desc,
				})
			}
		}
		_ = rows.Close()
	}
	for _, p := range customHostingProviders {
		if seen[strings.ToLower(p.ID)] {
			continue
		}
		logo := ""
		if p.Domain != "" {
			logo = "https://www.google.com/s2/favicons?domain=" + p.Domain + "&sz=64"
		}
		list = append(list, map[string]any{
			"id": p.ID, "name": p.Name, "version": "1.0.0", "author": "looksmm", "type": "provider",
			"capabilities": map[string]any{"manual_vps": true}, "icon_url": logo, "docs_url": p.DocsURL,
			"status": "installed", "description": p.Name + " (" + p.Domain + ")",
		})
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{"bundles": list, "items": list, "count": len(list)})
}

// Engine history has no project_id. Only show orders whose complete set
// of nodes can still be attributed to the selected project.
const legacyRolloutScope = `EXISTS (
 SELECT 1 FROM agent_update_rollout_nodes r LEFT JOIN nodes n ON n.id=r.node_id
 WHERE r.rollout_id=job.id HAVING bool_and(n.project_id IS NOT DISTINCT FROM $1)
)`

func (a *APIPlane) handleListAgentRollouts(w http.ResponseWriter, r *http.Request) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	project, ok := a.requireProject(w, r, op)
	if !ok {
		return
	}
	list, err := a.listRollouts(r.Context(), project)
	if err != nil {
		storageFailure(w)
		return
	}
	rows, err := a.db.QueryContext(r.Context(), `
		SELECT id, coalesce(requested_version,''), coalesce(target_version,''), coalesce(status,''),
		       max_parallel, canary_size, stop_on_failure, coalesce(error_message,''),
		       coalesce(created_by,''), created_at, updated_at, finished_at
		FROM agent_update_rollouts job WHERE `+legacyRolloutScope+` ORDER BY created_at DESC LIMIT 30`, project)
	if err != nil {
		storageFailure(w)
		return
	}
	defer rows.Close()
	for rows.Next() {
		var id, reqV, tgtV, st, errMsg, by string
		var maxP, canS int
		var stopFail bool
		var cr, up time.Time
		var fin sql.NullTime
		if err := rows.Scan(&id, &reqV, &tgtV, &st, &maxP, &canS, &stopFail, &errMsg, &by, &cr, &up, &fin); err != nil {
			storageFailure(w)
			return
		}
		item := map[string]any{
			"id": id, "requested_version": reqV, "target_version": tgtV, "status": st,
			"max_parallel": maxP, "canary_size": canS, "stop_on_failure": stopFail,
			"error_message": errMsg, "created_by": by, "created_at": cr, "updated_at": up,
		}
		if fin.Valid {
			item["finished_at"] = fin.Time
		}
		list = append(list, item)
	}
	if rows.Err() != nil {
		storageFailure(w)
		return
	}
	_ = rows.Close()
	w.Header().Set("X-Axottle-Engine", "native-go")
	sort.SliceStable(list, func(i, j int) bool {
		return list[i]["created_at"].(time.Time).After(list[j]["created_at"].(time.Time))
	})
	if len(list) > 30 {
		list = list[:30]
	}
	writeJSON(w, http.StatusOK, map[string]any{"rollouts": list, "items": list})
}

func (a *APIPlane) handleGetAgentRollout(w http.ResponseWriter, r *http.Request, rid string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	project, ok := a.requireProject(w, r, op)
	if !ok {
		return
	}
	if strings.HasPrefix(rid, "fork_") {
		present, err := a.rolloutTable(r.Context())
		if err != nil {
			storageFailure(w)
			return
		}
		if !present {
			writeJSON(w, 404, map[string]string{"error": "rollout not found"})
			return
		}
		job, _, err := a.refreshRollout(r.Context(), project, rid, "", "")
		if errors.Is(err, sql.ErrNoRows) {
			writeJSON(w, 404, map[string]string{"error": "rollout not found"})
			return
		}
		if err != nil {
			storageFailure(w)
			return
		}
		writeJSON(w, 200, job.view())
		return
	}
	var reqV, tgtV, st, errMsg, by string
	var cr, up time.Time
	err := a.db.QueryRowContext(r.Context(), `
		SELECT coalesce(requested_version,''), coalesce(target_version,''), coalesce(status,''),
		       coalesce(error_message,''), coalesce(created_by,''), created_at, updated_at
		FROM agent_update_rollouts job WHERE job.id=$2 AND `+legacyRolloutScope, project, rid,
	).Scan(&reqV, &tgtV, &st, &errMsg, &by, &cr, &up)
	if errors.Is(err, sql.ErrNoRows) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "rollout not found"})
		return
	}
	if err != nil {
		storageFailure(w)
		return
	}
	nodes := make([]map[string]any, 0)
	rows, err := a.db.QueryContext(r.Context(), `
		SELECT r.node_id, coalesce(n.name,''), r.ordinal, coalesce(r.phase,''), coalesce(r.status,''), coalesce(r.reason,'')
		FROM agent_update_rollout_nodes r LEFT JOIN nodes n ON n.id = r.node_id
		WHERE r.rollout_id = $1 AND n.project_id=$2 ORDER BY r.ordinal ASC`, rid, project)
	if err != nil {
		storageFailure(w)
		return
	}
	defer rows.Close()
	for rows.Next() {
		var nid, nname, phase, nst, reason string
		var ord int
		if err := rows.Scan(&nid, &nname, &ord, &phase, &nst, &reason); err != nil {
			storageFailure(w)
			return
		}
		nodes = append(nodes, map[string]any{
			"node_id": nid, "node_name": nname, "ordinal": ord, "phase": phase, "status": nst, "reason": reason,
		})
	}
	if rows.Err() != nil {
		storageFailure(w)
		return
	}
	_ = rows.Close()
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{
		"id": rid, "requested_version": reqV, "target_version": tgtV, "status": st,
		"error_message": errMsg, "created_by": by, "created_at": cr, "updated_at": up, "nodes": nodes,
	})
}

func (a *APIPlane) handleGetTelepurteState(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireOperator(w, r); !ok {
		return
	}
	var opID, st, phase, errStr, ver string
	_ = a.db.QueryRowContext(r.Context(), `
		SELECT coalesce(operation_id,''), coalesce(status,'idle'), coalesce(phase,''), coalesce(error,''), coalesce(version,'')
		FROM telepurte_installation LIMIT 1`).Scan(&opID, &st, &phase, &errStr, &ver)
	if st == "" {
		st = "idle"
	}
	// Include real Cloudflare zones so Telepurte setup sees them.
	zones := make([]map[string]any, 0)
	if rows, err := a.db.QueryContext(r.Context(), `SELECT id, name, coalesce(root_domain,''), coalesce(zone_id,'') FROM integrations WHERE type = 'cloudflare'`); err == nil {
		for rows.Next() {
			var id, name, rdom, zid string
			if rows.Scan(&id, &name, &rdom, &zid) == nil {
				zones = append(zones, map[string]any{"id": id, "name": name, "root_domain": rdom, "zone_id": zid})
			}
		}
		_ = rows.Close()
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled":          ver != "",
		"installed":        ver != "",
		"status":           st,
		"installation":     map[string]any{"operation_id": opID, "status": st, "phase": phase, "error": errStr, "version": ver},
		"nodes":            []any{},
		"cloudflare_zones": zones,
	})
}

func (a *APIPlane) handleGetSupportSettings(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireOperator(w, r); !ok {
		return
	}
	var enabled, onboarding, incidents bool
	var uiMode, tz, aiMode string
	err := a.db.QueryRowContext(r.Context(), `
		SELECT enabled, coalesce(primary_operator_ui,'panel'), coalesce(timezone,'UTC'),
		       coalesce(ai_mode,'off'), onboarding_completed, incidents_enabled
		FROM support_settings ORDER BY id ASC LIMIT 1`,
	).Scan(&enabled, &uiMode, &tz, &aiMode, &onboarding, &incidents)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		storageFailure(w)
		return
	}
	if err != nil {
		uiMode, tz, aiMode = "panel", "UTC", "off"
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled":              enabled,
		"primary_operator_ui":  uiMode,
		"timezone":             tz,
		"ai_mode":              aiMode,
		"onboarding_completed": onboarding,
		"incidents_enabled":    incidents,
	})
}
