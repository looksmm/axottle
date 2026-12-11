package nativeengine

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

// handleRealHealthAndFlows serves real Postgres-backed health actions (list/get/
// dismiss/execute), health recheck, destination failure windows, per-unit
// diagnostics/timeline/bscheck-reports, connection-unit generated components,
// discard-draft & version rollback, and live Remnawave sync.
func (a *APIPlane) handleRealHealthAndFlows(w http.ResponseWriter, r *http.Request) bool {
	p := r.URL.Path

	switch {
	// --- Health Actions (real 23 rows in health_actions) ---
	case r.Method == http.MethodGet && p == "/api/v1/health/actions":
		a.handleListHealthActions(w, r)
		return true
	case strings.HasPrefix(p, "/api/v1/health/actions/"):
		rest := strings.TrimPrefix(p, "/api/v1/health/actions/")
		parts := strings.Split(rest, "/")
		if len(parts) >= 1 && agentIDPattern.MatchString(parts[0]) {
			actID := parts[0]
			if len(parts) == 1 && r.Method == http.MethodGet {
				a.handleGetHealthAction(w, r, actID)
				return true
			}
			if len(parts) == 2 && r.Method == http.MethodPost {
				switch parts[1] {
				case "dismiss":
					a.handleDismissHealthAction(w, r, actID)
					return true
				case "execute":
					a.handleExecuteHealthAction(w, r, actID)
					return true
				}
			}
		}

	// --- Health Recheck ---
	case r.Method == http.MethodPost && p == "/api/v1/health/recheck":
		a.handleHealthRecheck(w, r)
		return true

	// --- Destination Failures (real 233 rows in flow_destination_failure_windows) ---
	case r.Method == http.MethodGet && p == "/api/v1/health/destination-failures":
		a.handleRealDestinationFailures(w, r, "")
		return true

	// --- Per-unit Health sub-views ---
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/api/v1/health/connection-units/"):
		rest := strings.TrimPrefix(p, "/api/v1/health/connection-units/")
		parts := strings.Split(rest, "/")
		if len(parts) == 2 && agentIDPattern.MatchString(parts[0]) {
			unitID := parts[0]
			switch parts[1] {
			case "destination-failures":
				a.handleRealDestinationFailures(w, r, unitID)
				return true
			case "diagnostics":
				a.handleUnitDiagnostics(w, r, unitID)
				return true
			case "timeline":
				a.handleUnitTimeline(w, r, unitID)
				return true
			case "bscheck-reports":
				a.handleUnitBSCheckReports(w, r, unitID)
				return true
			}
		}

	// --- Connection-Unit components, discard-draft, rollback ---
	case strings.HasPrefix(p, "/api/v1/connection-units/"):
		rest := strings.TrimPrefix(p, "/api/v1/connection-units/")
		parts := strings.Split(rest, "/")
		if len(parts) == 2 && agentIDPattern.MatchString(parts[0]) {
			unitID := parts[0]
			switch {
			case parts[1] == "components" && r.Method == http.MethodGet:
				a.handleGetUnitComponents(w, r, unitID)
				return true
			case parts[1] == "discard-draft" && r.Method == http.MethodPost:
				a.handleDiscardUnitDraft(w, r, unitID)
				return true
			case parts[1] == "rollback" && r.Method == http.MethodPost:
				a.handleRollbackUnitVersion(w, r, unitID)
				return true
			}
		}

	// --- Live Remnawave Sync ---
	case r.Method == http.MethodPost && strings.HasPrefix(p, "/api/v1/remnawave/connections/"):
		rest := strings.TrimPrefix(p, "/api/v1/remnawave/connections/")
		parts := strings.Split(rest, "/")
		if len(parts) == 2 && agentIDPattern.MatchString(parts[0]) && parts[1] == "sync" {
			a.handleRemnawaveSync(w, r, parts[0])
			return true
		}
	}

	return false
}

func scanHealthAction(s taskScanner) (map[string]any, error) {
	var id, targetType, targetID, actionType, status, riskLevel, estImpact, capReq, metaRaw, linkedTask, errMsg, createdBy string
	var reqConf bool
	var createdAt, updatedAt time.Time
	var executedAt sql.NullTime
	if err := s.Scan(
		&id, &targetType, &targetID, &actionType, &status, &reqConf, &riskLevel,
		&estImpact, &capReq, &metaRaw, &linkedTask, &errMsg, &createdBy,
		&createdAt, &updatedAt, &executedAt,
	); err != nil {
		return nil, err
	}
	meta := map[string]any{}
	_ = json.Unmarshal([]byte(metaRaw), &meta)
	item := map[string]any{
		"id":                    id,
		"target_type":           targetType,
		"target_id":             targetID,
		"action_type":           actionType,
		"status":                status,
		"requires_confirmation": reqConf,
		"risk_level":            riskLevel,
		"estimated_impact":      estImpact,
		"capability_required":   capReq,
		"metadata":              meta,
		"linked_task_id":        linkedTask,
		"error_message":         errMsg,
		"created_by":            createdBy,
		"created_at":            createdAt,
		"updated_at":            updatedAt,
	}
	if executedAt.Valid {
		item["executed_at"] = executedAt.Time
	}
	return item, nil
}

const healthActionInProject = `EXISTS (
	SELECT 1 FROM nodes n WHERE health_actions.target_type='node' AND n.id=health_actions.target_id AND n.project_id=$1
	UNION ALL SELECT 1 FROM connection_bundles b WHERE health_actions.target_type IN ('flow','connection_unit','bundle') AND b.id=health_actions.target_id AND b.project_id=$1
)`

func (a *APIPlane) handleListHealthActions(w http.ResponseWriter, r *http.Request) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	pid, allowed := a.requireProject(w, r, op)
	if !allowed {
		return
	}
	q := r.URL.Query()
	tType := strings.TrimSpace(q.Get("target_type"))
	tID := strings.TrimSpace(q.Get("target_id"))
	st := strings.TrimSpace(q.Get("status"))
	rows, err := a.db.QueryContext(r.Context(), `
		SELECT id, coalesce(target_type,''), coalesce(target_id,''), coalesce(action_type,''),
		       coalesce(status,'proposed'), requires_confirmation, coalesce(risk_level,'low'),
		       coalesce(estimated_impact,''), coalesce(capability_required,''),
		       coalesce(metadata_json::text,'{}'), coalesce(linked_task_id,''),
		       coalesce(error_message,''), coalesce(created_by,''),
		       created_at, updated_at, executed_at
		FROM health_actions
		WHERE `+healthActionInProject+` AND ($2 = '' OR target_type = $2)
		  AND ($3 = '' OR target_id = $3)
		  AND ($4 = '' OR $4 = 'all' OR status = $4)
		ORDER BY created_at DESC LIMIT 100`, pid, tType, tID, st)
	list := make([]map[string]any, 0)
	if err == nil {
		for rows.Next() {
			if item, err := scanHealthAction(rows); err == nil {
				list = append(list, item)
			}
		}
		_ = rows.Close()
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{"actions": list, "items": list, "total": len(list)})
}

func (a *APIPlane) handleGetHealthAction(w http.ResponseWriter, r *http.Request, actID string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	pid, allowed := a.requireProject(w, r, op)
	if !allowed {
		return
	}
	row := a.db.QueryRowContext(r.Context(), `
		SELECT id, coalesce(target_type,''), coalesce(target_id,''), coalesce(action_type,''),
		       coalesce(status,'proposed'), requires_confirmation, coalesce(risk_level,'low'),
		       coalesce(estimated_impact,''), coalesce(capability_required,''),
		       coalesce(metadata_json::text,'{}'), coalesce(linked_task_id,''),
		       coalesce(error_message,''), coalesce(created_by,''),
		       created_at, updated_at, executed_at
		FROM health_actions WHERE id = $2 AND `+healthActionInProject, pid, actID)
	item, err := scanHealthAction(row)
	if errors.Is(err, sql.ErrNoRows) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "health action not found"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "health action lookup failed"})
		return
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, item)
}

func (a *APIPlane) handleDismissHealthAction(w http.ResponseWriter, r *http.Request, actID string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("nodes.operate") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission required"})
		return
	}
	pid, allowed := a.requireProject(w, r, op)
	if !allowed {
		return
	}
	res, err := a.db.ExecContext(r.Context(), `
		UPDATE health_actions SET status = 'dismissed', updated_at = now() WHERE id=$2 AND status='proposed' AND `+healthActionInProject, pid, actID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "dismiss failed"})
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "health action not found"})
		return
	}
	a.recordAudit(r.Context(), op, "health.action.dismiss", "health_action", actID, actID, "Отклонено действие восстановления", true)
	a.handleGetHealthAction(w, r, actID)
}

func (a *APIPlane) handleExecuteHealthAction(w http.ResponseWriter, r *http.Request, actID string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("nodes.operate") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission required"})
		return
	}
	pid, allowed := a.requireProject(w, r, op)
	if !allowed {
		return
	}
	ctx := r.Context()
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		storageFailure(w)
		return
	}
	defer tx.Rollback()
	var targetType, targetID, actionType, status, taskID, reason string
	err = tx.QueryRowContext(ctx, `SELECT target_type,target_id,action_type,status,coalesce(linked_task_id,''),coalesce(error_message,'')
        FROM health_actions WHERE id=$2 AND `+healthActionInProject+` FOR UPDATE`, pid, actID).Scan(&targetType, &targetID, &actionType, &status, &taskID, &reason)
	if errors.Is(err, sql.ErrNoRows) {
		writeJSON(w, 404, map[string]string{"error": "health action not found"})
		return
	}
	if err != nil {
		storageFailure(w)
		return
	}

	var result map[string]any
	respond := func(code int) {
		w.Header().Set("X-Axottle-Engine", "native-go")
		writeJSON(w, code, map[string]any{"ok": status == "succeeded", "id": actID, "action_type": actionType, "status": status, "linked_task_id": taskID, "result": result, "error_message": reason})
	}
	if status != "proposed" {
		if status == "running" && taskID != "" {
			if err = settleHealthTasks(ctx, tx, taskID); err != nil {
				storageFailure(w)
				return
			}
			err = tx.QueryRowContext(ctx, "SELECT status,error_message FROM health_actions WHERE id=$1", actID).Scan(&status, &reason)
			if err != nil || tx.Commit() != nil {
				storageFailure(w)
				return
			}
		}
		respond(200)
		return
	}

	// Local work and its final status share one transaction. For a remote
	// action publish the task and its link atomically, before notifying the node.
	status = "succeeded"
	var timeout time.Duration
	switch actionType {
	case "restart_remnanode", "view_remnanode_logs":
		if targetType != "node" {
			status, reason = "failed", "expected node target"
			break
		}
		kind, payload := "service.restart", `{"service":"docker:remnanode"}`
		timeout = 45 * time.Second
		if actionType == "view_remnanode_logs" {
			kind, payload = "logs.tail", `{"source":"docker:remnanode","lines":120}`
			timeout = 30 * time.Second
		}
		taskID = "tk_" + randomHex(12)
		_, err = tx.ExecContext(ctx, `INSERT INTO agent_tasks(id,node_id,kind,payload_json,status,created_by,created_at,updated_at)
            VALUES($1,$2,$3,$4::jsonb,'pending',$5,now(),now())`, taskID, targetID, kind, payload, op.Username)
		status = "running"
	case "drain_node":
		if targetType != "node" {
			status, reason = "failed", "expected node target"
			break
		}
		var res sql.Result
		res, err = tx.ExecContext(ctx, `UPDATE node_group_members SET drained=true WHERE node_id=$1
            AND group_id IN (SELECT id FROM node_groups WHERE project_id=$2)`, targetID, pid)
		if err == nil {
			var n int64
			n, err = res.RowsAffected()
			if n == 0 {
				status, reason = "failed", "node has no pool memberships"
			}
		}
	case "recheck":
		err = refreshAgentFreshness(ctx, tx, pid)
	default:
		status, reason = "failed", "unsupported recovery action"
	}
	if err != nil {
		storageFailure(w)
		return
	}
	updated, err := tx.ExecContext(ctx, `UPDATE health_actions SET status=$2, linked_task_id=nullif($3,''),error_message=$4,
        executed_at=CASE WHEN $2='running' THEN NULL ELSE now() END,updated_at=now() WHERE id=$1 AND status='proposed'`, actID, status, taskID, reason)
	if !changedRow(w, updated, err) {
		return
	}
	if tx.Commit() != nil {
		storageFailure(w)
		return
	}

	if taskID != "" {
		_, result, _, _ = a.waitAgentTask(ctx, targetID, taskID, timeout)
		// The task row is authoritative even when the HTTP client has left.
		finish, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if err := settleHealthTasks(finish, a.db, taskID); err != nil {
			storageFailure(w)
			return
		}
		if err := a.db.QueryRowContext(finish, "SELECT status,error_message FROM health_actions WHERE id=$1", actID).Scan(&status, &reason); err != nil {
			storageFailure(w)
			return
		}
		if status == "running" {
			respond(http.StatusAccepted)
			return
		}
	}
	a.recordAudit(ctx, op, "health.action.execute", targetType, targetID, actionType, "Выполнено действие восстановления: "+actionType, status == "succeeded")
	respond(200)
}

type healthExecutor interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

// Recover the result after a timeout, a dropped client or a failed final write.
// Never enqueue a second remote action during reconciliation.
func settleHealthTasks(ctx context.Context, db healthExecutor, taskID string) error {
	_, err := db.ExecContext(ctx, `UPDATE health_actions h SET
        status=CASE WHEN t.status='succeeded' THEN 'succeeded' ELSE 'failed' END,
        error_message=CASE WHEN t.status='succeeded' THEN '' ELSE coalesce(nullif(t.error_message,''),'agent task '||t.status) END,
        executed_at=coalesce(t.finished_at,now()),updated_at=now()
        FROM agent_tasks t WHERE h.status='running' AND h.linked_task_id=t.id AND h.target_type='node' AND h.target_id=t.node_id
        AND h.action_type IN ('restart_remnanode','view_remnanode_logs') AND t.status IN ('succeeded','failed','canceled') AND ($1='' OR t.id=$1)`, taskID)
	return err
}

func (a *APIPlane) refreshAgentFreshness(ctx context.Context, pid string) error {
	return refreshAgentFreshness(ctx, a.db, pid)
}
func refreshAgentFreshness(ctx context.Context, db healthExecutor, pid string) error {
	if _, err := db.ExecContext(ctx, `
		UPDATE agents
		SET status = 'offline', updated_at = now()
		WHERE status = 'online' AND last_heartbeat_at IS NOT NULL AND last_heartbeat_at < now() - interval '120 seconds' AND node_id IN (SELECT id FROM nodes WHERE project_id=$1)`, pid); err != nil {
		return err
	}
	_, err := db.ExecContext(ctx, `
		UPDATE node_current_status ncs
		SET agent_status = coalesce(ag.status, 'offline'), updated_at = now()
		FROM agents ag WHERE ag.node_id = ncs.node_id AND ag.node_id IN (SELECT id FROM nodes WHERE project_id=$1)`, pid)
	return err
}

func (a *APIPlane) handleHealthRecheck(w http.ResponseWriter, r *http.Request) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	pid, allowed := a.requireProject(w, r, op)
	if !allowed {
		return
	}
	if err := a.refreshAgentFreshness(r.Context(), pid); err != nil {
		storageFailure(w)
		return
	}
	a.recordAudit(r.Context(), op, "health.recheck", "health", "global", "Health Recheck", "Запущена перепроверка состояния нод", true)
	a.handleHealthSummary(w, r)
}

func parseSinceDuration(raw string, def time.Duration) time.Duration {
	raw = strings.TrimSpace(strings.ToLower(raw))
	if raw == "" {
		return def
	}
	if strings.HasSuffix(raw, "d") {
		if n, err := strconv.Atoi(strings.TrimSuffix(raw, "d")); err == nil && n > 0 {
			return time.Duration(min(n, 90)) * 24 * time.Hour
		}
	}
	if d, err := time.ParseDuration(raw); err == nil && d > 0 {
		return min(d, 90*24*time.Hour)
	}
	return def
}

func (a *APIPlane) handleRealDestinationFailures(w http.ResponseWriter, r *http.Request, unitFilter string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	pid, allowed := a.requestProjectID(r.Context(), op, r)
	if !allowed {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "project access denied"})
		return
	}
	sinceDur := parseSinceDuration(r.URL.Query().Get("since"), 24*time.Hour)
	limit := 50
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			limit = min(n, 200)
		}
	}
	sinceTime := time.Now().UTC().Add(-sinceDur)

	rows, err := a.db.QueryContext(r.Context(), `
		SELECT w.connection_unit_id, coalesce(cb.name, w.connection_unit_id),
		       w.domain, coalesce(w.failure_class,'unknown'), coalesce(w.source,''),
		       sum(w.failures) AS failures, sum(w.attempts) AS attempts,
		       sum(w.affected_sessions) AS affected_sessions,
		       max(w.observed_at) AS last_seen
		FROM flow_destination_failure_windows w
		JOIN connection_bundles cb ON cb.id = w.connection_unit_id
		WHERE w.bucket_start >= $1
		  AND ($2 = '' OR cb.project_id = $2)
		  AND ($3 = '' OR w.connection_unit_id = $3)
		GROUP BY w.connection_unit_id, cb.name, w.domain, w.failure_class, w.source
		ORDER BY sum(w.failures) DESC, max(w.observed_at) DESC
		LIMIT 500`, sinceTime, pid, unitFilter)

	type flowAgg struct {
		ID       string
		Name     string
		Total    int64
		Sessions int64
		LastSeen time.Time
		Items    []map[string]any
	}
	flowMap := map[string]*flowAgg{}
	flat := make([]map[string]any, 0)
	var totalFailures int64

	if err == nil {
		for rows.Next() {
			var cuID, cuName, dom, fclass, src string
			var fails, attempts, sess int64
			var lastSeen time.Time
			if rows.Scan(&cuID, &cuName, &dom, &fclass, &src, &fails, &attempts, &sess, &lastSeen) == nil {
				entry := map[string]any{
					"connection_unit_id": cuID,
					"flow_name":          cuName,
					"domain":             dom,
					"failure_class":      fclass,
					"source":             src,
					"failures":           fails,
					"attempts":           attempts,
					"affected_sessions":  sess,
					"last_observed_at":   lastSeen,
					"suppressed":         false,
				}
				flat = append(flat, entry)
				totalFailures += fails
				fa := flowMap[cuID]
				if fa == nil {
					fa = &flowAgg{ID: cuID, Name: cuName, LastSeen: lastSeen}
					flowMap[cuID] = fa
				}
				fa.Total += fails
				fa.Sessions += sess
				if lastSeen.After(fa.LastSeen) {
					fa.LastSeen = lastSeen
				}
				fa.Items = append(fa.Items, entry)
			}
		}
		_ = rows.Close()
	}

	flows := make([]map[string]any, 0, len(flowMap))
	for _, fa := range flowMap {
		topItems := fa.Items
		if len(topItems) > limit {
			topItems = topItems[:limit]
		}
		flows = append(flows, map[string]any{
			"connection_unit_id":  fa.ID,
			"flow_id":             fa.ID,
			"name":                fa.Name,
			"flow_name":           fa.Name,
			"total_failures":      fa.Total,
			"visible_failures":    fa.Total,
			"suppressed_failures": 0,
			"affected_sessions":   fa.Sessions,
			"last_observed_at":    fa.LastSeen,
			"destinations":        topItems,
			"failures":            topItems,
			"items":               topItems,
		})
	}
	sort.Slice(flows, func(i, j int) bool {
		return flows[i]["total_failures"].(int64) > flows[j]["total_failures"].(int64)
	})
	if len(flat) > limit {
		flat = flat[:limit]
	}

	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{
		"since":    sinceDur.String(),
		"flows":    flows,
		"failures": flat,
		"items":    flat,
		"total":    len(flat),
		"totals": map[string]any{
			"affected_flows":      len(flows),
			"visible_failures":    totalFailures,
			"suppressed_failures": 0,
			"total_failures":      totalFailures,
		},
	})
}

func (a *APIPlane) requireFlowRead(w http.ResponseWriter, r *http.Request, id string) bool {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return false
	}
	if !op.Can("connection_units.view") {
		writeJSON(w, 403, map[string]string{"error": "permission required"})
		return false
	}
	var projectID string
	if err := a.db.QueryRowContext(r.Context(), `SELECT coalesce(project_id,'') FROM connection_bundles WHERE id=$1`, id).Scan(&projectID); err != nil || !op.allowsResource(r, projectID) {
		writeJSON(w, 404, map[string]string{"error": "flow unavailable"})
		return false
	}
	return true
}

func (a *APIPlane) handleUnitDiagnostics(w http.ResponseWriter, r *http.Request, unitID string) {
	if !a.requireFlowRead(w, r, unitID) {
		return
	}
	ctx := r.Context()
	var overall, compRaw, cause, msg string
	var streak int
	var checked sql.NullTime
	_ = a.db.QueryRowContext(ctx, `
		SELECT coalesce(overall_status,'unknown'), coalesce(components_json::text,'{}'),
		       coalesce(last_failure_cause,''), coalesce(last_failure_message,''),
		       coalesce(failure_streak,0), last_checked_at
		FROM health_unit_status WHERE connection_unit_id = $1`, unitID,
	).Scan(&overall, &compRaw, &cause, &msg, &streak, &checked)
	comp := map[string]any{}
	_ = json.Unmarshal([]byte(compRaw), &comp)

	endpoints := make([]map[string]any, 0)
	if rows, err := a.db.QueryContext(ctx, `
		SELECT node_id, coalesce(block_id,''), coalesce(host,''), port, coalesce(protocol,''),
		       coalesce(sni,''), coalesce(status,'unknown'), coalesce(failure_cause,''),
		       coalesce(latency_ms,0), coalesce(error_message,''), last_checked_at
		FROM health_endpoint_status WHERE connection_unit_id = $1 ORDER BY host ASC, port ASC`, unitID); err == nil {
		for rows.Next() {
			var nid, bid, host, proto, sni, st, fc, em string
			var port, lat int
			var ts sql.NullTime
			if rows.Scan(&nid, &bid, &host, &port, &proto, &sni, &st, &fc, &lat, &em, &ts) == nil {
				ep := map[string]any{
					"node_id": nid, "block_id": bid, "host": host, "port": port,
					"protocol": proto, "sni": sni, "status": st, "failure_cause": fc,
					"latency_ms": lat, "error_message": em,
				}
				if ts.Valid {
					ep["last_checked_at"] = ts.Time
				}
				endpoints = append(endpoints, ep)
			}
		}
		_ = rows.Close()
	}

	egress := make([]map[string]any, 0)
	if rows, err := a.db.QueryContext(ctx, `
		SELECT node_id, coalesce(egress_ip,''), coalesce(observed_country_code,''),
		       coalesce(declared_country_code,''), coalesce(verdict,''), warp_egress, checked_at
		FROM health_node_egress WHERE connection_unit_id = $1 ORDER BY checked_at DESC LIMIT 20`, unitID); err == nil {
		for rows.Next() {
			var nid, ip, obsCC, decCC, verdict string
			var warp bool
			var ts sql.NullTime
			if rows.Scan(&nid, &ip, &obsCC, &decCC, &verdict, &warp, &ts) == nil {
				eg := map[string]any{
					"node_id": nid, "egress_ip": ip, "observed_country_code": obsCC,
					"declared_country_code": decCC, "verdict": verdict, "warp_egress": warp,
				}
				if ts.Valid {
					eg["checked_at"] = ts.Time
				}
				egress = append(egress, eg)
			}
		}
		_ = rows.Close()
	}

	probes := a.loadRecentProbes(ctx, unitID, 40)

	out := map[string]any{
		"connection_unit_id":   unitID,
		"overall_status":       overall,
		"components":           comp,
		"last_failure_cause":   cause,
		"last_failure_message": msg,
		"failure_streak":       streak,
		"endpoints":            endpoints,
		"egress":               egress,
		"probes":               probes,
		"sources":              endpoints,
		"items":                probes,
	}
	if checked.Valid {
		out["last_checked_at"] = checked.Time
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, out)
}

func (a *APIPlane) loadRecentProbes(ctx context.Context, unitID string, limit int) []map[string]any {
	list := make([]map[string]any, 0)
	rows, err := a.db.QueryContext(ctx, `
		SELECT id, coalesce(node_id,''), coalesce(route_rule_block_id,''), coalesce(probe_level,''),
		       coalesce(probe_type,''), coalesce(target,''), coalesce(status,''),
		       coalesce(latency_ms,0), coalesce(error_code,''), coalesce(error_message,''), checked_at
		FROM synthetic_probes
		WHERE connection_unit_id = $1
		ORDER BY checked_at DESC LIMIT $2`, unitID, limit)
	if err == nil {
		for rows.Next() {
			var id int64
			var nid, rbid, plevel, ptype, target, st, ecode, emsg string
			var lat int
			var ts time.Time
			if rows.Scan(&id, &nid, &rbid, &plevel, &ptype, &target, &st, &lat, &ecode, &emsg, &ts) == nil {
				list = append(list, map[string]any{
					"id":                  id,
					"node_id":             nid,
					"route_rule_block_id": rbid,
					"probe_level":         plevel,
					"probe_type":          ptype,
					"target":              target,
					"status":              st,
					"latency_ms":          lat,
					"error_code":          ecode,
					"error_message":       emsg,
					"checked_at":          ts,
				})
			}
		}
		_ = rows.Close()
	}
	return list
}

func (a *APIPlane) handleUnitTimeline(w http.ResponseWriter, r *http.Request, unitID string) {
	if !a.requireFlowRead(w, r, unitID) {
		return
	}
	sinceDur := parseSinceDuration(r.URL.Query().Get("since"), 7*24*time.Hour)
	limit := 120
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			limit = min(n, 300)
		}
	}
	sinceTime := time.Now().UTC().Add(-sinceDur)
	events := make([]map[string]any, 0)

	// 1. Version publish/apply events
	if rows, err := a.db.QueryContext(r.Context(), `
		SELECT id, version_number, coalesce(status,''), coalesce(created_by,''), coalesce(message,''), coalesce(applied_at, created_at)
		FROM connection_bundle_versions
		WHERE bundle_id = $1 AND coalesce(applied_at, created_at) >= $2
		ORDER BY version_number DESC LIMIT 40`, unitID, sinceTime); err == nil {
		for rows.Next() {
			var id, st, by, msg string
			var verNum int
			var ts time.Time
			if rows.Scan(&id, &verNum, &st, &by, &msg, &ts) == nil {
				if msg == "" {
					msg = fmt.Sprintf("Версия v%d (%s)", verNum, st)
				}
				events = append(events, map[string]any{
					"id":          "ver_" + id,
					"kind":        "version." + st,
					"type":        "version",
					"severity":    "info",
					"title":       fmt.Sprintf("v%d · %s", verNum, st),
					"message":     msg,
					"actor":       by,
					"occurred_at": ts,
					"created_at":  ts,
				})
			}
		}
		_ = rows.Close()
	}

	// 2. Non-ok synthetic probe transitions (plus latest probes)
	if rows, err := a.db.QueryContext(r.Context(), `
		SELECT id, coalesce(node_id,''), coalesce(probe_type,''), coalesce(target,''),
		       coalesce(status,''), coalesce(latency_ms,0), coalesce(error_message,''), checked_at
		FROM synthetic_probes
		WHERE connection_unit_id = $1 AND checked_at >= $2
		ORDER BY checked_at DESC LIMIT $3`, unitID, sinceTime, limit); err == nil {
		for rows.Next() {
			var id int64
			var nid, ptype, target, st, emsg string
			var lat int
			var ts time.Time
			if rows.Scan(&id, &nid, &ptype, &target, &st, &lat, &emsg, &ts) == nil {
				sev := "info"
				if st != "ok" && st != "healthy" && st != "pass" {
					sev = "warning"
				}
				msg := emsg
				if msg == "" {
					msg = fmt.Sprintf("%s → %s (%dms)", ptype, st, lat)
				}
				events = append(events, map[string]any{
					"id":          fmt.Sprintf("probe_%d", id),
					"kind":        "probe." + ptype,
					"type":        "probe",
					"node_id":     nid,
					"severity":    sev,
					"status":      st,
					"title":       target,
					"message":     msg,
					"latency_ms":  lat,
					"occurred_at": ts,
					"created_at":  ts,
				})
			}
		}
		_ = rows.Close()
	}

	sort.Slice(events, func(i, j int) bool {
		return events[i]["occurred_at"].(time.Time).After(events[j]["occurred_at"].(time.Time))
	})
	if len(events) > limit {
		events = events[:limit]
	}

	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{
		"connection_unit_id": unitID,
		"events":             events,
		"items":              events,
		"total":              len(events),
	})
}

func (a *APIPlane) handleUnitBSCheckReports(w http.ResponseWriter, r *http.Request, unitID string) {
	if !a.requireFlowRead(w, r, unitID) {
		return
	}
	var overall, compRaw string
	var checked sql.NullTime
	_ = a.db.QueryRowContext(r.Context(), `
		SELECT coalesce(overall_status,'unknown'), coalesce(components_json::text,'{}'), last_checked_at
		FROM health_unit_status WHERE connection_unit_id = $1`, unitID,
	).Scan(&overall, &compRaw, &checked)
	comp := map[string]any{}
	_ = json.Unmarshal([]byte(compRaw), &comp)

	reports := make([]map[string]any, 0)
	if checked.Valid {
		reports = append(reports, map[string]any{
			"id":                 "bs_" + unitID,
			"connection_unit_id": unitID,
			"overall":            overall,
			"bscheck":            comp["bscheck"],
			"bscheck_base":       comp["bscheck_base"],
			"block_results":      comp["block_results"],
			"checked_at":         checked.Time,
		})
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{
		"connection_unit_id": unitID,
		"overall":            overall,
		"reports":            reports,
		"items":              reports,
		"block_results":      comp["block_results"],
	})
}

func (a *APIPlane) handleGetUnitComponents(w http.ResponseWriter, r *http.Request, unitID string) {
	if !a.requireFlowRead(w, r, unitID) {
		return
	}
	ctx := r.Context()

	resources := make([]map[string]any, 0)
	if rows, err := a.db.QueryContext(ctx, `
		SELECT id, coalesce(version_id,''), resource_type, resource_id, external_system,
		       coalesce(ownership,''), last_synced_at, coalesce(metadata_json::text,'{}'), created_at
		FROM flow_generated_resources
		WHERE bundle_id = $1 ORDER BY created_at DESC LIMIT 200`, unitID); err == nil {
		for rows.Next() {
			var id, verID, rtype, rid, extsys, own, metaRaw string
			var synced sql.NullTime
			var cr time.Time
			if rows.Scan(&id, &verID, &rtype, &rid, &extsys, &own, &synced, &metaRaw, &cr) == nil {
				meta := map[string]any{}
				_ = json.Unmarshal([]byte(metaRaw), &meta)
				item := map[string]any{
					"id": id, "version_id": verID, "resource_type": rtype, "resource_id": rid,
					"external_system": extsys, "ownership": own, "metadata": meta, "created_at": cr,
				}
				if synced.Valid {
					item["last_synced_at"] = synced.Time
				}
				resources = append(resources, item)
			}
		}
		_ = rows.Close()
	}

	profiles := make([]map[string]any, 0)
	if rows, err := a.db.QueryContext(ctx, `
		SELECT id, config_role, coalesce(remnawave_config_profile_id,''), name, version,
		       coalesce(ownership,''), coalesce(status,''), coalesce(remnawave_subscription_template_id,''),
		       created_at, updated_at
		FROM flow_generated_config_profiles
		WHERE bundle_id = $1 ORDER BY config_role ASC`, unitID); err == nil {
		for rows.Next() {
			var id, role, rwID, name, own, st, subID string
			var ver int
			var cr, up time.Time
			if rows.Scan(&id, &role, &rwID, &name, &ver, &own, &st, &subID, &cr, &up) == nil {
				profiles = append(profiles, map[string]any{
					"id": id, "config_role": role, "remnawave_config_profile_id": rwID,
					"name": name, "version": ver, "ownership": own, "status": st,
					"remnawave_subscription_template_id": subID, "created_at": cr, "updated_at": up,
				})
			}
		}
		_ = rows.Close()
	}

	contribs := make([]map[string]any, 0)
	if rows, err := a.db.QueryContext(ctx, `
		SELECT c.id, c.node_id, coalesce(n.name,''), coalesce(c.version_id,''), c.profile_role,
		       coalesce(c.inbound_tags_json::text,'[]'), coalesce(c.outbound_tags_json::text,'[]'),
		       coalesce(c.status,''), c.applied_at, c.updated_at
		FROM node_config_contributions c
		LEFT JOIN nodes n ON n.id = c.node_id
		WHERE c.bundle_id = $1 ORDER BY n.name ASC`, unitID); err == nil {
		for rows.Next() {
			var id, nid, nname, verID, role, inbRaw, outRaw, st string
			var appAt sql.NullTime
			var up time.Time
			if rows.Scan(&id, &nid, &nname, &verID, &role, &inbRaw, &outRaw, &st, &appAt, &up) == nil {
				inbs := []any{}
				outs := []any{}
				_ = json.Unmarshal([]byte(inbRaw), &inbs)
				_ = json.Unmarshal([]byte(outRaw), &outs)
				item := map[string]any{
					"id": id, "node_id": nid, "node_name": nname, "version_id": verID,
					"profile_role": role, "inbound_tags": inbs, "outbound_tags": outs,
					"status": st, "updated_at": up,
				}
				if appAt.Valid {
					item["applied_at"] = appAt.Time
				}
				contribs = append(contribs, item)
			}
		}
		_ = rows.Close()
	}

	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{
		"connection_unit_id": unitID,
		"resources":          resources,
		"config_profiles":    profiles,
		"contributions":      contribs,
		"components":         resources,
		"items":              resources,
	})
}

func (a *APIPlane) restoreBundleGraphFromVersion(ctx context.Context, unitID, versionID, workState, projectID string) error {
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var canRestore bool
	if err := tx.QueryRowContext(ctx, `SELECT pg_try_advisory_xact_lock(hashtextextended($1,84)) AND NOT EXISTS(SELECT 1 FROM core_flow_apply_operations WHERE project_id=$1 AND flow_id=$2 AND status='reconciliation_required')`, projectID, unitID).Scan(&canRestore); err != nil {
		return err
	}
	if !canRestore {
		return errors.New("flow apply in progress")
	}
	var draft, active string
	if err := tx.QueryRowContext(ctx, `SELECT coalesce(draft_version_id,''), coalesce(active_version_id,'') FROM connection_bundles WHERE id=$1 AND project_id=$2 FOR UPDATE`, unitID, projectID).Scan(&draft, &active); err != nil {
		return err
	}
	if draft == "" || draft == active {
		return errors.New("no separate draft version")
	}
	if workState == "clean" {
		versionID = active
	}
	var snapRaw string
	err = tx.QueryRowContext(ctx, `
		SELECT coalesce(graph_snapshot_json::text,'')
		FROM connection_bundle_versions
		WHERE bundle_id = $1 AND id = $2`, unitID, versionID,
	).Scan(&snapRaw)
	if err != nil || strings.TrimSpace(snapRaw) == "" || snapRaw == "{}" {
		return errors.New("version snapshot not found")
	}

	var snap struct {
		Layout json.RawMessage `json:"layout"`
		Blocks []struct {
			ID        string         `json:"id"`
			Type      string         `json:"type"`
			PositionX float64        `json:"position_x"`
			PositionY float64        `json:"position_y"`
			Status    string         `json:"status"`
			Data      map[string]any `json:"data"`
		} `json:"blocks"`
		Edges []struct {
			ID            string         `json:"id"`
			SourceBlockID string         `json:"source_block_id"`
			TargetBlockID string         `json:"target_block_id"`
			EdgeType      string         `json:"edge_type"`
			Priority      int            `json:"priority"`
			Condition     map[string]any `json:"condition"`
		} `json:"edges"`
	}
	if err := json.Unmarshal([]byte(snapRaw), &snap); err != nil {
		return fmt.Errorf("invalid snapshot json: %w", err)
	}

	var graphID string
	if err := tx.QueryRowContext(ctx, `
		SELECT id FROM flow_graphs WHERE bundle_id = $1 AND version_id=$2 ORDER BY updated_at DESC LIMIT 1 FOR UPDATE`, unitID, draft,
	).Scan(&graphID); err != nil {
		return errors.New("draft graph not found")
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM flow_edges WHERE graph_id = $1`, graphID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM flow_blocks WHERE graph_id = $1`, graphID); err != nil {
		return err
	}

	for _, b := range snap.Blocks {
		if b.ID == "" {
			continue
		}
		st := b.Status
		if st == "" {
			st = "ok"
		}
		dataBytes, _ := json.Marshal(b.Data)
		if len(dataBytes) == 0 || string(dataBytes) == "null" {
			dataBytes = []byte("{}")
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO flow_blocks (id, bundle_id, graph_id, type, position_x, position_y, data_json, status, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8, now(), now())`,
			b.ID, unitID, graphID, b.Type, b.PositionX, b.PositionY, string(dataBytes), st,
		); err != nil {
			return err
		}
	}

	for _, e := range snap.Edges {
		if e.ID == "" {
			continue
		}
		et := e.EdgeType
		if et == "" {
			et = "flow"
		}
		condBytes, _ := json.Marshal(e.Condition)
		if len(condBytes) == 0 || string(condBytes) == "null" {
			condBytes = []byte("{}")
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO flow_edges (id, bundle_id, graph_id, source_block_id, target_block_id, edge_type, condition_json, priority, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8, now(), now())`,
			e.ID, unitID, graphID, e.SourceBlockID, e.TargetBlockID, et, string(condBytes), e.Priority,
		); err != nil {
			return err
		}
	}

	if len(snap.Layout) == 0 || string(snap.Layout) == "null" {
		snap.Layout = json.RawMessage("{}")
	}
	// A restored snapshot starts a distinct draft. Cached plans and apply receipts
	// keep their historical version IDs and cannot be selected for this graph.
	restored := "ver_" + randomHex(12)
	if _, err := tx.ExecContext(ctx, `INSERT INTO connection_bundle_versions
 (id,bundle_id,version_number,version_type,status,graph_snapshot_json,normalized_model_json,created_by,message)
 SELECT $1,$2,(SELECT coalesce(max(version_number),0)+1 FROM connection_bundle_versions WHERE bundle_id=$2),
 'draft','draft',$3::jsonb,'{}'::jsonb,'admin','Restore draft from version '||$4::text`, restored, unitID, snapRaw, versionID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE flow_graphs SET version_id=$3,layout_json=$2::jsonb,updated_at=greatest(clock_timestamp(),updated_at+interval '1 microsecond') WHERE id=$1`, graphID, string(snap.Layout), restored); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE connection_bundles SET draft_version_id=$3, work_state=$2,status=CASE WHEN $2='clean' THEN 'applied' ELSE 'ready_to_apply' END,updated_at=now() WHERE id=$1`, unitID, workState, restored); err != nil {
		return err
	}
	return tx.Commit()
}

func (a *APIPlane) handleDiscardUnitDraft(w http.ResponseWriter, r *http.Request, unitID string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("connection_units.edit") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission required"})
		return
	}
	pid, allowed := a.requireProject(w, r, op)
	if !allowed {
		return
	}
	var activeVerID, name string
	err := a.db.QueryRowContext(r.Context(), `
		SELECT coalesce(active_version_id,''), coalesce(name,'') FROM connection_bundles WHERE id = $1 AND project_id=$2`, unitID, pid,
	).Scan(&activeVerID, &name)
	if errors.Is(err, sql.ErrNoRows) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "flow not found"})
		return
	}
	if activeVerID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "flow has no applied version to restore"})
		return
	}
	if err := a.restoreBundleGraphFromVersion(r.Context(), unitID, activeVerID, "clean", pid); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	a.recordAudit(r.Context(), op, "flow.discard_draft", "connection_unit", unitID, name, "Отменён черновик Flow", true)
	a.handleGetFlowGraph(w, r, unitID)
}

func (a *APIPlane) handleRollbackUnitVersion(w http.ResponseWriter, r *http.Request, unitID string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("connection_units.edit") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission required"})
		return
	}
	pid, allowed := a.requireProject(w, r, op)
	if !allowed {
		return
	}
	var req struct {
		VersionID string `json:"version_id"`
	}
	_ = decodeJSONLimit(r, &req, 16<<10)
	verID := strings.TrimSpace(req.VersionID)
	var name, activeVer string
	if err := a.db.QueryRowContext(r.Context(), `
		SELECT coalesce(name,''), coalesce(active_version_id,'') FROM connection_bundles WHERE id = $1 AND project_id=$2`, unitID, pid,
	).Scan(&name, &activeVer); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "flow not found"})
		return
	}
	if verID == "" {
		// Pick previous applied version before activeVer
		_ = a.db.QueryRowContext(r.Context(), `
			SELECT id FROM connection_bundle_versions
			WHERE bundle_id = $1 AND status = 'applied' AND id <> $2
			ORDER BY version_number DESC LIMIT 1`, unitID, activeVer,
		).Scan(&verID)
	}
	if verID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "no target version available for rollback"})
		return
	}
	if err := a.restoreBundleGraphFromVersion(r.Context(), unitID, verID, "dirty", pid); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	a.recordAudit(r.Context(), op, "flow.rollback", "connection_unit", unitID, name, "Откат черновика Flow к версии "+verID, true)
	a.handleGetFlowGraph(w, r, unitID)
}

func (a *APIPlane) handleRemnawaveSync(w http.ResponseWriter, r *http.Request, connID string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("remnawave.manage") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission required"})
		return
	}
	pid, allowed := a.requireProject(w, r, op)
	if !allowed {
		return
	}
	cid, apiURL, token, err := a.resolveRemnawaveConn(r.Context(), pid, connID)
	if err != nil || apiURL == "" {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "connection not found"})
		return
	}

	out := map[string]any{"connection_id": cid}
	failed := []string{}
	for _, resource := range []struct{ path, key, field string }{
		{"/api/nodes", "", "nodes_count"},
		{"/api/config-profiles", "configProfiles", "config_profiles_count"},
		{"/api/internal-squads", "internalSquads", "squads_count"},
	} {
		doc, code, err := fetchRemnawaveJSON(r.Context(), apiURL, token, resource.path)
		value := doc["response"]
		if resource.key != "" {
			nested, _ := value.(map[string]any)
			value = nested[resource.key]
		}
		list, valid := value.([]any)
		if err == nil && code == 200 && valid {
			if resource.path == "/api/nodes" {
				_, err = a.saveRemnawaveNodes(r.Context(), pid, cid, list)
			}
			if err == nil {
				out[resource.field] = len(list)
				continue
			}
		}
		failed = append(failed, resource.path)
	}
	status, code := "connected", http.StatusOK
	success := len(failed) == 0
	if !success {
		status, code = "partial", http.StatusBadGateway
	}
	if len(failed) == 3 {
		status = "error"
	}
	var lastSync sql.NullTime
	err = a.db.QueryRowContext(r.Context(), `UPDATE remnawave_connections SET status=CASE WHEN $3 THEN 'connected' ELSE 'error' END,
		last_sync_at=CASE WHEN $3 THEN now() ELSE last_sync_at END,last_test_at=now() WHERE id=$1 AND project_id=$2 RETURNING last_sync_at`, cid, pid, success).Scan(&lastSync)
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": "sync result could not be saved"})
		return
	}
	rwCacheMu.Lock()
	delete(rwCache, "squads:"+cid)
	rwCacheMu.Unlock()
	a.recordAudit(r.Context(), op, "remnawave.sync", "remnawave_connection", cid, cid, "Синхронизация с Remnawave: "+status, success)
	out["ok"], out["status"], out["failed_resources"] = success, status, failed
	if !success {
		out["error"] = "Remnawave sync " + status
	}
	if lastSync.Valid {
		out["synced_at"] = lastSync.Time
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, code, out)
}
