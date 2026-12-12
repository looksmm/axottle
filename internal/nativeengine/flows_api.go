package nativeengine

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
)

func (a *APIPlane) handleFlows(w http.ResponseWriter, r *http.Request) bool {
	p := r.URL.Path
	switch {
	case r.Method == http.MethodGet && p == "/api/v1/connection-units":
		a.handleListFlows(w, r)
		return true
	case r.Method == http.MethodPost && p == "/api/v1/connection-units":
		a.handleCreateFlow(w, r)
		return true
	case r.Method == http.MethodGet && p == "/api/v1/connection-units/node-occupancies":
		a.handleNodeOccupancies(w, r)
		return true
	}

	rest, ok := strings.CutPrefix(p, "/api/v1/connection-units/")
	if !ok {
		return false
	}
	parts := strings.Split(rest, "/")
	if len(parts) == 0 || !agentIDPattern.MatchString(parts[0]) {
		return false
	}
	flowID := parts[0]
	// Leave /compile, /compile-plan, /apply to DirectCompile & SharedTransitApply.
	if len(parts) == 2 && (parts[1] == "compile" || parts[1] == "compile-plan" || parts[1] == "apply") {
		return false
	}
	switch {
	case len(parts) == 1 && r.Method == http.MethodGet:
		a.handleGetFlow(w, r, flowID)
		return true
	case len(parts) == 1 && (r.Method == http.MethodPatch || r.Method == http.MethodPut):
		a.handleUpdateFlow(w, r, flowID)
		return true
	case len(parts) == 1 && r.Method == http.MethodDelete:
		a.handleDeleteFlow(w, r, flowID)
		return true
	case len(parts) == 2 && parts[1] == "ipv6-cascades" && r.Method == http.MethodGet:
		a.handleGetFlowIPv6Cascades(w, r, flowID)
		return true
	case len(parts) == 2 && parts[1] == "ipv6-cascades" && r.Method == http.MethodPut:
		a.handleUpdateFlowIPv6Cascades(w, r, flowID)
		return true
	case len(parts) == 2 && parts[1] == "configurator" && (r.Method == http.MethodGet || r.Method == http.MethodPut):
		a.HandleFlowConfigurator(w, r, flowID)
		return true
	case len(parts) == 2 && parts[1] == "graph" && r.Method == http.MethodGet:
		a.handleGetFlowGraph(w, r, flowID)
		return true
	case len(parts) == 2 && parts[1] == "graph" && r.Method == http.MethodPut:
		a.handlePutFlowGraph(w, r, flowID)
		return true
	case len(parts) == 2 && parts[1] == "versions" && r.Method == http.MethodGet:
		a.handleListFlowVersions(w, r, flowID)
		return true
	case len(parts) == 3 && parts[1] == "versions" && agentIDPattern.MatchString(parts[2]) && r.Method == http.MethodGet:
		a.handleGetFlowVersion(w, r, flowID, parts[2])
		return true
	}
	return false
}

const flowSelect = `SELECT cb.id,cb.name, coalesce(cb.display_name,''), coalesce(cb.description,''), coalesce(cb.server_description,''),
		       coalesce(cb.status,'draft'), coalesce(cb.work_state,'draft_saved'), coalesce(cb.mode,'standalone'),
		       coalesce(cb.ownership,'managed_by_flow_builder'),
		       coalesce(cb.active_version_id,''), coalesce(cb.draft_version_id,''),
		       coalesce(cb.internal_squad_id,''), coalesce(cb.project_id,''),
		       coalesce(metadata_json::text,'{}'), coalesce(balancer_settings_json::text,'{}'),
		       cb.created_at,cb.updated_at
		,coalesce(nodes.count,0),coalesce(applied.count,0),coalesce(h.overall_status,''),h.last_checked_at,coalesce(o.plan_id,''),coalesce(o.revision,'')
 FROM connection_bundles cb
 LEFT JOIN (SELECT bundle_id,count(DISTINCT node_id) AS count FROM connection_bundle_nodes GROUP BY bundle_id) nodes ON nodes.bundle_id=cb.id
 LEFT JOIN (SELECT bundle_id,count(DISTINCT node_id) AS count FROM node_config_contributions WHERE status='active' GROUP BY bundle_id) applied ON applied.bundle_id=cb.id
 LEFT JOIN health_unit_status h ON h.connection_unit_id=cb.id
 LEFT JOIN core_flow_apply_operations o ON o.flow_id=cb.id AND o.project_id=cb.project_id AND o.status='reconciliation_required' `

func (a *APIPlane) loadFlowDoc(ctx context.Context, flowID string) (map[string]any, string, error) {
	return scanFlow(a.db.QueryRowContext(ctx, flowSelect+"WHERE cb.id=$1", flowID))
}
func scanFlow(row taskScanner) (map[string]any, string, error) {
	var name, displayName, desc, serverDesc, status, workState, mode, ownership string
	var activeVer, draftVer, squadID, projID, metaRaw, balRaw string
	var created, updated time.Time
	var flowID, observedStatus, pending, pendingRevision string
	var nodeCount, appliedNodes int
	var husChecked sql.NullTime
	err := row.Scan(&flowID, &name, &displayName, &desc, &serverDesc, &status, &workState, &mode, &ownership,
		&activeVer, &draftVer, &squadID, &projID, &metaRaw, &balRaw, &created, &updated, &nodeCount, &appliedNodes, &observedStatus, &husChecked, &pending, &pendingRevision,
	)
	if err != nil {
		return nil, "", err
	}
	meta := map[string]any{}
	bal := map[string]any{}
	_ = json.Unmarshal([]byte(metaRaw), &meta)
	_ = json.Unmarshal([]byte(balRaw), &bal)

	hasUnapplied := activeVer == "" || (draftVer != "" && activeVer != draftVer && status != "applied")
	if nodeCount == 0 {
		nodeCount = appliedNodes
	}
	freshness := "unknown"
	if !husChecked.Valid || observedStatus == "" {
		observedStatus = "unknown"
	} else if time.Since(husChecked.Time) > 15*time.Minute {
		freshness = "stale"
	} else {
		freshness = "fresh"
	}
	transition := "idle"
	if pending != "" {
		transition = "reconciliation_required"
		observedStatus = "unknown"
	}
	return map[string]any{
		"id":                 flowID,
		"name":               name,
		"display_name":       displayName,
		"description":        desc,
		"server_description": serverDesc,
		"status":             status,
		"work_state":         workState,
		"mode":               mode,
		"ownership":          ownership,
		"active_version_id":  activeVer,
		"draft_version_id":   draftVer,
		"internal_squad_id":  squadID,
		"project_id":         projID,
		"metadata":           meta,
		"balancer_settings":  bal,
		"node_count":         nodeCount,
		"nodes_count":        nodeCount,
		"applied_nodes":      appliedNodes,
		"routes_healthy":     transition == "idle" && (observedStatus == "healthy" || observedStatus == "ok") && freshness == "fresh",
		"state": map[string]any{
			"applied": map[string]any{
				"transition":       transition,
				"pending_plan_id":  pending,
				"pending_revision": pendingRevision,
				"version_id":       activeVer,
			},
			"desired": map[string]any{
				"version_id":            draftVer,
				"has_unapplied_changes": hasUnapplied,
			},
			"observed": map[string]any{
				"status":    observedStatus,
				"freshness": freshness,
			},
		},
		"created_at": created,
		"updated_at": updated,
	}, projID, nil
}

func (a *APIPlane) handleListFlows(w http.ResponseWriter, r *http.Request) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("connection_units.view") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission required"})
		return
	}
	pid, allowed := a.requestProjectID(r.Context(), op, r)
	if !allowed {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "project access denied"})
		return
	}
	rows, err := a.db.QueryContext(r.Context(), flowSelect+"WHERE ($1='' OR cb.project_id=$1) ORDER BY cb.created_at DESC,cb.id", pid)
	if err != nil {
		storageFailure(w)
		return
	}
	defer rows.Close()
	list := make([]map[string]any, 0)
	for rows.Next() {
		doc, _, err := scanFlow(rows)
		if err != nil {
			storageFailure(w)
			return
		}
		list = append(list, doc)
	}
	if rows.Err() != nil {
		storageFailure(w)
		return
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{
		"connection_units": list,
		"units":            list,
		"items":            list,
		"count":            len(list),
	})
}

func (a *APIPlane) handleGetFlow(w http.ResponseWriter, r *http.Request, flowID string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("connection_units.view") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission required"})
		return
	}
	doc, projID, err := a.loadFlowDoc(r.Context(), flowID)
	if errors.Is(err, sql.ErrNoRows) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "flow not found"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "flow lookup failed"})
		return
	}
	if !op.allowsResource(r, projID) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "project access denied"})
		return
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, doc)
}

func (a *APIPlane) handleCreateFlow(w http.ResponseWriter, r *http.Request) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("connection_units.edit") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission required"})
		return
	}
	pid, allowed := a.requestProjectID(r.Context(), op, r)
	if !allowed || pid == "" {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "project required"})
		return
	}
	var req struct {
		Name              string         `json:"name"`
		DisplayName       string         `json:"display_name"`
		Description       string         `json:"description"`
		ServerDescription string         `json:"server_description"`
		Mode              string         `json:"mode"`
		InternalSquadID   string         `json:"internal_squad_id"`
		GatewayLabel      string         `json:"gateway_label"`
		GatewayVisibility string         `json:"gateway_visibility"`
		BalancerSettings  map[string]any `json:"balancer_settings"`
	}
	if err := decodeJSONLimit(r, &req, 64<<10); err != nil || strings.TrimSpace(req.Name) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "flow name is required"})
		return
	}
	mode := strings.TrimSpace(req.Mode)
	if mode != "balanced" {
		mode = "standalone"
	}
	flowID := randomHex(16)
	verID := randomHex(16)
	graphID := randomHex(16)
	gwID := randomHex(16)
	inetID := randomHex(16)
	balBytes, _ := json.Marshal(req.BalancerSettings)
	if len(balBytes) == 0 || string(balBytes) == "null" {
		balBytes = []byte("{}")
	}
	display := strings.TrimSpace(req.DisplayName)
	if display == "" {
		display = strings.TrimSpace(req.Name)
	}

	ctx := r.Context()
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "database unavailable"})
		return
	}
	defer func() { _ = tx.Rollback() }()

	_, err = tx.ExecContext(ctx, `
		INSERT INTO connection_bundles (
			id, name, display_name, description, server_description, status, work_state, mode,
			ownership, internal_squad_id, balancer_settings_json, created_by, project_id, created_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, 'draft', 'draft_saved', $6, 'managed_by_flow_builder', NULLIF($7,''), $8::jsonb, $9, $10, now(), now())`,
		flowID, strings.TrimSpace(req.Name), display, req.Description, req.ServerDescription,
		mode, req.InternalSquadID, string(balBytes), op.Username, pid,
	)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to create flow"})
		return
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO connection_bundle_versions (id, bundle_id, version_number, version_type, status, graph_snapshot_json, normalized_model_json, created_by, created_at)
		VALUES ($1, $2, 1, 'draft', 'draft', '{}'::jsonb, '{}'::jsonb, $3, now())`,
		verID, flowID, op.Username,
	)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to create draft version"})
		return
	}
	_, _ = tx.ExecContext(ctx, `UPDATE connection_bundles SET draft_version_id = $2 WHERE id = $1`, flowID, verID)
	_, err = tx.ExecContext(ctx, `
		INSERT INTO flow_graphs (id, bundle_id, version_id, status, layout_json, created_at, updated_at)
		VALUES ($1, $2, $3, 'draft', '{}'::jsonb, now(), now())`, graphID, flowID, verID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to create graph"})
		return
	}
	gwLabel := strings.TrimSpace(req.GatewayLabel)
	if gwLabel == "" {
		gwLabel = strings.TrimSpace(req.Name)
	}
	gwVis := strings.TrimSpace(req.GatewayVisibility)
	if gwVis != "hidden" && gwVis != "internal" {
		gwVis = "visible"
	}
	gwData, _ := json.Marshal(map[string]any{"name": gwLabel, "mode": mode, "role": "gateway_root", "visibility": gwVis, "protocol_template": "vless_reality_vision"})
	_, _ = tx.ExecContext(ctx, `
		INSERT INTO flow_blocks (id, bundle_id, graph_id, type, position_x, position_y, data_json, status, created_at, updated_at)
		VALUES ($1, $2, $3, 'gateway_root', 80, 260, $4::jsonb, 'ok', now(), now()),
		       ($5, $2, $3, 'internet', 860, 260, '{"name":"Интернет","domainStrategy":"ForceIPv4"}'::jsonb, 'ok', now(), now())`,
		gwID, flowID, graphID, string(gwData), inetID,
	)
	if err := tx.Commit(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to commit flow"})
		return
	}
	doc, _, err := a.loadFlowDoc(ctx, flowID)
	if err != nil {
		storageFailure(w)
		return
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusCreated, doc)
}

func (a *APIPlane) handleUpdateFlow(w http.ResponseWriter, r *http.Request, flowID string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("connection_units.edit") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission required"})
		return
	}
	_, projID, err := a.loadFlowDoc(r.Context(), flowID)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "flow not found"})
		return
	}
	if !op.allowsResource(r, projID) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "project access denied"})
		return
	}
	var body map[string]any
	if err := decodeJSONLimit(r, &body, 64<<10); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
		return
	}
	var balRaw string
	if b, ok := body["balancer_settings"].(map[string]any); ok {
		raw, _ := json.Marshal(b)
		balRaw = string(raw)
	}
	_, err = a.db.ExecContext(r.Context(), `
		UPDATE connection_bundles
		SET name = CASE WHEN $2 <> '' THEN $2 ELSE name END,
		    display_name = CASE WHEN $3 THEN $4 ELSE display_name END,
		    description = CASE WHEN $5 THEN $6 ELSE description END,
		    server_description = CASE WHEN $7 THEN $8 ELSE server_description END,
		    mode = CASE WHEN $9 IN ('standalone','balanced') THEN $9 ELSE mode END,
		    internal_squad_id = CASE WHEN $10 THEN NULLIF($11,'') ELSE internal_squad_id END,
		    status = CASE WHEN status='applied' AND $12 <> '' AND balancer_settings_json IS DISTINCT FROM nullif($12,'')::jsonb THEN 'ready_to_apply' ELSE status END,
		    work_state = CASE WHEN work_state='applied' AND $12 <> '' AND balancer_settings_json IS DISTINCT FROM nullif($12,'')::jsonb THEN 'dirty' ELSE work_state END,
		    balancer_settings_json = CASE WHEN $12 <> '' THEN $12::jsonb ELSE balancer_settings_json END,
		    updated_at = now()
		WHERE id = $1`,
		flowID,
		strField(body, "name"),
		hasKey(body, "display_name"), strField(body, "display_name"),
		hasKey(body, "description"), strField(body, "description"),
		hasKey(body, "server_description"), strField(body, "server_description"),
		strField(body, "mode"),
		hasKey(body, "internal_squad_id"), strField(body, "internal_squad_id"),
		balRaw,
	)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to update flow"})
		return
	}
	a.handleGetFlow(w, r, flowID)
}

func (a *APIPlane) handleDeleteFlow(w http.ResponseWriter, r *http.Request, flowID string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("connection_units.delete") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission required"})
		return
	}
	_, projID, err := a.loadFlowDoc(r.Context(), flowID)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "flow not found"})
		return
	}
	if !op.allowsResource(r, projID) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "project access denied"})
		return
	}
	if _, err := a.db.ExecContext(r.Context(), `DELETE FROM connection_bundles WHERE id = $1`, flowID); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to delete flow"})
		return
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": flowID})
}

func (a *APIPlane) handleGetFlowGraph(w http.ResponseWriter, r *http.Request, flowID string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("connection_units.view") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission required"})
		return
	}
	doc, projID, err := a.loadFlowDoc(r.Context(), flowID)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "flow not found"})
		return
	}
	if !op.allowsResource(r, projID) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "project access denied"})
		return
	}
	draftVer, _ := doc["draft_version_id"].(string)
	ctx := r.Context()

	tx, err := a.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		writeJSON(w, 503, map[string]string{"error": "graph unavailable"})
		return
	}
	defer tx.Rollback()
	var graphID, verID, status, layoutRaw string
	var updated time.Time
	err = tx.QueryRowContext(ctx, `
		SELECT id, coalesce(version_id,''), coalesce(status,'draft'), coalesce(layout_json::text,'{}'), updated_at
		FROM flow_graphs
		WHERE bundle_id = $1 AND ($2 = '' OR version_id = $2)
		ORDER BY updated_at DESC LIMIT 1`, flowID, draftVer,
	).Scan(&graphID, &verID, &status, &layoutRaw, &updated)
	if err != nil {
		err = tx.QueryRowContext(ctx, `
			SELECT id, coalesce(version_id,''), coalesce(status,'draft'), coalesce(layout_json::text,'{}'), updated_at
			FROM flow_graphs WHERE bundle_id = $1 ORDER BY updated_at DESC LIMIT 1`, flowID,
		).Scan(&graphID, &verID, &status, &layoutRaw, &updated)
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "graph not found"})
			return
		}
	}

	blocks := make([]map[string]any, 0)
	bRows, err := tx.QueryContext(ctx, `
		SELECT id, type, position_x, position_y, coalesce(status,'ok'), coalesce(data_json::text,'{}')
		FROM flow_blocks WHERE graph_id = $1 ORDER BY id ASC`, graphID)
	if err != nil {
		writeJSON(w, 503, map[string]string{"error": "graph unavailable"})
		return
	}
	{
		for bRows.Next() {
			var bid, btype, bst, dataRaw string
			var px, py float64
			if err := bRows.Scan(&bid, &btype, &px, &py, &bst, &dataRaw); err != nil {
				writeJSON(w, 500, map[string]string{"error": "invalid graph block"})
				return
			} else {
				data := map[string]any{}
				_ = json.Unmarshal([]byte(dataRaw), &data)
				blocks = append(blocks, map[string]any{
					"id":         bid,
					"bundle_id":  flowID,
					"graph_id":   graphID,
					"type":       btype,
					"position_x": px,
					"position_y": py,
					"status":     bst,
					"data":       data,
				})
			}
		}
		if err := bRows.Err(); err != nil {
			writeJSON(w, 503, map[string]string{"error": "graph unavailable"})
			return
		}
		_ = bRows.Close()
	}

	edges := make([]map[string]any, 0)
	eRows, err := tx.QueryContext(ctx, `
		SELECT id, source_block_id, target_block_id, coalesce(edge_type,'flow'),
		       coalesce((condition_json->>'priority')::int, 100), coalesce(condition_json::text,'{}')
		FROM flow_edges WHERE graph_id = $1 ORDER BY id ASC`, graphID)
	if err != nil {
		writeJSON(w, 503, map[string]string{"error": "graph unavailable"})
		return
	}
	{
		for eRows.Next() {
			var eid, src, tgt, etype, condRaw string
			var prio int
			if err := eRows.Scan(&eid, &src, &tgt, &etype, &prio, &condRaw); err != nil {
				writeJSON(w, 500, map[string]string{"error": "invalid graph edge"})
				return
			} else {
				cond := map[string]any{}
				_ = json.Unmarshal([]byte(condRaw), &cond)
				edges = append(edges, map[string]any{
					"id":              eid,
					"bundle_id":       flowID,
					"graph_id":        graphID,
					"source_block_id": src,
					"target_block_id": tgt,
					"edge_type":       etype,
					"priority":        prio,
					"condition":       cond,
				})
			}
		}
		if err := eRows.Err(); err != nil {
			writeJSON(w, 503, map[string]string{"error": "graph unavailable"})
			return
		}
		_ = eRows.Close()
	}

	layout := map[string]any{}
	_ = json.Unmarshal([]byte(layoutRaw), &layout)
	w.Header().Set("X-Axottle-Engine", "native-go")
	w.Header().Set("X-Axottle-Graph-Stamp", graphID+"@"+updated.Format(time.RFC3339Nano))
	writeJSON(w, http.StatusOK, map[string]any{
		"id":         graphID,
		"bundle_id":  flowID,
		"version_id": verID,
		"status":     status,
		"updated_at": updated,
		"layout":     layout,
		"blocks":     blocks,
		"edges":      edges,
	})
}

func (a *APIPlane) handlePutFlowGraph(w http.ResponseWriter, r *http.Request, flowID string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("connection_units.edit") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission required"})
		return
	}
	_, projID, err := a.loadFlowDoc(r.Context(), flowID)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "flow not found"})
		return
	}
	if !op.allowsResource(r, projID) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "project access denied"})
		return
	}
	var req struct {
		Layout map[string]any `json:"layout"`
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
			Condition     map[string]any `json:"condition"`
		} `json:"edges"`
	}
	if err := decodeJSONLimit(r, &req, 4<<20); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid graph payload"})
		return
	}

	ctx := r.Context()
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "database unavailable"})
		return
	}
	defer func() { _ = tx.Rollback() }()

	stamp := r.Header.Get("X-Axottle-Graph-Stamp")
	if stamp == "" {
		writeJSON(w, http.StatusPreconditionRequired, map[string]string{"error": "read the graph before saving"})
		return
	}
	var graphID, draftVer string
	var updated time.Time
	err = tx.QueryRowContext(ctx, `SELECT g.id, coalesce(b.draft_version_id,''), g.updated_at
		FROM connection_bundles b JOIN flow_graphs g ON g.bundle_id=b.id
		WHERE b.id=$1 AND b.project_id=$2 AND (b.draft_version_id IS NULL OR g.version_id=b.draft_version_id)
		ORDER BY g.updated_at DESC LIMIT 1 FOR UPDATE OF b,g`, flowID, projID).Scan(&graphID, &draftVer, &updated)
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "draft unavailable, reload the graph"})
		return
	}
	id, version, _ := strings.Cut(stamp, "@")
	base, err := time.Parse(time.RFC3339Nano, version)
	if id != graphID || err != nil || !base.Equal(updated) {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "graph changed, reload before saving"})
		return
	}

	layoutBytes, _ := json.Marshal(req.Layout)
	if len(layoutBytes) == 0 || string(layoutBytes) == "null" {
		layoutBytes = []byte("{}")
	}
	if _, err := tx.ExecContext(ctx, `UPDATE flow_graphs SET layout_json = $2::jsonb, updated_at = greatest(clock_timestamp(),updated_at+interval '1 microsecond') WHERE id = $1`, graphID, string(layoutBytes)); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to update graph"})
		return
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM flow_edges WHERE graph_id = $1`, graphID); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to replace edges"})
		return
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM flow_blocks WHERE graph_id = $1`, graphID); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to replace blocks"})
		return
	}
	for _, b := range req.Blocks {
		bid := strings.TrimSpace(b.ID)
		if bid == "" {
			bid = randomHex(16)
		}
		st := strings.TrimSpace(b.Status)
		if st == "" {
			st = "ok"
		}
		db, _ := json.Marshal(b.Data)
		if len(db) == 0 || string(db) == "null" {
			db = []byte("{}")
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO flow_blocks (id, bundle_id, graph_id, type, position_x, position_y, data_json, status, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8, now(), now())`,
			bid, flowID, graphID, b.Type, b.PositionX, b.PositionY, string(db), st,
		); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "failed to save block"})
			return
		}
	}
	for _, e := range req.Edges {
		eid := strings.TrimSpace(e.ID)
		if eid == "" {
			eid = randomHex(16)
		}
		et := strings.TrimSpace(e.EdgeType)
		if et == "" {
			et = "flow"
		}
		prio := 100
		if v, ok := e.Condition["priority"].(float64); ok && v > 0 {
			prio = int(v)
		}
		cb, _ := json.Marshal(e.Condition)
		if len(cb) == 0 || string(cb) == "null" {
			cb = []byte("{}")
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO flow_edges (id, bundle_id, graph_id, source_block_id, target_block_id, edge_type, priority, condition_json, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, now(), now())`,
			eid, flowID, graphID, e.SourceBlockID, e.TargetBlockID, et, prio, string(cb),
		); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "failed to save edge"})
			return
		}
	}
	if draftVer != "" {
		snapBytes, _ := json.Marshal(req)
		_, _ = tx.ExecContext(ctx, `UPDATE connection_bundle_versions SET graph_snapshot_json = $2::jsonb WHERE id = $1`, draftVer, string(snapBytes))
	}
	_, _ = tx.ExecContext(ctx, `UPDATE connection_bundles SET status = CASE WHEN status = 'applied' THEN 'ready_to_apply' ELSE 'draft' END, updated_at = now() WHERE id = $1`, flowID)
	if err := tx.Commit(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to commit graph"})
		return
	}
	a.handleGetFlowGraph(w, r, flowID)
}

func (a *APIPlane) handleListFlowVersions(w http.ResponseWriter, r *http.Request, flowID string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	_, projID, err := a.loadFlowDoc(r.Context(), flowID)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "flow not found"})
		return
	}
	if !op.allowsResource(r, projID) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "project access denied"})
		return
	}
	rows, err := a.db.QueryContext(r.Context(), `
		SELECT id, version_number, coalesce(version_type,''), coalesce(status,''),
		       coalesce(compile_plan_id,''), applied_at, coalesce(created_by,'admin'),
		       coalesce(message,''), created_at
		FROM connection_bundle_versions WHERE bundle_id = $1 ORDER BY version_number DESC LIMIT 50`, flowID)
	list := make([]map[string]any, 0)
	if err == nil {
		for rows.Next() {
			var id, vtype, st, planID, createdBy, msg string
			var vnum int
			var appliedAt sql.NullTime
			var created time.Time
			if rows.Scan(&id, &vnum, &vtype, &st, &planID, &appliedAt, &createdBy, &msg, &created) == nil {
				item := map[string]any{
					"id": id, "bundle_id": flowID, "version_number": vnum, "version_type": vtype,
					"status": st, "compile_plan_id": planID, "created_by": createdBy, "message": msg, "created_at": created,
				}
				if appliedAt.Valid {
					item["applied_at"] = appliedAt.Time
				}
				list = append(list, item)
			}
		}
		_ = rows.Close()
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{"versions": list, "items": list})
}

func (a *APIPlane) handleGetFlowVersion(w http.ResponseWriter, r *http.Request, flowID, verID string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	_, projID, err := a.loadFlowDoc(r.Context(), flowID)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "flow not found"})
		return
	}
	if !op.allowsResource(r, projID) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "project access denied"})
		return
	}
	var vnum int
	var vtype, st, planID, createdBy, msg, snapRaw, normRaw string
	var appliedAt sql.NullTime
	var created time.Time
	err = a.db.QueryRowContext(r.Context(), `
		SELECT version_number, coalesce(version_type,''), coalesce(status,''),
		       coalesce(compile_plan_id,''), applied_at, coalesce(created_by,'admin'),
		       coalesce(message,''), coalesce(graph_snapshot_json::text,'{}'),
		       coalesce(normalized_model_json::text,'{}'), created_at
		FROM connection_bundle_versions WHERE id = $1 AND bundle_id = $2`, verID, flowID,
	).Scan(&vnum, &vtype, &st, &planID, &appliedAt, &createdBy, &msg, &snapRaw, &normRaw, &created)
	if errors.Is(err, sql.ErrNoRows) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "version not found"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "version lookup failed"})
		return
	}
	snap := map[string]any{}
	norm := map[string]any{}
	_ = json.Unmarshal([]byte(snapRaw), &snap)
	_ = json.Unmarshal([]byte(normRaw), &norm)
	out := map[string]any{
		"id":               verID,
		"bundle_id":        flowID,
		"version_number":   vnum,
		"version_type":     vtype,
		"status":           st,
		"compile_plan_id":  planID,
		"created_by":       createdBy,
		"message":          msg,
		"graph_snapshot":   snap,
		"normalized_model": norm,
		"created_at":       created,
	}
	if appliedAt.Valid {
		out["applied_at"] = appliedAt.Time
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, out)
}

func (a *APIPlane) handleNodeOccupancies(w http.ResponseWriter, r *http.Request) {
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
		SELECT c.node_id, c.bundle_id, cb.name, c.profile_role, coalesce(c.inbound_tags_json::text,'[]'), c.status
		FROM node_config_contributions c
		JOIN connection_bundles cb ON cb.id = c.bundle_id
		WHERE c.status = 'active' AND ($1 = '' OR cb.project_id = $1)
		ORDER BY c.node_id, cb.name`, pid)
	list := make([]map[string]any, 0)
	if err == nil {
		for rows.Next() {
			var nid, bid, bname, role, tagsRaw, st string
			if rows.Scan(&nid, &bid, &bname, &role, &tagsRaw, &st) == nil {
				tags := []any{}
				_ = json.Unmarshal([]byte(tagsRaw), &tags)
				list = append(list, map[string]any{
					"node_id":            nid,
					"connection_unit_id": bid,
					"bundle_id":          bid,
					"flow_name":          bname,
					"profile_role":       role,
					"inbound_tags":       tags,
					"status":             st,
				})
			}
		}
		_ = rows.Close()
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{"occupancies": list, "items": list})
}
