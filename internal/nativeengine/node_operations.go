package nativeengine

import (
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/looksmm/axottle/internal/agenttasks"
)

// handleNodeOperations serves real operational actions on nodes, domains,
// certificates, network addresses, geo-assets, security checks, selfsteal
// deployments, agent queues, and project node listings.
func (a *APIPlane) handleNodeOperations(w http.ResponseWriter, r *http.Request) bool {
	p := r.URL.Path

	// GET /api/v1/projects/{id}/nodes
	if rest, ok := strings.CutPrefix(p, "/api/v1/projects/"); ok {
		parts := strings.Split(rest, "/")
		if len(parts) == 2 && agentIDPattern.MatchString(parts[0]) && parts[1] == "nodes" && r.Method == http.MethodGet {
			a.handleListProjectNodes(w, r, parts[0])
			return true
		}
	}

	// Decoy deployment mutations: verify / delete
	if rest, ok := strings.CutPrefix(p, "/api/v1/decoy/deployments/"); ok {
		parts := strings.Split(rest, "/")
		if len(parts) >= 1 && agentIDPattern.MatchString(parts[0]) {
			depID := parts[0]
			if len(parts) == 2 && parts[1] == "verify" && r.Method == http.MethodPost {
				a.handleVerifyDecoyDeployment(w, r, depID)
				return true
			}
			if len(parts) == 1 && r.Method == http.MethodDelete {
				a.handleDeleteDecoyDeployment(w, r, depID)
				return true
			}
		}
	}

	rest, ok := strings.CutPrefix(p, "/api/v1/nodes/")
	if !ok {
		return false
	}
	parts := strings.Split(rest, "/")
	if len(parts) < 2 || !agentIDPattern.MatchString(parts[0]) {
		return false
	}
	nodeID := parts[0]

	switch {
	// POST /api/v1/nodes/{id}/events
	case len(parts) == 2 && parts[1] == "events" && r.Method == http.MethodPost:
		a.handleCreateNodeEvent(w, r, nodeID)
		return true

	// GET /api/v1/nodes/{id}/geo-asset-state
	case len(parts) == 2 && parts[1] == "geo-asset-state" && r.Method == http.MethodGet:
		if a.HasEngine {
			return false
		}
		a.handleGetNodeGeoAssetState(w, r, nodeID)
		return true

	// POST /api/v1/nodes/{id}/geo-asset-sync | geo-asset-assignment | geo-asset-rollback
	case len(parts) == 2 && (parts[1] == "geo-asset-sync" || parts[1] == "geo-asset-assignment" || parts[1] == "geo-asset-rollback") && (r.Method == http.MethodPost || r.Method == http.MethodPut):
		if a.HasEngine && parts[1] != "geo-asset-sync" {
			return false
		}
		a.handleNodeGeoAssetAction(w, r, nodeID, parts[1])
		return true

	// POST /api/v1/nodes/{id}/domains/{domId}/check
	case len(parts) == 4 && parts[1] == "domains" && agentIDPattern.MatchString(parts[2]) && parts[3] == "check" && r.Method == http.MethodPost:
		a.handleCheckNodeDomainDNS(w, r, nodeID, parts[2])
		return true

	// POST /api/v1/nodes/{id}/domains/{domId}/certificate/inspect | issue | renew
	case len(parts) == 5 && parts[1] == "domains" && agentIDPattern.MatchString(parts[2]) && parts[3] == "certificate" && r.Method == http.MethodPost:
		switch parts[4] {
		case "inspect":
			a.handleInspectNodeDomainCert(w, r, nodeID, parts[2])
			return true
		case "issue", "renew":
			a.handleIssueNodeDomainCert(w, r, nodeID, parts[2])
			return true
		}

	// Network mutations: addresses CRUD & reconcile
	case len(parts) == 3 && parts[1] == "network" && parts[2] == "addresses" && r.Method == http.MethodPost:
		a.handleAddNodeAddress(w, r, nodeID)
		return true
	case len(parts) == 4 && parts[1] == "network" && parts[2] == "addresses":
		if r.Method == http.MethodPatch || r.Method == http.MethodPut {
			a.handleUpdateNodeAddress(w, r, nodeID, parts[3])
			return true
		}
		if r.Method == http.MethodDelete {
			a.handleDeleteNodeAddress(w, r, nodeID, parts[3])
			return true
		}
	case len(parts) == 3 && parts[1] == "network" && (parts[2] == "reconcile" || parts[2] == "plan") && r.Method == http.MethodPost:
		return a.engineOnly(w, r)

	// Agent operational reads: enrollment-tokens & queue
	case len(parts) == 3 && parts[1] == "agent" && parts[2] == "enrollment-tokens" && r.Method == http.MethodGet:
		a.handleListNodeEnrollmentTokens(w, r, nodeID)
		return true
	case len(parts) == 3 && parts[1] == "agent" && parts[2] == "queue" && r.Method == http.MethodGet:
		a.handleListNodeAgentQueue(w, r, nodeID)
		return true

	// Security services compliance & checks
	case len(parts) == 3 && parts[1] == "security-services" && parts[2] == "compliance":
		if r.Method == http.MethodGet {
			a.handleGetNodeSecurityCompliance(w, r, nodeID)
			return true
		}
		if r.Method == http.MethodPost {
			a.handleRunNodeSecurityCheck(w, r, nodeID)
			return true
		}

	// Scanner guard real status/refresh via agent
	case len(parts) == 2 && parts[1] == "scanner-guard" && (r.Method == http.MethodPost || r.Method == http.MethodPut):
		a.handleNodeScannerGuardAction(w, r, nodeID)
		return true

	// SelfSteal deploy via agent
	case len(parts) == 3 && parts[1] == "selfsteal" && parts[2] == "deploy" && r.Method == http.MethodPost:
		a.handleDeployNodeSelfsteal(w, r, nodeID)
		return true
	}

	return false
}

func agentTaskError(status, message string) error {
	if status == "succeeded" {
		return nil
	}
	if message == "" {
		message = "agent task " + status
	}
	return errors.New(message)
}

func (a *APIPlane) runAgentTaskSync(ctx context.Context, nodeID, kind string, payload any, actor string, timeout time.Duration) (string, map[string]any, string, error) {
	if payload == nil {
		payload = map[string]any{}
	}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return "", nil, err.Error(), err
	}
	taskID := "tk_" + randomHex(12)
	if err := validateTaskSize(taskID, kind, payloadBytes); err != nil {
		return "", nil, err.Error(), err
	}
	if actor == "" {
		actor = "admin"
	}
	_, err = a.db.ExecContext(ctx, `
        INSERT INTO agent_tasks (id, node_id, kind, payload_json, status, created_by, created_at, updated_at)
        VALUES ($1, $2, $3, $4::jsonb, 'pending', $5, now(), now())`,
		taskID, nodeID, kind, string(payloadBytes), actor)
	if err != nil {
		return "", nil, err.Error(), err
	}
	return a.waitAgentTask(ctx, nodeID, taskID, timeout)
}

func (a *APIPlane) waitAgentTask(ctx context.Context, nodeID, taskID string, timeout time.Duration) (string, map[string]any, string, error) {
	var doneCh chan struct{}
	if a.agents != nil {
		var unsub func()
		doneCh, unsub = a.agents.SubscribeTaskDone(taskID)
		defer unsub()
		a.agents.NotifyTarget(nodeID)
	}
	deadline := time.Now().Add(timeout)
	for {
		item, err := a.loadNodeTask(ctx, nodeID, taskID)
		if err == nil {
			st, _ := item["status"].(string)
			if st == "succeeded" || st == "failed" || st == "canceled" {
				res, _ := item["result"].(map[string]any)
				errMsg, _ := item["error_message"].(string)
				if err := agentTaskError(st, errMsg); err != nil {
					return taskID, res, err.Error(), err
				}
				return taskID, res, "", nil
			}
		} else {
			return taskID, nil, err.Error(), err
		}
		rem := time.Until(deadline)
		if rem <= 0 {
			return taskID, nil, "agent task timed out", context.DeadlineExceeded
		}
		step := min(rem, time.Second)
		timer := time.NewTimer(step)
		select {
		case <-ctx.Done():
			timer.Stop()
			return taskID, nil, ctx.Err().Error(), ctx.Err()
		case <-doneCh:
			timer.Stop()
			doneCh = nil
		case <-timer.C:
		}
	}
}

func (a *APIPlane) handleListProjectNodes(w http.ResponseWriter, r *http.Request, projectID string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("nodes.view") || !op.CanAccessProject(projectID) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "project access denied"})
		return
	}
	r2 := r.Clone(r.Context())
	r2.Header = r.Header.Clone()
	r2.Header.Set("X-Axottle-Project", projectID)
	a.handleListNodes(w, r2)
}

func (a *APIPlane) handleCreateNodeEvent(w http.ResponseWriter, r *http.Request, nodeID string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if _, code := a.verifyNodeAccess(r.Context(), op, r, nodeID); code != http.StatusOK {
		writeJSON(w, code, map[string]string{"error": "node unavailable"})
		return
	}
	var req struct {
		Kind     string         `json:"kind"`
		Severity string         `json:"severity"`
		Message  string         `json:"message"`
		Details  map[string]any `json:"details"`
	}
	if err := decodeJSONLimit(r, &req, 32<<10); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid event payload"})
		return
	}
	kind := strings.TrimSpace(req.Kind)
	if kind == "" {
		kind = "operator.note"
	}
	sev := strings.TrimSpace(req.Severity)
	if sev == "" {
		sev = "info"
	}
	detBytes, _ := json.Marshal(req.Details)
	if len(detBytes) == 0 || string(detBytes) == "null" {
		detBytes = []byte("{}")
	}
	var id int64
	err := a.db.QueryRowContext(r.Context(), `
		INSERT INTO node_events (node_id, kind, severity, message, details_json, created_at)
		VALUES ($1, $2, $3, $4, $5::jsonb, now()) RETURNING id`,
		nodeID, kind, sev, req.Message, string(detBytes),
	).Scan(&id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to record event"})
		return
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusCreated, map[string]any{
		"id": id, "node_id": nodeID, "kind": kind, "severity": sev, "message": req.Message,
	})
}

func (a *APIPlane) handleGetNodeGeoAssetState(w http.ResponseWriter, r *http.Request, nodeID string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if _, code := a.verifyNodeAccess(r.Context(), op, r, nodeID); code != http.StatusOK {
		writeJSON(w, code, map[string]string{"error": "node unavailable"})
		return
	}
	var customGeoRaw, geoStatus, profileID, syncError string
	var updatedAt sql.NullTime
	err := a.db.QueryRowContext(r.Context(), `
		SELECT coalesce(n.custom_geo_files::text,'[]'), coalesce(nullif(assignment.last_sync_status,''),ncs.geoasset_status,'unknown'), coalesce(assignment.last_sync_finished_at,ncs.updated_at),coalesce(assignment.profile_id,''),coalesce(assignment.last_sync_error,'')
		FROM nodes n
		LEFT JOIN node_current_status ncs ON ncs.node_id = n.id
		LEFT JOIN geo_asset_assignments assignment ON assignment.node_id=n.id
 WHERE n.id = $1`, nodeID,
	).Scan(&customGeoRaw, &geoStatus, &updatedAt, &profileID, &syncError)
	if err != nil {
		storageFailure(w)
		return
	}
	assignments := []map[string]string{}
	if profileID != "" {
		assignments = append(assignments, map[string]string{"node_id": nodeID, "profile_id": profileID, "last_sync_status": geoStatus, "last_sync_error": syncError})
	}
	files := []any{}
	_ = json.Unmarshal([]byte(customGeoRaw), &files)
	out := map[string]any{
		"node_id":      nodeID,
		"status":       geoStatus,
		"files":        files,
		"custom_files": files,
		"profile_id":   profileID,
		"assignments":  assignments,
	}
	if len(assignments) > 0 {
		out["assignment"] = assignments[0]
	}
	if updatedAt.Valid {
		out["updated_at"] = updatedAt.Time
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, out)
}

func (a *APIPlane) handleNodeGeoAssetAction(w http.ResponseWriter, r *http.Request, nodeID, action string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("nodes.operate") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission required"})
		return
	}
	if _, code := a.verifyNodeAccess(r.Context(), op, r, nodeID); code != http.StatusOK {
		writeJSON(w, code, map[string]string{"error": "node unavailable"})
		return
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	if action != "geo-asset-sync" {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "GeoAssets assignment and rollback require the full Engine", "action": action})
		return
	}
	var payload agenttasks.GeoRequest
	if r.Body != nil && r.ContentLength != 0 {
		if err := decodeJSONLimit(r, &payload, 64<<10); err != nil {
			writeJSON(w, 400, map[string]string{"error": "invalid GeoAssets request"})
			return
		}
	}
	if len(payload.Files) == 0 {
		var raw []byte
		if err := a.db.QueryRowContext(r.Context(), `SELECT coalesce(custom_geo_files,'[]'::jsonb) FROM nodes WHERE id=$1`, nodeID).Scan(&raw); err != nil {
			storageFailure(w)
			return
		}
		if err := json.Unmarshal(raw, &payload.Files); err != nil {
			storageFailure(w)
			return
		}
	}
	if len(payload.Files) == 0 || len(payload.Files) > 64 {
		writeJSON(w, 409, map[string]string{"error": "expected 1 to 64 GeoAssets files"})
		return
	}
	taskID, res, message, err := a.runAgentTaskSync(r.Context(), nodeID, agenttasks.GeoSync, payload, op.Username, 45*time.Second)
	if err == nil {
		files, _ := res["files"].([]any)
		if len(files) != len(payload.Files) {
			message = "agent returned an incomplete GeoAssets report"
		}
		for _, file := range files {
			item, _ := file.(map[string]any)
			if status := strField(item, "status"); status != "ok" && status != "skipped_same_hash" {
				message = "GeoAssets synchronization failed"
				break
			}
		}
	}
	writeJSON(w, 200, map[string]any{"ok": err == nil && message == "", "task_id": taskID, "result": res, "error": message})
}

func matchDomainAddresses(addresses []string, expected map[string]bool) (string, []string, []string) {
	matched, unmatched := []string{}, []string{}
	for _, addr := range addresses {
		ip := net.ParseIP(strings.TrimSpace(addr))
		if ip != nil && expected[ip.String()] {
			matched = append(matched, addr)
		} else {
			unmatched = append(unmatched, addr)
		}
	}
	switch {
	case len(expected) == 0:
		return "unconfirmed", matched, unmatched
	case len(addresses) == 0:
		return "empty", matched, unmatched
	case len(unmatched) == 0:
		return "full", matched, unmatched
	case len(matched) > 0:
		return "partial", matched, unmatched
	default:
		return "mismatch", matched, unmatched
	}
}

func (a *APIPlane) handleCheckNodeDomainDNS(w http.ResponseWriter, r *http.Request, nodeID, domID string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if _, code := a.verifyNodeAccess(r.Context(), op, r, nodeID); code != http.StatusOK {
		writeJSON(w, code, map[string]string{"error": "node unavailable"})
		return
	}
	var domain, nodeIP string
	err := a.db.QueryRowContext(r.Context(), `
		SELECT d.domain, coalesce(n.ip,'')
		FROM node_domains d JOIN nodes n ON n.id = d.node_id
		WHERE d.id = $1 AND d.node_id = $2`, domID, nodeID,
	).Scan(&domain, &nodeIP)
	if errors.Is(err, sql.ErrNoRows) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "domain not found"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "domain lookup failed"})
		return
	}

	// Collect expected node IPs (primary + node_ips)
	expected := map[string]bool{}
	if ip := net.ParseIP(strings.TrimSpace(nodeIP)); ip != nil {
		expected[ip.String()] = true
	}
	rows, err := a.db.QueryContext(r.Context(), `SELECT ip FROM node_ips WHERE node_id = $1 AND present`, nodeID)
	if err != nil {
		storageFailure(w)
		return
	}
	defer rows.Close()
	for rows.Next() {
		var ipStr string
		if err := rows.Scan(&ipStr); err != nil {
			storageFailure(w)
			return
		}
		if ip := net.ParseIP(strings.TrimSpace(ipStr)); ip != nil {
			expected[ip.String()] = true
		}
	}
	if rows.Err() != nil {
		storageFailure(w)
		return
	}
	rows.Close()

	lookupCtx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
	defer cancel()
	addrs, lookupErr := net.DefaultResolver.LookupHost(lookupCtx, domain)
	match, matched, unmatched := matchDomainAddresses(addrs, expected)
	dnsErr := ""
	if lookupErr != nil {
		match = "lookup_error"
		dnsErr = lookupErr.Error()
		addrs = []string{}
	} else {
		switch match {
		case "unconfirmed":
			dnsErr = "node has no known addresses"
		case "empty":
			dnsErr = "DNS returned no addresses"
		case "partial", "mismatch":
			dnsErr = "unexpected DNS addresses: " + strings.Join(unmatched, ", ")
		}
	}
	dnsReady := match == "full"
	addrsJSON, _ := json.Marshal(addrs)
	result, err := a.db.ExecContext(r.Context(), `
		UPDATE node_domains
		SET dns_ready = $2, dns_addresses = $3::jsonb, dns_last_error = $4, dns_checked_at = now(), updated_at = now()
		WHERE id = $1`, domID, dnsReady, string(addrsJSON), dnsErr)
	if !changedRow(w, result, err) {
		return
	}

	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{
		"id":        domID,
		"node_id":   nodeID,
		"domain":    domain,
		"dns_ready": dnsReady, "dns_match": match, "matched_addresses": matched, "unmatched_addresses": unmatched,
		"dns_addresses":  addrs,
		"dns_last_error": dnsErr,
		"dns_checked_at": time.Now().UTC(),
		"ok":             dnsReady,
	})
}

func (a *APIPlane) handleInspectNodeDomainCert(w http.ResponseWriter, r *http.Request, nodeID, domID string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if _, code := a.verifyNodeAccess(r.Context(), op, r, nodeID); code != http.StatusOK {
		writeJSON(w, code, map[string]string{"error": "node unavailable"})
		return
	}
	var domain string
	err := a.db.QueryRowContext(r.Context(), `SELECT domain FROM node_domains WHERE id = $1 AND node_id = $2`, domID, nodeID).Scan(&domain)
	if errors.Is(err, sql.ErrNoRows) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "domain not found"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "domain lookup failed"})
		return
	}

	dialer := &net.Dialer{Timeout: 6 * time.Second}
	conn, dialErr := tls.DialWithDialer(dialer, "tcp", net.JoinHostPort(domain, "443"), &tls.Config{
		ServerName:         domain,
		InsecureSkipVerify: true, // inspecting whatever cert is presented (may be expired/self-signed)
	})
	if dialErr != nil {
		errMsg := dialErr.Error()
		_, _ = a.db.ExecContext(r.Context(), `
			UPDATE node_domains SET cert_checked_at = now(), cert_last_error = $2, updated_at = now() WHERE id = $1`,
			domID, errMsg)
		w.Header().Set("X-Axottle-Engine", "native-go")
		writeJSON(w, http.StatusOK, map[string]any{
			"ok": false, "id": domID, "domain": domain, "cert_last_error": errMsg, "error": errMsg,
		})
		return
	}
	defer conn.Close()

	certs := conn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "domain": domain, "error": "no peer certificate"})
		return
	}
	leaf := certs[0]
	issuer := leaf.Issuer.CommonName
	if issuer == "" && len(leaf.Issuer.Organization) > 0 {
		issuer = leaf.Issuer.Organization[0]
	}
	daysLeft := int(time.Until(leaf.NotAfter).Hours() / 24)
	serialHex := hex.EncodeToString(leaf.SerialNumber.Bytes())

	_, _ = a.db.ExecContext(r.Context(), `
		UPDATE node_domains
		SET cert_issuer = $2, cert_not_after = $3, cert_checked_at = now(), cert_last_error = '', updated_at = now()
		WHERE id = $1`, domID, issuer, leaf.NotAfter)
	_, _ = a.db.ExecContext(r.Context(), `
		UPDATE nodes
		SET cert_issuer = $2, cert_not_after = $3, cert_days_left = $4, cert_serial_hex = $5,
		    cert_checked_at = now(), cert_last_error = '', updated_at = now()
		WHERE id = $1 AND (domain = $6 OR coalesce(domain,'') = '')`,
		nodeID, issuer, leaf.NotAfter, daysLeft, serialHex, domain)

	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":              true,
		"id":              domID,
		"node_id":         nodeID,
		"domain":          domain,
		"cert_issuer":     issuer,
		"cert_not_after":  leaf.NotAfter,
		"cert_days_left":  daysLeft,
		"cert_serial_hex": serialHex,
		"dns_names":       leaf.DNSNames,
		"cert_checked_at": time.Now().UTC(),
		"cert_last_error": "",
	})
}

func (a *APIPlane) handleIssueNodeDomainCert(w http.ResponseWriter, r *http.Request, nodeID, domID string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("nodes.operate") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission required"})
		return
	}
	if _, code := a.verifyNodeAccess(r.Context(), op, r, nodeID); code != http.StatusOK {
		writeJSON(w, code, map[string]string{"error": "node unavailable"})
		return
	}
	var domain string
	if err := a.db.QueryRowContext(r.Context(), `SELECT domain FROM node_domains WHERE id = $1 AND node_id = $2`, domID, nodeID).Scan(&domain); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "domain not found"})
		return
	}
	var body map[string]any
	_ = decodeJSONLimit(r, &body, 16<<10)
	if body == nil {
		body = map[string]any{}
	}
	body["domain"] = domain
	taskID, res, errMsg, err := a.runAgentTaskSync(r.Context(), nodeID, "cert.issue", body, op.Username, 90*time.Second)
	a.recordAudit(r.Context(), op, "domain.cert_issue", "node", nodeID, domain, "Выпуск сертификата для "+domain, err == nil && errMsg == "")
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": err == nil && errMsg == "", "task_id": taskID, "domain": domain, "result": res, "error": errMsg,
	})
}

func (a *APIPlane) handleAddNodeAddress(w http.ResponseWriter, r *http.Request, nodeID string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("nodes.operate") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission required"})
		return
	}
	if _, code := a.verifyNodeAccess(r.Context(), op, r, nodeID); code != http.StatusOK {
		writeJSON(w, code, map[string]string{"error": "node unavailable"})
		return
	}
	var req struct {
		IP        string `json:"ip"`
		PrefixLen int    `json:"prefix_len"`
		Family    string `json:"family"`
		Iface     string `json:"iface"`
		Interface string `json:"interface"`
		Gateway   string `json:"gateway"`
		Role      string `json:"role"`
		Standby   bool   `json:"standby"`
	}
	if err := decodeJSONLimit(r, &req, 16<<10); err != nil || net.ParseIP(strings.TrimSpace(req.IP)) == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "valid ip is required"})
		return
	}
	ip := net.ParseIP(strings.TrimSpace(req.IP))
	fam := req.Family
	if fam == "" {
		if ip.To4() != nil {
			fam = "v4"
		} else {
			fam = "v6"
		}
	}
	pref := req.PrefixLen
	if pref <= 0 {
		if fam == "v6" {
			pref = 64
		} else {
			pref = 32
		}
	}
	iface := req.Iface
	if iface == "" {
		iface = req.Interface
	}
	role := req.Role
	if role == "" {
		role = "none"
	}
	_, err := a.db.ExecContext(r.Context(), `
		INSERT INTO node_ips (node_id, ip, prefix_len, family, iface, gateway, source, managed, role, present, is_primary, standby, last_seen_at)
		VALUES ($1, $2, $3, $4, $5, $6, 'manual', true, $7, true, false, $8, now())
		ON CONFLICT (node_id, ip) DO UPDATE SET prefix_len=EXCLUDED.prefix_len, iface=EXCLUDED.iface, gateway=EXCLUDED.gateway, role=EXCLUDED.role, standby=EXCLUDED.standby`,
		nodeID, ip.String(), pref, fam, iface, req.Gateway, role, req.Standby)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to save address"})
		return
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	a.writeNodeNetwork(w, r, nodeID, http.StatusCreated, "")
}

func (a *APIPlane) handleUpdateNodeAddress(w http.ResponseWriter, r *http.Request, nodeID, addrParam string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("nodes.operate") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission required"})
		return
	}
	if _, code := a.verifyNodeAccess(r.Context(), op, r, nodeID); code != http.StatusOK {
		writeJSON(w, code, map[string]string{"error": "node unavailable"})
		return
	}
	var req struct {
		Role    *string `json:"role"`
		Standby *bool   `json:"standby"`
		Managed *bool   `json:"managed"`
	}
	if err := decodeJSONLimit(r, &req, 16<<10); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
		return
	}
	result, err := a.db.ExecContext(r.Context(), `
		UPDATE node_ips
		SET role = COALESCE($3, role), standby = COALESCE($4, standby), managed = COALESCE($5, managed)
		WHERE node_id = $1 AND ip = $2`, nodeID, addrParam, req.Role, req.Standby, req.Managed)
	if !changedRow(w, result, err) {
		return
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	a.writeNodeNetwork(w, r, nodeID, http.StatusOK, "")
}

func (a *APIPlane) handleDeleteNodeAddress(w http.ResponseWriter, r *http.Request, nodeID, addrParam string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("nodes.operate") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission required"})
		return
	}
	if _, code := a.verifyNodeAccess(r.Context(), op, r, nodeID); code != http.StatusOK {
		writeJSON(w, code, map[string]string{"error": "node unavailable"})
		return
	}
	var protected bool
	err := a.db.QueryRowContext(r.Context(), `WITH target AS (SELECT is_primary AS protected FROM node_ips WHERE node_id=$1 AND ip=$2 FOR UPDATE),
 removed AS (DELETE FROM node_ips WHERE node_id=$1 AND ip=$2 AND NOT (SELECT protected FROM target) RETURNING 1)
 SELECT protected FROM target WHERE protected OR EXISTS(SELECT 1 FROM removed)`, nodeID, addrParam).Scan(&protected)
	if errors.Is(err, sql.ErrNoRows) {
		writeJSON(w, 404, map[string]string{"error": "resource not found"})
		return
	}
	if err != nil {
		storageFailure(w)
		return
	}
	if protected {
		writeJSON(w, 409, map[string]string{"error": "primary address is protected"})
		return
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	a.writeNodeNetwork(w, r, nodeID, http.StatusOK, "")
}

func (a *APIPlane) handleListNodeEnrollmentTokens(w http.ResponseWriter, r *http.Request, nodeID string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if _, code := a.verifyNodeAccess(r.Context(), op, r, nodeID); code != http.StatusOK {
		writeJSON(w, code, map[string]string{"error": "node unavailable"})
		return
	}
	rows, err := a.db.QueryContext(r.Context(), `
		SELECT id, coalesce(token_prefix,''), expires_at, used_at, coalesce(created_by,''), coalesce(role,'node'), created_at
		FROM agent_enrollment_tokens WHERE node_id = $1 ORDER BY created_at DESC LIMIT 20`, nodeID)
	list := make([]map[string]any, 0)
	if err == nil {
		for rows.Next() {
			var id, prefix, createdBy, role string
			var exp, cr time.Time
			var used sql.NullTime
			if rows.Scan(&id, &prefix, &exp, &used, &createdBy, &role, &cr) == nil {
				item := map[string]any{
					"id": id, "node_id": nodeID, "token_prefix": prefix, "expires_at": exp,
					"created_by": createdBy, "role": role, "created_at": cr, "used": used.Valid,
				}
				if used.Valid {
					item["used_at"] = used.Time
				}
				list = append(list, item)
			}
		}
		_ = rows.Close()
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{"tokens": list, "items": list})
}

func (a *APIPlane) handleListNodeAgentQueue(w http.ResponseWriter, r *http.Request, nodeID string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if _, code := a.verifyNodeAccess(r.Context(), op, r, nodeID); code != http.StatusOK {
		writeJSON(w, code, map[string]string{"error": "node unavailable"})
		return
	}
	rows, err := a.db.QueryContext(r.Context(), `
		SELECT id, coalesce(agent_id,''), kind, payload_json::text, status,
		       leased_at, started_at, finished_at, result_json::text,
		       coalesce(error_message,''), coalesce(created_by,'admin'), created_at, updated_at
		FROM agent_tasks
		WHERE node_id = $1 AND status IN ('pending','leased','running')
		ORDER BY created_at ASC LIMIT 50`, nodeID)
	list := make([]map[string]any, 0)
	if err == nil {
		for rows.Next() {
			if item, err := scanTaskRow(rows, nodeID); err == nil {
				list = append(list, item)
			}
		}
		_ = rows.Close()
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{"tasks": list, "queue": list, "items": list, "count": len(list)})
}

func (a *APIPlane) handleGetNodeSecurityCompliance(w http.ResponseWriter, r *http.Request, nodeID string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if _, code := a.verifyNodeAccess(r.Context(), op, r, nodeID); code != http.StatusOK {
		writeJSON(w, code, map[string]string{"error": "node unavailable"})
		return
	}
	var overall, reportRaw, checkSt, checkErr string
	var checkedAt sql.NullTime
	_ = a.db.QueryRowContext(r.Context(), `
		SELECT coalesce(last_security_services_overall,'unknown'),
		       coalesce(last_security_services_report_json::text,'{}'),
		       coalesce(last_security_check_status,''),
		       coalesce(last_security_check_error,''),
		       last_security_services_checked_at
		FROM nodes WHERE id = $1`, nodeID,
	).Scan(&overall, &reportRaw, &checkSt, &checkErr, &checkedAt)
	rep := map[string]any{}
	_ = json.Unmarshal([]byte(reportRaw), &rep)

	protections := make([]map[string]any, 0)
	if rows, err := a.db.QueryContext(r.Context(), `
		SELECT protection, capability, configured, live, coalesce(status,'unknown'), coalesce(reason,''), coalesce(details_json::text,'{}'), checked_at
		FROM security_apply_state WHERE node_id = $1 ORDER BY protection ASC`, nodeID); err == nil {
		for rows.Next() {
			var prot, st, reason, detRaw string
			var capOK, cfgOK, liveOK bool
			var ts sql.NullTime
			if rows.Scan(&prot, &capOK, &cfgOK, &liveOK, &st, &reason, &detRaw, &ts) == nil {
				det := map[string]any{}
				_ = json.Unmarshal([]byte(detRaw), &det)
				item := map[string]any{
					"protection": prot, "capability": capOK, "configured": cfgOK, "live": liveOK,
					"status": st, "reason": reason, "details": det,
				}
				if ts.Valid {
					item["checked_at"] = ts.Time
				}
				protections = append(protections, item)
			}
		}
		_ = rows.Close()
	}

	out := map[string]any{
		"node_id":      nodeID,
		"overall":      overall,
		"status":       overall,
		"check_status": checkSt,
		"check_error":  checkErr,
		"report":       rep,
		"protections":  protections,
		"issues":       []any{},
	}
	if checkedAt.Valid {
		out["checked_at"] = checkedAt.Time
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, out)
}

func (a *APIPlane) handleRunNodeSecurityCheck(w http.ResponseWriter, r *http.Request, nodeID string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("nodes.operate") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission required"})
		return
	}
	if _, code := a.verifyNodeAccess(r.Context(), op, r, nodeID); code != http.StatusOK {
		writeJSON(w, code, map[string]string{"error": "node unavailable"})
		return
	}
	taskID, res, errMsg, err := a.runAgentTaskSync(r.Context(), nodeID, "security.check", map[string]any{}, op.Username, 45*time.Second)
	if err == nil && errMsg == "" && res != nil {
		resJSON, _ := json.Marshal(res)
		_, _ = a.db.ExecContext(r.Context(), `
			UPDATE nodes
			SET last_security_check_status = 'ok', last_security_check_finished_at = now(),
			    last_security_check_result_json = $2::jsonb, last_security_check_error = '',
			    last_security_services_checked_at = now(), last_security_services_report_json = $2::jsonb
			WHERE id = $1`, nodeID, string(resJSON))
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": err == nil && errMsg == "", "task_id": taskID, "result": res, "error": errMsg,
	})
}

func (a *APIPlane) handleNodeScannerGuardAction(w http.ResponseWriter, r *http.Request, nodeID string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("nodes.operate") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission required"})
		return
	}
	if _, code := a.verifyNodeAccess(r.Context(), op, r, nodeID); code != http.StatusOK {
		writeJSON(w, code, map[string]string{"error": "node unavailable"})
		return
	}
	if r.ContentLength != 0 {
		var request map[string]any
		if err := decodeJSONLimit(r, &request, 16<<10); err != nil || request == nil {
			writeJSON(w, 400, map[string]string{"error": "invalid scanner guard request"})
			return
		}
		action := strField(request, "action")
		if len(request) > 0 && (len(request) != 1 || (action != "refresh" && action != "status")) {
			writeJSON(w, 501, map[string]any{"ok": false, "error": "scanner guard configuration is not supported by this agent"})
			return
		}
	}
	taskID, res, errMsg, err := a.runAgentTaskSync(r.Context(), nodeID, "scanner_guard.status", map[string]any{"reason": "panel_refresh"}, op.Username, 30*time.Second)
	code := http.StatusOK
	if err != nil || errMsg != "" {
		code = http.StatusBadGateway
		if strings.Contains(errMsg, "not supported") {
			code = http.StatusNotImplemented
		}
	} else if strField(res, "state") == "" {
		code = http.StatusBadGateway
		errMsg = "agent returned no scanner guard state"
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, code, map[string]any{"ok": code == http.StatusOK, "task_id": taskID, "result": res, "error": errMsg})
}

func (a *APIPlane) handleDeployNodeSelfsteal(w http.ResponseWriter, r *http.Request, nodeID string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("nodes.operate") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission required"})
		return
	}
	if _, code := a.verifyNodeAccess(r.Context(), op, r, nodeID); code != http.StatusOK {
		writeJSON(w, code, map[string]string{"error": "node unavailable"})
		return
	}
	var req map[string]any
	if err := decodeJSONLimit(r, &req, 256<<10); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid selfsteal deploy payload"})
		return
	}
	taskID, res, errMsg, err := a.runAgentTaskSync(r.Context(), nodeID, "decoy.install", req, op.Username, 60*time.Second)
	a.recordAudit(r.Context(), op, "selfsteal.deploy", "node", nodeID, strField(req, "domain"), "Установка SelfSteal сайта", err == nil && errMsg == "")
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": err == nil && errMsg == "", "task_id": taskID, "result": res, "error": errMsg,
	})
}

func (a *APIPlane) handleVerifyDecoyDeployment(w http.ResponseWriter, r *http.Request, depID string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	var nodeID, domain, slug, version string
	if err := a.db.QueryRowContext(r.Context(), `SELECT coalesce(d.node_id,''),d.domain,t.slug,coalesce(d.metadata_json->>'active_version','') FROM decoy_site_deployments d JOIN decoy_site_templates t ON t.id=d.template_id WHERE d.id=$1`, depID).Scan(&nodeID, &domain, &slug, &version); err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			storageFailure(w)
			return
		}
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "deployment not found"})
		return
	}
	if _, code := a.verifyNodeAccess(r.Context(), op, r, nodeID); code != http.StatusOK {
		writeJSON(w, code, map[string]string{"error": "node unavailable"})
		return
	}
	request := agenttasks.SiteVerification{Deployment: depID, Slug: slug, Version: version}
	taskID, res, errMsg, err := a.runAgentTaskSync(r.Context(), nodeID, "decoy.verify", request, op.Username, 30*time.Second)
	if err == nil {
		active := strField(res, "active_version")
		digest := strField(res, "local_index_sha256")
		raw, digestErr := hex.DecodeString(digest)
		drift, reported := res["drift_detected"].(bool)
		if strField(res, "deployment_id") != depID || strField(res, "slug") != slug || active == "" || (version != "" && version != active) || !reported || drift || digestErr != nil || len(raw) != 32 {
			errMsg = "agent could not confirm the expected active site"
		} else if domain != "" {
			// Verify public content against the exact local version observed in the first task.
			request.Version, request.SHA, request.Domain = active, digest, domain
			taskID, res, errMsg, err = a.runAgentTaskSync(r.Context(), nodeID, "decoy.verify", request, op.Username, 30*time.Second)
			if err == nil && (res["public_ok"] != true || strField(res, "deployment_id") != depID || strField(res, "slug") != slug || strField(res, "active_version") != active || strField(res, "local_index_sha256") != digest || res["drift_detected"] != false) {
				errMsg = "agent could not confirm the published site"
			}
		}
	}
	okVerify := err == nil && errMsg == ""
	if okVerify {
		result, err := a.db.ExecContext(r.Context(), `UPDATE decoy_site_deployments SET deploy_status = 'deployed', last_checked_at = now(), updated_at = now() WHERE id = $1`, depID)
		if !changedRow(w, result, err) {
			return
		}
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": okVerify, "id": depID, "task_id": taskID, "result": res, "error": errMsg,
	})
}

func (a *APIPlane) handleDeleteDecoyDeployment(w http.ResponseWriter, r *http.Request, depID string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("nodes.operate") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission required"})
		return
	}
	var nodeID, domain, slug string
	if err := a.db.QueryRowContext(r.Context(), `SELECT coalesce(d.node_id,''),d.domain,t.slug FROM decoy_site_deployments d JOIN decoy_site_templates t ON t.id=d.template_id WHERE d.id=$1`, depID).Scan(&nodeID, &domain, &slug); err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			storageFailure(w)
			return
		}
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "deployment not found"})
		return
	}
	if _, code := a.verifyNodeAccess(r.Context(), op, r, nodeID); code != http.StatusOK {
		writeJSON(w, code, map[string]string{"error": "node unavailable"})
		return
	}
	taskID, receipt, message, taskErr := a.runAgentTaskSync(r.Context(), nodeID, "decoy.remove", map[string]any{"slug": slug, "deployment_id": depID}, op.Username, 45*time.Second)
	_, confirmed := receipt["removed"].(bool)
	if taskErr == nil && (!confirmed || strField(receipt, "slug") != slug || strField(receipt, "deployment_id") != depID) {
		taskErr = errors.New("agent did not confirm removal of this deployment")
		message = taskErr.Error()
	}
	if taskErr != nil {
		a.recordAudit(r.Context(), op, "selfsteal.delete", "node", nodeID, domain, "Удаление SelfSteal сайта", false)
		writeJSON(w, 502, map[string]any{"error": message, "task_id": taskID})
		return
	}
	result, err := a.db.ExecContext(r.Context(), `DELETE FROM decoy_site_deployments WHERE id = $1`, depID)
	if !changedRow(w, result, err) {
		return
	}
	a.recordAudit(r.Context(), op, "selfsteal.delete", "node", nodeID, domain, "Удаление SelfSteal сайта", true)
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": depID})
}

func (a *APIPlane) recordAudit(ctx context.Context, op *Operator, action, resType, resID, resName, summary string, ok bool) {
	if a == nil || a.db == nil {
		return
	}
	actor := "admin"
	if op != nil && op.Username != "" {
		actor = op.Username
	}
	st := "ok"
	if !ok {
		st = "error"
	}
	_, _ = a.db.ExecContext(ctx, `
		INSERT INTO audit_log (actor_type, actor_id, action, resource_type, resource_id, resource_name, summary, status, metadata_json, created_at)
		VALUES ('admin', $1, $2, $3, $4, $5, $6, $7, '{}'::jsonb, now())`,
		actor, action, resType, resID, resName, summary, st)
}

var _ = strconv.Atoi
