package nativeengine

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/looksmm/axottle/internal/agenttasks"
	"golang.org/x/crypto/bcrypt"
)

var (
	agentIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
	enrollTokenRe  = regexp.MustCompile(`^axe_[A-Za-z0-9_-]{24,192}$`)
)

// TaskCompletedHook is invoked asynchronously after an agent finishes a task.
type TaskCompletedHook func(ctx context.Context, taskID, kind, status string)

// AgentIdentity describes an authenticated agent from the agents table.
type AgentIdentity struct {
	ID                    string
	NodeID                string
	Role                  string
	RemnawaveConnectionID string
	VerifiedAt            time.Time
}

// AgentPlane natively serves all /agent/v1/* endpoints directly against Postgres,
// removing the closed Axottle Engine from the agent heartbeat, telemetry, enrollment,
// and task-queue hot path.
type AgentPlane struct {
	db              *sql.DB
	onTaskCompleted TaskCompletedHook

	mu        sync.RWMutex
	authCache map[[32]byte]AgentIdentity

	waitMu     sync.Mutex
	waiters    map[string][]chan struct{}
	taskDoneMu sync.Mutex
	taskDone   map[string][]chan struct{}
}

// NewAgentPlane creates a native /agent/v1/* handler backed by Postgres.
func NewAgentPlane(db *sql.DB, onTaskCompleted TaskCompletedHook) *AgentPlane {
	if db == nil {
		return nil
	}
	return &AgentPlane{
		db:              db,
		onTaskCompleted: onTaskCompleted,
		authCache:       make(map[[32]byte]AgentIdentity),
		waiters:         make(map[string][]chan struct{}),
		taskDone:        make(map[string][]chan struct{}),
	}
}

// StartMaintenance runs lightweight periodic housekeeping (marking stale agents
// offline and trimming old metrics) until ctx is cancelled.
func (p *AgentPlane) StartMaintenance(ctx context.Context) {
	if p == nil || p.db == nil {
		return
	}
	go func() {
		ticker := time.NewTicker(60 * time.Second)
		defer ticker.Stop()
		var lastPrune time.Time
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				mCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
				_, _ = p.db.ExecContext(mCtx, `
					UPDATE agents
					SET status = 'offline', updated_at = now()
					WHERE status = 'online' AND last_heartbeat_at < now() - interval '3 minutes'`)
				_, _ = p.db.ExecContext(mCtx, `
					UPDATE node_current_status ncs
					SET agent_status = 'offline', updated_at = now()
					FROM agents a
					WHERE a.node_id = ncs.node_id AND a.status = 'offline' AND ncs.agent_status = 'online'`)
				if err := settleHealthTasks(mCtx, p.db, ""); err != nil && mCtx.Err() == nil {
					log.Printf("native-agent: reconcile health actions: %v", err)
				}
				if lastPrune.IsZero() || now.Sub(lastPrune) >= time.Hour {
					_, _ = p.db.ExecContext(mCtx, `DELETE FROM node_metrics WHERE ts < now() - interval '7 days'`)
					lastPrune = now
				}
				cancel()
			}
		}
	}()
}

// NotifyTarget wakes any agent currently long-polling for tasks on targetKey
// (node_id or remnawave_connection_id).
func (p *AgentPlane) NotifyTarget(targetKey string) {
	if p == nil || targetKey == "" {
		return
	}
	p.waitMu.Lock()
	chans := p.waiters[targetKey]
	delete(p.waiters, targetKey)
	p.waitMu.Unlock()
	for _, ch := range chans {
		close(ch)
	}
}

// SubscribeTaskDone returns a channel that closes as soon as taskID completes.
func (p *AgentPlane) SubscribeTaskDone(taskID string) (chan struct{}, func()) {
	ch := make(chan struct{})
	p.taskDoneMu.Lock()
	p.taskDone[taskID] = append(p.taskDone[taskID], ch)
	p.taskDoneMu.Unlock()
	return ch, func() {
		p.taskDoneMu.Lock()
		defer p.taskDoneMu.Unlock()
		list := p.taskDone[taskID]
		for i, c := range list {
			if c == ch {
				list = append(list[:i], list[i+1:]...)
				break
			}
		}
		if len(list) == 0 {
			delete(p.taskDone, taskID)
		} else {
			p.taskDone[taskID] = list
		}
	}
}

func (p *AgentPlane) notifyTaskDone(taskID string) {
	p.taskDoneMu.Lock()
	chans := p.taskDone[taskID]
	delete(p.taskDone, taskID)
	p.taskDoneMu.Unlock()
	for _, ch := range chans {
		close(ch)
	}
}

func (p *AgentPlane) subscribeTarget(targetKey string) (chan struct{}, func()) {
	ch := make(chan struct{})
	p.waitMu.Lock()
	p.waiters[targetKey] = append(p.waiters[targetKey], ch)
	p.waitMu.Unlock()
	return ch, func() {
		p.waitMu.Lock()
		defer p.waitMu.Unlock()
		list := p.waiters[targetKey]
		for i, c := range list {
			if c == ch {
				list = append(list[:i], list[i+1:]...)
				break
			}
		}
		if len(list) == 0 {
			delete(p.waiters, targetKey)
		} else {
			p.waiters[targetKey] = list
		}
	}
}

// Handle checks whether r targets a native /agent/v1/* endpoint and serves it.
// Returns true if the request was handled.
func (p *AgentPlane) Handle(w http.ResponseWriter, r *http.Request) bool {
	if p == nil || p.db == nil || !strings.HasPrefix(r.URL.Path, "/agent/v1/") {
		return false
	}
	path := r.URL.Path
	switch {
	case r.Method == http.MethodPost && path == "/agent/v1/enroll":
		p.handleEnroll(w, r)
		return true
	case r.Method == http.MethodPost && path == "/agent/v1/heartbeat":
		p.handleHeartbeat(w, r)
		return true
	case r.Method == http.MethodGet && path == "/agent/v1/tasks/poll":
		p.handleTaskPoll(w, r)
		return true
	case r.Method == http.MethodPost && strings.HasPrefix(path, "/agent/v1/tasks/") && strings.HasSuffix(path, "/result"):
		taskID := strings.TrimSuffix(strings.TrimPrefix(path, "/agent/v1/tasks/"), "/result")
		p.handleTaskResult(w, r, taskID)
		return true
	case r.Method == http.MethodPost && path == "/agent/v1/metrics":
		p.handleMetrics(w, r)
		return true
	case r.Method == http.MethodPost && path == "/agent/v1/services":
		p.handleServices(w, r)
		return true
	case r.Method == http.MethodPost && path == "/agent/v1/identity":
		p.handleIdentity(w, r)
		return true
	case r.Method == http.MethodGet && path == "/agent/v1/qos-overrides":
		ident, ok := p.authenticate(r)
		if !ok || ident.NodeID == "" {
			writeJSON(w, 401, map[string]string{"error": "node registration required"})
			return true
		}
		writeInventory(w, p.db.QueryRowContext(r.Context(), `SELECT coalesce(jsonb_agg(jsonb_build_object(
            'id',id,'node_id',node_id,'user_uuid',user_uuid,'rate_kbps',rate_kbps,'expires_at',expires_at) ORDER BY id),'[]')
            FROM abuse_qos_overrides WHERE (node_id=$1 OR node_id IS NULL) AND state='active' AND revoked_at IS NULL
            AND (expires_at IS NULL OR expires_at>now())`, ident.NodeID), "overrides")
		return true
	default:
		return false
	}
}

func (p *AgentPlane) authenticate(r *http.Request) (AgentIdentity, bool) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	token = strings.TrimSpace(token)
	if !ok || len(token) < 16 || len(token) > 256 {
		return AgentIdentity{}, false
	}
	sum := sha256.Sum256([]byte(token))
	now := time.Now()
	p.mu.RLock()
	cached, found := p.authCache[sum]
	p.mu.RUnlock()
	if found && now.Sub(cached.VerifiedAt) < 90*time.Second {
		return cached, true
	}

	prefix := token[:12]
	rows, err := p.db.QueryContext(r.Context(), `
		SELECT id, coalesce(node_id,''), coalesce(role,'node'), coalesce(remnawave_connection_id,''), auth_token_hash
		FROM agents
		WHERE auth_token_prefix = $1`, prefix)
	if err != nil {
		return AgentIdentity{}, false
	}
	defer rows.Close()

	for rows.Next() {
		var id, nodeID, role, connID, hash string
		if rows.Scan(&id, &nodeID, &role, &connID, &hash) != nil {
			continue
		}
		if bcrypt.CompareHashAndPassword([]byte(hash), []byte(token)) == nil {
			ident := AgentIdentity{
				ID:                    id,
				NodeID:                nodeID,
				Role:                  role,
				RemnawaveConnectionID: connID,
				VerifiedAt:            now,
			}
			p.mu.Lock()
			if len(p.authCache) > 2048 {
				clear(p.authCache)
			}
			p.authCache[sum] = ident
			p.mu.Unlock()
			return ident, true
		}
	}
	return AgentIdentity{}, false
}

func (p *AgentPlane) handleIdentity(w http.ResponseWriter, r *http.Request) {
	if _, ok := p.authenticate(r); !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (p *AgentPlane) handleEnroll(w http.ResponseWriter, r *http.Request) {
	var req struct {
		EnrollmentToken string         `json:"enrollment_token"`
		Hostname        string         `json:"hostname"`
		Arch            string         `json:"arch"`
		OSFamily        string         `json:"os_family"`
		OSDistro        string         `json:"os_distro"`
		OSVersion       string         `json:"os_version"`
		KernelVersion   string         `json:"kernel_version"`
		AgentVersion    string         `json:"agent_version"`
		Capabilities    map[string]any `json:"capabilities"`
	}
	if err := decodeJSONLimit(r, &req, 64<<10); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid enrollment payload"})
		return
	}
	tok := strings.TrimSpace(req.EnrollmentToken)
	if !enrollTokenRe.MatchString(tok) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid enrollment token"})
		return
	}
	tokSum := sha256.Sum256([]byte(tok))
	tokHash := hex.EncodeToString(tokSum[:])

	ctx := r.Context()
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "database unavailable"})
		return
	}
	defer func() { _ = tx.Rollback() }()

	var tokenID, role, tokenKind string
	var nodeID, connID sql.NullString
	var expiresAt time.Time
	var usedAt, revokedAt sql.NullTime
	err = tx.QueryRowContext(ctx, `
		SELECT id, node_id, coalesce(role,'node'), remnawave_connection_id, coalesce(token_kind,'single'),
		       expires_at, used_at, revoked_at
		FROM agent_enrollment_tokens
		WHERE token_hash = $1
		FOR UPDATE`, tokHash,
	).Scan(&tokenID, &nodeID, &role, &connID, &tokenKind, &expiresAt, &usedAt, &revokedAt)
	if errors.Is(err, sql.ErrNoRows) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "enrollment token not found"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "enrollment lookup failed"})
		return
	}
	if revokedAt.Valid || time.Now().UTC().After(expiresAt) || (tokenKind == "single" && usedAt.Valid) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "enrollment token expired or already used"})
		return
	}
	if role == "node" && (!nodeID.Valid || nodeID.String == "") {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "enrollment token has no target node"})
		return
	}

	rawAuthToken := "axa_" + randomHex(24)
	authPrefix := rawAuthToken[:12]
	authHashBytes, err := bcrypt.GenerateFromPassword([]byte(rawAuthToken), bcrypt.DefaultCost)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "credential generation failed"})
		return
	}
	authHash := string(authHashBytes)
	agentID := "ag_" + randomHex(12)

	caps := req.Capabilities
	if caps == nil {
		caps = map[string]any{}
	}
	capsJSON, _ := json.Marshal(caps)
	remoteIP := clientIPFromRequest(r)

	if role == "remnawave" && connID.Valid && connID.String != "" {
		// Replace any previous agent bound to this Remnawave connection.
		_, _ = tx.ExecContext(ctx, `DELETE FROM agents WHERE role='remnawave' AND remnawave_connection_id=$1`, connID.String)
		_, err = tx.ExecContext(ctx, `
			INSERT INTO agents (
				id, node_id, auth_token_hash, auth_token_prefix, hostname, agent_version,
				os_family, os_distro, os_version, kernel_version, arch, capabilities_json,
				status, last_heartbeat_at, last_remote_addr, enrolled_at, created_at, updated_at,
				role, remnawave_connection_id
			) VALUES (
				$1, NULL, $2, $3, $4, $5,
				$6, $7, $8, $9, $10, $11::jsonb,
				'online', now(), $12, now(), now(), now(),
				'remnawave', $13
			)`,
			agentID, authHash, authPrefix, req.Hostname, req.AgentVersion,
			req.OSFamily, req.OSDistro, req.OSVersion, req.KernelVersion, req.Arch, string(capsJSON),
			remoteIP, connID.String,
		)
	} else {
		// Upsert node agent (agents_node_id_key is unique on node_id).
		err = tx.QueryRowContext(ctx, `
			INSERT INTO agents (
				id, node_id, auth_token_hash, auth_token_prefix, hostname, agent_version,
				os_family, os_distro, os_version, kernel_version, arch, capabilities_json,
				status, last_heartbeat_at, last_remote_addr, enrolled_at, created_at, updated_at,
				role, remnawave_connection_id
			) VALUES (
				$1, $2, $3, $4, $5, $6,
				$7, $8, $9, $10, $11, $12::jsonb,
				'online', now(), $13, now(), now(), now(),
				'node', NULL
			)
			ON CONFLICT (node_id) DO UPDATE SET
				auth_token_hash = EXCLUDED.auth_token_hash,
				auth_token_prefix = EXCLUDED.auth_token_prefix,
				hostname = EXCLUDED.hostname,
				agent_version = EXCLUDED.agent_version,
				os_family = EXCLUDED.os_family,
				os_distro = EXCLUDED.os_distro,
				os_version = EXCLUDED.os_version,
				kernel_version = EXCLUDED.kernel_version,
				arch = EXCLUDED.arch,
				capabilities_json = EXCLUDED.capabilities_json,
				status = 'online',
				last_heartbeat_at = now(),
				last_remote_addr = EXCLUDED.last_remote_addr,
				enrolled_at = now(),
				updated_at = now()
			RETURNING id`,
			agentID, nodeID.String, authHash, authPrefix, req.Hostname, req.AgentVersion,
			req.OSFamily, req.OSDistro, req.OSVersion, req.KernelVersion, req.Arch, string(capsJSON),
			remoteIP,
		).Scan(&agentID)
	}
	if err != nil {
		log.Printf("native-agent enroll upsert error: %v", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to persist agent"})
		return
	}

	_, _ = tx.ExecContext(ctx, `
		UPDATE agent_enrollment_tokens
		SET used_at = now(), used_by_agent = $1
		WHERE id = $2`, agentID, tokenID)

	if nodeID.Valid && nodeID.String != "" {
		_, _ = tx.ExecContext(ctx, `
			INSERT INTO node_current_status (node_id, health_status, agent_status, last_heartbeat_at, updated_at)
			VALUES ($1, 'ok', 'online', now(), now())
			ON CONFLICT (node_id) DO UPDATE SET
				agent_status = 'online',
				last_heartbeat_at = now(),
				updated_at = now()`, nodeID.String)
	}

	if err := tx.Commit(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to commit enrollment"})
		return
	}

	// Invalidate auth cache in case this node was re-enrolled with a new credential.
	p.mu.Lock()
	clear(p.authCache)
	p.mu.Unlock()

	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{
		"agent_id":                 agentID,
		"node_id":                  nodeID.String,
		"role":                     role,
		"remnawave_connection_id":  connID.String,
		"auth_token":               rawAuthToken,
		"heartbeat_period_seconds": 30,
		"metrics_period_seconds":   20,
	})
}

func (p *AgentPlane) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	ident, ok := p.authenticate(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	var payload map[string]any
	if err := decodeJSONLimit(r, &payload, 64<<10); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid heartbeat body"})
		return
	}

	agentVersion := strField(payload, "agent_version")
	if agentVersion == "" {
		agentVersion = strField(payload, "version")
	}
	hostname := strField(payload, "hostname")
	arch := strField(payload, "arch")
	osFamily := strField(payload, "os_family")
	osDistro := strField(payload, "os_distro")
	osVersion := strField(payload, "os_version")
	kernelVersion := strField(payload, "kernel_version")
	healthHint := strField(payload, "health_hint")
	remoteIP := clientIPFromRequest(r)

	// Extract capability booleans (either nested in "capabilities" or top-level "can_*").
	caps := map[string]any{}
	if nested, ok := payload["capabilities"].(map[string]any); ok {
		for k, v := range nested {
			caps[k] = v
		}
	}
	for k, v := range payload {
		if _, ok := v.(bool); ok && (strings.HasPrefix(k, "can_") || strings.HasPrefix(k, "has_") || strings.HasPrefix(k, "decoy_")) {
			caps[k] = v
		}
	}
	capsJSON := ""
	if len(caps) > 0 {
		if b, err := json.Marshal(caps); err == nil {
			capsJSON = string(b)
		}
	}

	ctx := r.Context()
	_, err := p.db.ExecContext(ctx, `
		UPDATE agents
		SET status = 'online',
		    last_heartbeat_at = now(),
		    last_remote_addr = CASE WHEN $2 <> '' THEN $2 ELSE last_remote_addr END,
		    agent_version = CASE WHEN $3 <> '' THEN $3 ELSE agent_version END,
		    hostname = CASE WHEN $4 <> '' THEN $4 ELSE hostname END,
		    arch = CASE WHEN $5 <> '' THEN $5 ELSE arch END,
		    os_family = CASE WHEN $6 <> '' THEN $6 ELSE os_family END,
		    os_distro = CASE WHEN $7 <> '' THEN $7 ELSE os_distro END,
		    os_version = CASE WHEN $8 <> '' THEN $8 ELSE os_version END,
		    kernel_version = CASE WHEN $9 <> '' THEN $9 ELSE kernel_version END,
		    capabilities_json = CASE WHEN $10 <> '' THEN $10::jsonb ELSE capabilities_json END,
		    updated_at = now()
		WHERE id = $1`,
		ident.ID, remoteIP, agentVersion, hostname, arch, osFamily, osDistro, osVersion, kernelVersion, capsJSON,
	)
	if err != nil {
		log.Printf("native-agent heartbeat update failed agent=%s: %v", ident.ID, err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "heartbeat update failed"})
		return
	}

	if ident.NodeID != "" {
		if healthHint == "" {
			healthHint = "ok"
		}
		_, _ = p.db.ExecContext(ctx, `
			INSERT INTO node_current_status (node_id, health_status, agent_status, last_heartbeat_at, updated_at)
			VALUES ($1, $2, 'online', now(), now())
			ON CONFLICT (node_id) DO UPDATE SET
				agent_status = 'online',
				health_status = CASE WHEN $2 <> '' THEN $2 ELSE node_current_status.health_status END,
				last_heartbeat_at = now(),
				updated_at = now()`,
			ident.NodeID, healthHint,
		)
	}

	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"server_time": time.Now().UTC().Format(time.RFC3339),
	})
}

func (p *AgentPlane) handleTaskPoll(w http.ResponseWriter, r *http.Request) {
	ident, ok := p.authenticate(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	waitSec := 25
	if raw := strings.TrimSpace(r.URL.Query().Get("wait")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil {
			waitSec = max(0, min(25, n))
		}
	}

	targetKey := ident.NodeID
	if ident.Role == "remnawave" && ident.RemnawaveConnectionID != "" {
		targetKey = ident.RemnawaveConnectionID
	}

	deadline := time.Now().Add(time.Duration(waitSec) * time.Second)
	for {
		task, err := p.leaseNextTask(r.Context(), ident)
		if err != nil {
			if r.Context().Err() != nil {
				return
			}
			log.Printf("native-agent poll error agent=%s: %v", ident.ID, err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "task poll failed"})
			return
		}
		if task != nil {
			w.Header().Set("X-Axottle-Engine", "native-go")
			writeJSON(w, http.StatusOK, task)
			return
		}
		rem := time.Until(deadline)
		if rem <= 0 {
			w.Header().Set("X-Axottle-Engine", "native-go")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		ch, unsub := p.subscribeTarget(targetKey)
		step := min(rem, 1500*time.Millisecond)
		timer := time.NewTimer(step)
		select {
		case <-r.Context().Done():
			timer.Stop()
			unsub()
			return
		case <-ch:
			timer.Stop()
			unsub()
		case <-timer.C:
			unsub()
		}
	}
}

type leasedTaskEnvelope struct {
	ID      string          `json:"id"`
	Kind    string          `json:"kind"`
	Payload json.RawMessage `json:"payload"`
}

var errTaskSize = errors.New("task exceeds agent envelope limit")

func validateTaskSize(id, kind string, payload json.RawMessage) error {
	wire, err := json.Marshal(leasedTaskEnvelope{ID: id, Kind: kind, Payload: payload})
	if err != nil {
		return err
	}
	if len(wire)+1 > agenttasks.EnvelopeLimit(kind) {
		return errTaskSize
	}
	return nil
}

func (p *AgentPlane) leaseNextTask(ctx context.Context, ident AgentIdentity) (*leasedTaskEnvelope, error) {
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	var query string
	var arg string
	if ident.Role == "remnawave" && ident.RemnawaveConnectionID != "" {
		query = `
			SELECT id, kind, payload_json::text
			FROM agent_tasks
			WHERE remnawave_connection_id = $1
			  AND (status = 'pending' OR (status = 'leased' AND lease_expires_at < now()))
			ORDER BY created_at ASC
			LIMIT 1
			FOR UPDATE SKIP LOCKED`
		arg = ident.RemnawaveConnectionID
	} else {
		query = `
			SELECT id, kind, payload_json::text
			FROM agent_tasks
			WHERE node_id = $1
			  AND (status = 'pending' OR (status = 'leased' AND lease_expires_at < now()))
			ORDER BY created_at ASC
			LIMIT 1
			FOR UPDATE SKIP LOCKED`
		arg = ident.NodeID
	}

	var id, kind, payloadRaw string
	err = tx.QueryRowContext(ctx, query, arg).Scan(&id, &kind, &payloadRaw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	// Older panels and external producers may have queued oversized tasks.
	// End the task once instead of leasing it again every five minutes.
	if sizeErr := validateTaskSize(id, kind, json.RawMessage(payloadRaw)); sizeErr != nil {
		if _, err := tx.ExecContext(ctx, `UPDATE agent_tasks SET status='failed',agent_id=$2,
          error_message=$3, finished_at=now(), updated_at=now(),lease_expires_at=NULL WHERE id=$1`, id, ident.ID, sizeErr.Error()); err != nil {
			return nil, err
		}
		if err := tx.Commit(); err != nil {
			return nil, err
		}
		p.notifyTaskDone(id)
		return nil, nil
	}
	_, err = tx.ExecContext(ctx, `
		UPDATE agent_tasks
		SET status = 'leased',
		    agent_id = $2,
		    leased_at = now(),
		    lease_expires_at = now() + interval '5 minutes',
		    started_at = COALESCE(started_at, now()),
		    updated_at = now()
		WHERE id = $1`, id, ident.ID)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(payloadRaw) == "" {
		payloadRaw = "{}"
	}
	return &leasedTaskEnvelope{
		ID:      id,
		Kind:    kind,
		Payload: json.RawMessage(payloadRaw),
	}, nil
}

func (p *AgentPlane) handleTaskResult(w http.ResponseWriter, r *http.Request, taskID string) {
	ident, ok := p.authenticate(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	if !agentIDPattern.MatchString(taskID) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid task id"})
		return
	}

	var body struct {
		Status       string          `json:"status"`
		StartedAt    *time.Time      `json:"started_at"`
		FinishedAt   *time.Time      `json:"finished_at"`
		Result       json.RawMessage `json:"result"`
		ErrorMessage string          `json:"error_message"`
		ErrorAlt     string          `json:"error"`
	}
	if err := decodeJSONLimit(r, &body, 4<<20); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid task result body"})
		return
	}
	status := strings.ToLower(strings.TrimSpace(body.Status))
	if status != "succeeded" && status != "failed" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "status must be succeeded or failed"})
		return
	}
	errMsg := body.ErrorMessage
	if errMsg == "" {
		errMsg = body.ErrorAlt
	}
	resJSON := "{}"
	if len(body.Result) > 0 && json.Valid(body.Result) {
		resJSON = string(body.Result)
	}

	ctx := r.Context()
	var currentStatus, kind string
	var taskNodeID, taskConnID sql.NullString
	err := p.db.QueryRowContext(ctx, `
		SELECT status, kind, node_id, remnawave_connection_id
		FROM agent_tasks WHERE id = $1`, taskID,
	).Scan(&currentStatus, &kind, &taskNodeID, &taskConnID)
	if errors.Is(err, sql.ErrNoRows) {
		writeJSON(w, http.StatusGone, map[string]string{"error": "task no longer exists"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "task lookup failed"})
		return
	}
	// Enforce ownership: agent may only finish tasks belonging to its own node/connection.
	if ident.Role == "remnawave" {
		if !taskConnID.Valid || taskConnID.String != ident.RemnawaveConnectionID {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "task belongs to another connection"})
			return
		}
	} else {
		if !taskNodeID.Valid || taskNodeID.String != ident.NodeID {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "task belongs to another node"})
			return
		}
	}
	if currentStatus == "succeeded" || currentStatus == "failed" || currentStatus == "canceled" {
		writeJSON(w, http.StatusGone, map[string]string{"error": "task already finished"})
		return
	}

	finishedAt := time.Now().UTC()
	if body.FinishedAt != nil && !body.FinishedAt.IsZero() {
		finishedAt = body.FinishedAt.UTC()
	}
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		writeJSON(w, 503, map[string]string{"error": "task storage unavailable"})
		return
	}
	defer tx.Rollback()
	updated, err := tx.ExecContext(ctx, `
		UPDATE agent_tasks
		SET status = $2,
		    agent_id = $3,
		    result_json = $4::jsonb,
		    error_message = $5,
		    finished_at = $6,
		    updated_at = now()
		WHERE id = $1 AND status NOT IN ('succeeded','failed','canceled')`,
		taskID, status, ident.ID, resJSON, errMsg, finishedAt,
	)
	if err != nil {
		log.Printf("native-agent task result update failed id=%s: %v", taskID, err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to save task result"})
		return
	}
	if n, _ := updated.RowsAffected(); n == 0 {
		writeJSON(w, http.StatusGone, map[string]string{"error": "task no longer pending"})
		return
	}

	if status == "succeeded" && kind == "netaddr.inventory" && ident.NodeID != "" {
		if err := syncNodeIPInventory(ctx, tx, ident.NodeID, resJSON, finishedAt); err != nil {
			var rejected inventoryRejection
			if !errors.As(err, &rejected) {
				writeJSON(w, 503, map[string]string{"error": "network inventory write failed"})
				return
			}
			// Acknowledge delivery, but don't report a discarded snapshot as a
			// successful refresh to the panel or consumers of the task history.
			status = "failed"
			if _, err := tx.ExecContext(ctx, `UPDATE agent_tasks SET status='failed',error_message=$2 WHERE id=$1`, taskID, rejected.Error()); err != nil {
				writeJSON(w, 503, map[string]string{"error": "task storage unavailable"})
				return
			}
		}
	}
	if err := tx.Commit(); err != nil {
		writeJSON(w, 503, map[string]string{"error": "task commit failed"})
		return
	}
	p.notifyTaskDone(taskID)
	if p.onTaskCompleted != nil {
		go func(id, k, st string) {
			hCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			p.onTaskCompleted(hCtx, id, k, st)
		}(taskID, kind, status)
	}

	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

type inventoryRejection string

func (e inventoryRejection) Error() string { return string(e) }

func syncNodeIPInventory(ctx context.Context, tx *sql.Tx, nodeID, raw string, finished time.Time) error {
	var report struct {
		Status, Reason string
		Checked        time.Time `json:"checked_at"`
		Partial        bool
		Addresses      []struct {
			IP, Iface, Interface string
			IsPrimary            *bool `json:"is_primary"`
			PrefixLen            *int  `json:"prefix_len"`
		}
		Interfaces, Routes, Rules json.RawMessage
	}
	if json.Unmarshal([]byte(raw), &report) != nil {
		return inventoryRejection("invalid network inventory")
	}
	if report.Status != "" && report.Status != "ok" && report.Status != "partial" {
		return inventoryRejection("network inventory " + report.Status + ": " + report.Reason)
	}
	if report.Addresses == nil {
		return inventoryRejection("missing network addresses")
	}
	if report.Checked.IsZero() {
		report.Checked = finished
	}
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,87))`, nodeID); err != nil {
		return err
	}
	var last sql.NullTime
	if err := tx.QueryRowContext(ctx, `SELECT max(checked_at) FROM node_network_state WHERE node_id=$1`, nodeID).Scan(&last); err != nil {
		return err
	}
	if last.Valid && !report.Checked.Truncate(time.Microsecond).After(last.Time) {
		return inventoryRejection("network inventory superseded by an equal or newer snapshot")
	}
	arr := func(v json.RawMessage) any {
		if len(v) > 0 && v[0] == '[' {
			return string(v)
		}
		return nil
	}
	ifaces, routes, rules := arr(report.Interfaces), arr(report.Routes), arr(report.Rules)
	full := report.Status == "ok" && !report.Partial && ifaces != nil && routes != nil && rules != nil
	seen := []string{}
	for _, a := range report.Addresses {
		ip := net.ParseIP(strings.TrimSpace(a.IP))
		if ip == nil {
			full = false
			continue
		}
		family := "v6"
		bits := net.IPv6len * 8
		if ip.To4() != nil {
			family = "v4"
			bits = net.IPv4len * 8
		}
		if a.PrefixLen != nil && (*a.PrefixLen < 0 || *a.PrefixLen > bits) {
			full = false
			a.PrefixLen = nil
		}
		iface := a.Iface
		if iface == "" {
			iface = a.Interface
		}
		seen = append(seen, ip.String())
		if _, err := tx.ExecContext(ctx, `INSERT INTO node_ips(node_id,ip,family,iface,is_primary,present,last_seen_at,updated_at,prefix_len)
			VALUES($1,$2,$3,$4,coalesce($5::boolean,false),true,$6,now(),coalesce($7::integer,0))
			ON CONFLICT(node_id,ip) DO UPDATE SET family=excluded.family,iface=coalesce(nullif(excluded.iface,''),node_ips.iface),
				is_primary=coalesce($5::boolean,node_ips.is_primary),present=true,last_seen_at=$6,updated_at=now(),
				prefix_len=CASE WHEN node_ips.managed THEN node_ips.prefix_len ELSE coalesce($7::integer,node_ips.prefix_len) END`,
			nodeID, ip.String(), family, iface, a.IsPrimary, report.Checked, a.PrefixLen); err != nil {
			return err
		}
	}
	if full {
		if _, err := tx.ExecContext(ctx, `UPDATE node_ips SET present=false,updated_at=now() WHERE node_id=$1 AND present AND NOT(split_part(ip::text,'/',1)=ANY($2::text[]))`, nodeID, seen); err != nil {
			return err
		}
	}
	state := "partial"
	if full {
		state = "ok"
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO node_network_state(node_id,status,reason,interfaces_json,routes_json,rules_json,checked_at)
		VALUES($1,$2,$7,coalesce($3::jsonb,'[]'),coalesce($4::jsonb,'[]'),coalesce($5::jsonb,'[]'),$6)
		ON CONFLICT(node_id) DO UPDATE SET status=$2,reason=$7,interfaces_json=coalesce($3::jsonb,node_network_state.interfaces_json),routes_json=coalesce($4::jsonb,node_network_state.routes_json),rules_json=coalesce($5::jsonb,node_network_state.rules_json),checked_at=$6`, nodeID, state, ifaces, routes, rules, report.Checked, report.Reason)
	return err
}

func (p *AgentPlane) handleMetrics(w http.ResponseWriter, r *http.Request) {
	ident, ok := p.authenticate(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	if ident.NodeID == "" {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	var m struct {
		Timestamp      *time.Time `json:"timestamp"`
		CPUPercent     float64    `json:"cpu_percent"`
		LoadAvg1       float64    `json:"load_avg_1"`
		LoadAvg5       float64    `json:"load_avg_5"`
		LoadAvg15      float64    `json:"load_avg_15"`
		MemTotalBytes  int64      `json:"mem_total_bytes"`
		MemUsedBytes   int64      `json:"mem_used_bytes"`
		SwapTotalBytes int64      `json:"swap_total_bytes"`
		SwapUsedBytes  int64      `json:"swap_used_bytes"`
		DiskTotalBytes int64      `json:"disk_total_bytes"`
		DiskUsedBytes  int64      `json:"disk_used_bytes"`
		NetRxBytes     int64      `json:"net_rx_bytes"`
		NetTxBytes     int64      `json:"net_tx_bytes"`
		NetRxBps       float64    `json:"net_rx_bps"`
		NetTxBps       float64    `json:"net_tx_bps"`
		UptimeSeconds  int64      `json:"uptime_seconds"`
	}
	if err := decodeJSONLimit(r, &m, 64<<10); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid metrics payload"})
		return
	}
	ts := time.Now().UTC()
	if m.Timestamp != nil && !m.Timestamp.IsZero() {
		ts = m.Timestamp.UTC()
	}

	ctx := r.Context()
	_, err := p.db.ExecContext(ctx, `
		INSERT INTO node_metrics (
			node_id, agent_id, ts, cpu_percent, load_avg_1, load_avg_5, load_avg_15,
			mem_total_bytes, mem_used_bytes, swap_total_bytes, swap_used_bytes,
			disk_total_bytes, disk_used_bytes, net_rx_bytes, net_tx_bytes,
			net_rx_bps, net_tx_bps, uptime_seconds, extra_json
		) VALUES (
			$1, $2, $3, $4, $5, $6, $7,
			$8, $9, $10, $11,
			$12, $13, $14, $15,
			$16, $17, $18, '{}'::jsonb
		)`,
		ident.NodeID, ident.ID, ts, m.CPUPercent, m.LoadAvg1, m.LoadAvg5, m.LoadAvg15,
		m.MemTotalBytes, m.MemUsedBytes, m.SwapTotalBytes, m.SwapUsedBytes,
		m.DiskTotalBytes, m.DiskUsedBytes, m.NetRxBytes, m.NetTxBytes,
		m.NetRxBps, m.NetTxBps, m.UptimeSeconds,
	)
	if err != nil {
		log.Printf("native-agent metrics insert failed node=%s: %v", ident.NodeID, err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to store metrics"})
		return
	}

	var memPct, diskPct float64
	if m.MemTotalBytes > 0 {
		memPct = 100.0 * float64(m.MemUsedBytes) / float64(m.MemTotalBytes)
	}
	if m.DiskTotalBytes > 0 {
		diskPct = 100.0 * float64(m.DiskUsedBytes) / float64(m.DiskTotalBytes)
	}
	_, _ = p.db.ExecContext(ctx, `UPDATE agents SET last_metrics_at = now(), updated_at = now() WHERE id = $1`, ident.ID)
	_, _ = p.db.ExecContext(ctx, `
		INSERT INTO node_current_status (
			node_id, health_status, agent_status, cpu_percent, mem_percent, disk_percent,
			load_avg_1, uptime_seconds, updated_at
		) VALUES ($1, 'ok', 'online', $2, $3, $4, $5, $6, now())
		ON CONFLICT (node_id) DO UPDATE SET
			agent_status = 'online',
			cpu_percent = EXCLUDED.cpu_percent,
			mem_percent = EXCLUDED.mem_percent,
			disk_percent = EXCLUDED.disk_percent,
			load_avg_1 = EXCLUDED.load_avg_1,
			uptime_seconds = EXCLUDED.uptime_seconds,
			updated_at = now()`,
		ident.NodeID, m.CPUPercent, memPct, diskPct, m.LoadAvg1, m.UptimeSeconds,
	)

	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (p *AgentPlane) handleServices(w http.ResponseWriter, r *http.Request) {
	ident, ok := p.authenticate(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	if ident.NodeID == "" {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	var body struct {
		Timestamp *time.Time `json:"timestamp"`
		Services  []struct {
			Name     string `json:"name"`
			State    string `json:"state"`
			SubState string `json:"sub_state"`
			Detail   string `json:"detail"`
		} `json:"services"`
	}
	if err := decodeJSONLimit(r, &body, 256<<10); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid services payload"})
		return
	}

	ts := time.Now().UTC()
	if body.Timestamp != nil && !body.Timestamp.IsZero() {
		ts = body.Timestamp.UTC()
	}
	ctx := r.Context()
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": "service summary unavailable"})
		return
	}
	defer tx.Rollback()
	summary := map[string]string{}
	for _, svc := range body.Services {
		name := strings.TrimSpace(svc.Name)
		if name == "" || len(name) > 128 {
			continue
		}
		state := strings.TrimSpace(svc.State)
		if state == "" {
			state = "unknown"
		}
		summary[name] = state
		_, err = tx.ExecContext(ctx, `
			INSERT INTO node_services (node_id, agent_id, name, state, sub_state, detail, ts)
			VALUES ($1, $2, $3, $4, $5, $6, $7)
			ON CONFLICT (node_id, name) DO UPDATE SET
				agent_id = EXCLUDED.agent_id,
				state = EXCLUDED.state,
				sub_state = EXCLUDED.sub_state,
				detail = EXCLUDED.detail,
				ts = EXCLUDED.ts`,
			ident.NodeID, ident.ID, name, state, svc.SubState, svc.Detail, ts,
		)
		if err != nil {
			writeJSON(w, 500, map[string]string{"error": "service summary write failed"})
			return
		}
	}
	if len(summary) > 0 {
		if b, err := json.Marshal(summary); err == nil {
			_, err = tx.ExecContext(ctx, `
				INSERT INTO node_current_status (node_id, services_json, updated_at)
				VALUES ($1, $2::jsonb, now())
				ON CONFLICT (node_id) DO UPDATE SET
					services_json = EXCLUDED.services_json,
					updated_at = now()`,
				ident.NodeID, string(b),
			)
			if err != nil {
				writeJSON(w, 500, map[string]string{"error": "service state write failed"})
				return
			}
		}
	}

	if err := tx.Commit(); err != nil {
		writeJSON(w, 500, map[string]string{"error": "service summary commit failed"})
		return
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func decodeJSONLimit(r *http.Request, out any, limit int64) error {
	if r.Body == nil {
		return errors.New("empty body")
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil {
		return err
	}
	if int64(len(raw)) > limit {
		return fmt.Errorf("request body exceeds %d bytes", limit)
	}
	return json.Unmarshal(raw, out)
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "private, no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func strField(m map[string]any, key string) string {
	v, _ := m[key].(string)
	return strings.TrimSpace(v)
}

func clientIPFromRequest(r *http.Request) string {
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		first, _, _ := strings.Cut(xff, ",")
		if ip := strings.TrimSpace(first); ip != "" {
			return ip
		}
	}
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}
