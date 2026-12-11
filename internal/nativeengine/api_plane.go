package nativeengine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/looksmm/axottle/internal/secretstore"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/looksmm/axottle/internal/auth"
)

const (
	sessionCookieName   = "axo_session"
	authFlagCookieName  = "axo_authed"
	nativeSessionHeader = "X-Axottle-Session"
)

// Operator represents an authenticated panel administrator loaded from Postgres.
type Operator struct {
	ID                   string     `json:"id"`
	Username             string     `json:"username"`
	DisplayName          string     `json:"display_name"`
	Role                 string     `json:"role"`
	Status               string     `json:"status"`
	IsAdmin              bool       `json:"is_admin"`
	IsBootstrapSuperuser bool       `json:"is_bootstrap_superuser"`
	GlobalProjects       bool       `json:"global_projects"`
	Permissions          []string   `json:"permissions"`
	ProjectIDs           []string   `json:"project_ids"`
	TOTPEnabled          bool       `json:"totp_enabled"`
	HasPassword          bool       `json:"has_password"`
	CreatedAt            time.Time  `json:"created_at"`
	LastLoginAt          *time.Time `json:"last_login_at,omitempty"`
}

func (o *Operator) Can(perm string) bool {
	if o == nil {
		return false
	}
	admin := auth.Admin{Permissions: o.Permissions, IsBootstrapSuperuser: o.IsBootstrapSuperuser}
	return admin.Can(auth.Permission(perm))
}

func (o *Operator) CanAccessProject(projectID string) bool {
	if o == nil || projectID == "" {
		return false
	}
	if o.IsBootstrapSuperuser || o.GlobalProjects {
		return true
	}
	return slices.Contains(o.ProjectIDs, projectID)
}

// APIPlane natively serves high-frequency panel API endpoints directly from
// Postgres (auth/me, projects, node agent, task queue async/sync, metrics, services)
// so core requests no longer depend on the closed Axottle Engine.
type APIPlane struct {
	RolloutPolicy interface {
		Release() (string, string)
		RegisterRollout(project, node, agent, prefix string) (string, error)
	}
	// When paired, let the Engine authenticate and serve operations it owns.
	HasEngine bool
	Secrets   *secretstore.Service
	db        *sql.DB
	agents    *AgentPlane

	regionMu         sync.Mutex
	pendingRegions   map[string]*RegionCheckJob
	regionLastPoll   map[string]time.Time
	regionTableMu    sync.Mutex
	regionTableReady bool
	cfgTableMu       sync.Mutex
	cfgTableReady    bool
}

// NewAPIPlane creates a native Postgres-backed panel API handler.
func NewAPIPlane(db *sql.DB, agents *AgentPlane) *APIPlane {
	if db == nil {
		return nil
	}
	return &APIPlane{
		db:     db,
		agents: agents,
	}
}

// TryReadJSON executes an internal GET against the native APIPlane in-process,
// avoiding an HTTP round-trip to the legacy Engine for natively handled routes.
func (a *APIPlane) TryReadJSON(src *http.Request, path string, out any) (int, bool) {
	if a == nil || a.db == nil {
		return 0, false
	}
	req := httptest.NewRequest(http.MethodGet, "http://internal"+path, nil).WithContext(src.Context())
	copyForwardAuthHeaders(req, src)
	rec := httptest.NewRecorder()
	if !a.Handle(rec, req) {
		return 0, false
	}
	if rec.Code == http.StatusOK && out != nil {
		_ = json.Unmarshal(rec.Body.Bytes(), out)
	}
	return rec.Code, true
}

// TryPostJSON executes an internal POST against the native APIPlane in-process.
func (a *APIPlane) TryPostJSON(src *http.Request, path string, body, out any) (int, bool) {
	if a == nil || a.db == nil {
		return 0, false
	}
	var raw []byte
	if body != nil {
		var err error
		raw, err = json.Marshal(body)
		if err != nil {
			return http.StatusBadRequest, true
		}
	}
	req := httptest.NewRequest(http.MethodPost, "http://internal"+path, bytes.NewReader(raw)).WithContext(src.Context())
	req.Header.Set("Content-Type", "application/json")
	copyForwardAuthHeaders(req, src)
	// Internal server-side calls inherit operator authorization from src;
	// preserve Host/Origin so sameOriginWrite passes for cookie sessions.
	if src.Host != "" {
		req.Host = src.Host
	}
	if o := src.Header.Get("Origin"); o != "" {
		req.Header.Set("Origin", o)
	} else if ref := src.Header.Get("Referer"); ref != "" {
		req.Header.Set("Referer", ref)
	} else if req.Host != "" {
		req.Header.Set("Origin", "https://"+req.Host)
	}
	rec := httptest.NewRecorder()
	if !a.Handle(rec, req) {
		return 0, false
	}
	if rec.Code >= 200 && rec.Code < 300 && out != nil {
		_ = json.Unmarshal(rec.Body.Bytes(), out)
	}
	return rec.Code, true
}

func copyForwardAuthHeaders(dst, src *http.Request) {
	for _, k := range []string{"Cookie", "Authorization", nativeSessionHeader, "X-Axottle-Project", "X-Forwarded-Host", "X-Forwarded-Proto"} {
		if v := src.Header.Get(k); v != "" {
			dst.Header.Set(k, v)
		}
	}
}

// Handle checks whether r targets a natively implemented /api/v1/* endpoint and
// serves it directly from Postgres. Returns false for unhandled paths.
func (a *APIPlane) Handle(w http.ResponseWriter, r *http.Request) bool {
	if a == nil || a.db == nil || !strings.HasPrefix(r.URL.Path, "/api/v1/") {
		return false
	}
	p := r.URL.Path

	switch {
	case r.Method == http.MethodGet && p == "/api/v1/auth/me":
		a.handleAuthMe(w, r)
		return true
	case r.Method == http.MethodPost && p == "/api/v1/auth/logout":
		a.handleLogout(w, r)
		return true
	case r.Method == http.MethodGet && p == "/api/v1/projects":
		a.handleListProjects(w, r)
		return true
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/api/v1/projects/") && !strings.Contains(strings.TrimPrefix(p, "/api/v1/projects/"), "/"):
		id := strings.TrimPrefix(p, "/api/v1/projects/")
		a.handleGetProject(w, r, id)
		return true
	}

	if rest, ok := strings.CutPrefix(p, "/api/v1/nodes/"); ok {
		parts := strings.Split(rest, "/")
		if len(parts) >= 2 && agentIDPattern.MatchString(parts[0]) {
			nodeID := parts[0]
			switch {
			case len(parts) == 2 && parts[1] == "egress-region":
				a.HandleNodeEgressRegion(w, r, nodeID)
				return true
			case len(parts) == 2 && r.Method == http.MethodGet && parts[1] == "agent":
				a.handleGetNodeAgent(w, r, nodeID)
				return true
			case len(parts) == 2 && r.Method == http.MethodGet && parts[1] == "services":
				a.handleGetNodeServices(w, r, nodeID)
				return true
			case len(parts) == 2 && r.Method == http.MethodGet && parts[1] == "metrics":
				a.handleGetNodeMetrics(w, r, nodeID)
				return true
			case len(parts) == 3 && parts[1] == "agent" && parts[2] == "tasks":
				if r.Method == http.MethodGet {
					a.handleListNodeTasks(w, r, nodeID)
					return true
				}
				if r.Method == http.MethodPost {
					a.handleCreateNodeTask(w, r, nodeID, false)
					return true
				}
			case len(parts) == 4 && parts[1] == "agent" && parts[2] == "tasks":
				if r.Method == http.MethodPost && parts[3] == "sync" {
					a.handleCreateNodeTask(w, r, nodeID, true)
					return true
				}
				if r.Method == http.MethodGet && agentIDPattern.MatchString(parts[3]) {
					a.handleGetNodeTask(w, r, nodeID, parts[3])
					return true
				}
			}
		}
	}

	if rest, ok := strings.CutPrefix(p, "/api/v1/flow-tools/region/"); ok && agentIDPattern.MatchString(rest) {
		a.HandleNodeEgressRegion(w, r, rest)
		return true
	}
	if rest, ok := strings.CutPrefix(p, "/api/v1/flow-tools/configurator/"); ok && agentIDPattern.MatchString(rest) {
		a.HandleFlowConfigurator(w, r, rest)
		return true
	}

	if a.handleNodeOperations(w, r) {
		return true
	}
	if a.handleRealDBSubsystems(w, r) {
		return true
	}
	if a.handleRealHealthAndFlows(w, r) {
		return true
	}
	if a.handleExtraReads(w, r) {
		return true
	}
	if a.handleAuthHealthRemnawave(w, r) {
		return true
	}
	if a.handleNodesAndPools(w, r) {
		return true
	}
	if a.handleFlows(w, r) {
		return true
	}
	if a.handleRemnawaveFull(w, r) {
		return true
	}
	if a.handleFullEngineCompat(w, r) {
		return true
	}
	return false
}

func extractOperatorToken(r *http.Request) (token string, viaCookie bool) {
	if values, present := r.Header[http.CanonicalHeaderKey(nativeSessionHeader)]; present {
		if len(values) != 1 || len(values[0]) > 512 || strings.ContainsAny(values[0], " \t\r\n") {
			return "", false
		}
		return values[0], false
	}
	if raw := strings.TrimSpace(r.Header.Get("Authorization")); strings.HasPrefix(raw, "Bearer ") {
		tok := strings.TrimSpace(strings.TrimPrefix(raw, "Bearer "))
		if tok != "" && len(tok) <= 512 {
			return tok, false
		}
	}
	if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
		return c.Value, true
	}
	return "", false
}

func sameOriginWrite(r *http.Request) bool {
	if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
		return true
	}
	host := strings.TrimSpace(r.Header.Get("X-Forwarded-Host"))
	if host == "" {
		host = r.Host
	}
	check := func(raw string) bool {
		u, err := url.Parse(raw)
		return err == nil && u.Host != "" && strings.EqualFold(u.Host, host)
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		return check(origin)
	}
	if referer := r.Header.Get("Referer"); referer != "" {
		return check(referer)
	}
	return false
}

// AuthenticateOperator validates the session token against Postgres.
func (a *APIPlane) AuthenticateOperator(r *http.Request) (*Operator, bool, bool) {
	token, viaCookie := extractOperatorToken(r)
	if token == "" {
		return nil, false, false
	}
	sum := sha256.Sum256([]byte(token))
	tokHash := hex.EncodeToString(sum[:])
	ctx := r.Context()
	var op Operator
	var expiresAt time.Time
	var permsRaw, pwdHash string
	var lastLogin sql.NullTime
	err := a.db.QueryRowContext(ctx, `
		SELECT a.id, a.username, coalesce(a.display_name,''), coalesce(a.role,'admin'),
		       coalesce(a.status,'active'), coalesce(a.is_bootstrap_superuser,false),
		       coalesce(a.global_projects,false), coalesce(a.permissions::text,'[]'),
		       coalesce(a.password_hash,''), a.created_at, a.last_login_at, s.expires_at,
		       EXISTS(SELECT 1 FROM admin_totp t WHERE t.admin_id = a.id AND t.confirmed_at IS NOT NULL)
		FROM sessions s
		JOIN admins a ON a.id = s.admin_id
		WHERE s.token_hash = $1 AND s.expires_at > now()`,
		tokHash,
	).Scan(
		&op.ID, &op.Username, &op.DisplayName, &op.Role,
		&op.Status, &op.IsBootstrapSuperuser, &op.GlobalProjects, &permsRaw,
		&pwdHash, &op.CreatedAt, &lastLogin, &expiresAt, &op.TOTPEnabled,
	)
	if err != nil {
		return nil, viaCookie, false
	}
	if op.Status != "" && op.Status != "active" {
		return nil, viaCookie, false
	}
	if lastLogin.Valid {
		t := lastLogin.Time
		op.LastLoginAt = &t
	}
	op.HasPassword = pwdHash != ""
	op.Permissions = []string{}
	if json.Unmarshal([]byte(permsRaw), &op.Permissions) != nil {
		return nil, false, false
	}
	op.IsAdmin = (&auth.Admin{Permissions: op.Permissions, IsBootstrapSuperuser: op.IsBootstrapSuperuser}).FullAccess()

	op.ProjectIDs = []string{}
	rows, err := a.db.QueryContext(ctx, `SELECT project_id FROM admin_projects WHERE admin_id = $1 ORDER BY project_id`, op.ID)
	if err == nil {
		for rows.Next() {
			var pid string
			if rows.Scan(&pid) == nil {
				op.ProjectIDs = append(op.ProjectIDs, pid)
			}
		}
		_ = rows.Close()
	}

	return &op, viaCookie, true
}

func (a *APIPlane) requireOperator(w http.ResponseWriter, r *http.Request) (*Operator, bool) {
	op, viaCookie, ok := a.AuthenticateOperator(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return nil, false
	}
	if viaCookie && !sameOriginWrite(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "cross-origin request blocked"})
		return nil, false
	}
	return op, true
}

func (a *APIPlane) handleAuthMe(w http.ResponseWriter, r *http.Request) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, op)
}

func (a *APIPlane) handleLogout(w http.ResponseWriter, r *http.Request) {
	_, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	token, _ := extractOperatorToken(r)
	if token != "" {
		sum := sha256.Sum256([]byte(token))
		tokHash := hex.EncodeToString(sum[:])
		if _, err := a.db.ExecContext(r.Context(), `DELETE FROM sessions WHERE token_hash = $1`, tokHash); err != nil {
			writeJSON(w, 500, map[string]string{"error": "logout failed"})
			return
		}
	}
	secure := r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
	for _, name := range []string{sessionCookieName, authFlagCookieName} {
		http.SetCookie(w, &http.Cookie{
			Name:     name,
			Value:    "",
			Path:     "/",
			MaxAge:   -1,
			HttpOnly: name == sessionCookieName,
			Secure:   secure,
			SameSite: http.SameSiteLaxMode,
		})
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]string{"status": "logged out"})
}

func (a *APIPlane) handleListProjects(w http.ResponseWriter, r *http.Request) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	var hasInventory, hasConnections bool
	if err := a.db.QueryRowContext(r.Context(), `SELECT to_regclass('nodes') IS NOT NULL, to_regclass('remnawave_connections') IS NOT NULL`).Scan(&hasInventory, &hasConnections); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "inventory unavailable"})
		return
	}
	count := "0"
	if hasInventory {
		count = "(SELECT count(*) FROM nodes n WHERE n.project_id = p.id AND n.status <> 'removed')"
	}
	connByProject := map[string]map[string]any{}
	if hasConnections {
		if cRows, cErr := a.db.QueryContext(r.Context(), `
			SELECT DISTINCT ON (project_id) project_id, id, coalesce(name,''), coalesce(api_url,''), coalesce(status,'unknown')
			FROM remnawave_connections
			WHERE coalesce(project_id,'') <> ''
			ORDER BY project_id, created_at ASC`); cErr == nil {
			for cRows.Next() {
				var cProj, cID, cName, cURL, cStatus string
				if cRows.Scan(&cProj, &cID, &cName, &cURL, &cStatus) == nil && cID != "" {
					connByProject[cProj] = map[string]any{
						"id":      cID,
						"name":    cName,
						"api_url": cURL,
						"status":  cStatus,
					}
				}
			}
			_ = cRows.Close()
		}
	}
	rows, err := a.db.QueryContext(r.Context(), `
		SELECT p.id, p.name, coalesce(p.description,''), p.created_at, p.updated_at, `+count+` AS node_count
		FROM projects p
		WHERE $1 OR p.id IN (SELECT project_id FROM admin_projects WHERE admin_id = $2)
		ORDER BY p.created_at ASC`,
		op.IsBootstrapSuperuser || op.GlobalProjects, op.ID,
	)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "projects unavailable"})
		return
	}
	defer rows.Close()
	list := make([]map[string]any, 0)
	for rows.Next() {
		var id, name, desc string
		var createdAt, updatedAt time.Time
		var nodeCount int
		if rows.Scan(&id, &name, &desc, &createdAt, &updatedAt, &nodeCount) == nil {
			item := map[string]any{
				"id":          id,
				"name":        name,
				"description": desc,
				"node_count":  nodeCount,
				"created_at":  createdAt,
				"updated_at":  updatedAt,
			}
			if conn, ok := connByProject[id]; ok {
				item["connection"] = conn
				item["connection_id"] = conn["id"]
			}
			list = append(list, item)
		}
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{"projects": list})
}

func (a *APIPlane) handleGetProject(w http.ResponseWriter, r *http.Request, id string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !agentIDPattern.MatchString(id) || !op.CanAccessProject(id) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "project access denied"})
		return
	}
	var name, desc string
	var createdAt, updatedAt time.Time
	err := a.db.QueryRowContext(r.Context(), `
		SELECT name, coalesce(description,''), created_at, updated_at
		FROM projects WHERE id = $1`, id,
	).Scan(&name, &desc, &createdAt, &updatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "project not found"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "project lookup failed"})
		return
	}
	out := map[string]any{
		"id":          id,
		"name":        name,
		"description": desc,
		"created_at":  createdAt,
		"updated_at":  updatedAt,
	}
	var hasConnections bool
	if a.db.QueryRowContext(r.Context(), `SELECT to_regclass('remnawave_connections') IS NOT NULL`).Scan(&hasConnections) == nil && hasConnections {
		var cID, cName, cURL, cStatus string
		if a.db.QueryRowContext(r.Context(), `
			SELECT id, coalesce(name,''), coalesce(api_url,''), coalesce(status,'unknown')
			FROM remnawave_connections WHERE project_id = $1 ORDER BY created_at ASC LIMIT 1`, id,
		).Scan(&cID, &cName, &cURL, &cStatus) == nil && cID != "" {
			out["connection"] = map[string]any{
				"id":      cID,
				"name":    cName,
				"api_url": cURL,
				"status":  cStatus,
			}
			out["connection_id"] = cID
		}
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, out)
}

func (o *Operator) allowsResource(r *http.Request, projectID string) bool {
	for _, selected := range []string{r.Header.Get("X-Axottle-Project"), r.URL.Query().Get("project_id")} {
		if selected != "" && selected != projectID {
			return false
		}
	}
	return o.CanAccessProject(projectID) || projectID == "" && o.IsBootstrapSuperuser
}

func (a *APIPlane) verifyNodeAccess(ctx context.Context, op *Operator, r *http.Request, nodeID string) (string, int) {
	var projectID string
	err := a.db.QueryRowContext(ctx, `SELECT coalesce(project_id,'') FROM nodes WHERE id = $1 AND status <> 'removed'`, nodeID).Scan(&projectID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", http.StatusNotFound
	}
	if err != nil {
		return "", http.StatusInternalServerError
	}
	if !op.allowsResource(r, projectID) {
		return "", http.StatusForbidden
	}
	return projectID, http.StatusOK
}

func (a *APIPlane) handleGetNodeAgent(w http.ResponseWriter, r *http.Request, nodeID string) {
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

	var id, prefix, hostname, version, osFam, osDistro, osVer, kernel, arch, status, remoteAddr, capsRaw, role string
	var lastHB, lastMetrics sql.NullTime
	var enrolledAt, createdAt, updatedAt time.Time
	err := a.db.QueryRowContext(r.Context(), `
		SELECT id, coalesce(auth_token_prefix,''), coalesce(hostname,''), coalesce(agent_version,''),
		       coalesce(os_family,''), coalesce(os_distro,''), coalesce(os_version,''),
		       coalesce(kernel_version,''), coalesce(arch,''), coalesce(status,'offline'),
		       coalesce(last_remote_addr,''), coalesce(capabilities_json::text,'{}'), coalesce(role,'node'),
		       last_heartbeat_at, last_metrics_at, enrolled_at, created_at, updated_at
		FROM agents WHERE node_id = $1`, nodeID,
	).Scan(
		&id, &prefix, &hostname, &version, &osFam, &osDistro, &osVer,
		&kernel, &arch, &status, &remoteAddr, &capsRaw, &role,
		&lastHB, &lastMetrics, &enrolledAt, &createdAt, &updatedAt,
	)
	w.Header().Set("X-Axottle-Engine", "native-go")
	if errors.Is(err, sql.ErrNoRows) {
		writeJSON(w, http.StatusOK, map[string]any{"agent": nil})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "agent lookup failed"})
		return
	}
	caps := map[string]any{}
	_ = json.Unmarshal([]byte(capsRaw), &caps)
	agentObj := map[string]any{
		"id":                id,
		"node_id":           nodeID,
		"role":              role,
		"auth_token_prefix": prefix,
		"hostname":          hostname,
		"agent_version":     version,
		"os_family":         osFam,
		"os_distro":         osDistro,
		"os_version":        osVer,
		"kernel_version":    kernel,
		"arch":              arch,
		"status":            status,
		"last_remote_addr":  remoteAddr,
		"capabilities":      caps,
		"enrolled_at":       enrolledAt,
		"created_at":        createdAt,
		"updated_at":        updatedAt,
	}
	if lastHB.Valid {
		agentObj["last_heartbeat_at"] = lastHB.Time
	}
	if lastMetrics.Valid {
		agentObj["last_metrics_at"] = lastMetrics.Time
	}
	writeJSON(w, http.StatusOK, map[string]any{"agent": agentObj})
}

func (a *APIPlane) handleListNodeTasks(w http.ResponseWriter, r *http.Request, nodeID string) {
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
	kindFilter := strings.TrimSpace(r.URL.Query().Get("kind"))
	statusFilter := strings.TrimSpace(r.URL.Query().Get("status"))

	rows, err := a.db.QueryContext(r.Context(), `
		SELECT id, coalesce(agent_id,''), kind, payload_json::text, status,
		       leased_at, started_at, finished_at, result_json::text,
		       coalesce(error_message,''), coalesce(created_by,'admin'), created_at, updated_at
		FROM agent_tasks
		WHERE node_id = $1
		  AND ($2 = '' OR kind = $2)
		  AND ($3 = '' OR status = $3)
		ORDER BY created_at DESC
		LIMIT $4`,
		nodeID, kindFilter, statusFilter, limit,
	)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "tasks unavailable"})
		return
	}
	defer rows.Close()

	tasks := make([]map[string]any, 0)
	for rows.Next() {
		item, err := scanTaskRow(rows, nodeID)
		if err == nil {
			tasks = append(tasks, item)
		}
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{"tasks": tasks})
}

func (a *APIPlane) handleGetNodeTask(w http.ResponseWriter, r *http.Request, nodeID, taskID string) {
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
	item, err := a.loadNodeTask(r.Context(), nodeID, taskID)
	if errors.Is(err, sql.ErrNoRows) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "task not found"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "task lookup failed"})
		return
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, item)
}

func (a *APIPlane) handleCreateNodeTask(w http.ResponseWriter, r *http.Request, nodeID string, syncWait bool) {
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
		Kind           string          `json:"kind"`
		Payload        json.RawMessage `json:"payload"`
		TimeoutSeconds int             `json:"timeout_seconds"`
	}
	if err := decodeJSONLimit(r, &req, 2<<20); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid task request"})
		return
	}
	kind := strings.TrimSpace(req.Kind)
	if kind == "" || len(kind) > 128 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "task kind is required"})
		return
	}
	payloadRaw := "{}"
	if len(req.Payload) > 0 && json.Valid(req.Payload) {
		payloadRaw = string(req.Payload)
	}

	taskID := "tk_" + randomHex(12)
	if err := validateTaskSize(taskID, kind, json.RawMessage(payloadRaw)); err != nil {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": err.Error()})
		return
	}
	actor := op.Username
	if actor == "" {
		actor = "admin"
	}

	var doneCh chan struct{}
	var unsub func()
	if syncWait && a.agents != nil {
		doneCh, unsub = a.agents.SubscribeTaskDone(taskID)
		defer unsub()
	}

	_, err := a.db.ExecContext(r.Context(), `
		INSERT INTO agent_tasks (id, node_id, kind, payload_json, status, created_by, created_at, updated_at)
		VALUES ($1, $2, $3, $4::jsonb, 'pending', $5, now(), now())`,
		taskID, nodeID, kind, payloadRaw, actor,
	)
	if err != nil {
		log.Printf("native-api create task failed node=%s kind=%s: %v", nodeID, kind, err)
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("enqueue task failed: %v", err)})
		return
	}

	// Immediately wake the node's long-polling agent (<1ms dispatch!).
	if a.agents != nil {
		a.agents.NotifyTarget(nodeID)
	}

	if !syncWait {
		item, err := a.loadNodeTask(r.Context(), nodeID, taskID)
		if err != nil {
			writeJSON(w, http.StatusCreated, map[string]any{"id": taskID, "node_id": nodeID, "kind": kind, "status": "pending"})
			return
		}
		w.Header().Set("X-Axottle-Engine", "native-go")
		writeJSON(w, http.StatusCreated, item)
		return
	}

	timeoutSec := req.TimeoutSeconds
	if timeoutSec <= 0 {
		timeoutSec = 45
	}
	timeoutSec = min(120, timeoutSec)
	deadline := time.Now().Add(time.Duration(timeoutSec) * time.Second)
	for {
		item, err := a.loadNodeTask(r.Context(), nodeID, taskID)
		if err == nil {
			st, _ := item["status"].(string)
			if st == "succeeded" || st == "failed" || st == "canceled" {
				w.Header().Set("X-Axottle-Engine", "native-go")
				writeJSON(w, http.StatusOK, map[string]any{
					"ok":            st == "succeeded",
					"task":          item,
					"id":            taskID,
					"status":        st,
					"result":        item["result"],
					"error_message": item["error_message"],
				})
				return
			}
		}
		rem := time.Until(deadline)
		if rem <= 0 {
			w.Header().Set("X-Axottle-Engine", "native-go")
			writeJSON(w, http.StatusGatewayTimeout, map[string]any{
				"ok":            false,
				"id":            taskID,
				"status":        "timeout",
				"error":         "agent task timed out",
				"error_message": "agent task timed out",
			})
			return
		}
		step := min(rem, time.Second)
		timer := time.NewTimer(step)
		select {
		case <-r.Context().Done():
			timer.Stop()
			return
		case <-doneCh:
			timer.Stop()
			// Re-check immediately; replace doneCh with nil so we don't spin if closed.
			doneCh = nil
		case <-timer.C:
		}
	}
}

func (a *APIPlane) handleGetNodeServices(w http.ResponseWriter, r *http.Request, nodeID string) {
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
	rows, err := a.db.QueryContext(r.Context(), `
		SELECT name, state, coalesce(sub_state,''), coalesce(detail,''), ts
		FROM node_services WHERE node_id = $1 ORDER BY name ASC`, nodeID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "services unavailable"})
		return
	}
	defer rows.Close()
	list := make([]map[string]any, 0)
	for rows.Next() {
		var name, state, sub, detail string
		var ts time.Time
		if rows.Scan(&name, &state, &sub, &detail, &ts) == nil {
			list = append(list, map[string]any{
				"name":      name,
				"state":     state,
				"sub_state": sub,
				"detail":    detail,
				"ts":        ts,
			})
		}
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{"services": list})
}

func (a *APIPlane) handleGetNodeMetrics(w http.ResponseWriter, r *http.Request, nodeID string) {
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
	limit := 120
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil {
			limit = max(1, min(1000, n))
		}
	}
	sinceParam := strings.TrimSpace(r.URL.Query().Get("range"))
	if sinceParam == "" {
		sinceParam = strings.TrimSpace(r.URL.Query().Get("since"))
	}
	var rows *sql.Rows
	var err error
	if sinceParam != "" {
		sinceTime := time.Now().UTC().Add(-parseSinceDuration(sinceParam, 24*time.Hour))
		rows, err = a.db.QueryContext(r.Context(), `
			SELECT ts, cpu_percent, load_avg_1, load_avg_5, load_avg_15,
			       mem_total_bytes, mem_used_bytes, swap_total_bytes, swap_used_bytes,
			       disk_total_bytes, disk_used_bytes, net_rx_bytes, net_tx_bytes,
			       net_rx_bps, net_tx_bps, uptime_seconds
			FROM node_metrics WHERE node_id = $1 AND ts >= $2
			ORDER BY ts DESC LIMIT $3`, nodeID, sinceTime, limit)
	} else {
		rows, err = a.db.QueryContext(r.Context(), `
			SELECT ts, cpu_percent, load_avg_1, load_avg_5, load_avg_15,
			       mem_total_bytes, mem_used_bytes, swap_total_bytes, swap_used_bytes,
			       disk_total_bytes, disk_used_bytes, net_rx_bytes, net_tx_bytes,
			       net_rx_bps, net_tx_bps, uptime_seconds
			FROM node_metrics WHERE node_id = $1
			ORDER BY ts DESC LIMIT $2`, nodeID, limit)
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "metrics unavailable"})
		return
	}
	defer rows.Close()
	list := make([]map[string]any, 0)
	for rows.Next() {
		var ts time.Time
		var cpu, l1, l5, l15, rxBps, txBps float64
		var memT, memU, swT, swU, dT, dU, rxB, txB, up int64
		if rows.Scan(&ts, &cpu, &l1, &l5, &l15, &memT, &memU, &swT, &swU, &dT, &dU, &rxB, &txB, &rxBps, &txBps, &up) == nil {
			list = append(list, map[string]any{
				"ts":               ts,
				"timestamp":        ts,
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
				"net_rx_bytes":     rxB,
				"net_tx_bytes":     txB,
				"net_rx_bps":       rxBps,
				"net_tx_bps":       txBps,
				"uptime_seconds":   up,
			})
		}
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{"metrics": list})
}

func (a *APIPlane) loadNodeTask(ctx context.Context, nodeID, taskID string) (map[string]any, error) {
	row := a.db.QueryRowContext(ctx, `
		SELECT id, coalesce(agent_id,''), kind, payload_json::text, status,
		       leased_at, started_at, finished_at, result_json::text,
		       coalesce(error_message,''), coalesce(created_by,'admin'), created_at, updated_at
		FROM agent_tasks WHERE id = $1 AND node_id = $2`, taskID, nodeID)
	return scanTaskRow(row, nodeID)
}

type taskScanner interface {
	Scan(dest ...any) error
}

func scanTaskRow(s taskScanner, nodeID string) (map[string]any, error) {
	var id, agentID, kind, payloadRaw, status, resultRaw, errMsg, createdBy string
	var leasedAt, startedAt, finishedAt sql.NullTime
	var createdAt, updatedAt time.Time
	if err := s.Scan(&id, &agentID, &kind, &payloadRaw, &status, &leasedAt, &startedAt, &finishedAt, &resultRaw, &errMsg, &createdBy, &createdAt, &updatedAt); err != nil {
		return nil, err
	}
	payload := map[string]any{}
	_ = json.Unmarshal([]byte(payloadRaw), &payload)
	if kind == "decoy.install" {
		// Redact bulky/sensitive site file contents from task history responses.
		delete(payload, "files")
	}
	result := map[string]any{}
	_ = json.Unmarshal([]byte(resultRaw), &result)

	item := map[string]any{
		"id":            id,
		"node_id":       nodeID,
		"agent_id":      agentID,
		"kind":          kind,
		"payload":       payload,
		"status":        status,
		"result":        result,
		"error_message": errMsg,
		"created_by":    createdBy,
		"created_at":    createdAt,
		"updated_at":    updatedAt,
	}
	if leasedAt.Valid {
		item["leased_at"] = leasedAt.Time
	}
	if startedAt.Valid {
		item["started_at"] = startedAt.Time
	}
	if finishedAt.Valid {
		item["finished_at"] = finishedAt.Time
	}
	return item, nil
}

func storageFailure(w http.ResponseWriter) {
	writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "database operation failed"})
}

func changedRow(w http.ResponseWriter, result sql.Result, err error) bool {
	if err != nil {
		storageFailure(w)
		return false
	}
	count, err := result.RowsAffected()
	if err != nil {
		storageFailure(w)
		return false
	}
	if count == 0 {
		writeJSON(w, 404, map[string]string{"error": "resource not found"})
		return false
	}
	return true
}
