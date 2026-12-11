package nativeengine

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/looksmm/axottle/internal/secretstore"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

type rwCacheEntry struct {
	data      any
	expiresAt time.Time
}

var (
	rwCacheMu sync.RWMutex
	rwCache   = map[string]rwCacheEntry{}
	rwHTTP    = &http.Client{Timeout: 12 * time.Second}
)

func (a *APIPlane) handleRemnawaveFull(w http.ResponseWriter, r *http.Request) bool {
	p := r.URL.Path
	if !strings.HasPrefix(p, "/api/v1/remnawave/") {
		return false
	}
	switch {
	case r.Method == http.MethodGet && p == "/api/v1/remnawave/internal-squads":
		a.handleRemnawaveInternalSquads(w, r)
		return true
	case r.Method == http.MethodGet && p == "/api/v1/remnawave/nodes":
		a.handleRemnawaveNodes(w, r)
		return true
	case r.Method == http.MethodGet && p == "/api/v1/remnawave/config-profiles":
		a.handleRemnawaveConfigProfiles(w, r)
		return true
	case r.Method == http.MethodPost && p == "/api/v1/remnawave/test":
		a.handleRemnawaveTest(w, r, "")
		return true
	case r.Method == http.MethodPost && p == "/api/v1/remnawave/connections":
		a.handleCreateRemnawaveConnection(w, r)
		return true
	}

	if rest, ok := strings.CutPrefix(p, "/api/v1/remnawave/connections/"); ok {
		parts := strings.Split(rest, "/")
		if len(parts) == 1 && agentIDPattern.MatchString(parts[0]) {
			if r.Method == http.MethodPatch || r.Method == http.MethodPut {
				a.handleUpdateRemnawaveConnection(w, r, parts[0])
				return true
			}
			if r.Method == http.MethodDelete {
				a.handleDeleteRemnawaveConnection(w, r, parts[0])
				return true
			}
		}
		if len(parts) == 2 && agentIDPattern.MatchString(parts[0]) {
			connID := parts[0]
			switch parts[1] {
			case "test":
				if r.Method == http.MethodPost {
					a.handleRemnawaveTest(w, r, connID)
					return true
				}
			case "database-setup":
				if !a.requireConnectionRead(w, r, connID) {
					return true
				}
				w.Header().Set("X-Axottle-Engine", "native-go")
				writeJSON(w, http.StatusOK, map[string]any{"connection_id": connID, "configured": false, "status": "not_configured"})
				return true
			case "metrics":
				if !a.requireConnectionRead(w, r, connID) {
					return true
				}
				w.Header().Set("X-Axottle-Engine", "native-go")
				writeJSON(w, http.StatusOK, map[string]any{"connection_id": connID, "metrics": []any{}})
				return true
			case "backup-profiles":
				if !a.requireConnectionRead(w, r, connID) {
					return true
				}
				w.Header().Set("X-Axottle-Engine", "native-go")
				writeJSON(w, http.StatusOK, map[string]any{"profiles": []any{}, "items": []any{}})
				return true
			case "update":
				if !a.requireConnectionRead(w, r, connID) {
					return true
				}
				w.Header().Set("X-Axottle-Engine", "native-go")
				writeJSON(w, http.StatusOK, map[string]any{"update_available": false, "status": "up_to_date"})
				return true
			case "diagnostics":
				if !a.requireConnectionRead(w, r, connID) {
					return true
				}
				w.Header().Set("X-Axottle-Engine", "native-go")
				writeJSON(w, http.StatusOK, map[string]any{"connection_id": connID, "status": "ok", "checks": []any{}})
				return true
			}
		}
	}

	if strings.HasPrefix(p, "/api/v1/remnawave/backup-profiles") || strings.HasPrefix(p, "/api/v1/remnawave/backups") || strings.HasPrefix(p, "/api/v1/remnawave/migrations") {
		if _, ok := a.requireOperator(w, r); !ok {
			return true
		}
		w.Header().Set("X-Axottle-Engine", "native-go")
		writeJSON(w, http.StatusOK, map[string]any{"items": []any{}, "profiles": []any{}, "backups": []any{}, "migrations": []any{}})
		return true
	}

	return false
}

func (a *APIPlane) resolveRemnawaveConn(ctx context.Context, projectID, connID string) (id, apiURL, token string, err error) {
	if connID != "" {
		if !agentIDPattern.MatchString(connID) {
			return "", "", "", sql.ErrNoRows
		}
		err = a.db.QueryRowContext(ctx, `
			SELECT id, api_url, api_token_encrypted
			FROM remnawave_connections
			WHERE id = $1 AND project_id = $2`, connID, projectID,
		).Scan(&id, &apiURL, &token)
	} else {
		err = a.db.QueryRowContext(ctx, `
			SELECT id, api_url, api_token_encrypted
			FROM remnawave_connections
			WHERE project_id = $1
			ORDER BY created_at ASC LIMIT 1`, projectID,
		).Scan(&id, &apiURL, &token)
	}
	if err == nil {
		token, err = a.Secrets.RemnawaveToken(ctx, id, token)
	}
	return strings.TrimSpace(id), strings.TrimRight(strings.TrimSpace(apiURL), "/"), strings.TrimSpace(token), err
}

func fetchRemnawaveJSON(ctx context.Context, apiURL, token, endpoint string) (map[string]any, int, error) {
	base := strings.TrimRight(strings.TrimSpace(apiURL), "/")
	if strings.HasPrefix(endpoint, "/api/") && strings.HasSuffix(base, "/api") {
		base = strings.TrimSuffix(base, "/api")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+endpoint, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("User-Agent", "Axottle/2.0")
	req.Header.Set("Accept", "application/json")
	resp, err := rwHTTP.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, resp.StatusCode, fmt.Errorf("invalid remnawave json (HTTP %d)", resp.StatusCode)
	}
	return doc, resp.StatusCode, nil
}

func (a *APIPlane) handleRemnawaveInternalSquads(w http.ResponseWriter, r *http.Request) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	pid, allowed := a.requestProjectID(r.Context(), op, r)
	if !allowed {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "project access denied"})
		return
	}
	connParam := strings.TrimSpace(r.URL.Query().Get("connection_id"))
	connID, apiURL, token, err := a.resolveRemnawaveConn(r.Context(), pid, connParam)
	if err != nil || apiURL == "" {
		w.Header().Set("X-Axottle-Engine", "native-go")
		writeJSON(w, http.StatusOK, map[string]any{"internal_squads": []any{}, "squads": []any{}, "items": []any{}})
		return
	}

	cacheKey := "squads:" + connID
	rwCacheMu.RLock()
	entry, found := rwCache[cacheKey]
	rwCacheMu.RUnlock()
	if found && time.Now().Before(entry.expiresAt) {
		w.Header().Set("X-Axottle-Engine", "native-go")
		writeJSON(w, http.StatusOK, entry.data)
		return
	}

	squads := make([]map[string]any, 0)
	doc, code, err := fetchRemnawaveJSON(r.Context(), apiURL, token, "/api/internal-squads")
	if err == nil && code == http.StatusOK {
		if respObj, ok := doc["response"].(map[string]any); ok {
			if rawList, ok := respObj["internalSquads"].([]any); ok {
				for _, item := range rawList {
					m, _ := item.(map[string]any)
					if m == nil {
						continue
					}
					uuid := strField(m, "uuid")
					name := strField(m, "name")
					inboundsCount := 0
					if inbs, ok := m["inbounds"].([]any); ok {
						inboundsCount = len(inbs)
					}
					usersCount := 0
					if info, ok := m["info"].(map[string]any); ok {
						if mc, ok := info["membersCount"].(float64); ok {
							usersCount = int(mc)
						}
					}
					sqObj := map[string]any{
						"id":             uuid,
						"uuid":           uuid,
						"name":           name,
						"connection_id":  connID,
						"inbounds_count": inboundsCount,
						"members_count":  usersCount,
						"inbounds":       m["inbounds"],
					}
					if info, ok := m["info"].(map[string]any); ok {
						sqObj["info"] = info
					}
					squads = append(squads, sqObj)
				}
			}
		}
	}

	out := map[string]any{
		"connection_id":   connID,
		"internal_squads": squads,
		"squads":          squads,
		"items":           squads,
	}
	if err == nil && code == http.StatusOK {
		rwCacheMu.Lock()
		rwCache[cacheKey] = rwCacheEntry{data: out, expiresAt: time.Now().Add(30 * time.Second)}
		rwCacheMu.Unlock()
	}

	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, out)
}

func (a *APIPlane) handleRemnawaveNodes(w http.ResponseWriter, r *http.Request) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	pid, allowed := a.requestProjectID(r.Context(), op, r)
	if !allowed {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "project access denied"})
		return
	}
	connID, apiURL, token, err := a.resolveRemnawaveConn(r.Context(), pid, strings.TrimSpace(r.URL.Query().Get("connection_id")))
	if err != nil || apiURL == "" {
		w.Header().Set("X-Axottle-Engine", "native-go")
		writeJSON(w, http.StatusOK, map[string]any{"nodes": []any{}, "items": []any{}})
		return
	}

	nodes := make([]any, 0)
	doc, code, err := fetchRemnawaveJSON(r.Context(), apiURL, token, "/api/nodes")
	if err == nil && code == http.StatusOK {
		if rawList, ok := doc["response"].([]any); ok {
			nodes = rawList
		}
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{"connection_id": connID, "nodes": nodes, "items": nodes})
}

func (a *APIPlane) handleRemnawaveConfigProfiles(w http.ResponseWriter, r *http.Request) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	pid, allowed := a.requestProjectID(r.Context(), op, r)
	if !allowed {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "project access denied"})
		return
	}
	connID, apiURL, token, err := a.resolveRemnawaveConn(r.Context(), pid, strings.TrimSpace(r.URL.Query().Get("connection_id")))
	if err != nil || apiURL == "" {
		w.Header().Set("X-Axottle-Engine", "native-go")
		writeJSON(w, http.StatusOK, map[string]any{"config_profiles": []any{}, "profiles": []any{}, "items": []any{}})
		return
	}

	profiles := make([]any, 0)
	doc, code, err := fetchRemnawaveJSON(r.Context(), apiURL, token, "/api/config-profiles")
	if err == nil && code == http.StatusOK {
		if respObj, ok := doc["response"].(map[string]any); ok {
			if rawList, ok := respObj["configProfiles"].([]any); ok {
				profiles = rawList
			}
		}
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{"connection_id": connID, "config_profiles": profiles, "profiles": profiles, "items": profiles})
}

func (a *APIPlane) handleRemnawaveTest(w http.ResponseWriter, r *http.Request, connID string) {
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
	var req struct {
		ConnectionID string `json:"connection_id"`
		APIURL       string `json:"api_url"`
		APIToken     string `json:"api_token"`
	}
	_ = decodeJSONLimit(r, &req, 16<<10)
	if connID == "" {
		connID = req.ConnectionID
	}
	apiURL := strings.TrimRight(strings.TrimSpace(req.APIURL), "/")
	token := strings.TrimSpace(req.APIToken)
	if apiURL == "" || token == "" {
		var err error
		connID, apiURL, token, err = a.resolveRemnawaveConn(r.Context(), pid, connID)
		if err != nil || apiURL == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "connection not configured"})
			return
		}
	}
	_, code, err := fetchRemnawaveJSON(r.Context(), apiURL, token, "/api/internal-squads")
	okTest := err == nil && code == http.StatusOK
	if connID != "" {
		st := "error"
		if okTest {
			st = "connected"
		}
		_, _ = a.db.ExecContext(r.Context(), `UPDATE remnawave_connections SET status = $2, last_test_at = now() WHERE id = $1 AND project_id = $3`, connID, st, pid)
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	if !okTest {
		errMsg := fmt.Sprintf("HTTP %d", code)
		if err != nil {
			errMsg = err.Error()
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "status": "error", "error": errMsg})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": "connected"})
}

func (a *APIPlane) handleCreateRemnawaveConnection(w http.ResponseWriter, r *http.Request) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("remnawave.manage") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission required"})
		return
	}
	pid, allowed := a.requestProjectID(r.Context(), op, r)
	if !allowed || pid == "" {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "project required"})
		return
	}
	var req struct {
		Name     string `json:"name"`
		APIURL   string `json:"api_url"`
		APIToken string `json:"api_token"`
	}
	if err := decodeJSONLimit(r, &req, 16<<10); err != nil || strings.TrimSpace(req.Name) == "" || strings.TrimSpace(req.APIURL) == "" || strings.TrimSpace(req.APIToken) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "name, api_url and api_token are required"})
		return
	}
	id := "rw_" + randomHex(12)
	if a.Secrets == nil {
		writeJSON(w, 503, map[string]string{"error": "secret store unavailable"})
		return
	}
	tx, err := a.db.BeginTx(r.Context(), nil)
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": "connection transaction unavailable"})
		return
	}
	defer tx.Rollback()
	ref := secretstore.RemnawaveReference(id)
	if err := a.Secrets.WithTx(tx).Put(r.Context(), ref, "remnawave-token", []byte(strings.TrimSpace(req.APIToken)), nil); err != nil {
		writeJSON(w, 500, map[string]string{"error": "credential write failed"})
		return
	}
	_, err = tx.ExecContext(r.Context(), `
		INSERT INTO remnawave_connections (id, name, api_url, api_token_encrypted, status, project_id, created_at)
		VALUES ($1, $2, $3, $4, 'connected', $5, now())`,
		id, strings.TrimSpace(req.Name), strings.TrimRight(strings.TrimSpace(req.APIURL), "/"), ref, pid,
	)
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to save connection"})
		return
	}
	a.handleGetRemnawaveConnection(w, r, id)
}

func (a *APIPlane) handleUpdateRemnawaveConnection(w http.ResponseWriter, r *http.Request, connID string) {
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
	var req struct {
		Name     string `json:"name"`
		APIURL   string `json:"api_url"`
		APIToken string `json:"api_token"`
	}
	if err := decodeJSONLimit(r, &req, 16<<10); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
		return
	}
	tx, err := a.db.BeginTx(r.Context(), nil)
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": "connection transaction unavailable"})
		return
	}
	defer tx.Rollback()
	ref := ""
	if strings.TrimSpace(req.APIToken) != "" {
		ref = secretstore.RemnawaveReference(connID)
	}
	res, err := tx.ExecContext(r.Context(), `
		UPDATE remnawave_connections
		SET name = CASE WHEN $2 <> '' THEN $2 ELSE name END,
		    api_url = CASE WHEN $3 <> '' THEN $3 ELSE api_url END,
		    api_token_encrypted = CASE WHEN $4 <> '' THEN $4 ELSE api_token_encrypted END
		WHERE id = $1 AND project_id = $5`,
		connID, strings.TrimSpace(req.Name), strings.TrimRight(strings.TrimSpace(req.APIURL), "/"), ref, pid,
	)
	if err == nil {
		if n, _ := res.RowsAffected(); n == 0 {
			err = sql.ErrNoRows
		}
	}
	if errors.Is(err, sql.ErrNoRows) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "connection not found"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "update failed"})
		return
	}
	if ref != "" {
		if a.Secrets == nil {
			writeJSON(w, 503, map[string]string{"error": "secret store unavailable"})
			return
		}
		if err := a.Secrets.WithTx(tx).Put(r.Context(), ref, "remnawave-token", []byte(strings.TrimSpace(req.APIToken)), nil); err != nil {
			writeJSON(w, 500, map[string]string{"error": "credential write failed"})
			return
		}
	}
	if err := tx.Commit(); err != nil {
		writeJSON(w, 500, map[string]string{"error": "connection commit failed"})
		return
	}
	a.handleGetRemnawaveConnection(w, r, connID)
}

func (a *APIPlane) handleDeleteRemnawaveConnection(w http.ResponseWriter, r *http.Request, connID string) {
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
	tx, err := a.db.BeginTx(r.Context(), nil)
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": "connection transaction unavailable"})
		return
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(r.Context(), `DELETE FROM remnawave_connections WHERE id = $1 AND project_id=$2`, connID, pid)
	if err == nil {
		if n, _ := res.RowsAffected(); n == 0 {
			writeJSON(w, 404, map[string]string{"error": "connection not found"})
			return
		}
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "delete failed"})
		return
	}
	if _, err := tx.ExecContext(r.Context(), "DELETE FROM secrets WHERE id=$1 AND kind='remnawave-token'", secretstore.RemnawaveReference(connID)); err != nil {
		writeJSON(w, 500, map[string]string{"error": "credential delete failed"})
		return
	}
	if err := tx.Commit(); err != nil {
		writeJSON(w, 500, map[string]string{"error": "connection commit failed"})
		return
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": connID})
}
