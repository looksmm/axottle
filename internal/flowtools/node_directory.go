package flowtools

import (
	"context"
	"database/sql"
	"net/http"
	"slices"
	"time"
)

type directoryNode struct {
	ID   string `json:"node_id"`
	Name string `json:"name"`
}

// Only the installation-wide administrator may use a direct database projection.
// The native health endpoint enforces the operator's scope for all other accounts.
func NodeDirectory(w http.ResponseWriter, r *http.Request, read Reader, db *sql.DB) {
	w.Header().Set("Cache-Control", "private, no-store")
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		w.WriteHeader(405)
		return
	}
	project := r.Header.Get("X-Axottle-Project")
	if !identifier.MatchString(project) {
		w.WriteHeader(400)
		return
	}
	var account session
	if status := read(r, "/api/v1/auth/me", &account); status != 200 {
		w.WriteHeader(status)
		return
	}
	if !account.Admin && !slices.Contains(account.Permissions, "nodes.view") && !slices.Contains(account.Permissions, "*") {
		w.WriteHeader(403)
		return
	}
	var nodes []directoryNode
	if account.Admin && db != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		result, err := directoryRows(ctx, db, project)
		cancel()
		if err == nil {
			nodes = result
		}
	}
	if nodes == nil {
		var health struct {
			Rows []directoryNode `json:"rows"`
		}
		if code := read(r, "/api/v1/health/nodes", &health); code != 200 {
			w.WriteHeader(code)
			return
		}
		nodes = health.Rows
	}
	response(w, 200, map[string]any{"rows": nodes})
}

func directoryRows(ctx context.Context, db *sql.DB, project string) ([]directoryNode, error) {
	rows, err := db.QueryContext(ctx, `SELECT id, name FROM nodes WHERE project_id=$1 ORDER BY lower(name),id LIMIT 1001`, project)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := make([]directoryNode, 0)
	for rows.Next() {
		var n directoryNode
		if err := rows.Scan(&n.ID, &n.Name); err != nil {
			return nil, err
		}
		list = append(list, n)
	}
	return list, rows.Err()
}
