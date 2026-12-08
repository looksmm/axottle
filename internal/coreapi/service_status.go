package coreapi

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/looksmm/axottle/internal/servicestatus"
)

const serviceStatusSchema = `
CREATE TABLE IF NOT EXISTS fork_node_services (
 node_id text PRIMARY KEY REFERENCES fork_agent_nodes(id) ON DELETE CASCADE,
 checked_at timestamptz NOT NULL,
 services jsonb NOT NULL
);`

func (s *Server) receiveServices(w http.ResponseWriter, r *http.Request) {
	key, ok := bearerHash(r, "agent_")
	if !ok {
		failure(w, 401, "invalid agent")
		return
	}
	var report servicestatus.Report
	if !decode(w, r, &report) {
		return
	}
	if !report.Valid(time.Now()) {
		failure(w, 422, "invalid or expired service status")
		return
	}
	raw, err := json.Marshal(report.Services)
	if err != nil {
		failure(w, 422, "invalid service status")
		return
	}
	var found bool
	err = s.db.QueryRowContext(r.Context(), `WITH node AS (SELECT id FROM fork_agent_nodes WHERE agent_hash=$1),
	updated AS (INSERT INTO fork_node_services(node_id,checked_at,services) SELECT id,$2,$3::jsonb FROM node
	ON CONFLICT(node_id) DO UPDATE SET checked_at=EXCLUDED.checked_at,services=EXCLUDED.services
	WHERE fork_node_services.checked_at < EXCLUDED.checked_at)
	SELECT EXISTS(SELECT 1 FROM node)`, key, report.CheckedAt, raw).Scan(&found)
	if err != nil {
		failure(w, 503, "service status unavailable")
		return
	}
	if !found {
		failure(w, 401, "invalid agent")
		return
	}
	w.WriteHeader(204)
}

func (s *Server) nodeServices(w http.ResponseWriter, r *http.Request) {
	var checked sql.NullTime
	var services json.RawMessage
	err := s.db.QueryRowContext(r.Context(), `SELECT h.checked_at,COALESCE(h.services,'[]') FROM fork_agent_nodes n LEFT JOIN fork_node_services h ON h.node_id=n.id WHERE n.id=$1 AND n.project_id=$2`, r.PathValue("node"), r.PathValue("id")).Scan(&checked, &services)
	if errors.Is(err, sql.ErrNoRows) {
		failure(w, 404, "node not found")
		return
	}
	if err != nil {
		failure(w, 503, "service status unavailable")
		return
	}
	var at *time.Time
	if checked.Valid {
		at = &checked.Time
	}
	respond(w, 200, map[string]any{"checked_at": at, "services": services})
}
