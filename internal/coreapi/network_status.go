package coreapi

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/looksmm/axottle/internal/networkstatus"
)

const networkSchema = `CREATE TABLE IF NOT EXISTS fork_node_network (
 node_id text PRIMARY KEY REFERENCES fork_agent_nodes(id) ON DELETE CASCADE,
 checked_at timestamptz NOT NULL, report jsonb NOT NULL);`

func (s *Server) receiveNetwork(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	key, ok := bearerHash(r, "agent_")
	if !ok {
		failure(w, 401, "invalid agent")
		return
	}
	var id string
	err := s.db.QueryRowContext(ctx, "SELECT id FROM fork_agent_nodes WHERE agent_hash=$1", key).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		failure(w, 401, "invalid agent")
		return
	}
	if err != nil {
		failure(w, 503, "node inventory unavailable")
		return
	}
	var report networkstatus.Report
	if !decodeBounded(w, r, &report, networkstatus.MaxBytes) {
		return
	}
	if !report.Valid(time.Now()) {
		failure(w, 422, "invalid or expired network report")
		return
	}
	data, err := json.Marshal(report)
	if err != nil {
		failure(w, 422, "invalid network report")
		return
	}
	// Re-check the credential at the write boundary in case the node was revoked while reading the body.
	_, err = s.db.ExecContext(ctx, `INSERT INTO fork_node_network(node_id,checked_at,report)
 SELECT id,$3,$4::jsonb FROM fork_agent_nodes WHERE id=$1 AND agent_hash=$2
 ON CONFLICT(node_id) DO UPDATE SET checked_at=EXCLUDED.checked_at,report=EXCLUDED.report
 WHERE fork_node_network.checked_at < EXCLUDED.checked_at`, id, key, report.CheckedAt, data)
	if err != nil {
		failure(w, 503, "network report unavailable")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
func (s *Server) nodeNetwork(w http.ResponseWriter, r *http.Request) {
	var raw json.RawMessage
	var refRaw json.RawMessage
	err := s.db.QueryRowContext(r.Context(), `SELECT COALESCE(h.report,'null'::jsonb), CASE WHEN g.node_id IS NULL THEN 'null'::jsonb ELSE jsonb_build_object('version',g.version,'requested_at',g.requested_at,'rules',g.rules) END
 FROM fork_agent_nodes n LEFT JOIN fork_node_network h ON h.node_id=n.id LEFT JOIN fork_node_egress_reference g ON g.node_id=n.id WHERE n.project_id=$1 AND n.id=$2`, r.PathValue("id"), r.PathValue("node")).Scan(&raw, &refRaw)
	if errors.Is(err, sql.ErrNoRows) {
		failure(w, 404, "node not found")
		return
	}
	if err != nil {
		failure(w, 503, "network report unavailable")
		return
	}
	var current *networkstatus.Report
	var ref *guardReference
	if json.Unmarshal(raw, &current) != nil || json.Unmarshal(refRaw, &ref) != nil {
		failure(w, 503, "unreadable network inventory")
		return
	}
	state := "unverified"
	if current != nil && ref != nil {
		state = compareGuard(current.Egress, *ref)
	}
	respond(w, 200, map[string]any{"report": current, "reference": ref, "comparison": state})
}
