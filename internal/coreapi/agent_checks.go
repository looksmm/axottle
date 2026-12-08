package coreapi

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"net/http"
	"time"
)

const checkSchema = `
ALTER TABLE fork_agent_nodes ADD COLUMN IF NOT EXISTS can_check_xray boolean NOT NULL DEFAULT false;
CREATE TABLE IF NOT EXISTS fork_agent_xray_checks (
 node_id text PRIMARY KEY REFERENCES fork_agent_nodes(id) ON DELETE CASCADE,
 id text NOT NULL, state text NOT NULL CHECK(state IN ('queued','running','done')),
 lease text, lease_until timestamptz, result text NOT NULL DEFAULT '',
 digest text NOT NULL DEFAULT '', finished_at timestamptz
);`

type nodeCheck struct {
	State    string     `json:"state"`
	Result   string     `json:"result,omitempty"`
	Digest   string     `json:"sha256,omitempty"`
	Finished *time.Time `json:"finished_at,omitempty"`
}

// One row per node. A second click while queued or running shares the same job.
func (s *Server) requestXrayCheck(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		failure(w, 503, "node check unavailable")
		return
	}
	defer tx.Rollback()
	var capable bool
	err = tx.QueryRowContext(ctx, `SELECT can_check_xray FROM fork_agent_nodes WHERE id=$1 AND project_id=$2 FOR UPDATE`, r.PathValue("node"), r.PathValue("id")).Scan(&capable)
	if errors.Is(err, sql.ErrNoRows) {
		failure(w, 404, "node not found")
		return
	}
	if err != nil {
		failure(w, 503, "node check unavailable")
		return
	}
	if !capable {
		failure(w, 409, "agent has not registered a local Xray configuration")
		return
	}
	result, err := tx.ExecContext(ctx, `INSERT INTO fork_agent_xray_checks(node_id,id,state) VALUES($1,$2,'queued')
 ON CONFLICT(node_id) DO UPDATE SET id=EXCLUDED.id,state='queued',lease=NULL,lease_until=NULL,result='',digest='',finished_at=NULL
 WHERE fork_agent_xray_checks.state='done'`, r.PathValue("node"), rand.Text())
	if err != nil || tx.Commit() != nil {
		failure(w, 503, "could not queue node check")
		return
	}
	if n, _ := result.RowsAffected(); n == 1 {
		s.log(r, "node.xray_check.requested", "node", r.PathValue("node"))
	}
	w.WriteHeader(http.StatusAccepted)
}

func (s *Server) finishXrayCheck(w http.ResponseWriter, r *http.Request) {
	key, ok := bearerHash(r, "agent_")
	if !ok {
		failure(w, 401, "invalid agent")
		return
	}
	var b struct {
		ID     string `json:"id"`
		Lease  string `json:"lease"`
		Code   string `json:"code"`
		Digest string `json:"sha256"`
	}
	if !decode(w, r, &b) {
		return
	}
	switch b.Code {
	case "valid", "invalid", "timeout", "binary_unavailable", "config_unavailable", "config_too_large", "runner_error":
	default:
		failure(w, 400, "unknown check result")
		return
	}
	digest, err := hex.DecodeString(b.Digest)
	if err != nil || (len(digest) != 32 && (b.Code == "valid" || b.Code == "invalid" || len(b.Digest) != 0)) {
		failure(w, 400, "invalid configuration digest")
		return
	}
	// A repeated acknowledgement is harmless, but an expired worker cannot finish
	// a job once it has been leased again or replaced by another check.
	var id string
	err = s.db.QueryRowContext(r.Context(), `UPDATE fork_agent_xray_checks c SET state='done',result=$4,digest=$5,
 finished_at=COALESCE(finished_at,NOW()),lease_until=NULL FROM fork_agent_nodes n
 WHERE n.id=c.node_id AND n.agent_hash=$1 AND c.id=$2 AND c.lease=$3
 AND (c.state='running' OR (c.state='done' AND c.result=$4 AND c.digest=$5)) RETURNING c.id`,
		key, b.ID, b.Lease, b.Code, b.Digest).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		failure(w, 409, "check is no longer assigned")
		return
	}
	if err != nil {
		failure(w, 503, "could not record check result")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
