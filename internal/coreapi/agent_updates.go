package coreapi

import (
	"crypto/rand"
	"database/sql"
	"errors"
	"net/http"
)

const agentUpdateSchema = `
ALTER TABLE fork_agent_nodes ADD COLUMN IF NOT EXISTS update_arch text NOT NULL DEFAULT '';
ALTER TABLE fork_agent_nodes ADD COLUMN IF NOT EXISTS updater_seen timestamptz;
CREATE TABLE IF NOT EXISTS fork_agent_updates(
 node_id text PRIMARY KEY REFERENCES fork_agent_nodes(id) ON DELETE CASCADE,
 id text NOT NULL, previous text NOT NULL, target text NOT NULL,
 state text NOT NULL CHECK(state IN ('queued','running','done','failed','rolled_back','rollback_failed')),
 started timestamptz, reason text NOT NULL DEFAULT ''
);`

type updateJob struct {
	ID       string `json:"id"`
	Previous string `json:"previous"`
	Target   string `json:"target"`
	State    string `json:"state"`
	Reason   string `json:"reason,omitempty"`
}

func (s *Server) requestAgentUpdate(w http.ResponseWriter, r *http.Request) {
	var b struct {
		From   string `json:"from"`
		Target string `json:"target"`
	}
	if !decode(w, r, &b) {
		return
	}
	ctx := r.Context()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		failure(w, 503, "agent update unavailable")
		return
	}
	defer tx.Rollback()
	var installed, arch string
	var ready bool
	node := r.PathValue("node")
	err = tx.QueryRowContext(ctx, `SELECT agent_version,update_arch,COALESCE(last_seen_at>now()-interval '90 seconds' AND updater_seen>now()-interval '3 minutes',false)
 FROM fork_agent_nodes WHERE id=$1 AND project_id=$2 FOR UPDATE`, node, r.PathValue("id")).Scan(&installed, &arch, &ready)
	if errors.Is(err, sql.ErrNoRows) {
		failure(w, 404, "node not found")
		return
	}
	if err != nil {
		failure(w, 503, "agent update unavailable")
		return
	}
	if !ready || !sourceLabel.MatchString(b.From) || b.From != installed || installed == b.Target || !sourceLabel.MatchString(b.Target) || s.availableAgent(arch) != b.Target {
		failure(w, 409, "Версия агента или доступная сборка изменилась. Обновите список нод.")
		return
	}
	var id string
	err = tx.QueryRowContext(ctx, `INSERT INTO fork_agent_updates(node_id,id,previous,target,state) VALUES($1,$2,$3,$4,'queued')
 ON CONFLICT(node_id) DO UPDATE SET id=EXCLUDED.id,previous=EXCLUDED.previous,target=EXCLUDED.target,state='queued',started=NULL,reason=''
 WHERE fork_agent_updates.state NOT IN ('queued','running') RETURNING id`, node, rand.Text(), installed, b.Target).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		err = tx.QueryRowContext(ctx, `SELECT id FROM fork_agent_updates WHERE node_id=$1 AND previous=$2 AND target=$3`, node, installed, b.Target).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			failure(w, 409, "У ноды уже есть другое обновление")
			return
		}
	}
	if err != nil || tx.Commit() != nil {
		failure(w, 503, "could not queue agent update")
		return
	}
	s.log(r, "node.agent_update.requested", "node", node)
	respond(w, 202, map[string]string{"id": id})
}

// Only a locally installed updater advertises this capability. Heartbeats from
// older standalone agents still represent liveness but cannot consume updates.
func (s *Server) pollAgentUpdate(w http.ResponseWriter, r *http.Request) {
	key, ok := bearerHash(r, "agent_")
	if !ok {
		failure(w, 401, "invalid agent")
		return
	}
	var b struct {
		Arch string `json:"arch"`
	}
	if !decode(w, r, &b) {
		return
	}
	if b.Arch != "amd64" && b.Arch != "arm64" {
		failure(w, 400, "unknown architecture")
		return
	}
	var node string
	ctx := r.Context()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		failure(w, 503, "agent update unavailable")
		return
	}
	defer tx.Rollback()
	var installed string
	err = tx.QueryRowContext(ctx, `UPDATE fork_agent_nodes SET update_arch=$2,updater_seen=now() WHERE agent_hash=$1 RETURNING id,agent_version`, key, b.Arch).Scan(&node, &installed)
	if errors.Is(err, sql.ErrNoRows) {
		failure(w, 401, "invalid agent")
		return
	}
	if err != nil {
		failure(w, 503, "agent update unavailable")
		return
	}
	// If the operator replaces the catalog, an unclaimed job must not install a different build.
	_, err = tx.ExecContext(ctx, `UPDATE fork_agent_updates SET state='failed', reason='release_changed' WHERE node_id=$1 AND state='queued' AND (target<>$2 OR previous<>$3)`, node, s.availableAgent(b.Arch), installed)
	if err != nil {
		failure(w, 503, "agent update unavailable")
		return
	}
	var j updateJob
	err = tx.QueryRowContext(ctx, `UPDATE fork_agent_updates SET state='running',started=COALESCE(started,now()) WHERE node_id=$1 AND state IN ('queued','running') RETURNING id,previous,target,state`, node).Scan(&j.ID, &j.Previous, &j.Target, &j.State)
	empty := errors.Is(err, sql.ErrNoRows)
	if (!empty && err != nil) || tx.Commit() != nil {
		failure(w, 503, "agent update unavailable")
		return
	}
	if empty {
		w.WriteHeader(204)
		return
	}
	respond(w, 200, j)
}

func (s *Server) agentIdentity(w http.ResponseWriter, r *http.Request) {
	key, ok := bearerHash(r, "agent_")
	if !ok {
		failure(w, 401, "invalid agent")
		return
	}
	var found bool
	if err := s.db.QueryRowContext(r.Context(), "SELECT EXISTS(SELECT 1 FROM fork_agent_nodes WHERE agent_hash=$1)", key).Scan(&found); err != nil {
		failure(w, 503, "agent unavailable")
		return
	}
	if !found {
		failure(w, 401, "invalid agent")
		return
	}
	w.WriteHeader(204)
}

func (s *Server) finishAgentUpdate(w http.ResponseWriter, r *http.Request) {
	key, ok := bearerHash(r, "agent_")
	if !ok {
		failure(w, 401, "invalid agent")
		return
	}
	var b struct {
		ID     string `json:"id"`
		State  string `json:"state"`
		Reason string `json:"reason"`
	}
	if !decode(w, r, &b) {
		return
	}
	allowed := map[string]map[string]bool{"done": {"": true}, "failed": {"integrity": true, "download": true, "local_state": true, "release_changed": true}, "rolled_back": {"health": true}, "rollback_failed": {"health": true}}
	if !allowed[b.State][b.Reason] {
		failure(w, 400, "unknown update result")
		return
	}
	var id string
	err := s.db.QueryRowContext(r.Context(), `UPDATE fork_agent_updates u SET state=$3,reason=$4 FROM fork_agent_nodes n
 WHERE u.node_id=n.id AND n.agent_hash=$1 AND u.id=$2 AND
 ((u.state='running' AND ($3 NOT IN ('done','rolled_back') OR
 (n.last_seen_at>=u.started AND n.agent_version=CASE WHEN $3='done' THEN u.target ELSE u.previous END)))
 OR (u.state=$3 AND u.reason=$4)) RETURNING u.id`, key, b.ID, b.State, b.Reason).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		failure(w, 409, "agent version or assignment has not been confirmed")
		return
	}
	if err != nil {
		failure(w, 503, "agent update unavailable")
		return
	}
	w.WriteHeader(204)
}
