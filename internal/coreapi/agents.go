package coreapi

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"
)

const agentSchema = `CREATE TABLE IF NOT EXISTS fork_agent_nodes (
 id text PRIMARY KEY, project_id text NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
 name text NOT NULL, enroll_hash bytea UNIQUE, enroll_until timestamptz NOT NULL,
 agent_hash bytea UNIQUE, enrolled_at timestamptz, last_seen_at timestamptz,
 agent_version text NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS fork_agent_nodes_project ON fork_agent_nodes(project_id,name,id);`

type agentNode struct {
	Update       *updateJob `json:"update,omitempty"`
	Available    string     `json:"available_agent,omitempty"`
	UpdaterReady bool       `json:"updater_ready"`
	CanCheck     bool       `json:"can_check_xray"`
	Check        *nodeCheck `json:"xray_check,omitempty"`
	ID           string     `json:"id"`
	Name         string     `json:"name"`
	Status       string     `json:"status"`
	LastSeen     *time.Time `json:"last_seen_at"`
	Version      string     `json:"agent_version"`
}

func (s *Server) projectNodes(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, err := s.projects.Get(r.Context(), r.PathValue("id")); err != nil {
			projectError(w, err)
			return
		}
		next(w, r)
	}
}

func (s *Server) listAgentNodes(w http.ResponseWriter, r *http.Request) {
	rows, err := s.db.QueryContext(r.Context(), `SELECT n.id,n.name,n.agent_version,n.last_seen_at,
 CASE WHEN n.enrolled_at IS NULL AND n.enroll_hash IS NULL THEN 'imported'
      WHEN n.enrolled_at IS NULL AND n.enroll_until <= NOW() THEN 'expired'
      WHEN n.enrolled_at IS NULL THEN 'pending'
      WHEN n.last_seen_at > NOW()-interval '90 seconds' THEN 'online' ELSE 'offline' END,
 n.can_check_xray,COALESCE(c.state,''),COALESCE(c.result,''),COALESCE(c.digest,''),c.finished_at, n.update_arch, COALESCE(n.updater_seen>now()-interval '3 minutes',false), COALESCE(u.id,''),COALESCE(u.previous,''),COALESCE(u.target,''),COALESCE(u.state,''),COALESCE(u.reason,'')
 FROM fork_agent_nodes n LEFT JOIN fork_agent_xray_checks c ON c.node_id=n.id LEFT JOIN fork_agent_updates u ON u.node_id=n.id
 WHERE n.project_id=$1 ORDER BY n.name,n.id`, r.PathValue("id"))
	if err != nil {
		failure(w, 500, "nodes unavailable")
		return
	}
	defer rows.Close()
	nodes := []agentNode{}
	for rows.Next() {
		var n agentNode
		var check nodeCheck
		var arch string
		var job updateJob
		if err := rows.Scan(&n.ID, &n.Name, &n.Version, &n.LastSeen, &n.Status, &n.CanCheck, &check.State, &check.Result, &check.Digest, &check.Finished, &arch, &n.UpdaterReady, &job.ID, &job.Previous, &job.Target, &job.State, &job.Reason); err != nil {
			failure(w, 500, "nodes unavailable")
			return
		}
		if job.ID != "" {
			n.Update = &job
		}
		n.Available = s.availableAgent(arch)
		if check.State != "" {
			n.Check = &check
		}
		nodes = append(nodes, n)
	}
	if rows.Err() != nil {
		failure(w, 500, "nodes unavailable")
		return
	}
	respond(w, 200, map[string]any{"nodes": nodes})
}

func (s *Server) createAgentNode(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Name string `json:"name"`
	}
	if !decode(w, r, &b) {
		return
	}
	name := strings.TrimSpace(b.Name)
	if name == "" || utf8.RuneCountInString(name) > 120 {
		failure(w, 400, "node name must contain 1 to 120 characters")
		return
	}
	id := "node_" + rand.Text()
	token := "enroll_" + rand.Text() + rand.Text()
	hash := sha256.Sum256([]byte(token))
	var expires time.Time
	err := s.db.QueryRowContext(r.Context(), `INSERT INTO fork_agent_nodes (id,project_id,name,enroll_hash,enroll_until)
 VALUES($1,$2,$3,$4,NOW()+interval '30 minutes') RETURNING enroll_until`, id, r.PathValue("id"), name, hash[:]).Scan(&expires)
	if err != nil {
		failure(w, 500, "node could not be created")
		return
	}
	s.log(r, "node.created", "node", id)
	respond(w, 201, map[string]any{"id": id, "enrollment_token": token, "expires_at": expires})
}

func (s *Server) inviteExistingAgent(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("node")
	token := "enroll_" + rand.Text() + rand.Text()
	hash := sha256.Sum256([]byte(token))
	var expires time.Time
	err := s.db.QueryRowContext(r.Context(), `UPDATE fork_agent_nodes SET enroll_hash=$3,enroll_until=now()+interval '30 minutes'
 WHERE project_id=$1 AND id=$2 AND enrolled_at IS NULL RETURNING enroll_until`, r.PathValue("id"), id, hash[:]).Scan(&expires)
	if errors.Is(err, sql.ErrNoRows) {
		failure(w, 409, "Нода недоступна или агент уже зарегистрирован")
		return
	}
	if err != nil {
		failure(w, 503, "Не удалось выдать приглашение")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	s.log(r, "node.enrollment.reissued", "node", id)
	respond(w, 201, map[string]any{"id": id, "enrollment_token": token, "expires_at": expires})
}

func (s *Server) deleteAgentNode(w http.ResponseWriter, r *http.Request) {
	var id string
	err := s.db.QueryRowContext(r.Context(), "DELETE FROM fork_agent_nodes WHERE project_id=$1 AND id=$2 RETURNING id", r.PathValue("id"), r.PathValue("node")).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		failure(w, 404, "node not found")
		return
	}
	if err != nil {
		failure(w, 500, "node could not be removed")
		return
	}
	s.log(r, "node.deleted", "node", id)
	w.WriteHeader(http.StatusNoContent)
}

func bearerHash(r *http.Request, kind string) ([]byte, bool) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || !strings.HasPrefix(token, kind) || len(token) < 45 || len(token) > 128 {
		return nil, false
	}
	h := sha256.Sum256([]byte(token))
	return h[:], true
}

func (s *Server) enrollAgent(w http.ResponseWriter, r *http.Request) {
	token, ok := bearerHash(r, "enroll_")
	if !ok {
		failure(w, 401, "invalid enrollment")
		return
	}
	var b struct {
		KeyHash string `json:"agent_key_sha256"`
	}
	if !decode(w, r, &b) {
		return
	}
	key, err := hex.DecodeString(b.KeyHash)
	if err != nil || len(key) != sha256.Size {
		failure(w, 400, "invalid agent key digest")
		return
	}
	var id string
	err = s.db.QueryRowContext(r.Context(), `UPDATE fork_agent_nodes SET enroll_hash=NULL,agent_hash=$2,enrolled_at=NOW()
 WHERE enroll_hash=$1 AND enroll_until>NOW() AND enrolled_at IS NULL RETURNING id`, token, key).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		failure(w, 401, "expired or consumed enrollment")
		return
	}
	if err != nil {
		failure(w, 500, "enrollment unavailable")
		return
	}
	respond(w, 200, map[string]string{"node_id": id})
}

func (s *Server) agentHeartbeat(w http.ResponseWriter, r *http.Request) {
	key, ok := bearerHash(r, "agent_")
	if !ok {
		failure(w, 401, "invalid agent")
		return
	}
	var b struct {
		Version string `json:"version"`
	}
	if !decode(w, r, &b) {
		return
	}
	if b.Version == "" || len(b.Version) > 96 {
		failure(w, 400, "invalid version")
		return
	}
	canCheck := r.Header.Get("X-Axottle-Check") == "xray-local-v1"
	var id string
	var job, lease sql.NullString
	err := s.db.QueryRowContext(r.Context(), `WITH beat AS (
 UPDATE fork_agent_nodes SET last_seen_at=NOW(),agent_version=$2,can_check_xray=$3 WHERE agent_hash=$1 RETURNING id
 ), claimed AS (
 UPDATE fork_agent_xray_checks c SET state='running',lease=$4,lease_until=NOW()+interval '90 seconds'
 FROM beat WHERE c.node_id=beat.id AND $3 AND (c.state='queued' OR (c.state='running' AND c.lease_until<=NOW()))
 RETURNING c.id,c.lease
 ) SELECT beat.id,claimed.id,claimed.lease FROM beat LEFT JOIN claimed ON true`, key, b.Version, canCheck, rand.Text()).Scan(&id, &job, &lease)
	if errors.Is(err, sql.ErrNoRows) {
		failure(w, 401, "invalid agent")
		return
	}
	if err != nil {
		failure(w, 503, "heartbeat unavailable")
		return
	}
	if job.Valid {
		respond(w, 200, map[string]string{"id": job.String, "lease": lease.String})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
