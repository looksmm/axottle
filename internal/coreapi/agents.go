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
	ID       string     `json:"id"`
	Name     string     `json:"name"`
	Status   string     `json:"status"`
	LastSeen *time.Time `json:"last_seen_at"`
	Version  string     `json:"agent_version"`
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
	rows, err := s.db.QueryContext(r.Context(), `SELECT id,name,agent_version,last_seen_at,
 CASE WHEN enrolled_at IS NULL AND enroll_until <= NOW() THEN 'expired'
      WHEN enrolled_at IS NULL THEN 'pending'
      WHEN last_seen_at > NOW()-interval '90 seconds' THEN 'online' ELSE 'offline' END
 FROM fork_agent_nodes WHERE project_id=$1 ORDER BY name,id`, r.PathValue("id"))
	if err != nil {
		failure(w, 500, "nodes unavailable")
		return
	}
	defer rows.Close()
	nodes := []agentNode{}
	for rows.Next() {
		var n agentNode
		if err := rows.Scan(&n.ID, &n.Name, &n.Version, &n.LastSeen, &n.Status); err != nil {
			failure(w, 500, "nodes unavailable")
			return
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
	var id string
	err := s.db.QueryRowContext(r.Context(), `UPDATE fork_agent_nodes SET last_seen_at=NOW(),agent_version=$2 WHERE agent_hash=$1 RETURNING id`, key, b.Version).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		failure(w, 401, "invalid agent")
		return
	}
	if err != nil {
		failure(w, 503, "heartbeat unavailable")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
