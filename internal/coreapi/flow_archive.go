package coreapi

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const archiveSchema = `
CREATE TABLE IF NOT EXISTS fork_flow_archives (
 id text PRIMARY KEY, project_id text NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
 name text NOT NULL, revision integer NOT NULL DEFAULT 0, UNIQUE(project_id,name)
);
CREATE TABLE IF NOT EXISTS fork_flow_revisions (
 flow_id text NOT NULL REFERENCES fork_flow_archives(id) ON DELETE CASCADE,
 revision integer NOT NULL, secret_id text NOT NULL UNIQUE REFERENCES secrets(id), digest text NOT NULL,
 blocks integer NOT NULL, edges integer NOT NULL, created_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(flow_id,revision)
);
CREATE OR REPLACE FUNCTION fork_delete_flow_revision_secret() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN DELETE FROM secrets WHERE id=OLD.secret_id; RETURN OLD; END $$;
CREATE OR REPLACE TRIGGER fork_flow_revision_deleted AFTER DELETE ON fork_flow_revisions
 FOR EACH ROW EXECUTE FUNCTION fork_delete_flow_revision_secret();`

type archiveInfo struct {
	Revisions      json.RawMessage `json:"revisions"`
	RestoredActive int             `json:"restored_active,omitempty"`
	BridgeHost     string          `json:"bridge_host,omitempty"`
	ID             string          `json:"id"`
	Name           string          `json:"name"`
	Revision       int             `json:"revision"`
	Digest         string          `json:"sha256"`
	Blocks         int             `json:"blocks"`
	Edges          int             `json:"edges"`
	Saved          time.Time       `json:"saved_at"`
}

const archiveSelect = `SELECT a.id,a.name,r.revision,r.digest,r.blocks,r.edges,r.created_at,a.bridge_host,a.restored_active,
 (SELECT jsonb_agg(v.revision ORDER BY v.revision DESC) FROM fork_flow_revisions v WHERE v.flow_id=a.id)
 FROM fork_flow_archives a JOIN fork_flow_revisions r ON r.flow_id=a.id`

func (s *Server) listFlowArchives(w http.ResponseWriter, r *http.Request) {
	rows, err := s.db.QueryContext(r.Context(), archiveSelect+" WHERE a.project_id=$1 AND r.revision=a.revision ORDER BY a.name", r.PathValue("id"))
	if err != nil {
		failure(w, 503, "flow archive unavailable")
		return
	}
	defer rows.Close()
	items := []archiveInfo{}
	for rows.Next() {
		var a archiveInfo
		if err := rows.Scan(&a.ID, &a.Name, &a.Revision, &a.Digest, &a.Blocks, &a.Edges, &a.Saved, &a.BridgeHost, &a.RestoredActive, &a.Revisions); err != nil {
			failure(w, 503, "flow archive unavailable")
			return
		}
		items = append(items, a)
	}
	if rows.Err() != nil {
		failure(w, 503, "flow archive unavailable")
		return
	}
	respond(w, 200, map[string]any{"flows": items})
}

// Read only the identity and endpoints for structural checks. Unknown blocks,
// settings and indentation are preserved in the original UTF-8 bytes.
func graphSize(data []byte) (int, int, error) {
	var g struct {
		Blocks []struct{ ID string } `json:"blocks"`
		Edges  []struct {
			ID   string
			From string `json:"source_block_id"`
			To   string `json:"target_block_id"`
		} `json:"edges"`
	}
	if !utf8.Valid(data) || json.Unmarshal(data, &g) != nil || g.Blocks == nil || g.Edges == nil {
		return 0, 0, errors.New("expected a Flow JSON object with blocks and edges arrays")
	}
	ids := map[string]bool{}
	for _, b := range g.Blocks {
		if strings.TrimSpace(b.ID) == "" || ids[b.ID] {
			return 0, 0, errors.New("missing or duplicate block ID")
		}
		ids[b.ID] = true
	}
	edges := map[string]bool{}
	for _, e := range g.Edges {
		if strings.TrimSpace(e.ID) == "" || edges[e.ID] || !ids[e.From] || !ids[e.To] {
			return 0, 0, errors.New("edge has a missing endpoint or an invalid ID")
		}
		edges[e.ID] = true
	}
	return len(g.Blocks), len(g.Edges), nil
}

func (s *Server) saveFlowArchive(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.URL.Query().Get("name"))
	base, err := strconv.Atoi(r.Header.Get("X-Axottle-Base-Revision"))
	if err != nil || base < 0 || name == "" || utf8.RuneCountInString(name) > 120 {
		failure(w, 400, "flow name and base revision are required")
		return
	}
	const limit = 4 << 20
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			failure(w, 413, "flow exceeds 4 MiB")
		} else {
			failure(w, 400, "could not read flow")
		}
		return
	}
	s.writeArchive(w, r, name, base, data, nil)
}

type revisionBinding struct {
	flow, origin, host string
}

func (s *Server) writeArchive(w http.ResponseWriter, r *http.Request, name string, base int, data []byte, binding *revisionBinding) {
	ctx := r.Context()
	if len(data) > 4<<20 {
		failure(w, 413, "flow exceeds 4 MiB")
		return
	}
	blocks, edges, err := graphSize(data)
	if err != nil {
		failure(w, 422, err.Error())
		return
	}
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		failure(w, 503, "flow archive unavailable")
		return
	}
	defer tx.Rollback()
	project := r.PathValue("id")
	if base == 0 {
		_, err = tx.ExecContext(ctx, "INSERT INTO fork_flow_archives(id,project_id,name) VALUES($1,$2,$3) ON CONFLICT(project_id,name) DO NOTHING", "flow_"+rand.Text(), project, name)
		if err != nil {
			failure(w, 503, "could not create flow archive")
			return
		}
	}
	var id, origin, host string
	var current int
	err = tx.QueryRowContext(ctx, "SELECT id,revision,bridge_origin,bridge_host FROM fork_flow_archives WHERE project_id=$1 AND name=$2 FOR UPDATE", project, name).Scan(&id, &current, &origin, &host)
	if errors.Is(err, sql.ErrNoRows) {
		failure(w, 409, "flow revision changed")
		return
	}
	if err != nil {
		failure(w, 503, "flow archive unavailable")
		return
	}
	if binding != nil && (id != binding.flow || origin != binding.origin || host != binding.host) {
		failure(w, 409, "Привязка точки изменилась. Обновите список выходов")
		return
	}
	if current > 0 {
		var last string
		if err := tx.QueryRowContext(ctx, "SELECT digest FROM fork_flow_revisions WHERE flow_id=$1 AND revision=$2", id, current).Scan(&last); err != nil {
			failure(w, 503, "flow revision unavailable")
			return
		}
		if last == digest {
			respond(w, 200, map[string]any{"id": id, "revision": current})
			return
		}
	}
	if current != base {
		failure(w, 409, "flow revision changed; refresh before saving")
		return
	}
	next := current + 1
	secret := "flow_json_" + rand.Text()
	err = s.secrets.WithTx(tx).Put(ctx, secret, "flow-json", data, nil)
	if err == nil {
		_, err = tx.ExecContext(ctx, "INSERT INTO fork_flow_revisions(flow_id,revision,secret_id,digest,blocks,edges) VALUES($1,$2,$3,$4,$5,$6)", id, next, secret, digest, blocks, edges)
	}
	if err == nil {
		_, err = tx.ExecContext(ctx, "UPDATE fork_flow_archives SET revision=$2 WHERE id=$1", id, next)
	}
	if err != nil || tx.Commit() != nil {
		failure(w, 503, "could not save flow revision")
		return
	}
	s.log(r, "flow.archive.saved", "flow", id)
	respond(w, 201, map[string]any{"id": id, "revision": next})
}

func (s *Server) readFlowRevision(w http.ResponseWriter, r *http.Request) ([]byte, int, bool) {
	ctx := r.Context()
	rev, err := strconv.Atoi(r.PathValue("revision"))
	if err != nil || rev <= 0 {
		failure(w, 400, "invalid flow revision")
		return nil, 0, false
	}
	var secret, digest string
	err = s.db.QueryRowContext(ctx, `SELECT r.secret_id,r.digest FROM fork_flow_revisions r JOIN fork_flow_archives a ON a.id=r.flow_id
 WHERE a.project_id=$1 AND a.id=$2 AND r.revision=$3`, r.PathValue("id"), r.PathValue("flow"), rev).Scan(&secret, &digest)
	if errors.Is(err, sql.ErrNoRows) {
		failure(w, 404, "flow revision not found")
		return nil, 0, false
	}
	if err != nil {
		failure(w, 503, "flow revision unavailable")
		return nil, 0, false
	}
	data, _, err := s.secrets.Get(ctx, secret)
	if err != nil {
		failure(w, 503, "flow data unavailable")
		return nil, 0, false
	}
	sum := sha256.Sum256(data)
	want, err := hex.DecodeString(digest)
	if err != nil || !bytes.Equal(sum[:], want) {
		failure(w, 500, "flow archive integrity check failed")
		return nil, 0, false
	}
	return data, rev, true
}

func (s *Server) exportFlowArchive(w http.ResponseWriter, r *http.Request) {
	data, rev, ok := s.readFlowRevision(w, r)
	if !ok {
		return
	}
	s.log(r, "flow.archive.exported", "flow", r.PathValue("flow"))
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", `attachment; filename="flow-v`+strconv.Itoa(rev)+`.json"`)
	_, _ = w.Write(data)
}
