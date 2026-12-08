package coreapi

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/looksmm/axottle/internal/auth"
	"github.com/looksmm/axottle/internal/bridgecompile"
	"github.com/looksmm/axottle/internal/pointjson"
	"github.com/looksmm/axottle/internal/secretstore"
)

const bridgeSchema = `
 ALTER TABLE fork_flow_archives ADD COLUMN IF NOT EXISTS bridge_origin text NOT NULL DEFAULT '';
 ALTER TABLE fork_flow_archives ADD COLUMN IF NOT EXISTS bridge_host text NOT NULL DEFAULT '';
 CREATE TABLE IF NOT EXISTS fork_bridge_connections (
 project_id text PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,
 secret_id text NOT NULL UNIQUE REFERENCES secrets(id)
 );
 CREATE OR REPLACE TRIGGER fork_bridge_connection_deleted AFTER DELETE ON fork_bridge_connections
 FOR EACH ROW EXECUTE FUNCTION fork_delete_flow_revision_secret();`

type bridgeConnection struct {
	Origin string `json:"origin"`
	Token  string `json:"token"`
}

func (s *Server) bridgeConnection(ctx context.Context, project string) (bridgeConnection, error) {
	var c bridgeConnection
	var id string
	if err := s.db.QueryRowContext(ctx, "SELECT secret_id FROM fork_bridge_connections WHERE project_id=$1", project).Scan(&id); err != nil {
		return c, err
	}
	data, _, err := s.secrets.Get(ctx, id)
	if err != nil {
		return c, err
	}
	err = json.Unmarshal(data, &c)
	return c, err
}

func (s *Server) getBridgeConnection(w http.ResponseWriter, r *http.Request) {
	c, err := s.bridgeConnection(r.Context(), r.PathValue("id"))
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		failure(w, 503, "connection unavailable")
		return
	}
	respond(w, 200, map[string]string{"origin": c.Origin})
}

func (s *Server) setBridgeConnection(w http.ResponseWriter, r *http.Request) {
	var c bridgeConnection
	if !decode(w, r, &c) {
		return
	}
	u, err := url.Parse(c.Origin)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || (u.Path != "" && u.Path != "/") || len(c.Token) < 8 || strings.ContainsAny(c.Token, " \r\n\t") {
		failure(w, 400, "expected an HTTPS origin and API token")
		return
	}
	c.Origin = "https://" + u.Host
	if _, err := pointjson.BridgeHosts(r.Context(), c.Origin, c.Token); err != nil {
		failure(w, 502, "Remnawave: "+err.Error())
		return
	}
	ctx := r.Context()
	project := r.PathValue("id")
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		failure(w, 503, "connection unavailable")
		return
	}
	defer tx.Rollback()
	key := "bridge_rw_" + project
	raw, _ := json.Marshal(c)
	if err = s.secrets.WithTx(tx).Put(ctx, key, "remnawave-bridge", raw, nil); err == nil {
		_, err = tx.ExecContext(ctx, "INSERT INTO fork_bridge_connections(project_id,secret_id) VALUES($1,$2) ON CONFLICT(project_id) DO NOTHING", project, key)
	}
	if err != nil || tx.Commit() != nil {
		failure(w, 503, "could not save connection")
		return
	}
	s.log(r, "bridge.connection.updated", "project", project)
	w.WriteHeader(204)
}

func (s *Server) bridgeAccess(w http.ResponseWriter, r *http.Request) (bridgeConnection, bool) {
	if !auth.AdminFromContext(r.Context()).Can(auth.PermRemnawaveView) {
		failure(w, 403, "Remnawave view permission required")
		return bridgeConnection{}, false
	}
	c, err := s.bridgeConnection(r.Context(), r.PathValue("id"))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) || errors.Is(err, secretstore.ErrNotFound) {
			failure(w, 409, "connect Remnawave in this project first")
		} else {
			failure(w, 503, "connection unavailable")
		}
		return c, false
	}
	return c, true
}

func (s *Server) listBridgeHosts(w http.ResponseWriter, r *http.Request) {
	c, ok := s.bridgeAccess(w, r)
	if !ok {
		return
	}
	hs, err := pointjson.BridgeHosts(r.Context(), c.Origin, c.Token)
	if err != nil {
		failure(w, 502, err.Error())
		return
	}
	respond(w, 200, map[string]any{"hosts": hs})
}

func (s *Server) checkBridge(w http.ResponseWriter, r *http.Request) {
	c, ok := s.bridgeAccess(w, r)
	if !ok {
		return
	}
	graph, _, ok := s.readFlowRevision(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	project, flow := r.PathValue("id"), r.PathValue("flow")
	var origin, host string
	if err := s.db.QueryRowContext(ctx, "SELECT bridge_origin,bridge_host FROM fork_flow_archives WHERE id=$1 AND project_id=$2", flow, project).Scan(&origin, &host); err != nil {
		failure(w, 503, "flow binding unavailable")
		return
	}
	binding := r.Method == "PUT"
	if binding {
		var b struct {
			Host string `json:"host_uuid"`
		}
		if !decode(w, r, &b) {
			return
		}
		host = b.Host
	} else if c.Origin != origin || host == "" {
		failure(w, 409, "choose a published Remnawave host")
		return
	}
	profile, entryTag, err := pointjson.ReadBridge(ctx, c.Origin, c.Token, host)
	if err != nil {
		failure(w, 502, err.Error())
		return
	}
	report, err := bridgecompile.Compile(graph, profile.Config)
	if err != nil {
		failure(w, 422, err.Error())
		return
	}
	if report.EntryTag != entryTag {
		failure(w, 409, "the host inbound does not belong to this Flow entry")
		return
	}
	if binding {
		result, err := s.db.ExecContext(ctx, "UPDATE fork_flow_archives SET bridge_host=$1,bridge_origin=$2 WHERE project_id=$3 AND id=$4 AND bridge_host=$5 AND bridge_origin=$6", host, c.Origin, project, flow, r.Header.Get("X-Axottle-Previous-Host"), origin)
		if err != nil {
			failure(w, 503, "could not save host binding")
			return
		}
		n, _ := result.RowsAffected()
		if n != 1 {
			failure(w, 409, "host binding changed; refresh the archive")
			return
		}
		s.log(r, "bridge.host.bound", "flow", flow)
	}
	respond(w, 200, map[string]any{"profile_name": profile.Name, "profile_id": profile.ID, "host_uuid": host, "result": report})
}
