package coreapi

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/looksmm/axottle/internal/coredata"
	"github.com/looksmm/axottle/internal/db"
	"github.com/looksmm/axottle/internal/secretstore"
)

var restoreDB = regexp.MustCompile("^axottle_source_[0-9a-f]{16}$")

// The marker is created after pg_restore succeeds in a newly-created database.
// Both name and OID must still match. An old production DB or a further clone cannot opt in accidentally.
func restoredIdentity(ctx context.Context, d *sql.DB) (bool, error) {
	var name string
	var marker bool
	if err := d.QueryRowContext(ctx, "SELECT current_database(),to_regclass('public.fork_restore_identity') IS NOT NULL").Scan(&name, &marker); err != nil {
		return false, err
	}
	if !restoreDB.MatchString(name) || !marker {
		return false, errors.New("source Engine requires a fresh database or a verified restore")
	}
	var ready bool
	err := d.QueryRowContext(ctx, `SELECT r.ready FROM public.fork_restore_identity r JOIN pg_database d ON d.oid=r.database_oid AND d.datname=r.name WHERE d.datname=current_database()`).Scan(&ready)
	return ready, err
}

type restoredFlow struct {
	ID, Project, Name string
	Active            sql.NullString
}
type storedVersion struct {
	Number int
	ID     string
	Graph  []byte
}
type RestoreSummary struct {
	Flows, Revisions, Nodes, Connections int
	AlreadyImported                      bool
}

const draftQuery = `SELECT jsonb_build_object(
 'layout',g.layout_json,'blocks',COALESCE((SELECT jsonb_agg((to_jsonb(b)-'data_json'-'created_at'-'updated_at'-'node_domain_id') || jsonb_build_object('data',b.data_json) || CASE WHEN b.node_domain_id IS NULL THEN '{}'::jsonb ELSE jsonb_build_object('node_domain_id', b.node_domain_id) END ORDER BY b.id) FROM flow_blocks b WHERE b.graph_id=g.id),'[]'::jsonb),
 'edges',COALESCE((SELECT jsonb_agg((to_jsonb(e)-'condition_json'-'created_at'-'updated_at') || jsonb_build_object('condition',e.condition_json) ORDER BY e.id) FROM flow_edges e WHERE e.graph_id=g.id),'[]'::jsonb))
 FROM flow_graphs g WHERE g.bundle_id=$1 AND g.status='draft' LIMIT 2`

func restoreVersion(ctx context.Context, tx *sql.Tx, vault *secretstore.Service, flow string, rev int, raw []byte) error {
	blocks, edges, err := graphSize(raw)
	if err != nil {
		return fmt.Errorf("invalid restored graph revision %d: %w", rev, err)
	}
	h := sha256.Sum256(raw)
	key := fmt.Sprintf("restore_graph_%s_%d", flow, rev)
	if err = vault.Put(ctx, key, "flow-archive", raw, nil); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, "INSERT INTO fork_flow_revisions(flow_id,revision,secret_id,digest,blocks,edges) VALUES($1,$2,$3,$4,$5,$6)", flow, rev, key, hex.EncodeToString(h[:]), blocks, edges)
	return err
}
func importFlow(ctx context.Context, tx *sql.Tx, vault *secretstore.Service, f restoredFlow) (int, error) {
	if _, err := tx.ExecContext(ctx, "INSERT INTO fork_flow_archives(id,project_id,name) VALUES($1,$2,$3)", f.ID, f.Project, f.Name); err != nil {
		return 0, err
	}
	rows, err := tx.QueryContext(ctx, "SELECT version_number,id,graph_snapshot_json FROM connection_bundle_versions WHERE bundle_id=$1 ORDER BY version_number", f.ID)
	if err != nil {
		return 0, err
	}
	var versions []storedVersion
	for rows.Next() {
		var v storedVersion
		if err = rows.Scan(&v.Number, &v.ID, &v.Graph); err != nil {
			rows.Close()
			return 0, err
		}
		versions = append(versions, v)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return 0, err
	}
	latest, active := 0, 0
	for _, v := range versions {
		if v.Number < 1 || v.Number <= latest {
			return 0, errors.New("invalid historic revision")
		}
		if err = restoreVersion(ctx, tx, vault, f.ID, v.Number, v.Graph); err != nil {
			return 0, err
		}
		latest = v.Number
		if f.Active.Valid && v.ID == f.Active.String {
			active = v.Number
		}
	}
	if f.Active.Valid && active == 0 {
		return 0, errors.New("active revision missing from restore")
	}
	rows, err = tx.QueryContext(ctx, draftQuery, f.ID)
	if err != nil {
		return 0, err
	}
	var draft []byte
	for rows.Next() {
		if draft != nil {
			rows.Close()
			return 0, errors.New("ambiguous draft")
		}
		if err = rows.Scan(&draft); err != nil {
			rows.Close()
			return 0, err
		}
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return 0, err
	}
	count := len(versions)
	if draft != nil {
		latest++
		if err = restoreVersion(ctx, tx, vault, f.ID, latest, draft); err != nil {
			return 0, err
		}
		count++
	}
	if latest == 0 {
		return 0, errors.New("restored Flow has no graph")
	}
	_, err = tx.ExecContext(ctx, "UPDATE fork_flow_archives SET revision=$1,restored_active=$2 WHERE id=$3", latest, active, f.ID)
	if err != nil {
		return 0, err
	}
	// Restore only an unambiguous managed client host for this project's selected connection.
	_, err = tx.ExecContext(ctx, `WITH client AS (SELECT r.resource_id,c.api_url,count(*) OVER() AS matches FROM flow_generated_resources r
 JOIN remnawave_connections c ON c.project_id=$1 AND c.id=r.metadata_json->>'connection_id'
 WHERE r.bundle_id=$2 AND r.version_id=$3 AND r.resource_type='remnawave_host' AND r.ownership='managed_by_flow_builder' AND r.metadata_json->>'role'='standard')
 UPDATE fork_flow_archives a SET bridge_origin=regexp_replace(client.api_url,'(/api)?/?$',''),bridge_host=client.resource_id FROM client WHERE a.id=$2 AND matches=1`, f.Project, f.ID, f.Active)
	return count, err
}

func MigrateRestored(ctx context.Context, database *sql.DB, master string) (RestoreSummary, error) {
	var res RestoreSummary
	ready, err := restoredIdentity(ctx, database)
	if err != nil {
		return res, err
	}
	if ready {
		res.AlreadyImported = true
		return res, nil
	}
	vault, err := secretstore.New(database, master)
	if err != nil {
		return res, err
	}
	// Verify the master on existing ciphertext before making any change.
	rows, err := database.QueryContext(ctx, "SELECT id FROM secrets")
	if err != nil {
		return res, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return res, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return res, err
	}
	for _, id := range ids {
		if _, _, err = vault.Get(ctx, id); err != nil {
			return res, errors.New("the supplied master key cannot open the restored secrets")
		}
	}
	if err = coredata.Migrate(ctx, database); err != nil {
		return res, err
	}
	tx, err := database.BeginTx(ctx, nil)
	if err != nil {
		return res, err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock($1::bigint)", db.MigrationLockID); err != nil {
		return res, err
	}
	if err = tx.QueryRowContext(ctx, "SELECT ready FROM fork_restore_identity WHERE name=current_database() FOR UPDATE").Scan(&ready); err != nil {
		return res, err
	}
	if ready {
		res.AlreadyImported = true
		return res, nil
	}
	if _, err = tx.ExecContext(ctx, sourceSchema); err != nil {
		return res, err
	}
	vault = vault.WithTx(tx)
	rows, err = tx.QueryContext(ctx, "SELECT id,project_id,name,active_version_id FROM connection_bundles ORDER BY id")
	if err != nil {
		return res, err
	}
	var flows []restoredFlow
	for rows.Next() {
		var f restoredFlow
		if err = rows.Scan(&f.ID, &f.Project, &f.Name, &f.Active); err != nil {
			rows.Close()
			return res, err
		}
		flows = append(flows, f)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return res, err
	}
	for _, f := range flows {
		n, err := importFlow(ctx, tx, vault, f)
		if err != nil {
			return res, err
		}
		res.Flows++
		res.Revisions += n
	}
	rows, err = tx.QueryContext(ctx, "SELECT id,project_id,api_url,api_token_encrypted FROM remnawave_connections ORDER BY project_id,id")
	if err != nil {
		return res, err
	}
	type connection struct{ id, project, origin, token string }
	var conns []connection
	counts := map[string]int{}
	for rows.Next() {
		var c connection
		if err = rows.Scan(&c.id, &c.project, &c.origin, &c.token); err != nil {
			rows.Close()
			return res, err
		}
		conns = append(conns, c)
		counts[c.project]++
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return res, err
	}
	for _, c := range conns {
		if counts[c.project] != 1 {
			return res, errors.New("multiple Remnawave connections require explicit selection")
		}
		u, err := url.Parse(c.origin)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (strings.TrimSuffix(u.Path, "/") != "" && strings.TrimSuffix(u.Path, "/") != "/api") {
			return res, errors.New("unexpected restored Remnawave origin")
		}
		c.token, err = vault.RemnawaveToken(ctx, c.id, c.token)
		if err != nil {
			return res, err
		}
		key := "bridge_rw_" + c.project
		data, _ := json.Marshal(bridgeConnection{Origin: "https://" + u.Host, Token: c.token})
		if err = vault.Put(ctx, key, "remnawave-bridge", data, nil); err != nil {
			return res, err
		}
		if _, err = tx.ExecContext(ctx, "INSERT INTO fork_bridge_connections(project_id,secret_id) VALUES($1,$2)", c.project, key); err != nil {
			return res, err
		}
		res.Connections++
	}
	result, err := tx.ExecContext(ctx, `INSERT INTO fork_agent_nodes(id,project_id,name,enroll_until) SELECT id, project_id, COALESCE(NULLIF(display_name,''),name),now() FROM nodes WHERE remnawave_deleted_at IS NULL`)
	if err != nil {
		return res, err
	}
	n, _ := result.RowsAffected()
	res.Nodes = int(n)
	if _, err = tx.ExecContext(ctx, "UPDATE fork_restore_identity SET ready=true WHERE name=current_database()"); err != nil {
		return res, err
	}
	return res, tx.Commit()
}
