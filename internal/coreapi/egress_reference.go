package coreapi

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"time"

	"github.com/looksmm/axottle/internal/networkstatus"
)

const referenceSchema = `CREATE TABLE IF NOT EXISTS fork_node_egress_reference(
 node_id text PRIMARY KEY REFERENCES fork_agent_nodes(id) ON DELETE CASCADE,
 requested_at timestamptz NOT NULL, version bigint NOT NULL, rules jsonb);
 CREATE TABLE IF NOT EXISTS fork_network_imports(name text PRIMARY KEY);`

type guardReference struct {
	Requested time.Time                `json:"requested_at"`
	Version   int64                    `json:"version"`
	Rules     []networkstatus.PortRule `json:"rules"`
}

func parseReference(node string, raw []byte) (int64, []networkstatus.PortRule) {
	var p struct {
		Node    string `json:"node_id"`
		Hash    string
		Version *int64
		Rules   []json.RawMessage
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if !json.Valid(raw) || dec.Decode(&p) != nil || p.Node != node || p.Version == nil || *p.Version < 0 || p.Rules == nil || len(p.Rules) > networkstatus.MaxRules {
		return 0, nil
	}
	result := []networkstatus.PortRule{}
	for _, item := range p.Rules {
		var r struct {
			ID               string
			Enabled          *bool
			Protocol, Action string
			Ports            []uint16
		}
		dec := json.NewDecoder(bytes.NewReader(item))
		dec.DisallowUnknownFields()
		if dec.Decode(&r) != nil || r.Enabled == nil {
			return *p.Version, nil
		}
		if !*r.Enabled {
			continue
		}
		v := networkstatus.PortRule{Protocol: r.Protocol, Action: r.Action, Ports: r.Ports}
		if !v.Valid() {
			return *p.Version, nil
		}
		result = append(result, v)
	}
	return *p.Version, result
}

// Backfill both new and previously migrated snapshots. A restored request records
// the previous operator intent, never a request to change the node firewall.
func importGuardReference(ctx context.Context, d *sql.DB) error {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	claim, err := tx.ExecContext(ctx, "INSERT INTO fork_network_imports VALUES('guard-reference-v1') ON CONFLICT DO NOTHING")
	if err != nil {
		return err
	}
	n, err := claim.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return tx.Commit()
	}
	var exists bool
	if err = tx.QueryRowContext(ctx, "SELECT to_regclass('agent_tasks') IS NOT NULL").Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return tx.Commit()
	}
	rows, err := tx.QueryContext(ctx, `SELECT DISTINCT ON (a.node_id) a.node_id,a.created_at,a.payload_json FROM agent_tasks a
 JOIN fork_agent_nodes n ON n.id=a.node_id WHERE a.kind IN ('egress_guard.status','egress_guard.apply') ORDER BY a.node_id,a.created_at DESC,a.id DESC`)
	if err != nil {
		return err
	}
	type ref struct {
		node    string
		at      time.Time
		version int64
		rules   []networkstatus.PortRule
	}
	var refs []ref
	for rows.Next() {
		var r ref
		var raw []byte
		if err = rows.Scan(&r.node, &r.at, &raw); err != nil {
			rows.Close()
			return err
		}
		r.version, r.rules = parseReference(r.node, raw)
		refs = append(refs, r)
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	for _, r := range refs {
		var data any
		if r.rules != nil {
			b, err := json.Marshal(r.rules)
			if err != nil {
				return err
			}
			data = b
		}
		if _, err = tx.ExecContext(ctx, "INSERT INTO fork_node_egress_reference(node_id,requested_at,version,rules) VALUES($1,$2,$3,$4)", r.node, r.at, r.version, data); err != nil {
			return err
		}
	}
	return tx.Commit()
}
func compareGuard(e networkstatus.Egress, ref guardReference) string {
	if ref.Rules == nil || e.Status != networkstatus.OK || e.Unrecognized != 0 || e.Present == nil {
		return "unverified"
	}
	if !*e.Present || !e.OutputHook {
		return "no_chain"
	}
	if len(e.Rules) != len(ref.Rules) {
		return "different"
	}
	for i, a := range e.Rules {
		b := ref.Rules[i]
		if b.Protocol != a.Protocol || b.Action != a.Action {
			return "different"
		}
		x, y := slices.Clone(a.Ports), slices.Clone(b.Ports)
		slices.Sort(x)
		slices.Sort(y)
		if !slices.Equal(slices.Compact(x), slices.Compact(y)) {
			return "different"
		}
	}
	return "match"
}
