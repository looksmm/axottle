package coreapi

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strings"

	"github.com/looksmm/axottle/internal/auth"
	"github.com/looksmm/axottle/internal/bridgecompile"
	"github.com/looksmm/axottle/internal/pointjson"
)

var publicIPv6Prefix = netip.MustParsePrefix("2000::/3")

type catalogNode struct {
	Stage   *transitSummary `json:"stage,omitempty"`
	ID      string          `json:"id"`
	Remote  string          `json:"-"`
	Address string          `json:"-"`
	IPv6    []string        `json:"ipv6"`
	Name    string          `json:"name"`
	Domain  string          `json:"domain"`
}
type poolDisplay struct {
	bridgecompile.Branch
	Sources    map[string]catalogNode `json:"-"`
	NodeIDs    map[string]string      `json:"node_ids"`
	Labels     map[string]string      `json:"labels"`
	Unprepared []catalogNode          `json:"unprepared"`
}

// Legacy inventory is read only from a separately restored project database.
// A group membership alone has no credentials with which to enable a transit.
func (s *Server) describePools(ctx context.Context, project string, branches []bridgecompile.Branch) ([]poolDisplay, error) {
	out := make([]poolDisplay, len(branches))
	for i, b := range branches {
		out[i] = poolDisplay{Branch: b, Sources: map[string]catalogNode{}, NodeIDs: map[string]string{}, Labels: map[string]string{}, Unprepared: []catalogNode{}}
	}
	if !s.restoredInventory || !auth.AdminFromContext(ctx).Can(auth.PermNodesView) {
		return out, nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT g.id,g.name,n.name,COALESCE(n.domain,''),COALESCE(n.ip,''),COALESCE(n.id,''),COALESCE(n.remnawave_node_id,''), to_json(ARRAY(SELECT DISTINCT x.ip FROM node_ips x WHERE x.node_id=n.id AND x.family='v6' AND x.present AND NOT x.standby ORDER BY x.ip))
 FROM node_groups g LEFT JOIN (node_group_members m JOIN nodes n ON n.id=m.node_id AND n.remnawave_deleted_at IS NULL)
 ON m.group_id=g.id AND n.project_id=g.project_id AND m.enabled AND NOT m.drained WHERE g.project_id=$1 ORDER BY g.id,n.name,n.id`, project)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var group, name, domain, ip string
		var node sql.NullString
		var record catalogNode
		var addresses []byte
		if err := rows.Scan(&group, &name, &node, &domain, &ip, &record.ID, &record.Remote, &addresses); err != nil {
			return nil, err
		}
		record.Name, record.Domain, record.Address = node.String, strings.ToLower(strings.TrimSuffix(domain, ".")), ip
		var ips []string
		if err := json.Unmarshal(addresses, &ips); err != nil {
			return nil, err
		}
		record.IPv6 = []string{}
		for _, ip := range ips {
			a, err := netip.ParseAddr(ip)
			if err == nil && publicIPv6Prefix.Contains(a) && a.Zone() == "" {
				record.IPv6 = append(record.IPv6, a.String())
			}
		}
		for i := range out {
			b := &out[i]
			if b.Group != group {
				continue
			}
			b.Name = name
			if !node.Valid {
				continue
			}
			matched := false
			for _, m := range b.Choices {
				if strings.EqualFold(strings.TrimSuffix(m.Address, "."), strings.TrimSuffix(domain, ".")) || m.Address == ip {
					// Only endpoints from the live profile are selectable. Labels are informational.
					if _, ok := b.Labels[m.Tag]; ok {
						b.Labels[m.Tag] = ""
						delete(b.Sources, m.Tag)
						delete(b.NodeIDs, m.Tag)
					} else {
						b.Labels[m.Tag] = node.String
						b.Sources[m.Tag] = record
						b.NodeIDs[m.Tag] = record.ID
					}
					matched = true
				}
			}
			if !matched {
				b.Unprepared = append(b.Unprepared, record)
			}
		}
	}
	return out, rows.Err()
}

type poolEdit struct {
	Profile string              `json:"profile_id"`
	Host    string              `json:"host_uuid"`
	Digest  string              `json:"profile_sha256"`
	Blocks  map[string][]string `json:"blocks"`
}

func (s *Server) poolMembers(w http.ResponseWriter, r *http.Request) {
	c, ok := s.bridgeAccess(w, r)
	if !ok {
		return
	}
	graph, rev, ok := s.readFlowRevision(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	project, flow := r.PathValue("id"), r.PathValue("flow")
	var origin, host, name string
	err := s.db.QueryRowContext(ctx, "SELECT bridge_origin,bridge_host,name FROM fork_flow_archives WHERE project_id=$1 AND id=$2", project, flow).Scan(&origin, &host, &name)
	if errors.Is(err, sql.ErrNoRows) {
		failure(w, 404, "Flow не найден")
		return
	}
	if err != nil {
		failure(w, 503, "Не удалось прочитать привязку")
		return
	}
	if host == "" || origin != c.Origin {
		failure(w, 409, "Сначала привяжите точку Remnawave")
		return
	}
	var edit poolEdit
	if r.Method == "PUT" && !decode(w, r, &edit) {
		return
	}
	profile, tag, err := pointjson.ReadBridge(ctx, origin, c.Token, host)
	if err != nil {
		failure(w, 502, err.Error())
		return
	}
	digest, err := pointjson.ConfigDigest(profile.Config)
	if err != nil {
		failure(w, 502, "Некорректный профиль Remnawave")
		return
	}
	if r.Method == "PUT" {
		if edit.Profile != profile.ID || edit.Host != host || edit.Digest != digest {
			failure(w, 409, "Рабочий профиль изменился. Обновите список выходов")
			return
		}
		graph, err = bridgecompile.EditPools(graph, edit.Blocks)
		if err != nil {
			failure(w, 422, err.Error())
			return
		}
		result, err := s.projectBridge(ctx, project, flow, host, c, graph, profile, false, false)
		if err != nil {
			failure(w, 422, err.Error())
			return
		}
		if result.EntryTag != tag {
			failure(w, 409, "Привязка входа изменилась")
			return
		}
		s.writeArchive(w, r, name, rev, graph, &revisionBinding{flow, origin, host})
		return
	}
	result, err := s.projectBridge(ctx, project, flow, host, c, graph, profile, true, false)
	if err != nil {
		failure(w, 422, err.Error())
		return
	}
	if result.EntryTag != tag {
		failure(w, 409, "Привязка входа изменилась")
		return
	}
	branches, err := s.describePools(ctx, project, result.Branches)
	if err != nil {
		failure(w, 503, "Не удалось получить состав групп")
		return
	}
	if err = s.poolStageSummaries(ctx, flow, origin, host, profile.ID, branches); err != nil {
		failure(w, 503, "Не удалось прочитать подготовленные профили")
		return
	}
	respond(w, 200, map[string]any{"profile_id": profile.ID, "host_uuid": host, "profile_sha256": digest, "branches": branches})
}

func (s *Server) poolStageSummaries(ctx context.Context, flow, origin, host, entry string, branches []poolDisplay) error {
	rows, err := s.db.QueryContext(ctx, "SELECT d.node_id,d.state,d.summary,COALESCE(p.state,'') FROM fork_transit_drafts d LEFT JOIN fork_transit_placements p USING(flow_id,node_id) WHERE d.flow_id=$1 AND d.origin=$2 AND d.host=$3 AND d.entry=$4", flow, origin, host, entry)
	if err != nil {
		return err
	}
	defer rows.Close()
	stages := map[string]*transitSummary{}
	for rows.Next() {
		var id, state, placement string
		var raw []byte
		var summary transitSummary
		if err := rows.Scan(&id, &state, &raw, &placement); err != nil {
			return err
		}
		if err := json.Unmarshal(raw, &summary); err != nil {
			return err
		}
		summary.State = state
		summary.Placement = placement
		stages[id] = &summary
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(stages) > 0 && s.restoredInventory && auth.AdminFromContext(ctx).Can(auth.PermNodesView) {
		// A drained member drops out of the eligible exit list. Keep the existing
		// placement accessible from its original block for reconciliation and undo.
		extras, err := s.db.QueryContext(ctx, `SELECT p.node_id,COALESCE(p.receipt->>'Block',''),n.name,COALESCE(n.domain,'') FROM fork_transit_placements p
 JOIN fork_flow_archives a ON a.id=p.flow_id JOIN nodes n ON n.id=p.node_id AND n.project_id=a.project_id
 WHERE p.flow_id=$1 AND p.origin=$2 AND p.state IN ('installing','ready','restoring')`, flow, origin)
		if err != nil {
			return err
		}
		defer extras.Close()
		for extras.Next() {
			var id, block, name, domain string
			if err := extras.Scan(&id, &block, &name, &domain); err != nil {
				return err
			}
			stage := stages[id]
			if stage == nil {
				continue
			}
			for i := range branches {
				b := &branches[i]
				if b.BlockID == block && !slices.ContainsFunc(b.Unprepared, func(n catalogNode) bool { return n.ID == id }) {
					b.Unprepared = append(b.Unprepared, catalogNode{ID: id, Name: name, Domain: domain, IPv6: []string{stage.IPv6}, Stage: stage})
				}
			}
		}
		if err = extras.Err(); err != nil {
			return err
		}
	}
	attachPlacements(branches, stages)
	return rows.Err()
}
