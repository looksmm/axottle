package coreapi

import (
	"context"
	"encoding/json"
	"errors"
	"slices"

	"github.com/looksmm/axottle/internal/bridgecompile"
	"github.com/looksmm/axottle/internal/pointjson"
)

// Stage keys live in the secret store. Graph revisions contain only the tags
// chosen by the operator. Compile against current remote JSON on every preview.
func (s *Server) projectBridge(ctx context.Context, project, flow, host string, c bridgeConnection, graph []byte, profile pointjson.BridgeProfile, inspect, verify bool) (bridgecompile.Result, error) {
	compiler := s.flowCompiler(ctx, flow)
	raw := profile.Config
	rows, err := s.db.QueryContext(ctx, `SELECT p.node_id,p.state FROM fork_transit_placements p JOIN fork_transit_drafts d USING(flow_id,node_id)
 WHERE d.flow_id=$1 AND d.origin=$2 AND d.host=$3 AND d.entry=$4 ORDER BY p.node_id`, flow, c.Origin, host, profile.ID)
	if err != nil {
		return bridgecompile.Result{}, err
	}
	type item struct{ id, state string }
	var items []item
	for rows.Next() {
		var it item
		if err = rows.Scan(&it.id, &it.state); err != nil {
			rows.Close()
			return bridgecompile.Result{}, err
		}
		items = append(items, it)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return bridgecompile.Result{}, err
	}
	var staged []bridgecompile.TransitDraft
	for _, it := range items {
		d, err := s.stageRecord(ctx, project, flow, it.id, c.Origin, host, profile.ID)
		if err != nil {
			return bridgecompile.Result{}, err
		}
		staged = append(staged, d.Material.Draft)
		var rawGroups []byte
		err = s.db.QueryRowContext(ctx, `SELECT to_json(ARRAY(SELECT m.group_id FROM node_group_members m JOIN node_groups g ON g.id=m.group_id WHERE m.node_id=$1 AND g.project_id=$2 AND m.enabled AND NOT m.drained))`, it.id, project).Scan(&rawGroups)
		var groups []string
		if err != nil || json.Unmarshal(rawGroups, &groups) != nil {
			return bridgecompile.Result{}, errors.New("не удалось сверить группу подготовленной ноды")
		}
		next, selected, err := bridgecompile.ExtendTransit(graph, raw, d.Material.Draft, groups, inspect && it.state == "ready")
		if err != nil {
			return bridgecompile.Result{}, err
		}
		if selected && it.state != "ready" {
			if inspect {
				continue
			}
			return bridgecompile.Result{}, errors.New(d.Name + " — сначала подтвердите назначение профиля ноде")
		}
		if selected && verify {
			rec, state, err := s.receipt(ctx, flow, it.id)
			if err != nil || rec == nil || state != "ready" {
				return bridgecompile.Result{}, errors.New(d.Name + " — не подтверждён план назначения")
			}
			live, err := s.placementSnapshot(ctx, c, d, rec)
			if err != nil {
				return bridgecompile.Result{}, err
			}
			if !live.ready() {
				return bridgecompile.Result{}, errors.New(d.Name + " — нода или служебный доступ ещё не готовы")
			}
		}
		raw = next
	}
	if inspect {
		return compiler.InspectPools(graph, raw)
	}
	report, err := compiler.Compile(graph, raw)
	if err == nil {
		for _, d := range staged {
			report.Config, err = d.RetireDeselected(profile.Config, report.Config)
			if err != nil {
				return report, err
			}
		}
		report.Changed, err = bridgecompile.ChangedPaths(profile.Config, report.Config)
	}
	return report, err
}

// Keep controls for a prepared node visible alongside the ordinary checkbox,
// including after its paired outbound has appeared in the live profile.
func attachPlacements(branches []poolDisplay, stages map[string]*transitSummary) {
	for i := range branches {
		b := &branches[i]
		for _, choice := range b.Choices {
			n, ok := b.Sources[choice.Tag]
			if !ok || stages[n.ID] == nil || slices.ContainsFunc(b.Unprepared, func(existing catalogNode) bool { return n.ID == existing.ID }) {
				continue
			}
			b.Unprepared = append(b.Unprepared, n)
		}
		for i, n := range b.Unprepared {
			b.Unprepared[i].Stage = stages[n.ID]
		}
	}
}

func (s *Server) checkRollbackDestinations(ctx context.Context, c bridgeConnection, project, flow string, p profilePlan) error {
	rows, err := s.db.QueryContext(ctx, `SELECT node_id FROM fork_transit_drafts WHERE flow_id=$1 AND origin=$2 AND host=$3 AND entry=$4 AND state='saved'`, flow, c.Origin, p.Host, p.Profile)
	if err != nil {
		return err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for _, id := range ids {
		d, err := s.stageRecord(ctx, project, flow, id, c.Origin, p.Host, p.Profile)
		if err != nil {
			return err
		}
		gained, err := d.Material.Draft.GainsRoute(p.Data.After, p.Data.Before)
		if err != nil {
			return err
		}
		if !gained {
			continue
		}
		rec, state, err := s.receipt(ctx, flow, id)
		if err != nil || rec == nil || state != "ready" {
			return errors.New(d.Name + " — перед откатом нужно подключить ноду")
		}
		snap, err := s.placementSnapshot(ctx, c, d, rec)
		if err != nil {
			return err
		}
		if !snap.ready() {
			return errors.New(d.Name + " — привязка для отката не готова")
		}
	}
	return nil
}
