package flowtools

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
)

func (plan compiledPlanDoc) directRechecks(now time.Time) []localSelection {
	if plan.localPlan == nil {
		return nil
	}
	targets := plan.localPlan.directLoopbacks()
	if age := now.Sub(plan.CheckedLocal); age < 0 || age > 3*time.Minute {
		return targets
	}
	// Another Flow may have rebuilt this exit even within the freshness
	// window. Re-resolve and check these listeners before any Apply writes.
	return slices.DeleteFunc(targets, func(t localSelection) bool { return t.mergedPort == 0 })
}

func (in realityInbound) supportsSNI(sni string) bool {
	return in.Protocol == "vless" && in.Stream.Security == "reality" &&
		supportedRealityNetwork(in.Stream.Network) && slices.Contains(in.Stream.Reality.Names, sni)
}

// A logical direct -> WARP pair can be repacked by buildPerExitNodeConfig.
// Never translate an arbitrary user-specified local destination, even if an
// unrelated exit on this node happens to use the same public port.
func (body realityListeners) exitPair(outer realityInbound, t localSelection, nodes map[string][]string, blocks map[string]string) bool {
	addr, ok := parseLoopbackAddrPort(t.Target.Address)
	ip, err := netip.ParseAddr(outer.Listen)
	if !ok || err != nil || ip.IsLoopback() || outer.Port != int(addr.Port()) ||
		!outer.supportsSNI(t.Target.SNI) || inboundUsesWarp(outer.Tag, body.Routing.Rules) {
		return false
	}
	found := false
	for _, in := range body.Inbounds {
		if in.Port != outer.Port || !slices.Contains(nodes[in.Tag], t.Node) || in.Tag == outer.Tag {
			continue
		}
		if found || in.Listen != addr.Addr().String() || blocks[in.Tag] == "" || blocks[in.Tag] == t.Block ||
			!in.supportsSNI(t.Target.SNI) || in.Stream.Reality.Target != t.Target.SNI+":443" ||
			!inboundUsesWarp(in.Tag, body.Routing.Rules) {
			return false
		}
		found = true
	}
	return found
}

// Verify the actual merged chain, including any client transports. Match exact
// address/port pairs. A wildcard at the public port is never a local listener.
func (body realityListeners) mergedExitTarget(port int, sni string) string {
	address := "::"
	current := port
	first := ""
	for hop := 0; hop < 8; hop++ {
		var match *realityInbound
		for i := range body.Inbounds {
			in := &body.Inbounds[i]
			if in.Listen == address && in.Port == current {
				if match != nil {
					return ""
				}
				match = in
			}
		}
		if match == nil || !isExitManagedInboundTag(match.Tag) || !match.supportsSNI(sni) ||
			strings.Contains(match.Tag, "-client-") != (hop >= 2) {
			return ""
		}
		if hop < 2 && inboundUsesWarp(match.Tag, body.Routing.Rules) != (hop == 1) {
			return ""
		}
		next := match.Stream.Reality.Target
		if next == sni+":443" {
			return first
		}
		address, current = "127.0.0.1", exitChainPort(port, hop+1)
		if current > 65535 || next != fmt.Sprintf("%s:%d", address, current) {
			return ""
		}
		if hop == 0 {
			first = next
		}
	}
	return ""
}

// Transit contributions contain complete snapshots of the merged exit. The
// most recent snapshot can belong to a different Flow in the same project.
// Only the probe is redirected. Apply still consumes the original draft.
func (s *LocalReality) resolveExitTargets(ctx context.Context, project string, targets []localSelection) error {
	var nodes []string
	for _, t := range targets {
		if t.mergedPort != 0 {
			nodes = append(nodes, t.Node)
		}
	}
	if len(nodes) == 0 {
		return nil
	}
	if s.Database == nil {
		return fmt.Errorf("missing exit profile database")
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	rows, err := s.Database.QueryContext(ctx, `
		SELECT DISTINCT ON (c.node_id) c.node_id, c.body_fragment_json
		FROM node_config_contributions c JOIN connection_bundles b ON b.id=c.bundle_id
		WHERE b.project_id=$1 AND c.status='active' AND c.profile_role='transit' AND c.node_id=ANY($2)
		ORDER BY c.node_id, c.updated_at DESC, c.id`, project, nodes)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var node string
		var raw []byte
		if err := rows.Scan(&node, &raw); err != nil {
			return err
		}
		var body realityListeners
		if err := json.Unmarshal(raw, &body); err != nil {
			return err
		}
		for i := range targets {
			t := &targets[i]
			if t.Node != node || t.mergedPort == 0 {
				continue
			}
			if addr := body.mergedExitTarget(t.mergedPort, t.Target.SNI); addr != "" && addr != t.Target.Address {
				t.configuredTarget, t.Target.Address = t.Target.Address, addr
			}
		}
	}
	return rows.Err()
}
