package nativeengine

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// IPv6SourceNode describes one upstream source node feeding a cascade bridge.
type IPv6SourceNode struct {
	NodeID        string   `json:"node_id"`
	Name          string   `json:"name"`
	HasIPv6       bool     `json:"has_ipv6"`
	IPv6Addresses []string `json:"ipv6_addresses"`
	IPv4Addresses []string `json:"ipv4_addresses"`
}

// IPv6Bridge describes a single entry/transit -> transit node link in a Flow.
type IPv6Bridge struct {
	Key            string           `json:"key"`
	EdgeID         string           `json:"edge_id"`
	ParentBlockID  string           `json:"parent_block_id"`
	BlockID        string           `json:"block_id"`
	GroupID        string           `json:"group_id,omitempty"`
	GroupName      string           `json:"group_name,omitempty"`
	NodeID         string           `json:"node_id"`
	NodeName       string           `json:"node_name"`
	CountryCode    string           `json:"country_code,omitempty"`
	Port           int              `json:"port"`
	Protocol       string           `json:"protocol,omitempty"`
	Transport      string           `json:"transport,omitempty"`
	Sources        []IPv6SourceNode `json:"sources"`
	IPv6Enabled    bool             `json:"ipv6_enabled"`
	CurrentAddress string           `json:"current_address,omitempty"`
	CurrentListen  string           `json:"current_listen,omitempty"`
	AvailableIPv6  []string         `json:"available_ipv6"`
	SelectedIPv6   string           `json:"selected_ipv6,omitempty"`
	CanEnable      bool             `json:"can_enable"`
	CanDisable     bool             `json:"can_disable"`
	Issue          string           `json:"issue,omitempty"`
}

type nodeNetInfo struct {
	name        string
	countryCode string
	primaryIP   string
	v6          []string
	v4          []string
}

func isPublicGlobalV6(raw string) bool {
	s := strings.Trim(strings.TrimSpace(raw), "[]")
	addr, err := netip.ParseAddr(s)
	if err != nil || !addr.Is6() || addr.Is4In6() || addr.Zone() != "" {
		return false
	}
	if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLoopback() {
		return false
	}
	b := addr.As16()
	// Restrict to global unicast 2000::/3 (first 3 bits == 001 -> 0x20..0x3f).
	return b[0] >= 0x20 && b[0] <= 0x3f
}

func isPublicGlobalV4(raw string) bool {
	s := strings.TrimSpace(raw)
	addr, err := netip.ParseAddr(s)
	if err != nil || !addr.Is4() {
		return false
	}
	return addr.IsGlobalUnicast() && !addr.IsPrivate() && !addr.IsLoopback() && !addr.IsLinkLocalUnicast()
}

func normalizeIPStr(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	s = strings.TrimPrefix(s, "[")
	s = strings.TrimSuffix(s, "]")
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.String()
	}
	return s
}

func sameIPv6(a, b string) bool {
	aa, err1 := netip.ParseAddr(strings.Trim(strings.TrimSpace(a), "[]"))
	bb, err2 := netip.ParseAddr(strings.Trim(strings.TrimSpace(b), "[]"))
	return err1 == nil && err2 == nil && aa.Is6() && bb.Is6() && aa == bb
}

func blockUsesIPv6(data map[string]any) bool {
	if data == nil {
		return false
	}
	if so, ok := data["sockopt"].(map[string]any); ok {
		if v6, _ := so["v6only"].(bool); v6 {
			return true
		}
	}
	addr := normalizeIPStr(strField(data, "address"))
	if strings.Contains(addr, ":") && addr != "::" {
		return true
	}
	if adv, ok := data["advanced"].(map[string]any); ok {
		listen := normalizeIPStr(strField(adv, "listen"))
		if strings.Contains(listen, ":") && listen != "::" && listen != "::1" {
			return true
		}
	}
	return false
}

func blockPort(data, parent map[string]any) int {
	readInt := func(m map[string]any, key string) int {
		if m == nil {
			return 0
		}
		switch v := m[key].(type) {
		case float64:
			return int(v)
		case int:
			return v
		case string:
			n, _ := strconv.Atoi(strings.TrimSpace(v))
			return n
		}
		return 0
	}
	if adv, ok := data["advanced"].(map[string]any); ok {
		if p := readInt(adv, "port"); p > 0 {
			return p
		}
	}
	if p := readInt(data, "port"); p > 0 {
		return p
	}
	if parent != nil {
		if adv, ok := parent["advanced"].(map[string]any); ok {
			if p := readInt(adv, "port"); p > 0 {
				return p
			}
		}
		if p := readInt(parent, "port"); p > 0 {
			return p
		}
	}
	return 0
}

type flowIPv6State struct {
	flowID   string
	flowName string
	projID   string
	graphID  string
	blocks   []flowBlockRow
	edges    []flowEdgeRow
	groups   map[string]*poolGraphRow
	nodes    map[string]*nodeNetInfo
	bridges  []IPv6Bridge
}

type flowBlockRow struct {
	id   string
	typ  string
	data map[string]any
}

type flowEdgeRow struct {
	id  string
	src string
	dst string
}

type poolGraphRow struct {
	id         string
	name       string
	graph      map[string]any
	enabledIDs map[string]bool
}

func (a *APIPlane) loadNodeNetInfoMap(ctx context.Context, ids []string) map[string]*nodeNetInfo {
	out := map[string]*nodeNetInfo{}
	for _, id := range ids {
		if id == "" || out[id] != nil {
			continue
		}
		info := &nodeNetInfo{}
		var name, ip, cc, locRaw string
		if err := a.db.QueryRowContext(ctx, `
			SELECT coalesce(name,''), coalesce(ip,''), coalesce(country_code,''), coalesce(location_json::text,'{}')
			FROM nodes WHERE id = $1`, id,
		).Scan(&name, &ip, &cc, &locRaw); err == nil {
			info.name = name
			info.primaryIP = ip
			cc = strings.ToUpper(strings.TrimSpace(cc))
			if cc == "" {
				loc := map[string]any{}
				_ = json.Unmarshal([]byte(locRaw), &loc)
				if v := strings.ToUpper(strings.TrimSpace(strField(loc, "country_code"))); len(v) == 2 {
					cc = v
				} else if inferred := inferCountryFromName(name); inferred != "" {
					cc = inferred
				}
			}
			info.countryCode = cc
		}
		if info.name == "" {
			info.name = id
		}
		rows, err := a.db.QueryContext(ctx, `
			SELECT ip, family, present, standby
			FROM node_ips WHERE node_id = $1
			ORDER BY is_primary DESC, ip ASC`, id)
		if err == nil {
			for rows.Next() {
				var rawIP, fam string
				var present, standby bool
				if rows.Scan(&rawIP, &fam, &present, &standby) == nil && present && !standby {
					if fam == "v6" && isPublicGlobalV6(rawIP) {
						norm := normalizeIPStr(rawIP)
						if !slices.Contains(info.v6, norm) {
							info.v6 = append(info.v6, norm)
						}
					} else if fam == "v4" && isPublicGlobalV4(rawIP) {
						norm := normalizeIPStr(rawIP)
						if !slices.Contains(info.v4, norm) {
							info.v4 = append(info.v4, norm)
						}
					}
				}
			}
			_ = rows.Close()
		}
		if len(info.v4) == 0 && isPublicGlobalV4(info.primaryIP) {
			info.v4 = append(info.v4, normalizeIPStr(info.primaryIP))
		}
		out[id] = info
	}
	return out
}

func (a *APIPlane) loadFlowIPv6State(ctx context.Context, flowID, edgeFilter string) (*flowIPv6State, error) {
	doc, projID, err := a.loadFlowDoc(ctx, flowID)
	if err != nil {
		return nil, err
	}
	draftVer := strField(doc, "draft_version_id")
	var graphID string
	err = a.db.QueryRowContext(ctx, `
		SELECT id FROM flow_graphs
		WHERE bundle_id = $1 AND ($2 = '' OR version_id = $2)
		ORDER BY updated_at DESC LIMIT 1`, flowID, draftVer,
	).Scan(&graphID)
	if err != nil {
		err = a.db.QueryRowContext(ctx, `
			SELECT id FROM flow_graphs WHERE bundle_id = $1 ORDER BY updated_at DESC LIMIT 1`, flowID,
		).Scan(&graphID)
		if err != nil {
			return nil, err
		}
	}

	st := &flowIPv6State{
		flowID:   flowID,
		flowName: strField(doc, "name"),
		projID:   projID,
		graphID:  graphID,
		groups:   map[string]*poolGraphRow{},
	}

	bRows, err := a.db.QueryContext(ctx, `
		SELECT id, type, coalesce(data_json::text,'{}')
		FROM flow_blocks WHERE graph_id = $1 ORDER BY id ASC`, graphID)
	if err != nil {
		return nil, err
	}
	byID := map[string]flowBlockRow{}
	poolIDs := map[string]bool{}
	for bRows.Next() {
		var bid, btyp, raw string
		if bRows.Scan(&bid, &btyp, &raw) == nil {
			data := map[string]any{}
			_ = json.Unmarshal([]byte(raw), &data)
			row := flowBlockRow{id: bid, typ: btyp, data: data}
			st.blocks = append(st.blocks, row)
			byID[bid] = row
			if gid := strField(data, "node_group_id"); gid != "" {
				poolIDs[gid] = true
			}
		}
	}
	_ = bRows.Close()

	eRows, err := a.db.QueryContext(ctx, `
		SELECT id, source_block_id, target_block_id
		FROM flow_edges WHERE graph_id = $1 ORDER BY id ASC`, graphID)
	if err != nil {
		return nil, err
	}
	for eRows.Next() {
		var eid, src, dst string
		if eRows.Scan(&eid, &src, &dst) == nil {
			st.edges = append(st.edges, flowEdgeRow{id: eid, src: src, dst: dst})
		}
	}
	_ = eRows.Close()

	for gid := range poolIDs {
		var name, gRaw string
		if err := a.db.QueryRowContext(ctx, `SELECT name, coalesce(graph_json::text,'{}') FROM node_groups WHERE id = $1`, gid).Scan(&name, &gRaw); err != nil {
			continue
		}
		g := map[string]any{"blocks": []any{}, "edges": []any{}, "layout": map[string]any{}}
		_ = json.Unmarshal([]byte(gRaw), &g)
		enabled := map[string]bool{}
		mRows, err := a.db.QueryContext(ctx, `SELECT node_id FROM node_group_members WHERE group_id = $1 AND enabled = true AND drained = false`, gid)
		if err == nil {
			for mRows.Next() {
				var nid string
				if mRows.Scan(&nid) == nil && nid != "" {
					enabled[nid] = true
				}
			}
			_ = mRows.Close()
		}
		st.groups[gid] = &poolGraphRow{id: gid, name: name, graph: g, enabledIDs: enabled}
	}

	// Collect all referenced node IDs for network lookup.
	allNodeIDs := map[string]bool{}
	collectBlockNodes := func(b flowBlockRow) []struct {
		nodeID  string
		blockID string
		data    map[string]any
		group   *poolGraphRow
	} {
		gid := strField(b.data, "node_group_id")
		if gid != "" {
			pg := st.groups[gid]
			if pg == nil {
				return nil
			}
			var list []struct {
				nodeID  string
				blockID string
				data    map[string]any
				group   *poolGraphRow
			}
			blocksRaw, _ := pg.graph["blocks"].([]any)
			for _, raw := range blocksRaw {
				bm, ok := raw.(map[string]any)
				if !ok {
					continue
				}
				bt := strField(bm, "type")
				if bt != "transit_node" && bt != "entry_node" {
					continue
				}
				bd, _ := bm["data"].(map[string]any)
				bid := strField(bm, "id")
				for _, nid := range extractBlockNodeIDs(bd) {
					if len(pg.enabledIDs) > 0 && !pg.enabledIDs[nid] {
						continue
					}
					allNodeIDs[nid] = true
					list = append(list, struct {
						nodeID  string
						blockID string
						data    map[string]any
						group   *poolGraphRow
					}{nodeID: nid, blockID: bid, data: bd, group: pg})
				}
			}
			return list
		}
		var list []struct {
			nodeID  string
			blockID string
			data    map[string]any
			group   *poolGraphRow
		}
		for _, nid := range extractBlockNodeIDs(b.data) {
			allNodeIDs[nid] = true
			list = append(list, struct {
				nodeID  string
				blockID string
				data    map[string]any
				group   *poolGraphRow
			}{nodeID: nid, blockID: b.id, data: b.data})
		}
		return list
	}

	type rawLink struct {
		edge    flowEdgeRow
		from    flowBlockRow
		to      flowBlockRow
		sources []struct {
			nodeID  string
			blockID string
			data    map[string]any
			group   *poolGraphRow
		}
		targets []struct {
			nodeID  string
			blockID string
			data    map[string]any
			group   *poolGraphRow
		}
	}
	var links []rawLink
	for _, e := range st.edges {
		if edgeFilter != "" && e.id != edgeFilter {
			continue
		}
		from, ok1 := byID[e.src]
		to, ok2 := byID[e.dst]
		if !ok1 || !ok2 {
			continue
		}
		if (from.typ != "entry_node" && from.typ != "transit_node") || to.typ != "transit_node" {
			continue
		}
		links = append(links, rawLink{
			edge:    e,
			from:    from,
			to:      to,
			sources: collectBlockNodes(from),
			targets: collectBlockNodes(to),
		})
	}

	nodeIDSlice := make([]string, 0, len(allNodeIDs))
	for id := range allNodeIDs {
		nodeIDSlice = append(nodeIDSlice, id)
	}
	st.nodes = a.loadNodeNetInfoMap(ctx, nodeIDSlice)

	seenKeys := map[string]bool{}
	for _, lk := range links {
		srcList := make([]IPv6SourceNode, 0, len(lk.sources))
		srcSeen := map[string]bool{}
		allSourcesHaveV6 := len(lk.sources) > 0
		var missingSrcNames []string
		for _, s := range lk.sources {
			if srcSeen[s.nodeID] {
				continue
			}
			srcSeen[s.nodeID] = true
			ni := st.nodes[s.nodeID]
			if ni == nil {
				ni = &nodeNetInfo{name: s.nodeID}
			}
			hasV6 := len(ni.v6) > 0
			if !hasV6 {
				allSourcesHaveV6 = false
				missingSrcNames = append(missingSrcNames, ni.name)
			}
			srcList = append(srcList, IPv6SourceNode{
				NodeID:        s.nodeID,
				Name:          ni.name,
				HasIPv6:       hasV6,
				IPv6Addresses: slices.Clone(ni.v6),
				IPv4Addresses: slices.Clone(ni.v4),
			})
		}

		for _, t := range lk.targets {
			key := lk.to.id
			if t.group != nil {
				key = lk.to.id + "/pool/" + t.blockID
			}
			if seenKeys[key] {
				continue
			}
			seenKeys[key] = true

			ni := st.nodes[t.nodeID]
			if ni == nil {
				ni = &nodeNetInfo{name: t.nodeID}
			}
			adv, _ := t.data["advanced"].(map[string]any)
			curAddr := strField(t.data, "address")
			curListen := strField(adv, "listen")
			v6Enabled := blockUsesIPv6(t.data)

			selectedV6 := ""
			for _, cand := range []string{curAddr, curListen} {
				for _, avail := range ni.v6 {
					if sameIPv6(cand, avail) {
						selectedV6 = avail
						break
					}
				}
				if selectedV6 != "" {
					break
				}
			}
			if selectedV6 == "" && len(ni.v6) > 0 {
				selectedV6 = ni.v6[0]
			}

			issue := ""
			if len(lk.sources) == 0 {
				issue = "У входного блока не назначена активная нода."
			} else if !allSourcesHaveV6 {
				issue = "У входной ноды нет публичного IPv6 (" + strings.Join(missingSrcNames, ", ") + ")."
			} else if len(ni.v6) == 0 {
				issue = "У выходной ноды " + ni.name + " нет публичного IPv6 в сетевом инвентаре."
			}

			proto := strField(t.data, "protocol")
			if proto == "" {
				proto = strField(lk.to.data, "protocol")
			}
			transport := strField(t.data, "transport")
			if transport == "" {
				transport = strField(lk.to.data, "transport")
			}
			groupID, groupName := "", ""
			if t.group != nil {
				groupID = t.group.id
				groupName = t.group.name
			}

			canEnable := issue == "" && len(ni.v6) > 0 && allSourcesHaveV6
			canDisable := v6Enabled || t.data["axottle_transit_v1"] != nil

			st.bridges = append(st.bridges, IPv6Bridge{
				Key:            key,
				EdgeID:         lk.edge.id,
				ParentBlockID:  lk.to.id,
				BlockID:        t.blockID,
				GroupID:        groupID,
				GroupName:      groupName,
				NodeID:         t.nodeID,
				NodeName:       ni.name,
				CountryCode:    ni.countryCode,
				Port:           blockPort(t.data, lk.to.data),
				Protocol:       proto,
				Transport:      transport,
				Sources:        srcList,
				IPv6Enabled:    v6Enabled,
				CurrentAddress: curAddr,
				CurrentListen:  curListen,
				AvailableIPv6:  slices.Clone(ni.v6),
				SelectedIPv6:   selectedV6,
				CanEnable:      canEnable,
				CanDisable:     canDisable,
				Issue:          issue,
			})
		}
	}

	return st, nil
}

func summarizeIPv6Bridges(bridges []IPv6Bridge) map[string]any {
	v6Count, v4Count, readyCount := 0, 0, 0
	for _, b := range bridges {
		if b.IPv6Enabled {
			v6Count++
		} else {
			v4Count++
		}
		if b.CanEnable {
			readyCount++
		}
	}
	return map[string]any{
		"total":          len(bridges),
		"ipv6_enabled":   v6Count,
		"ipv4_only":      v4Count,
		"ready_for_ipv6": readyCount,
	}
}

func applyIPv6ToBlockData(data map[string]any, chosenV6 string, sources []IPv6SourceNode, port int) (map[string]any, bool) {
	if data == nil {
		data = map[string]any{}
	}
	// Deep-copy via JSON roundtrip to avoid mutating shared maps unexpectedly.
	raw, _ := json.Marshal(data)
	out := map[string]any{}
	_ = json.Unmarshal(raw, &out)

	adv, _ := out["advanced"].(map[string]any)
	if adv == nil {
		adv = map[string]any{}
	}
	so, _ := out["sockopt"].(map[string]any)
	if so == nil {
		so = map[string]any{}
	}

	// Preserve original IPv4 settings once so restore is lossless.
	if _, hasBackup := out["axottle_transit_v1"]; !hasBackup {
		backup := map[string]any{
			"address": out["address"],
			"listen":  adv["listen"],
			"v6only":  so["v6only"],
			"port":    adv["port"],
		}
		out["axottle_transit_v1"] = backup
	}
	backup, _ := out["axottle_transit_v1"].(map[string]any)

	// If sendThrough / send_through was pinned to an IPv4 on a single source with IPv6, switch it cleanly.
	if len(sources) == 1 && len(sources[0].IPv6Addresses) > 0 {
		for _, k := range []string{"sendThrough", "send_through"} {
			if cur := strings.TrimSpace(strField(adv, k)); cur != "" && isPublicGlobalV4(cur) {
				if backup != nil {
					bindings, _ := backup["bindings"].(map[string]any)
					if bindings == nil {
						bindings = map[string]any{}
					}
					bindings[k] = map[string]any{"previous": cur, "selected": sources[0].IPv6Addresses[0]}
					backup["bindings"] = bindings
				}
				adv[k] = sources[0].IPv6Addresses[0]
			}
		}
	}

	// Clean up any legacy [::1]:<port> shared-site loopback hack in reality.dest so REALITY targets the real domain.
	if reality, ok := out["reality"].(map[string]any); ok {
		dest := strings.TrimSpace(strField(reality, "dest"))
		if dest == fmt.Sprintf("[::1]:%d", port) || strings.HasPrefix(dest, "[::1]:") {
			if names, ok := reality["serverNames"].([]any); ok && len(names) > 0 {
				if sni, ok := names[0].(string); ok && strings.TrimSpace(sni) != "" {
					reality["dest"] = strings.TrimSpace(sni) + ":443"
				}
			}
		}
	}

	out["address"] = chosenV6
	adv["listen"] = chosenV6
	out["advanced"] = adv
	so["v6only"] = true
	out["sockopt"] = so

	after, _ := json.Marshal(out)
	return out, string(after) != string(raw)
}

func disableIPv6OnBlockData(data map[string]any, nodeInfo *nodeNetInfo, sources []IPv6SourceNode, port int) (map[string]any, bool) {
	if data == nil {
		return data, false
	}
	raw, _ := json.Marshal(data)
	out := map[string]any{}
	_ = json.Unmarshal(raw, &out)

	adv, _ := out["advanced"].(map[string]any)
	if adv == nil {
		adv = map[string]any{}
	}
	so, _ := out["sockopt"].(map[string]any)
	if so == nil {
		so = map[string]any{}
	}

	if prior, ok := out["axottle_transit_v1"].(map[string]any); ok {
		if v, exists := prior["address"]; !exists || v == nil {
			delete(out, "address")
		} else {
			out["address"] = v
		}
		if v, exists := prior["listen"]; !exists || v == nil {
			delete(adv, "listen")
		} else {
			adv["listen"] = v
		}
		if v, exists := prior["v6only"]; !exists || v == nil {
			delete(so, "v6only")
		} else {
			so["v6only"] = v
		}
		if bindings, ok := prior["bindings"].(map[string]any); ok {
			for _, k := range []string{"sendThrough", "send_through"} {
				if bm, ok := bindings[k].(map[string]any); ok {
					if strField(adv, k) == strField(bm, "selected") {
						if prev := strField(bm, "previous"); prev != "" {
							adv[k] = prev
						} else {
							delete(adv, k)
						}
					}
				}
			}
		}
		delete(out, "axottle_transit_v1")
	}

	// If still pointing to an IPv6 address (manual IPv6 config without backup), move cleanly back to node's IPv4.
	if blockUsesIPv6(out) {
		v4 := ""
		if nodeInfo != nil && len(nodeInfo.v4) > 0 {
			v4 = nodeInfo.v4[0]
		}
		if v4 != "" {
			out["address"] = v4
			adv["listen"] = v4
		} else {
			if strings.Contains(strField(out, "address"), ":") {
				delete(out, "address")
			}
			if strings.Contains(strField(adv, "listen"), ":") {
				delete(adv, "listen")
			}
		}
		delete(so, "v6only")
	}

	// Clear any IPv6 sendThrough back to IPv4 if present.
	for _, k := range []string{"sendThrough", "send_through"} {
		if cur := normalizeIPStr(strField(adv, k)); strings.Contains(cur, ":") {
			if len(sources) == 1 && len(sources[0].IPv4Addresses) > 0 {
				adv[k] = sources[0].IPv4Addresses[0]
			} else {
				delete(adv, k)
			}
		}
	}

	// Also clear any stale [::1] loopback target.
	if reality, ok := out["reality"].(map[string]any); ok {
		dest := strings.TrimSpace(strField(reality, "dest"))
		if dest == fmt.Sprintf("[::1]:%d", port) || strings.HasPrefix(dest, "[::1]:") {
			if names, ok := reality["serverNames"].([]any); ok && len(names) > 0 {
				if sni, ok := names[0].(string); ok && strings.TrimSpace(sni) != "" {
					reality["dest"] = strings.TrimSpace(sni) + ":443"
				}
			}
		}
	}

	out["advanced"] = adv
	if len(so) == 0 {
		delete(out, "sockopt")
	} else {
		out["sockopt"] = so
	}

	after, _ := json.Marshal(out)
	return out, string(after) != string(raw)
}

// handleGetFlowIPv6Cascades serves GET /api/v1/connection-units/{id}/ipv6-cascades.
func (a *APIPlane) handleGetFlowIPv6Cascades(w http.ResponseWriter, r *http.Request, flowID string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("connection_units.view") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission required"})
		return
	}
	edgeFilter := strings.TrimSpace(r.URL.Query().Get("edge"))
	st, err := a.loadFlowIPv6State(r.Context(), flowID, edgeFilter)
	if errors.Is(err, sql.ErrNoRows) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "flow not found"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to inspect IPv6 cascades"})
		return
	}
	if st.projID != "" && !op.CanAccessProject(st.projID) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "project access denied"})
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{
		"flow_id":   st.flowID,
		"flow_name": st.flowName,
		"summary":   summarizeIPv6Bridges(st.bridges),
		"bridges":   st.bridges,
	})
}

// handleUpdateFlowIPv6Cascades serves PUT /api/v1/connection-units/{id}/ipv6-cascades.
func (a *APIPlane) handleUpdateFlowIPv6Cascades(w http.ResponseWriter, r *http.Request, flowID string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("connection_units.edit") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission required"})
		return
	}
	var req struct {
		Mode    string            `json:"mode"` // enable | disable
		EdgeID  string            `json:"edge_id"`
		Keys    []string          `json:"keys"`
		Choices map[string]string `json:"choices"`
	}
	if err := decodeJSONLimit(r, &req, 64<<10); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "некорректный запрос"})
		return
	}
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode != "enable" && mode != "disable" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "mode должен быть enable или disable"})
		return
	}

	ctx := r.Context()
	st, err := a.loadFlowIPv6State(ctx, flowID, strings.TrimSpace(req.EdgeID))
	if errors.Is(err, sql.ErrNoRows) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "flow not found"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to load flow cascades"})
		return
	}
	if st.projID != "" && !op.CanAccessProject(st.projID) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "project access denied"})
		return
	}

	selectedKeys := map[string]bool{}
	for _, k := range req.Keys {
		if strings.TrimSpace(k) != "" {
			selectedKeys[strings.TrimSpace(k)] = true
		}
	}

	// Track mutations per flow_block and per node_group.
	flowBlockUpdates := map[string]map[string]any{}
	dirtyGroups := map[string]bool{}
	var errs []string
	updatedCount := 0
	skippedCount := 0

	for _, br := range st.bridges {
		if len(selectedKeys) > 0 && !selectedKeys[br.Key] {
			continue
		}
		// Locate current block map (in pool graph or flow block).
		var targetData map[string]any
		var poolBlockMap map[string]any
		if br.GroupID != "" {
			pg := st.groups[br.GroupID]
			if pg == nil {
				continue
			}
			blocksRaw, _ := pg.graph["blocks"].([]any)
			for _, raw := range blocksRaw {
				bm, ok := raw.(map[string]any)
				if ok && strField(bm, "id") == br.BlockID {
					poolBlockMap = bm
					targetData, _ = bm["data"].(map[string]any)
					break
				}
			}
		} else {
			for _, fb := range st.blocks {
				if fb.id == br.BlockID {
					targetData = fb.data
					break
				}
			}
		}
		if targetData == nil {
			continue
		}

		var nextData map[string]any
		var changed bool
		if mode == "enable" {
			if !br.CanEnable {
				if len(selectedKeys) > 0 && br.Issue != "" {
					errs = append(errs, br.NodeName+": "+br.Issue)
				}
				skippedCount++
				continue
			}
			chosen := strings.TrimSpace(req.Choices[br.Key])
			if chosen != "" {
				if !slices.Contains(br.AvailableIPv6, normalizeIPStr(chosen)) {
					errs = append(errs, br.NodeName+": выбранный IPv6 отсутствует на ноде")
					continue
				}
				chosen = normalizeIPStr(chosen)
			} else {
				chosen = br.SelectedIPv6
				if chosen == "" && len(br.AvailableIPv6) > 0 {
					chosen = br.AvailableIPv6[0]
				}
			}
			if chosen == "" {
				errs = append(errs, br.NodeName+": нет доступного IPv6")
				continue
			}
			nextData, changed = applyIPv6ToBlockData(targetData, chosen, br.Sources, br.Port)
		} else {
			if !br.CanDisable {
				skippedCount++
				continue
			}
			nextData, changed = disableIPv6OnBlockData(targetData, st.nodes[br.NodeID], br.Sources, br.Port)
		}

		if !changed {
			skippedCount++
			continue
		}
		updatedCount++
		if poolBlockMap != nil {
			poolBlockMap["data"] = nextData
			dirtyGroups[br.GroupID] = true
		} else {
			flowBlockUpdates[br.BlockID] = nextData
		}
	}

	if updatedCount == 0 && len(errs) > 0 {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
			"error":  strings.Join(errs, " "),
			"errors": errs,
		})
		return
	}

	if updatedCount > 0 {
		tx, err := a.db.BeginTx(ctx, nil)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to begin transaction"})
			return
		}
		defer tx.Rollback()

		for bid, data := range flowBlockUpdates {
			raw, _ := json.Marshal(data)
			if _, err := tx.ExecContext(ctx, `
				UPDATE flow_blocks SET data_json = $2::jsonb WHERE id = $1 AND graph_id = $3`,
				bid, string(raw), st.graphID,
			); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to update flow block"})
				return
			}
		}
		for gid := range dirtyGroups {
			pg := st.groups[gid]
			raw, _ := json.Marshal(pg.graph)
			if _, err := tx.ExecContext(ctx, `
				UPDATE node_groups SET graph_json = $2::jsonb, updated_at = now() WHERE id = $1`,
				gid, string(raw),
			); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to update transit pool"})
				return
			}
		}
		_, _ = tx.ExecContext(ctx, `UPDATE flow_graphs SET updated_at = now() WHERE id = $1`, st.graphID)
		_, _ = tx.ExecContext(ctx, `
			UPDATE connection_bundles
			SET status = CASE WHEN status = 'applied' THEN 'ready_to_apply' ELSE status END,
			    work_state = 'draft_saved',
			    updated_at = now()
			WHERE id = $1`, flowID)

		if err := tx.Commit(); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to commit IPv6 changes"})
			return
		}
		a.recordAudit(ctx, op, "connection_unit.ipv6_cascades", "connection_unit", flowID, st.flowName,
			fmt.Sprintf("IPv6 каскадов (%s): обновлено %d", mode, updatedCount), true)
	}

	refreshed, err := a.loadFlowIPv6State(ctx, flowID, strings.TrimSpace(req.EdgeID))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to reload IPv6 cascades"})
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{
		"flow_id":   refreshed.flowID,
		"flow_name": refreshed.flowName,
		"updated":   updatedCount,
		"skipped":   skippedCount,
		"errors":    errs,
		"summary":   summarizeIPv6Bridges(refreshed.bridges),
		"bridges":   refreshed.bridges,
	})
}
