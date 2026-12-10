package nativeengine

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
)

// PoolGeoMember represents one node inside a Transit Pool with its egress mode and persisted region check.
type PoolGeoMember struct {
	NodeID      string         `json:"node_id"`
	Name        string         `json:"name"`
	Domain      string         `json:"domain"`
	IP          string         `json:"ip"`
	CountryCode string         `json:"country_code"`
	CountryName string         `json:"country_name"`
	CountryFlag string         `json:"country_flag"`
	Enabled     bool           `json:"enabled"`
	Drained     bool           `json:"drained"`
	AgentStatus string         `json:"agent_status"`
	EgressMode  string         `json:"egress_mode"`
	RegionCheck RegionCheckJob `json:"region_check"`
}

func extractPoolEgressModes(graph map[string]any) map[string]string {
	out := map[string]string{}
	blocksRaw, _ := graph["blocks"].([]any)
	edgesRaw, _ := graph["edges"].([]any)

	blocksByID := map[string]map[string]any{}
	for _, b := range blocksRaw {
		if m, ok := b.(map[string]any); ok {
			if id := strField(m, "id"); id != "" {
				blocksByID[id] = m
			}
		}
	}

	outgoing := map[string][]string{}
	for _, e := range edgesRaw {
		if m, ok := e.(map[string]any); ok {
			src := strField(m, "source_block_id")
			dst := strField(m, "target_block_id")
			if src != "" && dst != "" {
				outgoing[src] = append(outgoing[src], dst)
			}
		}
	}

	classify := func(b map[string]any) string {
		bType := strings.ToLower(strField(b, "type"))
		data, _ := b["data"].(map[string]any)
		egress := strings.ToLower(strField(data, "egress_mode") + " " + strField(data, "mode") + " " + strField(data, "name"))
		withPsiphon, _ := data["with_psiphon"].(bool)
		if !withPsiphon {
			if p, ok := data["psiphon"].(map[string]any); ok {
				en, _ := p["enabled"].(bool)
				withPsiphon = en
			}
		}
		if strings.Contains(bType, "psiphon") || strings.Contains(egress, "psiphon") || withPsiphon {
			return "WARP + Psiphon"
		}
		if strings.Contains(bType, "warp") || strings.Contains(egress, "warp") {
			return "WARP"
		}
		if w, ok := data["warp"].(map[string]any); ok {
			if en, _ := w["enabled"].(bool); en {
				if p, _ := w["psiphon"].(bool); p {
					return "WARP + Psiphon"
				}
				return "WARP"
			}
		}
		return ""
	}

	for _, b := range blocksByID {
		bType := strings.ToLower(strField(b, "type"))
		if bType != "transit_node" && bType != "entry_node" {
			continue
		}
		data, _ := b["data"].(map[string]any)
		nodeIDs := extractBlockNodeIDs(data)
		if len(nodeIDs) == 0 {
			continue
		}
		mode := classify(b)
		if mode == "" {
			// Walk outgoing chain (up to 4 hops) for warp / psiphon blocks
			seen := map[string]bool{strField(b, "id"): true}
			queue := append([]string{}, outgoing[strField(b, "id")]...)
			for len(queue) > 0 && mode == "" {
				cur := queue[0]
				queue = queue[1:]
				if seen[cur] {
					continue
				}
				seen[cur] = true
				target, ok := blocksByID[cur]
				if !ok {
					continue
				}
				if m := classify(target); m != "" {
					mode = m
					break
				}
				if len(seen) < 8 {
					queue = append(queue, outgoing[cur]...)
				}
			}
		}
		if mode == "" {
			mode = "Напрямую"
		}
		for _, nid := range nodeIDs {
			prev := out[nid]
			if prev == "" || prev == "Напрямую" || (prev == "WARP" && mode == "WARP + Psiphon") {
				out[nid] = mode
			}
		}
	}
	return out
}

func extractBlockNodeIDs(data map[string]any) []string {
	if data == nil {
		return nil
	}
	seen := map[string]bool{}
	var ids []string
	add := func(id string) {
		id = strings.TrimSpace(id)
		if id != "" && !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	if list, ok := data["assigned_node_ids"].([]any); ok {
		for _, v := range list {
			if s, ok := v.(string); ok {
				add(s)
			}
		}
	}
	if s, ok := data["assigned_node_id"].(string); ok {
		add(s)
	}
	if s, ok := data["node_id"].(string); ok {
		add(s)
	}
	return ids
}

func (a *APIPlane) buildPoolGeoDoc(r *http.Request, gid string) (map[string]any, string, error) {
	ctx := r.Context()
	doc, projID, err := a.loadNodeGroupDoc(ctx, gid)
	if err != nil {
		return nil, "", err
	}
	graph, _ := doc["graph"].(map[string]any)
	egressModes := extractPoolEgressModes(graph)

	// Collect ordered unique member IDs from both node_group_members and graph blocks.
	type memberMeta struct {
		nodeID      string
		enabled     bool
		drained     bool
		name        string
		ip          string
		domain      string
		agentStatus string
	}
	ordered := make([]string, 0)
	byID := map[string]*memberMeta{}

	if mList, ok := doc["members"].([]map[string]any); ok {
		for _, m := range mList {
			nid := strField(m, "node_id")
			if nid == "" || byID[nid] != nil {
				continue
			}
			en, _ := m["enabled"].(bool)
			dr, _ := m["drained"].(bool)
			byID[nid] = &memberMeta{
				nodeID:      nid,
				enabled:     en,
				drained:     dr,
				name:        strField(m, "node_name"),
				ip:          strField(m, "ip"),
				domain:      strField(m, "domain"),
				agentStatus: strField(m, "agent_status"),
			}
			ordered = append(ordered, nid)
		}
	}
	if blocks, ok := graph["blocks"].([]any); ok {
		for _, b := range blocks {
			bm, _ := b.(map[string]any)
			bt := strings.ToLower(strField(bm, "type"))
			if bt != "transit_node" && bt != "entry_node" {
				continue
			}
			data, _ := bm["data"].(map[string]any)
			for _, nid := range extractBlockNodeIDs(data) {
				if byID[nid] == nil {
					byID[nid] = &memberMeta{nodeID: nid, enabled: true}
					ordered = append(ordered, nid)
				}
			}
		}
	}

	members := make([]PoolGeoMember, 0, len(ordered))
	activeCount, checkedCount, pendingCount, geminiOKCount := 0, 0, 0, 0

	for _, nid := range ordered {
		m := byID[nid]
		var cc, cn, locRaw, dbName, dbIP, dbDomain, dbAgStatus string
		_ = a.db.QueryRowContext(ctx, `
			SELECT coalesce(n.name,''), coalesce(n.ip,''), coalesce(n.domain,''),
			       coalesce(n.country_code,''), coalesce(n.country_name,''),
			       coalesce(n.location_json::text,'{}'), coalesce(a.status,'offline')
			FROM nodes n LEFT JOIN agents a ON a.node_id = n.id
			WHERE n.id = $1`, nid,
		).Scan(&dbName, &dbIP, &dbDomain, &cc, &cn, &locRaw, &dbAgStatus)
		if m.name == "" {
			m.name = dbName
		}
		if m.name == "" {
			m.name = nid
		}
		if m.ip == "" {
			m.ip = dbIP
		}
		if m.domain == "" {
			m.domain = dbDomain
		}
		if m.agentStatus == "" {
			m.agentStatus = dbAgStatus
		}
		cc = strings.ToUpper(strings.TrimSpace(cc))
		if cc == "" {
			loc := map[string]any{}
			_ = json.Unmarshal([]byte(locRaw), &loc)
			if v := strings.ToUpper(strings.TrimSpace(strField(loc, "country_code"))); len(v) == 2 {
				cc = v
			} else if inferred := inferCountryFromName(m.name); inferred != "" {
				cc = inferred
			}
		}
		if cn == "" && cc != "" {
			cn = countryCodeToName(cc)
		}
		flag := countryCodeToFlag(cc)

		egress := egressModes[nid]
		if egress == "" {
			egress = "Напрямую"
		}
		reg := a.loadNodeRegionCheck(ctx, nid)
		if m.enabled && !m.drained {
			activeCount++
		}
		if reg.State == "pending" {
			pendingCount++
		}
		if reg.State == "done" && len(reg.Rows) > 0 {
			checkedCount++
			// Check whether the configured egress mode (or any mode) has Gemini OK
			targetMode := "direct"
			if egress == "WARP + Psiphon" {
				targetMode = "psiphon"
			} else if egress == "WARP" {
				targetMode = "warp"
			}
			for _, row := range reg.Rows {
				if row.Mode == targetMode && row.Gemini.State == "ok" {
					geminiOKCount++
					break
				}
			}
		}

		members = append(members, PoolGeoMember{
			NodeID:      nid,
			Name:        m.name,
			Domain:      m.domain,
			IP:          m.ip,
			CountryCode: cc,
			CountryName: cn,
			CountryFlag: flag,
			Enabled:     m.enabled,
			Drained:     m.drained,
			AgentStatus: m.agentStatus,
			EgressMode:  egress,
			RegionCheck: reg,
		})
	}

	return map[string]any{
		"pool_id":   gid,
		"pool_name": strField(doc, "name"),
		"pool_type": strField(doc, "type"),
		"summary": map[string]any{
			"total_members":     len(members),
			"active_members":    activeCount,
			"checked_members":   checkedCount,
			"pending_members":   pendingCount,
			"gemini_ok_members": geminiOKCount,
		},
		"members": members,
	}, projID, nil
}

// handleGetNodeGroupGeo serves GET /api/v1/node-groups/{id}/geo.
func (a *APIPlane) handleGetNodeGroupGeo(w http.ResponseWriter, r *http.Request, gid string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("nodes.view") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission required"})
		return
	}
	res, projID, err := a.buildPoolGeoDoc(r, gid)
	if errors.Is(err, sql.ErrNoRows) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "pool not found"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "pool geo lookup failed"})
		return
	}
	if projID != "" && !op.CanAccessProject(projID) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "project access denied"})
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, res)
}

// handleCheckNodeGroupGeo serves POST /api/v1/node-groups/{id}/geo/check.
func (a *APIPlane) handleCheckNodeGroupGeo(w http.ResponseWriter, r *http.Request, gid string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("nodes.operate") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission required"})
		return
	}
	res, projID, err := a.buildPoolGeoDoc(r, gid)
	if errors.Is(err, sql.ErrNoRows) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "pool not found"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "pool geo lookup failed"})
		return
	}
	if projID != "" && !op.CanAccessProject(projID) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "project access denied"})
		return
	}
	var req struct {
		NodeID string `json:"node_id"`
	}
	_ = decodeJSONLimit(r, &req, 4096)
	targetNode := strings.TrimSpace(req.NodeID)

	members, _ := res["members"].([]PoolGeoMember)
	var targets []string
	if targetNode != "" {
		found := false
		for _, m := range members {
			if m.NodeID == targetNode {
				found = true
				targets = append(targets, m.NodeID)
				break
			}
		}
		if !found {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "node not in pool"})
			return
		}
	} else {
		for _, m := range members {
			if m.Enabled && !m.Drained {
				targets = append(targets, m.NodeID)
			}
		}
		if len(targets) == 0 {
			for _, m := range members {
				targets = append(targets, m.NodeID)
			}
		}
	}

	startedCount := 0
	for _, nid := range targets {
		if job, err := a.startNodeRegionCheck(r.Context(), nid, projID); err == nil && job.State == "pending" {
			startedCount++
		}
	}
	refreshed, _, err := a.buildPoolGeoDoc(r, gid)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to refresh pool geo"})
		return
	}
	refreshed["started"] = startedCount
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, refreshed)
}
