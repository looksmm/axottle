package pointjson

import (
	"context"
	"encoding/json"
	"sort"
)

type graphSnapshot struct {
	Blocks []struct {
		ID, Type string
		Data     struct {
			Group string `json:"node_group_id"`
		}
	}
	Edges []struct {
		From string `json:"source_block_id"`
		To   string `json:"target_block_id"`
		Type string `json:"edge_type"`
	}
}

// Offer a pool only if every path from every public entry crosses it.
// Ambiguous, cyclic and disconnected routes must not be advertised as that pool.
func mandatoryPools(g graphSnapshot) []string {
	blocks := map[string]string{}
	groups := map[string]bool{}
	edges := map[string][]string{}
	var entries []string
	for _, b := range g.Blocks {
		blocks[b.ID] = ""
		if b.Type == "entry_node" {
			entries = append(entries, b.ID)
		}
		if b.Type == "transit_node" && b.Data.Group != "" {
			blocks[b.ID] = b.Data.Group
			groups[b.Data.Group] = true
		}
	}
	for _, e := range g.Edges {
		if e.Type != "" && e.Type != "flow" {
			return nil
		}
		edges[e.From] = append(edges[e.From], e.To)
	}
	var result []string
	for group := range groups {
		known := map[string]bool{}
		visiting := map[string]bool{}
		var crosses func(string) bool
		crosses = func(id string) bool {
			if blocks[id] == group {
				return true
			}
			if ok, seen := known[id]; seen {
				return ok
			}
			if visiting[id] || len(edges[id]) == 0 {
				return false
			}
			visiting[id] = true
			ok := true
			for _, next := range edges[id] {
				if !crosses(next) {
					ok = false
					break
				}
			}
			delete(visiting, id)
			known[id] = ok
			return ok
		}
		all := len(entries) > 0
		for _, id := range entries {
			if !crosses(id) {
				all = false
				break
			}
		}
		if all {
			result = append(result, group)
		}
	}
	sort.Strings(result)
	return result
}

type transitChoice struct {
	ID     string   `json:"id"`
	Name   string   `json:"name"`
	Points []string `json:"points"`
}

func (s *Service) transit(ctx context.Context, p point, public []point, names func(string) string) ([]transitChoice, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT v.graph_snapshot_json,to_json(array_agg(DISTINCT r.resource_id))
 FROM connection_bundles b JOIN connection_bundle_versions v ON v.id=b.active_version_id AND v.bundle_id=b.id
 JOIN flow_generated_resources r ON r.bundle_id=b.id AND r.version_id=v.id
 WHERE b.project_id=$1 AND r.resource_type='remnawave_host' AND r.ownership='managed_by_flow_builder' AND r.metadata_json->>'role'='standard' AND r.metadata_json->>'connection_id'=$2 GROUP BY v.id,v.graph_snapshot_json`, p.project, p.conn)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	visible := map[string]bool{}
	for _, h := range public {
		visible[h.ID] = true
	}
	members := map[string]map[string]bool{}
	for rows.Next() {
		var raw []byte
		var ids string
		if err = rows.Scan(&raw, &ids); err != nil {
			return nil, err
		}
		var g graphSnapshot
		var hosts []string
		if json.Unmarshal(raw, &g) != nil || json.Unmarshal([]byte(ids), &hosts) != nil {
			continue
		}
		for _, group := range mandatoryPools(g) {
			for _, id := range hosts {
				if visible[id] {
					if members[group] == nil {
						members[group] = map[string]bool{}
					}
					members[group][id] = true
				}
			}
		}
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	out := []transitChoice{}
	for id, h := range members {
		name := names(id)
		if name == "" {
			continue
		}
		c := transitChoice{ID: id, Name: name}
		for k := range h {
			c.Points = append(c.Points, k)
		}
		sort.Strings(c.Points)
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}
