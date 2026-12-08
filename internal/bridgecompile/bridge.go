// Package bridgecompile recompiles the entry side of an imported Axottle bridge.
// Published transport identities remain bound to the existing Remnawave profile.
package bridgecompile

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"reflect"
	"sort"
	"strings"
)

type object = map[string]any
type Block struct {
	ID   string
	Type string
	Data struct {
		Name                string
		PoolMembers         []string `json:"pool_member_tags"`
		Assigned            []string `json:"assigned_node_ids"`
		Group               string   `json:"node_group_id"`
		Advanced            struct{ Port int }
		Security, Transport string
		TransportSettings   object `json:"transport_settings"`
		Sniffing            object
		Reality             struct {
			Dest     string
			Names    []string        `json:"serverNames"`
			ShortIDs json.RawMessage `json:"shortIds"`
		}
		Routing        struct{ DomainStrategy string }
		DomainStrategy string
		Fallbacks      struct{ Enabled bool }
	}
}
type Edge struct {
	From      string `json:"source_block_id"`
	To        string `json:"target_block_id"`
	Priority  int
	Type      string `json:"edge_type"`
	Condition routeCondition
}

type routeCondition struct {
	Mode       string `json:"route_mode"`
	Priority   *int   `json:"priority"`
	Conditions []struct {
		Type   string
		Values []string
	}
	GeoSets []json.RawMessage `json:"geo_sets"`
}

// Silently dropping an unknown condition would send traffic down a different branch.
func (c *routeCondition) UnmarshalJSON(raw []byte) error {
	type plain routeCondition
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	return dec.Decode((*plain)(c))
}

type graph struct {
	Blocks []Block
	Edges  []Edge
}
type Member struct {
	Tag        string `json:"tag"`
	Address    string `json:"address"`
	Port       int    `json:"port"`
	SourceIPv6 bool   `json:"ipv6_source"`
}
type Choice struct {
	Member
	Published bool `json:"published"`
	Selected  bool `json:"selected"`
}
type Branch struct {
	BlockID  string   `json:"block_id"`
	Name     string   `json:"name"`
	Choices  []Choice `json:"choices"`
	Missing  int      `json:"missing,omitempty"`
	Group    string   `json:"group_id"`
	Strategy string   `json:"strategy"`
	Members  []Member `json:"members"`
}
type Result struct {
	EntryTag string          `json:"entry_tag"`
	Changed  []string        `json:"changed_paths"`
	Branches []Branch        `json:"branches"`
	Config   json.RawMessage `json:"-"`
}

func str(m object, k string) string  { v, _ := m[k].(string); return v }
func obj(m object, k string) object  { v, _ := m[k].(map[string]any); return v }
func array(m object, k string) []any { v, _ := m[k].([]any); return v }
func named(items []any, field, value string, prefix bool) (object, error) {
	var found object
	for _, item := range items {
		m, ok := item.(map[string]any)
		if !ok {
			return nil, errors.New("invalid object in reference profile")
		}
		tag := str(m, field)
		if tag == value || (prefix && strings.HasPrefix(tag, value)) {
			if found != nil {
				return nil, errors.New("ambiguous profile binding")
			}
			found = m
		}
	}
	if found == nil {
		return nil, errors.New("profile binding not found")
	}
	return found, nil
}
func parse(data []byte) (object, error) {
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	var root object
	if d.Decode(&root) != nil || root == nil || d.Decode(new(any)) != io.EOF {
		return nil, errors.New("invalid JSON profile")
	}
	return root, nil
}
func projection(b Block) (string, error) {
	if len(b.ID) < 12 {
		return "", errors.New("missing stable block ID")
	}
	return b.ID[:12] + "-", nil
}
func validate(g graph) (Block, Block, map[string]Block, []Edge, error) {
	var entry, internet, root Block
	blocks := map[string]Block{}
	groups := map[string]Block{}
	bad := errors.New("unsupported bridge topology; expected a gateway, one entry, distinct transit blocks and one Internet exit")
	for _, b := range g.Blocks {
		if _, ok := blocks[b.ID]; ok || b.ID == "" {
			return entry, internet, nil, nil, bad
		}
		blocks[b.ID] = b
		switch b.Type {
		case "entry_node":
			if entry.ID != "" {
				return entry, internet, nil, nil, bad
			}
			entry = b
		case "internet":
			if internet.ID != "" {
				return entry, internet, nil, nil, bad
			}
			internet = b
		case "gateway_root":
			if root.ID != "" {
				return entry, internet, nil, nil, bad
			}
			root = b
		case "transit_node":
			if b.Data.Group == "" {
				return entry, internet, nil, nil, bad
			}
			groups[b.ID] = b
		default:
			return entry, internet, nil, nil, bad
		}
	}
	if root.ID == "" || entry.ID == "" || internet.ID == "" || len(groups) == 0 {
		return entry, internet, nil, nil, bad
	}
	var routes []Edge
	incoming := map[string]bool{}
	endings := map[string]bool{}
	rootCount := 0
	for _, e := range g.Edges {
		if e.Type != "flow" || (e.Condition.Priority != nil && *e.Condition.Priority != e.Priority) {
			return entry, internet, nil, nil, bad
		}
		switch {
		case e.From == root.ID && e.To == entry.ID && e.Condition.Mode == "" && len(e.Condition.Conditions) == 0 && len(e.Condition.GeoSets) == 0:
			rootCount++
		case e.From == entry.ID && groups[e.To].ID != "":
			routes = append(routes, e)
			incoming[e.To] = true
		case groups[e.From].ID != "" && e.To == internet.ID && e.Condition.Mode == "all" && len(e.Condition.Conditions) == 0 && len(e.Condition.GeoSets) == 0 && !endings[e.From]:
			endings[e.From] = true
		default:
			return entry, internet, nil, nil, bad
		}
	}
	if rootCount != 1 || len(incoming) != len(groups) || len(endings) != len(groups) {
		return entry, internet, nil, nil, bad
	}
	sort.SliceStable(routes, func(i, j int) bool { return routes[i].Priority > routes[j].Priority })
	for i, e := range routes {
		if (i == len(routes)-1) != (e.Condition.Mode == "all") || (i > 0 && routes[i-1].Priority == e.Priority) {
			return entry, internet, nil, nil, errors.New("bridge needs ordered routes and a single final default")
		}
	}
	return entry, internet, groups, routes, nil
}

func rule(e Edge, entry, balancer string) (object, error) {
	r := object{"type": "field", "inboundTag": []string{entry}, "balancerTag": balancer}
	if len(e.Condition.GeoSets) > 0 {
		return nil, errors.New("unresolved geo set reference")
	}
	if e.Condition.Mode == "all" && len(e.Condition.Conditions) == 0 {
		r["network"] = "tcp,udp"
		return r, nil
	}
	if e.Condition.Mode != "conditions" || len(e.Condition.Conditions) == 0 {
		return nil, errors.New("unsupported or empty route condition")
	}
	var domains []string
	for _, c := range e.Condition.Conditions {
		if (c.Type != "domain" && c.Type != "geosite") || len(c.Values) == 0 {
			return nil, errors.New("unsupported match in bridge route")
		}
		for _, v := range c.Values {
			if strings.TrimSpace(v) != v || v == "" || strings.ContainsAny(v, ":/ \t\r\n") {
				return nil, errors.New("unsupported domain or geosite value")
			}
			domains = append(domains, c.Type+":"+v)
		}
	}
	r["domain"] = domains
	return r, nil
}

// Compile uses the graph for listener parameters, rule conditions, order and
// Internet strategy. It keeps authenticated relay outbounds, probes, auxiliary
// dispatch rules and pool strategies from the operator-selected baseline.
func Compile(graphJSON, profileJSON []byte) (Result, error) {
	return Compiler{}.Compile(graphJSON, profileJSON)
}

// VerifyEmptyShortIDs checks a legacy Flow secret when its graph stores an empty placeholder.
type Compiler struct {
	VerifyEmptyShortIDs func(block string, published []string) error
}

func (c Compiler) Compile(graphJSON, profileJSON []byte) (Result, error) {
	return c.compile(graphJSON, profileJSON, false)
}

// InspectPools also returns a stale draft when a previously selected outbound has disappeared.
func (c Compiler) InspectPools(graphJSON, profileJSON []byte) (Result, error) {
	return c.compile(graphJSON, profileJSON, true)
}

func (c Compiler) compile(graphJSON, profileJSON []byte, inspect bool) (Result, error) {
	var g graph
	result := Result{Changed: []string{}, Branches: []Branch{}}
	if err := json.Unmarshal(graphJSON, &g); err != nil {
		return result, errors.New("invalid Flow JSON")
	}
	entry, internet, groups, routes, err := validate(g)
	if err != nil {
		return result, err
	}
	cfg, err := parse(profileJSON)
	if err != nil {
		return result, err
	}
	if wrapped := obj(cfg, "config"); wrapped != nil {
		cfg = wrapped
	}
	before, _ := json.Marshal(cfg)
	prefix, err := projection(entry)
	if err != nil {
		return result, err
	}
	in, err := named(array(cfg, "inbounds"), "tag", "entry-"+prefix, true)
	if err != nil {
		return result, fmt.Errorf("entry: %w", err)
	}
	data := entry.Data
	stream := obj(in, "streamSettings")
	routing := obj(cfg, "routing")
	if data.Transport != "xhttp" || data.Security != "reality" || str(in, "protocol") != "vless" || str(stream, "network") != "xhttp" || str(stream, "security") != "reality" || data.Fallbacks.Enabled || routing == nil {
		return result, errors.New("unsupported entry transport, routing or fallback")
	}
	reality := obj(stream, "realitySettings")
	xhttp := obj(stream, "xhttpSettings")
	if data.Advanced.Port < 1 || data.Advanced.Port > 65535 || data.Reality.Dest == "" || len(data.Reality.Names) == 0 || len(data.Reality.ShortIDs) == 0 || data.Sniffing == nil || xhttp == nil || str(reality, "privateKey") == "" {
		return result, errors.New("entry listener or REALITY binding incomplete")
	}
	in["port"] = data.Advanced.Port
	in["sniffing"] = data.Sniffing
	reality["target"] = data.Reality.Dest
	reality["serverNames"] = data.Reality.Names
	var ids []string
	if json.Unmarshal(data.Reality.ShortIDs, &ids) == nil && ids != nil {
		if len(ids) > 0 {
			reality["shortIds"] = ids
		} else {
			if c.VerifyEmptyShortIDs == nil {
				return result, errors.New("unresolved REALITY short IDs")
			}
			var published []string
			for _, v := range array(reality, "shortIds") {
				id, ok := v.(string)
				if !ok {
					return result, errors.New("invalid bound REALITY short IDs")
				}
				published = append(published, id)
			}
			if err := c.VerifyEmptyShortIDs(entry.ID, published); err != nil {
				return result, err
			}
		}
	} else {
		var ref map[string]string
		if json.Unmarshal(data.Reality.ShortIDs, &ref) != nil || len(ref) != 1 || ref["secret_ref"] == "" || len(array(reality, "shortIds")) == 0 {
			return result, errors.New("unresolved REALITY short IDs")
		}
	}
	for k, v := range data.TransportSettings {
		switch k {
		case "mode", "host", "path":
			xhttp[k] = v
		default:
			return result, errors.New("unsupported XHTTP graph setting")
		}
	}
	if data.Routing.DomainStrategy == "" || internet.Data.DomainStrategy == "" {
		return result, errors.New("missing graph routing strategy")
	}
	direct, err := named(array(cfg, "outbounds"), "tag", "DIRECT", false)
	if err != nil || str(direct, "protocol") != "freedom" || obj(direct, "settings") == nil {
		return result, errors.New("missing direct egress binding")
	}
	obj(direct, "settings")["domainStrategy"] = internet.Data.DomainStrategy
	routing["domainStrategy"] = data.Routing.DomainStrategy
	var compiled []any
	handled := map[string]bool{}
	balancerTags := map[string]bool{}
	entryTag := str(in, "tag")
	result.EntryTag = entryTag
	for _, edge := range routes {
		b := groups[edge.To]
		prefix, err := projection(b)
		if err != nil {
			return result, err
		}
		bal, err := named(array(routing, "balancers"), "tag", "pool-selector-"+prefix, true)
		if err != nil {
			return result, fmt.Errorf("pool: %w", err)
		}
		if !handled[b.ID] {
			bt := str(bal, "tag")
			if balancerTags[bt] {
				return result, errors.New("two transit blocks resolve to the same balancer")
			}
			balancerTags[bt] = true
			branch, err := resolvePool(cfg, bal, b, prefix, inspect)
			if err != nil {
				return result, err
			}
			result.Branches = append(result.Branches, branch)
			handled[b.ID] = true
		}
		r, err := rule(edge, entryTag, str(bal, "tag"))
		if err != nil {
			return result, err
		}
		compiled = append(compiled, r)
	}
	old := array(routing, "rules")
	first, last := -1, -1
	for i, v := range old {
		r, ok := v.(object)
		if !ok {
			return result, errors.New("invalid reference rule")
		}
		tags := array(r, "inboundTag")
		for _, t := range tags {
			if t == entryTag {
				if len(tags) != 1 || (last >= 0 && last != i-1) {
					return result, errors.New("shared or interleaved entry rule cannot be safely replaced")
				}
				if !balancerTags[str(r, "balancerTag")] || str(r, "type") != "field" || len(r) != 4 || (r["domain"] == nil && r["network"] != "tcp,udp") {
					return result, errors.New("unmanaged entry rule would be overwritten")
				}
				if first < 0 {
					first = i
				}
				last = i
			}
		}
	}
	if first < 0 {
		return result, errors.New("published entry rules not found")
	}
	next := append([]any{}, old[:first]...)
	next = append(next, compiled...)
	routing["rules"] = append(next, old[last+1:]...)
	result.Config, err = json.Marshal(cfg)
	if err != nil {
		return result, err
	}
	result.Changed, err = ChangedPaths(before, result.Config)
	return result, err
}

func ChangedPaths(before, after json.RawMessage) ([]string, error) {
	a, err := parse(before)
	if err != nil {
		return nil, err
	}
	b, err := parse(after)
	if err != nil {
		return nil, err
	}
	changed := []string{}
	diff("", a, b, &changed)
	return changed, nil
}

// Only paths leave the preview endpoint. Config values may include client IDs or private keys.
func diff(path string, a, b any, changed *[]string) {
	if reflect.DeepEqual(a, b) {
		return
	}
	x, xok := a.(object)
	y, yok := b.(object)
	if xok && yok {
		keys := map[string]bool{}
		for k := range x {
			keys[k] = true
		}
		for k := range y {
			keys[k] = true
		}
		ss := make([]string, 0, len(keys))
		for k := range keys {
			ss = append(ss, k)
		}
		sort.Strings(ss)
		for _, k := range ss {
			p := path + "/" + strings.ReplaceAll(strings.ReplaceAll(k, "~", "~0"), "/", "~1")
			v, l := x[k]
			w, r := y[k]
			if !l || !r {
				*changed = append(*changed, p)
			} else {
				diff(p, v, w, changed)
			}
		}
		return
	}
	u, ok := a.([]any)
	v, ok2 := b.([]any)
	if ok && ok2 && len(u) == len(v) {
		for i := range u {
			diff(fmt.Sprintf("%s/%d", path, i), u[i], v[i], changed)
		}
		return
	}
	*changed = append(*changed, path)
}
