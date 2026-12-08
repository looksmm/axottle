package bridgecompile

import (
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
)

// TransitIdentity verifies that every prepared listener has a corresponding
// outbound and that both use the same Remnawave service account.
func (d TransitDraft) TransitIdentity() (string, []string, error) {
	var cfg struct{ Inbounds []struct{ Tag string } }
	if err := json.Unmarshal(d.Profile, &cfg); err != nil || len(cfg.Inbounds) != 2 || len(d.Outbounds) != 2 {
		return "", nil, errors.New("неполная пара транзитных входов")
	}
	var id string
	for _, o := range d.Outbounds {
		eps := array(obj(o, "settings"), "vnext")
		if len(eps) != 1 {
			return "", nil, errors.New("неоднозначный адрес транзита")
		}
		ep, _ := eps[0].(object)
		users := array(ep, "users")
		if len(users) != 1 {
			return "", nil, errors.New("неоднозначная служебная учётная запись")
		}
		u, _ := users[0].(object)
		uid := str(u, "id")
		if uid == "" || (id != "" && id != uid) {
			return "", nil, errors.New("у выходов разные служебные учётные записи")
		}
		id = uid
	}
	tags := []string{cfg.Inbounds[0].Tag, cfg.Inbounds[1].Tag}
	if tags[0] == "" || tags[1] == "" || tags[0] == tags[1] {
		return "", nil, errors.New("неоднозначные теги входов")
	}
	return id, tags, nil
}

func (d TransitDraft) PresentIn(profile json.RawMessage) (bool, error) {
	cfg, err := parse(profile)
	if err != nil {
		return false, err
	}
	for _, v := range array(cfg, "outbounds") {
		o, _ := v.(object)
		for _, m := range d.Outbounds {
			if str(o, "tag") == str(m, "tag") {
				return true, nil
			}
		}
	}
	return false, nil
}

// Expose prepared outbounds only in their graph block and inventory group.
// During publication append only explicitly selected members. Leave unrelated
// observers, selectors and working outbounds to the normal Flow compiler.
func ExtendTransit(rawGraph, entry json.RawMessage, d TransitDraft, groups []string, inspect bool) (json.RawMessage, bool, error) {
	var g graph
	if err := json.Unmarshal(rawGraph, &g); err != nil {
		return nil, false, err
	}
	cfg, err := parse(entry)
	if err != nil {
		return nil, false, err
	}
	used := false
	for _, b := range g.Blocks {
		if b.Type != "transit_node" {
			continue
		}
		prefix, err := projection(b)
		if err != nil {
			return nil, false, err
		}
		for _, o := range d.Outbounds {
			tag := str(o, "tag")
			if !strings.HasPrefix(tag, "transit-member-"+prefix) {
				continue
			}
			selected := slices.Contains(b.Data.PoolMembers, tag)
			if !selected && !inspect {
				continue
			}
			if !slices.Contains(groups, b.Data.Group) {
				if selected && !inspect {
					return nil, false, errors.New("нода больше не входит в выбранную группу")
				}
				continue
			}
			if selected {
				used = true
			}
			raw, _ := json.Marshal(o)
			canonical, err := parse(raw)
			if err != nil {
				return nil, false, err
			}
			present := false
			for _, v := range array(cfg, "outbounds") {
				cur, _ := v.(object)
				if str(cur, "tag") == tag {
					if !reflect.DeepEqual(cur, canonical) {
						return nil, false, errors.New("параметры транзитного выхода изменились в Remnawave")
					}
					present = true
					break
				}
			}
			if present {
				continue
			}
			entry, err = TransitEntryCandidate(entry, TransitDraft{Outbounds: []object{o}})
			if err != nil {
				return nil, false, err
			}
			cfg, err = parse(entry)
			if err != nil {
				return nil, false, err
			}
		}
	}
	return entry, used, nil
}

// A rollback can also add a previously removed relay. Check the actual target
// configuration independently of the current draft's selection.
func (d TransitDraft) GainsRoute(before, after json.RawMessage) (bool, error) {
	a, err := parse(before)
	if err != nil {
		return false, err
	}
	b, err := parse(after)
	if err != nil {
		return false, err
	}
	routed := func(cfg object, tag string) bool {
		routing := obj(cfg, "routing")
		for _, v := range array(routing, "balancers") {
			bal, _ := v.(object)
			for _, v := range array(bal, "selector") {
				if prefix, ok := v.(string); ok && strings.HasPrefix(tag, prefix) {
					return true
				}
			}
		}
		for _, v := range array(routing, "rules") {
			rule, _ := v.(object)
			if str(rule, "outboundTag") == tag {
				return true
			}
		}
		outs := array(cfg, "outbounds")
		if len(outs) > 0 {
			first, _ := outs[0].(object)
			return str(first, "tag") == tag
		}
		return false
	}
	for _, member := range d.Outbounds {
		tag := str(member, "tag")
		if routed(b, tag) && !routed(a, tag) {
			return true, nil
		}
	}
	return false, nil
}

// A fork-staged member can be reconstructed from its encrypted pair. Retire
// its exact outbound on explicit deselection only after the compiler has
// updated selectors and observers. Custom references protect the definition.
func (d TransitDraft) RetireDeselected(before, after json.RawMessage) (json.RawMessage, error) {
	old, err := parse(before)
	if err != nil {
		return nil, err
	}
	cfg, err := parse(after)
	if err != nil {
		return nil, err
	}
	changed := false
	for _, member := range d.Outbounds {
		tag := str(member, "tag")
		wasSelected := false
		for _, v := range array(obj(old, "routing"), "balancers") {
			b, _ := v.(object)
			if slices.Contains(array(b, "selector"), any(tag)) {
				wasSelected = true
			}
		}
		if !wasSelected {
			continue
		}
		out := array(cfg, "outbounds")
		pos := slices.IndexFunc(out, func(v any) bool { m, _ := v.(object); return str(m, "tag") == tag })
		if pos <= 0 {
			continue
		}
		raw, _ := json.Marshal(member)
		canonical, err := parse(raw)
		if err != nil {
			return nil, err
		}
		if !reflect.DeepEqual(out[pos], canonical) {
			continue
		}
		cfg["outbounds"] = slices.Delete(slices.Clone(out), pos, pos+1)
		if referencesRelay(cfg, "", tag) {
			cfg["outbounds"] = out
			continue
		}
		changed = true
	}
	if !changed {
		return after, nil
	}
	return json.Marshal(cfg)
}
func referencesRelay(v any, key, tag string) bool {
	switch val := v.(type) {
	case map[string]any:
		for k, item := range val {
			if referencesRelay(item, k, tag) {
				return true
			}
		}
	case []any:
		for _, item := range val {
			if referencesRelay(item, key, tag) {
				return true
			}
		}
	case string:
		return val == tag || ((key == "selector" || key == "subjectSelector") && strings.HasPrefix(tag, val))
	}
	return false
}
