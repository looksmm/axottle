package bridgecompile

import (
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
)

// Existing authenticated outbounds stay in the profile so a member can be re-enabled.
func resolvePool(cfg, bal object, block Block, prefix string, inspect bool) (Branch, error) {
	b := Branch{BlockID: block.ID, Name: block.Data.Name, Group: block.Data.Group, Strategy: str(obj(bal, "strategy"), "type"), Members: []Member{}, Choices: []Choice{}}
	prefix = "transit-member-" + prefix
	var published []string
	for _, v := range array(bal, "selector") {
		tag, ok := v.(string)
		if !ok || !strings.HasPrefix(tag, prefix) || slices.Contains(published, tag) {
			return b, errors.New("ambiguous transit selector")
		}
		published = append(published, tag)
	}
	if len(published) == 0 {
		return b, errors.New("empty published pool")
	}
	desired := block.Data.PoolMembers
	if desired == nil {
		desired = published
	}
	if len(desired) == 0 && !inspect {
		return b, errors.New("В пуле нужен хотя бы один выход")
	}
	byTag := map[string]Member{}
	outbounds := array(cfg, "outbounds")
	tags := make([]string, 0, len(outbounds))
	for _, item := range outbounds {
		o, _ := item.(object)
		tags = append(tags, str(o, "tag"))
	}
	slices.Sort(tags)
	for _, v := range outbounds {
		o, _ := v.(object)
		tag := str(o, "tag")
		if !strings.HasPrefix(tag, prefix) {
			continue
		}
		i, _ := slices.BinarySearch(tags, tag)
		if (i+1 < len(tags) && strings.HasPrefix(tags[i+1], tag)) || str(o, "protocol") != "vless" {
			continue
		}
		targets := array(obj(o, "settings"), "vnext")
		if len(targets) != 1 {
			continue
		}
		ep, _ := targets[0].(object)
		if !slices.Contains(published, tag) && !slices.ContainsFunc(array(ep, "users"), func(v any) bool { u, _ := v.(object); return str(u, "id") != "" }) {
			continue
		}

		port, _ := ep["port"].(json.Number)
		n, err := port.Int64()
		if err != nil || n < 1 || n > 65535 || str(ep, "address") == "" {
			continue
		}
		ip, _ := netip.ParseAddr(str(o, "sendThrough"))
		m := Member{Tag: tag, Address: str(ep, "address"), Port: int(n), SourceIPv6: ip.Is6()}
		byTag[tag] = m
		b.Choices = append(b.Choices, Choice{m, slices.Contains(published, tag), slices.Contains(desired, tag)})
	}
	for _, tag := range published {
		if _, ok := byTag[tag]; !ok {
			return b, errors.New("published selector does not resolve to exactly one VLESS outbound")
		}
	}
	seen := map[string]bool{}
	for _, tag := range desired {
		if seen[tag] {
			return b, errors.New("Выход указан в пуле дважды")
		}
		seen[tag] = true
		m, ok := byTag[tag]
		if !ok {
			if !inspect {
				return b, errors.New("Выбранный выход отсутствует в профиле. Обновите состав пула")
			}
			b.Missing++
			continue
		}
		b.Members = append(b.Members, m)
	}
	if !inspect && !slices.Equal(desired, published) {
		syncPoolProbes(cfg, str(bal, "tag"), prefix, published, desired)
		bal["selector"] = toValues(desired)
		if b.Strategy == "leastLoad" || b.Strategy == "leastPing" {
			for _, tag := range desired {
				if !slices.Contains(published, tag) && !hasProbe(cfg, tag) {
					return b, errors.New("У выбранного выхода нет проверки доступности для этого балансировщика")
				}
			}
		}
	}
	return b, nil
}
func toValues(ss []string) []any {
	values := make([]any, len(ss))
	for i, s := range ss {
		values[i] = s
	}
	return values
}

// Follow an observer only when its explicit subjects track the whole published pool.
// Preserve custom selectors, including prefix-wide probes, and probes shared with other balancers.
func syncPoolProbes(cfg object, balTag, prefix string, before, after []string) {
	for _, name := range []string{"observatory", "burstObservatory"} {
		observer := obj(cfg, name)
		subjects := array(observer, "subjectSelector")
		var managed []string
		for _, v := range subjects {
			s, ok := v.(string)
			if !ok || strings.HasPrefix(prefix, s) {
				managed = nil
				break
			}
			if strings.HasPrefix(s, prefix) {
				managed = append(managed, s)
			}
		}
		if len(managed) < len(before) {
			continue
		}
		match := true
		for _, s := range before {
			if !slices.Contains(managed, s) {
				match = false
				break
			}
		}
		for _, s := range managed {
			if !slices.Contains(before, s) && !usedByOtherBalancer(cfg, balTag, s) {
				match = false
				break
			}
		}
		if !match {
			continue
		}
		next := make([]any, 0, len(subjects))
		for _, v := range subjects {
			tag := v.(string)
			if !slices.Contains(before, tag) || slices.Contains(after, tag) || usedByOtherBalancer(cfg, balTag, tag) {
				next = append(next, tag)
			}
		}
		for _, tag := range after {
			if !slices.Contains(managed, tag) {
				next = append(next, tag)
			}
		}
		observer["subjectSelector"] = next
	}
}
func hasProbe(cfg object, tag string) bool {
	for _, name := range []string{"observatory", "burstObservatory"} {
		for _, v := range array(obj(cfg, name), "subjectSelector") {
			if s, ok := v.(string); ok && strings.HasPrefix(tag, s) {
				return true
			}
		}
	}
	return false
}
func usedByOtherBalancer(cfg object, own, tag string) bool {
	for _, v := range array(obj(cfg, "routing"), "balancers") {
		b, _ := v.(object)
		if str(b, "tag") == own {
			continue
		}
		if str(b, "fallbackTag") == tag {
			return true
		}
		for _, sel := range array(b, "selector") {
			if s, ok := sel.(string); ok && strings.HasPrefix(tag, s) {
				return true
			}
		}
	}
	return false
}

// Change only the selected transit blocks. RawMessage preserves unrelated JSON values, including large integers.
func EditPools(raw []byte, edits map[string][]string) ([]byte, error) {
	root := map[string]json.RawMessage{}
	var blocks []map[string]json.RawMessage
	if len(edits) == 0 || json.Unmarshal(raw, &root) != nil || json.Unmarshal(root["blocks"], &blocks) != nil {
		return nil, errors.New("Нет изменений состава пулов")
	}
	found := 0
	for _, b := range blocks {
		var id, kind string
		if json.Unmarshal(b["id"], &id) != nil {
			continue
		}
		tags, ok := edits[id]
		if !ok {
			continue
		}
		if json.Unmarshal(b["type"], &kind) != nil || kind != "transit_node" || len(tags) == 0 {
			return nil, errors.New("Выберите хотя бы один выход в каждом транзитном блоке")
		}
		var data map[string]json.RawMessage
		if json.Unmarshal(b["data"], &data) != nil || data == nil {
			return nil, errors.New("Некорректный транзитный блок")
		}
		data["pool_member_tags"], _ = json.Marshal(tags)
		b["data"], _ = json.Marshal(data)
		found++
	}
	if found != len(edits) {
		return nil, errors.New("Блок пула отсутствует в этой версии")
	}
	root["blocks"], _ = json.Marshal(blocks)
	return json.Marshal(root)
}
