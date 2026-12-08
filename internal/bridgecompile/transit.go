package bridgecompile

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"reflect"
	"regexp"
	"strings"
)

// TransitSpec describes two already working roles on the same template node.
// The public listener forwards unrecognised REALITY handshakes to the second
// (loopback) listener; the latter's fallback is the node's own HTTPS site.
type TransitSpec struct {
	Profile        json.RawMessage `json:"profile"`
	Entry          json.RawMessage `json:"entry"`
	NodeID         string          `json:"node_id"`
	Domain         string          `json:"domain"`
	IPv6           string          `json:"ipv6"`
	TemplateDomain string          `json:"template_domain"`
}
type TransitDraft struct {
	Profile      json.RawMessage   `json:"config"`
	Outbounds    []object          `json:"entry_outbounds"`
	Replacements map[string]string `json:"template_member_tags"`
}

var slug = regexp.MustCompile(`^[a-zA-Z0-9-]{8,64}$`)
var domainName = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func PrepareTransit(spec TransitSpec) (TransitDraft, error) {
	return PrepareBoundTransit(spec, nil)
}

// Reconstruct the entry counterparts of a previously staged profile. Only the
// per-listener keys and short IDs may differ from a fresh projection.
func PrepareBoundTransit(spec TransitSpec, existing json.RawMessage) (TransitDraft, error) {
	result := TransitDraft{Replacements: map[string]string{}}
	addr, err := netip.ParseAddr(spec.IPv6)
	if err != nil || !addr.Is6() || !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.Zone() != "" || addr.Is4In6() || !slug.MatchString(spec.NodeID) || !domainName.MatchString(spec.Domain) || !domainName.MatchString(spec.TemplateDomain) || spec.Domain == spec.TemplateDomain {
		return result, errors.New("invalid transit node identity or IPv6 address")
	}
	transit, err := parse(spec.Profile)
	if err != nil {
		return result, err
	}
	entry, err := parse(spec.Entry)
	if err != nil {
		return result, err
	}
	var oldProfile object
	if existing != nil {
		oldProfile, err = parse(existing)
		if err != nil {
			return result, err
		}
	}
	seenKeys := map[string]bool{}
	seenShortIDs := map[string]bool{}
	rename := map[string]string{}
	removed := map[string]bool{}
	roles := map[string]bool{}
	var newIn []any
	for _, item := range array(transit, "inbounds") {
		in, _ := item.(object)
		old := str(in, "tag")
		if old == "" {
			return result, errors.New("unbound source listener")
		}
		stream := obj(in, "streamSettings")
		reality := obj(stream, "realitySettings")
		names := array(reality, "serverNames")
		if len(names) != 1 || names[0] != spec.TemplateDomain {
			removed[old] = true
			continue
		}
		settings := obj(in, "settings")
		if in["port"] != json.Number("2053") || str(in, "protocol") != "vless" || str(stream, "network") != "raw" || str(stream, "security") != "reality" || settings == nil || len(array(settings, "clients")) != 0 {
			return result, errors.New("unsupported managed transit listener")
		}
		role := "public"
		listen := addr.String()
		if str(in, "listen") == "::1" {
			role = "local"
			listen = "::1"
			if str(reality, "target") != spec.TemplateDomain+":443" {
				return result, errors.New("template loopback has unexpected TLS target")
			}
			reality["target"] = spec.Domain + ":443"
		} else if ip, err := netip.ParseAddr(str(in, "listen")); err != nil || !ip.Is6() || !ip.IsGlobalUnicast() || str(reality, "target") != "[::1]:2053" {
			return result, errors.New("template must use a distinct public and loopback IPv6 listener")
		}
		if roles[role] {
			return result, errors.New("duplicate inbound role")
		}
		roles[role] = true
		oldKey, err := base64.RawURLEncoding.DecodeString(str(reality, "privateKey"))
		if err != nil {
			return result, errors.New("invalid template identity")
		}
		key, err := ecdh.X25519().NewPrivateKey(oldKey)
		if err != nil {
			return result, errors.New("invalid template X25519 key")
		}
		expected := base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())
		var member object
		for _, x := range array(entry, "outbounds") {
			o, _ := x.(object)
			relay := obj(obj(o, "streamSettings"), "realitySettings")
			targets := array(obj(o, "settings"), "vnext")
			if str(o, "protocol") != "vless" || len(targets) != 1 {
				continue
			}
			ep, _ := targets[0].(object)
			if str(ep, "address") != spec.TemplateDomain || ep["port"] != json.Number("2053") || str(relay, "serverName") != spec.TemplateDomain {
				continue
			}
			if str(relay, "password") != expected && str(relay, "publicKey") != expected {
				continue
			}
			if member != nil {
				return result, errors.New("duplicate member identity on template")
			}
			member = o
		}
		if member == nil {
			return result, errors.New("no published outbound matches the template listener key")
		}
		newTag := "stage-" + spec.NodeID + "-" + role
		var fresh *ecdh.PrivateKey
		var id string
		if oldProfile != nil {
			prior, err := named(array(oldProfile, "inbounds"), "tag", newTag, false)
			if err != nil {
				return result, errors.New("у существующего профиля другие входы")
			}
			identity := obj(obj(prior, "streamSettings"), "realitySettings")
			raw, err := base64.RawURLEncoding.DecodeString(str(identity, "privateKey"))
			if err != nil {
				return result, errors.New("некорректный ключ существующего профиля")
			}
			fresh, err = ecdh.X25519().NewPrivateKey(raw)
			if err != nil {
				return result, errors.New("некорректный ключ существующего профиля")
			}
			ids := array(identity, "shortIds")
			if len(ids) == 1 {
				id, _ = ids[0].(string)
			}
			if rawID, err := hex.DecodeString(id); err != nil || len(rawID) != 8 {
				return result, errors.New("некорректный short ID существующего профиля")
			}
		} else {
			fresh, err = ecdh.X25519().GenerateKey(rand.Reader)
			if err != nil {
				return result, err
			}
			var short [8]byte
			if _, err = rand.Read(short[:]); err != nil {
				return result, err
			}
			id = hex.EncodeToString(short[:])
		}
		priv := base64.RawURLEncoding.EncodeToString(fresh.Bytes())
		pub := base64.RawURLEncoding.EncodeToString(fresh.PublicKey().Bytes())
		if seenKeys[pub] || seenShortIDs[id] {
			return result, errors.New("идентификаторы двух входов должны быть разными")
		}
		for _, source := range array(entry, "outbounds") {
			o, _ := source.(object)
			r := obj(obj(o, "streamSettings"), "realitySettings")
			if str(r, "password") == pub || str(r, "publicKey") == pub {
				return result, errors.New("ключ новой ноды уже используется входным профилем")
			}
		}
		seenKeys[pub] = true
		seenShortIDs[id] = true
		reality["privateKey"] = priv
		reality["shortIds"] = []string{id}
		reality["serverNames"] = []string{spec.Domain}
		in["listen"] = listen
		in["tag"] = newTag
		rename[old] = newTag
		newIn = append(newIn, in)
		var clone object
		raw, _ := json.Marshal(member)
		clone, err = parse(raw)
		if err != nil {
			return result, err
		}
		tag := str(clone, "tag")
		cut := strings.LastIndex(tag, "-")
		if cut < 1 || !strings.HasPrefix(tag, "transit-member-") {
			return result, errors.New("invalid template member tag")
		}
		newMember := tag[:cut+1] + spec.NodeID
		clone["tag"] = newMember
		result.Replacements[tag] = newMember
		to := array(obj(clone, "settings"), "vnext")[0].(object)
		to["address"] = spec.Domain
		streamOut := obj(clone, "streamSettings")
		rOut := obj(streamOut, "realitySettings")
		rOut["serverName"] = spec.Domain
		rOut["shortId"] = id
		rOut["password"] = pub
		if _, ok := rOut["publicKey"]; ok {
			rOut["publicKey"] = pub
		}
		opts := obj(streamOut, "sockopt")
		if opts == nil {
			opts = object{}
			streamOut["sockopt"] = opts
		}
		opts["domainStrategy"] = "ForceIPv6"
		result.Outbounds = append(result.Outbounds, clone)
	}
	if !roles["public"] || !roles["local"] {
		return result, errors.New("both transit listener roles are required")
	}
	transit["inbounds"] = newIn
	routing := obj(transit, "routing")
	if routing == nil {
		return result, errors.New("template routing missing")
	}
	counts := map[string]bool{}
	var rules []any
	for _, v := range array(routing, "rules") {
		r, _ := v.(object)
		if r == nil {
			return result, errors.New("invalid template rule")
		}
		tags := array(r, "inboundTag")
		if len(tags) > 0 {
			var keep []string
			for _, v := range tags {
				tag, ok := v.(string)
				if !ok {
					return result, errors.New("invalid template rule tag")
				}
				if n, ok := rename[tag]; ok {
					counts[n] = true
					keep = append(keep, n)
				} else if !removed[tag] {
					keep = append(keep, tag)
				}
			}
			if len(keep) == 0 {
				continue
			}
			r["inboundTag"] = keep
		}
		rules = append(rules, r)
	}
	for _, n := range rename {
		if !counts[n] {
			return result, errors.New("missing route for prepared listener")
		}
	}
	routing["rules"] = rules
	result.Profile, err = json.Marshal(transit)
	if err == nil && existing != nil {
		normalized, parseErr := parse(result.Profile)
		if parseErr != nil || !reflect.DeepEqual(oldProfile, normalized) {
			return TransitDraft{}, errors.New("существующий профиль отличается от конфигурации для этой ноды")
		}
	}
	return result, err
}

// Append the authenticated counterparts to an entry candidate without enabling them.
// A prefix collision could silently activate a new relay in an existing Xray selector.
func TransitEntryCandidate(entry json.RawMessage, d TransitDraft) (json.RawMessage, error) {
	cfg, err := parse(entry)
	if err != nil {
		return nil, err
	}
	outs := array(cfg, "outbounds")
	for _, member := range d.Outbounds {
		tag := str(member, "tag")
		if tag == "" {
			return nil, errors.New("выход без тега")
		}
		for _, x := range outs {
			o, _ := x.(object)
			other := str(o, "tag")
			if other != "" && (strings.HasPrefix(tag, other) || strings.HasPrefix(other, tag)) {
				return nil, errors.New("тег подготовленного выхода пересекается с существующим")
			}
		}
		for _, v := range array(obj(cfg, "routing"), "balancers") {
			b, _ := v.(object)
			for _, v := range array(b, "selector") {
				if prefix, ok := v.(string); ok && strings.HasPrefix(tag, prefix) {
					return nil, errors.New("новый выход уже подходит под действующий балансировщик")
				}
			}
		}
		outs = append(outs, member)
	}
	cfg["outbounds"] = outs
	return json.Marshal(cfg)
}
