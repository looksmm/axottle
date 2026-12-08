package bridgecompile

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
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
		fresh, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return result, err
		}
		var short [8]byte
		if _, err = rand.Read(short[:]); err != nil {
			return result, err
		}
		id := hex.EncodeToString(short[:])
		reality["privateKey"] = base64.RawURLEncoding.EncodeToString(fresh.Bytes())
		reality["shortIds"] = []string{id}
		reality["serverNames"] = []string{spec.Domain}
		in["listen"] = listen
		newTag := "stage-" + spec.NodeID + "-" + role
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
		pub := base64.RawURLEncoding.EncodeToString(fresh.PublicKey().Bytes())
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
	return result, err
}
