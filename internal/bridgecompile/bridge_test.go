package bridgecompile

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func encode(t *testing.T, value any) []byte {
	t.Helper()
	buf, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return buf
}

func TestBridgeRoundTrip(t *testing.T) {
	const entry = "entry-entry0000001-node"
	const member = "transit-member-group0000001-node"
	const bal = "pool-selector-group0000001-node"
	graph := []byte(`{"blocks":[{"id":"root","type":"gateway_root"},{"id":"entry0000001","type":"entry_node","data":{"advanced":{"port":443},"transport":"xhttp","security":"reality","reality":{"dest":"entry.example:443","serverNames":["entry.example"],"shortIds":{"secret_ref":"bound"}},"transport_settings":{"mode":"packet-up"},"sniffing":{"enabled":true},"routing":{"domainStrategy":"AsIs"}}},{"id":"group0000001","type":"transit_node","data":{"node_group_id":"example"}},{"id":"exit","type":"internet","data":{"domainStrategy":"ForceIPv4"}}],"edges":[{"edge_type":"flow","source_block_id":"root","target_block_id":"entry0000001"},{"edge_type":"flow","source_block_id":"entry0000001","target_block_id":"group0000001","priority":200,"condition":{"route_mode":"conditions","conditions":[{"type":"domain","values":["one.example"]}]}},{"edge_type":"flow","source_block_id":"entry0000001","target_block_id":"group0000001","priority":100,"condition":{"route_mode":"all"}},{"edge_type":"flow","source_block_id":"group0000001","target_block_id":"exit","condition":{"route_mode":"all"}}]}`)
	in := object{"tag": entry, "port": 443, "sniffing": object{"enabled": true}, "protocol": "vless", "streamSettings": object{"network": "xhttp", "security": "reality", "realitySettings": object{"privateKey": "sensitive-placeholder", "shortIds": []string{"1234"}, "serverNames": []string{"entry.example"}, "target": "entry.example:443"}, "xhttpSettings": object{"mode": "packet-up"}}}
	outbound := object{"tag": member, "protocol": "vless", "settings": object{"vnext": []object{{"address": "exit.example", "port": 2053}}}, "sendThrough": "2001:db8::1"}
	routing := object{"domainStrategy": "AsIs", "balancers": []object{{"tag": bal, "selector": []string{member}, "strategy": object{"type": "leastPing"}}}, "rules": []object{
		{"type": "field", "inboundTag": []string{entry}, "balancerTag": bal, "domain": []string{"domain:one.example"}},
		{"type": "field", "inboundTag": []string{entry}, "balancerTag": bal, "network": "tcp,udp"},
	}}
	cfg := object{"inbounds": []object{in}, "outbounds": []object{{"tag": "DIRECT", "protocol": "freedom", "settings": object{"domainStrategy": "ForceIPv4"}}, outbound}, "routing": routing}
	raw := encode(t, cfg)
	r, err := Compile(graph, raw)
	if err != nil || len(r.Changed) != 0 || len(r.Branches) != 1 || !r.Branches[0].Members[0].SourceIPv6 {
		t.Fatalf("round trip: %v, %v", r.Changed, err)
	}
	if bytes.Contains(encode(t, r), []byte("sensitive-placeholder")) {
		t.Fatal("preview exposed private config")
	}
	edit := bytes.Replace(graph, []byte("one.example"), []byte("two.example"), 1)
	r, err = Compile(edit, raw)
	if err != nil || len(r.Changed) != 1 || r.Changed[0] != "/routing/rules/0/domain/0" {
		t.Fatalf("wrong edit: %v, %v", r.Changed, err)
	}
	bad := bytes.Replace(graph, []byte(`"route_mode":"conditions"`), []byte(`"negate":true,"route_mode":"conditions"`), 1)
	if _, err := Compile(bad, raw); err == nil {
		t.Fatal("accepted unknown match")
	}
	unsafe := bytes.Replace(raw, []byte(`"domain":["domain:one.example"]`), []byte(`"ip":["geoip:private"]`), 1)
	if _, err := Compile(graph, unsafe); err == nil {
		t.Fatal("would discard an unmanaged entry condition")
	}
	cfg["outbounds"] = append(cfg["outbounds"].([]object), object{"tag": member + "-second", "protocol": "vless"})
	if _, err := Compile(graph, encode(t, cfg)); err == nil {
		t.Fatal("accepted ambiguous prefix")
	}
}

func TestPreparedTransitIdentities(t *testing.T) {
	var listeners, members, rules []object
	for _, role := range []string{"local", "public"} {
		key, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		listen, target := "2001:db8::1", "[::1]:2053"
		if role == "local" {
			listen, target = "::1", "template.example:443"
		}
		reality := object{"privateKey": base64.RawURLEncoding.EncodeToString(key.Bytes()), "serverNames": []string{"template.example"}, "target": target}
		listeners = append(listeners, object{"tag": role, "port": 2053, "listen": listen, "protocol": "vless", "settings": object{"clients": []any{}}, "streamSettings": object{"security": "reality", "network": "raw", "realitySettings": reality}})
		rules = append(rules, object{"inboundTag": []string{role}, "outboundTag": "DIRECT"})
		members = append(members, object{"tag": "transit-member-" + role + "-template", "protocol": "vless", "settings": object{"vnext": []object{{"address": "template.example", "port": 2053}}}, "streamSettings": object{"realitySettings": object{"serverName": "template.example", "password": base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())}}})
	}
	spec := TransitSpec{Profile: encode(t, object{"inbounds": listeners, "routing": object{"rules": rules}}), Entry: encode(t, object{"outbounds": members}), NodeID: "node12345", Domain: "destination.example", IPv6: "2001:db8::2", TemplateDomain: "template.example"}
	seen := map[string]bool{}
	for range 2 {
		d, err := PrepareTransit(spec)
		if err != nil {
			t.Fatal(err)
		}
		adopted, err := PrepareBoundTransit(spec, d.Profile)
		if err != nil || string(encode(t, adopted)) != string(encode(t, d)) {
			t.Fatalf("reuse did not preserve the paired identities: %v", err)
		}
		candidate, err := TransitEntryCandidate(spec.Entry, d)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := TransitEntryCandidate(candidate, d); err == nil {
			t.Fatal("accepted duplicate staged tags")
		}
		foreign, _ := parse(d.Profile)
		foreign["unexpected"] = true
		if _, err := PrepareBoundTransit(spec, encode(t, foreign)); err == nil {
			t.Fatal("adopted a different profile")
		}
		cfg, _ := parse(d.Profile)
		ins := array(cfg, "inbounds")
		if len(ins) != 2 || len(d.Outbounds) != 2 || len(d.Replacements) != 2 {
			t.Fatal("wrong number of roles")
		}
		for i, v := range ins {
			in := v.(object)
			reality := obj(obj(in, "streamSettings"), "realitySettings")
			priv := str(reality, "privateKey")
			if seen[priv] {
				t.Fatal("reused REALITY identity")
			}
			seen[priv] = true
			raw, _ := base64.RawURLEncoding.DecodeString(priv)
			k, err := ecdh.X25519().NewPrivateKey(raw)
			if err != nil {
				t.Fatal(err)
			}
			s := obj(d.Outbounds[i], "streamSettings")
			r := obj(s, "realitySettings")
			if base64.RawURLEncoding.EncodeToString(k.PublicKey().Bytes()) != str(r, "password") || array(reality, "shortIds")[0] != r["shortId"] || str(obj(s, "sockopt"), "domainStrategy") != "ForceIPv6" {
				t.Fatal("entry cannot authenticate to staged listener")
			}
			if !strings.HasPrefix(str(in, "tag"), "stage-node12345-") {
				t.Fatal("unexpected listener identity")
			}
		}
	}
}
