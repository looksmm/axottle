package flowtools

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestHasSharedTransitCollision(t *testing.T) {
	plan := compiledPlanDoc{
		Profiles: []compiledProfile{{
			Role: "transit",
			InboundNodeIDs: map[string][]string{
				"transit-new-1": {"ne1"},
			},
			Body: map[string]any{
				"inbounds": []any{
					map[string]any{"tag": "transit-new-1", "listen": "::1", "port": float64(2053)},
				},
			},
		}},
	}
	active := map[string][]activeTransitInbound{
		"ne1": {{NodeID: "ne1", Tag: "transit-old-1", Listen: "::1", Port: 2053}},
	}
	if !hasSharedTransitCollision(plan, active) {
		t.Fatal("expected collision on (ne1, ::1, 2053)")
	}
	active["ne1"][0].Port = 2054
	if hasSharedTransitCollision(plan, active) {
		t.Fatal("unexpected collision on distinct port")
	}
	active["ne1"][0].Port = 2053
	active["ne1"][0].Listen = "127.0.0.2"
	if hasSharedTransitCollision(plan, active) {
		t.Fatal("unexpected collision on distinct listen address")
	}
}

func TestRebindTransitOutboundsUsesLiveInboundCredentials(t *testing.T) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privB64 := base64.RawURLEncoding.EncodeToString(key.Bytes())
	wantPub := base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())

	entry := &compiledProfile{
		Role: "entry",
		OutboundNodeIDs: map[string][]string{
			"transit-member-ne1": {"ne1"},
		},
		Body: map[string]any{
			"outbounds": []any{
				map[string]any{"tag": "DIRECT", "protocol": "freedom"},
				map[string]any{"tag": "warp-123_cf", "protocol": "freedom"},
				map[string]any{
					"tag":      "transit-member-ne1",
					"protocol": "vless",
					"settings": map[string]any{
						"vnext": []any{
							map[string]any{
								"address": "<auto>",
								"port":    float64(2053),
								"users":   []any{map[string]any{"id": "<auto>", "encryption": "none"}},
							},
						},
					},
					"streamSettings": map[string]any{
						"network":  "raw",
						"security": "reality",
						"realitySettings": map[string]any{
							"serverName": "ne1.hidenet.xyz",
							"shortId":    "2d6a74b813f8fc8e",
							"publicKey":  "<auto>",
							"password":   "<secret:reality_public_key>",
						},
					},
				},
			},
			"routing": map[string]any{
				"rules":     []any{map[string]any{"inboundTag": []any{"entry-1"}, "outboundTag": "transit-member-ne1"}},
				"balancers": []any{map[string]any{"tag": "pool-1", "selector": []any{"transit-member-ne1"}}},
			},
			"burstObservatory": map[string]any{
				"subjectSelector": []any{"transit-member-ne1"},
			},
		},
	}
	active := map[string][]activeTransitInbound{
		"ne1": {
			{
				NodeID:     "ne1",
				Tag:        "transit-old-public",
				Listen:     "2a05:541:176:3a::1",
				Port:       2053,
				ServerName: "ne1.hidenet.xyz",
				ShortID:    "3aef47f09d948d62",
				PrivateKey: privB64,
				ClientUUID: "other-uuid",
				ClientFlow: "xtls-rprx-vision",
			},
			{
				NodeID:     "ne1",
				Tag:        "transit-old-warp",
				Listen:     "::1",
				Port:       2053,
				ServerName: "ne1.hidenet.xyz",
				ShortID:    "2d6a74b813f8fc8e",
				PrivateKey: privB64,
				ClientUUID: "21b88467-4093-4dc4-a9e7-79557ee86c7b",
				ClientFlow: "xtls-rprx-vision",
			},
		},
	}
	nodes := map[string]nodeMeta{
		"ne1": {ID: "ne1", Name: "NE-1", Domain: "ne1.hidenet.xyz", IP: "147.45.61.148"},
	}

	outs, rules, bals, sels, err := rebindTransitOutbounds(entry, nil, active, nodes)
	if err != nil {
		t.Fatal(err)
	}
	// warp-123_cf should be stripped; DIRECT + transit-member-ne1 remain.
	if len(outs) != 2 || len(rules) != 1 || len(bals) != 1 || len(sels) != 1 {
		t.Fatalf("unexpected counts: outs=%d rules=%d bals=%d sels=%d", len(outs), len(rules), len(bals), len(sels))
	}
	rebound := outs[1].(map[string]any)
	vnext := rebound["settings"].(map[string]any)["vnext"].([]any)[0].(map[string]any)
	u0 := vnext["users"].([]any)[0].(map[string]any)
	rs := rebound["streamSettings"].(map[string]any)["realitySettings"].(map[string]any)
	if vnext["address"] != "ne1.hidenet.xyz" || intVal(vnext["port"]) != 2053 {
		t.Fatalf("wrong endpoint: %+v", vnext)
	}
	if u0["id"] != "21b88467-4093-4dc4-a9e7-79557ee86c7b" || u0["flow"] != "xtls-rprx-vision" {
		t.Fatalf("wrong client credentials: %+v", u0)
	}
	if rs["publicKey"] != wantPub || rs["password"] != wantPub || rs["shortId"] != "2d6a74b813f8fc8e" {
		t.Fatalf("wrong reality credentials: %+v", rs)
	}
	if err := validateNoPlaceholders(outs); err != nil {
		t.Fatalf("unexpected placeholder left in outbounds: %v", err)
	}
	if err := validateNoPlaceholders(map[string]any{"x": "<secret:reality_public_key>"}); err == nil {
		t.Fatal("expected validateNoPlaceholders to reject <secret:...>")
	}
}

func TestMergeSharedEntryConfigUsesSingleInboundWithVlessRouteAndBurstObservatory(t *testing.T) {
	existing := map[string]any{
		"inbounds": []any{
			map[string]any{
				"tag":      "entry-flow1",
				"listen":   "45.144.179.78",
				"port":     float64(443),
				"protocol": "vless",
				"streamSettings": map[string]any{
					"network":  "xhttp",
					"security": "reality",
					"realitySettings": map[string]any{
						"target":      "127.0.0.1:443",
						"privateKey":  "LIVE-KEY-FLOW1",
						"shortIds":    []any{"live1234"},
						"serverNames": []any{"ru1.rubube.pro"},
					},
				},
			},
			// Legacy loopback duplicate that should be cleaned up automatically.
			map[string]any{
				"tag":      "entry-flow2",
				"listen":   "127.0.0.1",
				"port":     float64(443),
				"protocol": "vless",
			},
		},
		"outbounds": []any{
			map[string]any{"tag": "DIRECT", "protocol": "freedom"},
			map[string]any{"tag": "transit-f1", "protocol": "vless"},
		},
		"routing": map[string]any{
			"rules": []any{
				map[string]any{"type": "field", "inboundTag": []any{"entry-flow1"}, "vlessRoute": "61001", "network": "tcp,udp", "balancerTag": "bal-f1"},
			},
			"balancers": []any{
				map[string]any{"tag": "bal-f1", "selector": []any{"transit-f1"}},
			},
		},
	}

	frag2 := map[string]any{
		"inbounds": []any{
			map[string]any{
				"tag":      "entry-flow2",
				"listen":   "0.0.0.0",
				"port":     float64(443),
				"protocol": "vless",
				"streamSettings": map[string]any{
					"network":  "xhttp",
					"security": "reality",
					"realitySettings": map[string]any{
						"target":      "ru1.rubube.pro:443",
						"serverNames": []any{"ru1.rubube.pro"},
					},
				},
			},
		},
		"outbounds": []any{
			map[string]any{"tag": "DIRECT", "protocol": "freedom"},
			map[string]any{"tag": "transit-f2", "protocol": "vless"},
		},
		"routing": map[string]any{
			"rules": []any{
				map[string]any{"type": "field", "inboundTag": []any{"entry-flow2"}, "network": "tcp,udp", "balancerTag": "bal-f2"},
			},
			"balancers": []any{
				map[string]any{"tag": "bal-f2", "selector": []any{"transit-f2"}},
			},
		},
	}

	merged, activeTag, err := mergeSharedEntryConfig(existing, frag2, "ru1.rubube.pro", "entry-flow2", 443, "61002")
	if err != nil {
		t.Fatal(err)
	}
	if activeTag != "entry-flow1" {
		t.Fatalf("expected shared activeTag=entry-flow1, got %s", activeTag)
	}
	inbs := merged["inbounds"].([]any)
	if len(inbs) != 1 {
		t.Fatalf("expected 1 clean shared 0.0.0.0:443 inbound (legacy loopback cleaned), got %d", len(inbs))
	}
	in1 := inbs[0].(map[string]any)
	if in1["listen"] != "0.0.0.0" || realityTargetOf(in1) != "ru1.rubube.pro:8443" {
		t.Fatalf("shared inbound not restored cleanly: listen=%v target=%v", in1["listen"], realityTargetOf(in1))
	}
	rs1 := in1["streamSettings"].(map[string]any)["realitySettings"].(map[string]any)
	if rs1["privateKey"] != "LIVE-KEY-FLOW1" {
		t.Fatalf("live privateKey was not preserved: %v", rs1["privateKey"])
	}

	// Verify burstObservatory monitors BOTH transit-f1 and transit-f2 with RU-5 pingConfig.
	obs := merged["burstObservatory"].(map[string]any)
	sels := sliceStrings(obs["subjectSelector"])
	if len(sels) != 2 {
		t.Fatalf("expected both transit-f1 and transit-f2 in burstObservatory, got %v", sels)
	}
	ping := obs["pingConfig"].(map[string]any)
	if ping["interval"] != "30s" || ping["timeout"] != "5s" || intVal(ping["sampling"]) != 3 {
		t.Fatalf("unexpected RU-5 burstObservatory pingConfig: %+v", ping)
	}

	// Verify rules contain both vlessRoute=61001 and vlessRoute=61002 on entry-flow1.
	rules := merged["routing"].(map[string]any)["rules"].([]any)
	var seen61001, seen61002 bool
	for _, r := range rules {
		rm := r.(map[string]any)
		if rm["vlessRoute"] == "61001" && rm["balancerTag"] == "bal-f1" {
			seen61001 = true
		}
		if rm["vlessRoute"] == "61002" && rm["balancerTag"] == "bal-f2" {
			seen61002 = true
		}
	}
	if !seen61001 || !seen61002 {
		t.Fatalf("expected both vlessRoute rules preserved: 61001=%v 61002=%v rules=%+v", seen61001, seen61002, rules)
	}

	// Re-applying flow2 must be 100% idempotent.
	again, _, err := mergeSharedEntryConfig(merged, frag2, "ru1.rubube.pro", "entry-flow2", 443, "61002")
	if err != nil {
		t.Fatal(err)
	}
	if len(again["inbounds"].([]any)) != 1 || len(again["routing"].(map[string]any)["rules"].([]any)) != len(rules) {
		t.Fatalf("re-apply was not idempotent: inbs=%d rules=%d (want %d)",
			len(again["inbounds"].([]any)), len(again["routing"].(map[string]any)["rules"].([]any)), len(rules))
	}
}

func TestUFWRulesAllowPort(t *testing.T) {
	rules := []ufwRuleRow{
		{To: "2053/tcp", From: "Anywhere", Action: "ALLOW IN"},
		{To: "2a12:bec4:1460:468::2 2053/tcp", From: "2a04:bac0:2000:4a0::1", Action: "ALLOW IN"},
		{To: "2053/tcp (v6)", From: "Anywhere (v6)", Action: "ALLOW IN"},
	}
	if !ufwRulesAllowPort(rules, 2053, []string{"45.144.179.78"}) {
		t.Fatal("expected IPv4 source to be allowed by Anywhere")
	}
	if !ufwRulesAllowPort(rules, 2053, []string{"2a04:bac0:2000:4a0::1"}) {
		t.Fatal("expected IPv6 source to be allowed")
	}
	if ufwRulesAllowPort(rules, 8443, []string{"45.144.179.78"}) {
		t.Fatal("unexpected allow on unopened port 8443")
	}
	strictRules := []ufwRuleRow{
		{To: "2053/tcp", From: "45.144.179.78", Action: "ALLOW IN"},
	}
	if !ufwRulesAllowPort(strictRules, 2053, []string{"45.144.179.78"}) {
		t.Fatal("expected exact IPv4 match")
	}
	if ufwRulesAllowPort(strictRules, 2053, []string{"1.2.3.4"}) {
		t.Fatal("unexpected allow for unrelated IPv4")
	}
}

func TestRewriteSharedTransitPlanJSONClearsLoopbackAndUFW(t *testing.T) {
	rawDoc := map[string]any{
		"id":         "plan1",
		"revision":   "rev1",
		"bundle_id":  "flow2",
		"project_id": "proj1",
		"status":     "failed",
		"dns_preflight": map[string]any{
			"status": "ready",
		},
		"reality_preflight": map[string]any{
			"status": "blocked",
			"targets": []any{
				map[string]any{
					"target":      "[::1]:2053",
					"server_name": "ne1.hidenet.xyz",
					"fingerprint": "chrome",
					"status":      "tcp_failed",
					"block_ids":   []any{"blk-ne1-outer"},
				},
			},
		},
		"firewall_preflight": map[string]any{
			"status": "changes_required",
			"rules": []any{
				map[string]any{
					"node_id":        "ge4",
					"node_name":      "GE-4",
					"source_name":    "RU-5",
					"source_address": "45.144.179.78",
					"port":           2053,
					"status":         "will_open",
				},
			},
		},
		"issues": []any{
			map[string]any{"code": "balanced.single_entry", "severity": "info"},
			map[string]any{"code": "flow.reality_target_preflight_failed", "severity": "error", "block_id": "blk-ne1-outer"},
			map[string]any{"code": "flow.firewall_preflight_failed", "severity": "error"},
		},
		"profiles": []any{
			map[string]any{
				"role":             "transit",
				"inbound_node_ids": map[string]any{"tr-ne1": []any{"ne1"}, "tr-ge4": []any{"ge4"}},
				"inbound_block_ids": map[string]any{
					"tr-ne1": "blk-ne1-outer",
					"tr-ge4": "blk-ge4",
				},
				"body": map[string]any{
					"inbounds": []any{
						map[string]any{"tag": "tr-ne1", "listen": "::1", "port": 2053},
						map[string]any{"tag": "tr-ge4", "listen": "::1", "port": 2053},
					},
				},
			},
		},
	}
	raw, _ := json.Marshal(rawDoc)
	var plan compiledPlanDoc
	if err := json.Unmarshal(raw, &plan); err != nil {
		t.Fatal(err)
	}
	out, changed, err := rewriteSharedTransitPlanJSON(raw, plan, func(nodeID string, port int, srcIP string) bool {
		return nodeID == "ge4" && port == 2053
	})
	if err != nil || !changed {
		t.Fatalf("expected rewrite, changed=%v err=%v", changed, err)
	}
	var got map[string]any
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	if got["status"] != "failed" {
		t.Fatalf("expected status=failed, got %v", got["status"])
	}
	if got["reality_preflight"].(map[string]any)["status"] != "blocked" {
		t.Fatalf("expected reality_preflight=blocked, got %+v", got["reality_preflight"])
	}
	if got["firewall_preflight"].(map[string]any)["status"] != "ready" {
		t.Fatalf("expected firewall_preflight=ready, got %+v", got["firewall_preflight"])
	}
	if len(got["issues"].([]any)) != 2 {
		t.Fatalf("expected the original REALITY failure, got %+v", got["issues"])
	}
}

func TestNodeTargetPrefersPlanInboundOverPeerDuplicate(t *testing.T) {
	raw := []byte(`{
		"status": "failed",
		"dns_preflight": {"status": "ready"},
		"firewall_preflight": {"status": "ready"},
		"reality_preflight": {
			"status": "blocked",
			"targets": [
				{"status": "tcp_failed", "target": "[::1]:2053", "server_name": "ne1.hidenet.xyz", "fingerprint": "chrome", "block_ids": ["blk-outer"], "server_record_limit_bytes": 4096},
				{"status": "ready", "target": "ne1.hidenet.xyz:443", "server_name": "ne1.hidenet.xyz", "fingerprint": "chrome", "block_ids": ["blk-inner"], "server_record_limit_bytes": 4096}
			]
		},
		"issues": [{
			"code": "flow.reality_target_preflight_failed",
			"severity": "error",
			"field": "reality.dest",
			"block_id": "blk-outer",
			"params": {"probe_source": "panel", "status": "tcp_failed", "target": "[::1]:2053"}
		}],
		"profiles": [{
			"inbound_block_ids": {"tr-outer": "blk-outer", "tr-inner": "blk-inner"},
			"inbound_node_ids": {"tr-outer": ["ne1"], "tr-inner": ["ne1"]},
			"body": {
				"inbounds": [
					{"tag": "tr-outer", "listen": "2a05:541:176:3a::1", "port": 2053, "protocol": "vless", "streamSettings": {"security": "reality", "network": "raw", "realitySettings": {"target": "[::1]:2053", "serverNames": ["ne1.hidenet.xyz"]}}},
					{"tag": "tr-inner", "listen": "::1", "port": 2053, "protocol": "vless", "streamSettings": {"security": "reality", "network": "raw", "realitySettings": {"target": "ne1.hidenet.xyz:443", "serverNames": ["ne1.hidenet.xyz"]}}}
				]
			}
		}]
	}`)
	var p realityPlan
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	// Attach duplicate active peer inbound on ::1:2053 (exactly what TEST1-1 has on NE-1).
	p.peerInbounds = map[string][]peerInbound{
		"ne1": {{
			Listen: "::1", Port: 2053, Protocol: "vless", Network: "raw", Security: "reality",
			Target: "ne1.hidenet.xyz:443", Names: []string{"ne1.hidenet.xyz"},
		}},
	}
	sel, ok := p.nodeTarget()
	if !ok || sel.Node != "ne1" || sel.Target.Address != "[::1]:2053" {
		t.Fatalf("expected nodeTarget to resolve despite peer duplicate, ok=%v sel=%+v", ok, sel)
	}
}

func TestBuildPerExitNodeConfigPromotesOrphanedLoopbackAndPreservesDualRole(t *testing.T) {
	k1, _ := ecdh.X25519().GenerateKey(rand.Reader)
	priv1 := base64.RawURLEncoding.EncodeToString(k1.Bytes())
	pub1 := base64.RawURLEncoding.EncodeToString(k1.PublicKey().Bytes())

	transit := &compiledProfile{
		Role:    "transit",
		NodeIDs: []string{"ge4", "ne1"},
		InboundNodeIDs: map[string][]string{
			"tr-ge4":      {"ge4"},
			"tr-ne1-dir":  {"ne1"},
			"tr-ne1-warp": {"ne1"},
		},
		Body: map[string]any{
			"inbounds": []any{
				map[string]any{
					"tag": "tr-ge4", "listen": "::1", "port": float64(2053), "protocol": "vless",
					"streamSettings": map[string]any{
						"network": "raw", "security": "reality",
						"sockopt": map[string]any{"V6Only": true},
						"realitySettings": map[string]any{
							"target": "ge4.surverssss.pro:443", "serverNames": []any{"ge4.surverssss.pro"},
							"shortIds": []any{"82f9a18dc918eccf"}, "privateKey": "<secret:reality_private_key>",
						},
					},
				},
				map[string]any{
					"tag": "tr-ne1-dir", "listen": "2a05:541:176:3a::1", "port": float64(2053), "protocol": "vless",
					"streamSettings": map[string]any{
						"network": "raw", "security": "reality",
						"sockopt": map[string]any{"V6Only": true},
						"realitySettings": map[string]any{
							"target": "[::1]:2053", "serverNames": []any{"ne1.hidenet.xyz"},
							"shortIds": []any{"3aef47f09d948d62"}, "privateKey": "<secret:reality_private_key>",
						},
					},
				},
				map[string]any{
					"tag": "tr-ne1-warp", "listen": "::1", "port": float64(2053), "protocol": "vless",
					"streamSettings": map[string]any{
						"network": "raw", "security": "reality",
						"sockopt": map[string]any{"V6Only": true},
						"realitySettings": map[string]any{
							"target": "ne1.hidenet.xyz:443", "serverNames": []any{"ne1.hidenet.xyz"},
							"shortIds": []any{"2d6a74b813f8fc8e"}, "privateKey": "<secret:reality_private_key>",
						},
					},
				},
			},
			"outbounds": []any{
				map[string]any{"tag": "DIRECT", "protocol": "freedom"},
				map[string]any{"tag": "warp-abc", "protocol": "loopback"},
				map[string]any{"tag": "warp-abc_cf", "protocol": "freedom"},
			},
			"routing": map[string]any{
				"rules": []any{
					map[string]any{"inboundTag": []any{"warp-abc_dispatch"}, "outboundTag": "warp-abc_cf"},
					map[string]any{"inboundTag": []any{"tr-ge4"}, "outboundTag": "DIRECT"},
					map[string]any{"inboundTag": []any{"tr-ne1-dir"}, "outboundTag": "DIRECT"},
					map[string]any{"inboundTag": []any{"tr-ne1-warp"}, "outboundTag": "warp-abc"},
				},
			},
		},
	}

	// 1. GE-4: orphaned ::1:2053 must be promoted to dual-stack "::" with V6Only cleared and NO warp outbounds.
	geCfg, geLive, _, geOutTags, err := buildPerExitNodeConfig(
		"ge4",
		nodeMeta{ID: "ge4", Name: "GE-4", Domain: "ge4.surverssss.pro", IP: "194.87.24.221"},
		transit,
		nil,
		[]activeTransitInbound{{NodeID: "ge4", Port: 2053, ShortID: "82f9a18dc918eccf", PrivateKey: priv1, ClientUUID: "21b88467-4093-4dc4-a9e7-79557ee86c7b"}},
		"21b88467-4093-4dc4-a9e7-79557ee86c7b",
		false,
		clientTransportSpec{Network: "raw"},
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateNoPlaceholders(geCfg); err != nil {
		t.Fatalf("placeholder leaked in GE-4 config: %v", err)
	}
	geIn := geCfg["inbounds"].([]any)[0].(map[string]any)
	if geIn["listen"] != "::" || geIn["tag"] != "exit-GE-4-2053-direct" {
		t.Fatalf("expected GE-4 listen='::' tag='exit-GE-4-2053-direct', got listen=%v tag=%v", geIn["listen"], geIn["tag"])
	}
	if len(geLive) != 1 || geLive[0].PublicKey != pub1 || geLive[0].ClientUUID != "21b88467-4093-4dc4-a9e7-79557ee86c7b" {
		t.Fatalf("GE-4 live credentials mismatch: %+v", geLive)
	}
	if len(geOutTags) != 1 || geOutTags[0] != "DIRECT" {
		t.Fatalf("expected GE-4 to strip unused warp outbounds, got %v", geOutTags)
	}

	// 2. NE-1: dual role keeps public IPv6 + ::1 and includes warp-abc outbounds, and re-applying is idempotent.
	neCfg, neLive, _, neOutTags, err := buildPerExitNodeConfig(
		"ne1",
		nodeMeta{ID: "ne1", Name: "NE-1", Domain: "ne1.hidenet.xyz", IP: "147.45.61.148"},
		transit,
		nil,
		nil,
		"21b88467-4093-4dc4-a9e7-79557ee86c7b",
		false,
		clientTransportSpec{Network: "raw"},
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateNoPlaceholders(neCfg); err != nil {
		t.Fatalf("placeholder leaked in NE-1 config: %v", err)
	}
	if len(neLive) != 2 || len(neOutTags) != 3 {
		t.Fatalf("expected 2 inbounds + 3 outbounds on NE-1, got in=%d out=%v", len(neLive), neOutTags)
	}
	// Re-building with existingCfg must reuse existing inbounds (still 2, exact same public keys!).
	neCfg2, neLive2, _, _, err := buildPerExitNodeConfig(
		"ne1",
		nodeMeta{ID: "ne1", Name: "NE-1", Domain: "ne1.hidenet.xyz", IP: "147.45.61.148"},
		transit,
		neCfg,
		nil,
		"21b88467-4093-4dc4-a9e7-79557ee86c7b",
		false,
		clientTransportSpec{Network: "raw"},
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(neCfg2["inbounds"].([]any)) != 2 || neLive2[0].PublicKey != neLive[0].PublicKey || neLive2[1].PublicKey != neLive[1].PublicKey {
		t.Fatalf("expected idempotent reuse of NE-1 exit inbounds: before=%+v after=%+v", neLive, neLive2)
	}

	// 3. NE-1 in directClientAccess (inject_hosts) mode with raw transport: outer direct inbound binds
	//    dual-stack "::":2053 and chains to inner WARP inbound on 127.0.0.1:12053.
	neDirCfg, neDirLive, _, _, err := buildPerExitNodeConfig(
		"ne1",
		nodeMeta{ID: "ne1", Name: "NE-1", Domain: "ne1.hidenet.xyz", IP: "147.45.61.148"},
		transit,
		neCfg,
		nil,
		"21b88467-4093-4dc4-a9e7-79557ee86c7b",
		true,
		clientTransportSpec{Network: "raw"},
	)
	if err != nil {
		t.Fatal(err)
	}
	dirInbounds := neDirCfg["inbounds"].([]any)
	if len(dirInbounds) != 2 {
		t.Fatalf("expected 2 inbounds in directClientAccess raw mode, got %d", len(dirInbounds))
	}
	var outerDirect, innerWarp map[string]any
	for _, raw := range dirInbounds {
		m := raw.(map[string]any)
		if strings.HasSuffix(stringVal(m["tag"]), "-direct") {
			outerDirect = m
		} else if strings.HasSuffix(stringVal(m["tag"]), "-warp") {
			innerWarp = m
		}
	}
	if outerDirect == nil || innerWarp == nil {
		t.Fatalf("missing direct or warp inbound: %v", dirInbounds)
	}
	if outerDirect["listen"] != "::" || intVal(outerDirect["port"]) != 2053 || realityTargetOf(outerDirect) != "127.0.0.1:12053" {
		t.Fatalf("unexpected outer direct inbound: listen=%v port=%v target=%s", outerDirect["listen"], outerDirect["port"], realityTargetOf(outerDirect))
	}
	if innerWarp["listen"] != "127.0.0.1" || intVal(innerWarp["port"]) != 12053 || realityTargetOf(innerWarp) != "ne1.hidenet.xyz:443" {
		t.Fatalf("unexpected inner warp inbound: listen=%v port=%v target=%s", innerWarp["listen"], innerWarp["port"], realityTargetOf(innerWarp))
	}
	for _, live := range neDirLive {
		if live.Port != 2053 {
			t.Fatalf("expected external Port=2053 for %s, got %d", live.Tag, live.Port)
		}
	}
	// Re-apply again in directClientAccess mode with xhttp entry transport:
	// must add chained client-xhttp-direct + client-xhttp-warp (4 total inbounds) and stay idempotent!
	xhttpSpec := clientTransportSpec{
		Network:       "xhttp",
		SettingsKey:   "xhttpSettings",
		SettingsValue: map[string]any{"mode": "packet-up", "path": "/", "host": ""},
		Path:          "/",
		Fingerprint:   "firefox",
	}
	neXCfg, neXLive, _, _, err := buildPerExitNodeConfig(
		"ne1",
		nodeMeta{ID: "ne1", Name: "NE-1", Domain: "ne1.hidenet.xyz", IP: "147.45.61.148"},
		transit,
		neDirCfg,
		nil,
		"21b88467-4093-4dc4-a9e7-79557ee86c7b",
		true,
		xhttpSpec,
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(neXCfg["inbounds"].([]any)) != 4 {
		t.Fatalf("expected 4 chained inbounds (2 raw transit + 2 xhttp client), got %d", len(neXCfg["inbounds"].([]any)))
	}
	var clientXDirect, clientXWarp activeTransitInbound
	for _, l := range neXLive {
		if l.Port != 2053 {
			t.Fatalf("expected external port 2053 for %s, got %d", l.Tag, l.Port)
		}
		if l.Tag == "exit-NE-1-2053-client-xhttp-direct" {
			clientXDirect = l
		}
		if l.Tag == "exit-NE-1-2053-client-xhttp-warp" {
			clientXWarp = l
		}
	}
	if !clientXDirect.ClientTransport || clientXDirect.Network != "xhttp" || clientXDirect.IsWarp {
		t.Fatalf("bad client-xhttp-direct: %+v", clientXDirect)
	}
	if !clientXWarp.ClientTransport || clientXWarp.Network != "xhttp" || !clientXWarp.IsWarp {
		t.Fatalf("bad client-xhttp-warp: %+v", clientXWarp)
	}
	// Second xhttp apply must be 100% idempotent (still 4 inbounds, exact same public keys).
	neXCfg2, neXLive2, _, _, err := buildPerExitNodeConfig(
		"ne1",
		nodeMeta{ID: "ne1", Name: "NE-1", Domain: "ne1.hidenet.xyz", IP: "147.45.61.148"},
		transit,
		neXCfg,
		nil,
		"21b88467-4093-4dc4-a9e7-79557ee86c7b",
		true,
		xhttpSpec,
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(neXCfg2["inbounds"].([]any)) != 4 || len(neXLive2) != 4 {
		t.Fatalf("xhttp re-apply duplicated inbounds: got %d", len(neXCfg2["inbounds"].([]any)))
	}
	for i := range neXLive {
		if neXLive[i].PublicKey != neXLive2[i].PublicKey {
			t.Fatalf("xhttp re-apply rotated key for %s", neXLive[i].Tag)
		}
	}
}

func TestExtractInjectTopologyAndBuildTemplates(t *testing.T) {
	entryProfile := &compiledProfile{
		Role:    "entry",
		NodeIDs: []string{"ru5"},
		OutboundNodeIDs: map[string][]string{
			"tr-ne1-warp": {"ne1"},
			"tr-ne1-dir":  {"ne1"},
			"tr-ge4-dir":  {"ge4"},
		},
	}
	entryOutbounds := []any{
		map[string]any{
			"tag": "tr-ne1-warp", "protocol": "vless",
			"settings":       map[string]any{"vnext": []any{map[string]any{"address": "ne1.hidenet.xyz", "port": float64(2053)}}},
			"streamSettings": map[string]any{"realitySettings": map[string]any{"serverName": "ne1.hidenet.xyz", "shortId": "sid-warp"}},
		},
		map[string]any{
			"tag": "tr-ne1-dir", "protocol": "vless",
			"settings":       map[string]any{"vnext": []any{map[string]any{"address": "ne1.hidenet.xyz", "port": float64(2053)}}},
			"streamSettings": map[string]any{"realitySettings": map[string]any{"serverName": "ne1.hidenet.xyz", "shortId": "sid-dir"}},
		},
		map[string]any{
			"tag": "tr-ge4-dir", "protocol": "vless",
			"settings":       map[string]any{"vnext": []any{map[string]any{"address": "ge4.surverssss.pro", "port": float64(2053)}}},
			"streamSettings": map[string]any{"realitySettings": map[string]any{"serverName": "ge4.surverssss.pro", "shortId": "sid-ge4"}},
		},
	}
	entryBalancers := []any{
		map[string]any{"tag": "bal-ai", "selector": []any{"tr-ne1-warp"}},
		map[string]any{"tag": "bal-main", "selector": []any{"tr-ne1-dir", "tr-ge4-dir"}},
	}
	entryRules := []any{
		map[string]any{"type": "field", "inboundTag": []any{"entry-1"}, "domain": []any{"geosite:google-gemini", "domain:google.com"}, "balancerTag": "bal-ai"},
		map[string]any{"type": "field", "inboundTag": []any{"entry-1"}, "network": "tcp,udp", "balancerTag": "bal-main"},
	}
	liveExits := map[string][]activeTransitInbound{
		"ne1": {
			{NodeID: "ne1", ProfileUUID: "p-ne1", InboundUUID: "in-ne1-w", Tag: "exit-NE-1-2053-warp", Port: 2053, Network: "raw", ServerName: "ne1.hidenet.xyz", ShortID: "sid-warp", IsWarp: true},
			{NodeID: "ne1", ProfileUUID: "p-ne1", InboundUUID: "in-ne1-d", Tag: "exit-NE-1-2053-direct", Port: 2053, Network: "raw", ServerName: "ne1.hidenet.xyz", ShortID: "sid-dir", IsWarp: false},
			{NodeID: "ne1", ProfileUUID: "p-ne1", InboundUUID: "in-ne1-x-d", Tag: "exit-NE-1-2053-client-xhttp-direct", Port: 2053, Network: "xhttp", ClientTransport: true, ServerName: "ne1.hidenet.xyz", ShortID: "sid-xd", IsWarp: false},
			{NodeID: "ne1", ProfileUUID: "p-ne1", InboundUUID: "in-ne1-x-w", Tag: "exit-NE-1-2053-client-xhttp-warp", Port: 2053, Network: "xhttp", ClientTransport: true, ServerName: "ne1.hidenet.xyz", ShortID: "sid-xw", IsWarp: true},
		},
		"ge4": {
			{NodeID: "ge4", ProfileUUID: "p-ge4", InboundUUID: "in-ge4-d", Tag: "exit-GE-4-2053-direct", Port: 2053, Network: "raw", ServerName: "ge4.surverssss.pro", ShortID: "sid-ge4", IsWarp: false},
			{NodeID: "ge4", ProfileUUID: "p-ge4", InboundUUID: "in-ge4-x-d", Tag: "exit-GE-4-2053-client-xhttp-direct", Port: 2053, Network: "xhttp", ClientTransport: true, ServerName: "ge4.surverssss.pro", ShortID: "sid-gxd", IsWarp: false},
		},
	}
	nodes := map[string]nodeMeta{
		"ne1": {ID: "ne1", Name: "NE-1", Domain: "ne1.hidenet.xyz"},
		"ge4": {ID: "ge4", Name: "GE-4", Domain: "ge4.surverssss.pro"},
	}
	relays := []injectRelayTarget{
		{NodeID: "ru5", NodeName: "RU-5", Address: "ru1.rubube.pro", Port: 443, SNI: "ru1.rubube.pro", Path: "/", ProfileUUID: "p-ru5", InboundUUID: "in-ru5", VlessRouteID: 61061},
	}

	xSpec := clientTransportSpec{Network: "xhttp", Path: "/", Fingerprint: "firefox"}
	exitRoutes := buildExitRouteMap("6eec5da2535abf6bd5ed329bd5c6dd24", entryOutbounds)
	topo := extractInjectTopology(entryProfile, entryOutbounds, entryRules, entryBalancers, liveExits, nodes, relays, xSpec, exitRoutes)
	if len(topo.PrimaryExits) != 2 || len(topo.AIExits) != 1 || len(topo.AIDomains) != 2 || len(topo.Relays) != 1 {
		t.Fatalf("unexpected topology: %+v", topo)
	}
	if !topo.AIExits[0].IsWarp || topo.AIExits[0].InboundUUID != "in-ne1-x-w" || topo.AIExits[0].RelayVlessRoute < 50000 {
		t.Fatalf("expected AI exit to prefer client-xhttp-warp (in-ne1-x-w) with per-exit vlessRoute, got %+v", topo.AIExits[0])
	}
	for _, pe := range topo.PrimaryExits {
		if pe.InboundUUID != "in-ne1-x-d" && pe.InboundUUID != "in-ge4-x-d" {
			t.Fatalf("expected primary direct exit to prefer client-xhttp-direct, got %+v", pe)
		}
		if pe.RelayVlessRoute < 50000 || pe.RelayVlessRoute >= 60000 {
			t.Fatalf("expected primary exit RelayVlessRoute in 50000..59998, got %+v", pe)
		}
	}

	// Full inject_hosts template with default empty balancer settings: must contain D, R, AI_D, AI_R injectHosts + observatory + 4 balancers + loopback rules + RU DNS.
	fullTpl := buildInjectHostsTemplate("6eec5da2535abf6bd5ed329bd5c6dd24", ConfiguratorModeInjectHosts, topo, bundleBalancerSettings{})
	rw := fullTpl["remnawave"].(map[string]any)
	inj := rw["injectHosts"].([]any)
	if len(inj) != 4 {
		t.Fatalf("expected 4 injectHosts groups (D, R, AI_D, AI_R), got %d", len(inj))
	}
	obs := fullTpl["observatory"].(map[string]any)
	if len(obs["subjectSelector"].([]any)) != 4 {
		t.Fatalf("expected 4 observatory selectors, got %v", obs["subjectSelector"])
	}
	routing := fullTpl["routing"].(map[string]any)
	if len(routing["balancers"].([]any)) != 4 {
		t.Fatalf("expected 4 balancers (primary, reserve, ai, ai-reserve), got %d", len(routing["balancers"].([]any)))
	}

	// With custom balancer_settings_json (sampling=3, interval=1m, httpMethod=HEAD, strategy=leastLoad):
	// client template MUST emit burstObservatory with exact pingConfig and apply strategy to balancers!
	customBal := bundleBalancerSettings{
		Strategy: map[string]any{"type": "leastLoad"},
		PingConfig: map[string]any{
			"sampling":     3,
			"interval":     "1m",
			"timeout":      "3s",
			"httpMethod":   "HEAD",
			"destination":  "http://www.gstatic.com/generate_204",
			"connectivity": "https://connectivitycheck.gstatic.com/generate_204",
		},
	}
	customTpl := buildInjectHostsTemplate("7d71cb19e2525212273b902f0638925a", ConfiguratorModeInjectHosts, topo, customBal)
	if _, hasOldObs := customTpl["observatory"]; hasOldObs {
		t.Fatalf("expected burstObservatory instead of legacy observatory when pingConfig is set")
	}
	bo := customTpl["burstObservatory"].(map[string]any)
	pc := bo["pingConfig"].(map[string]any)
	if intVal(pc["sampling"]) != 3 || pc["interval"] != "1m" || pc["httpMethod"] != "HEAD" || pc["timeout"] != "5s" {
		t.Fatalf("burstObservatory pingConfig did not preserve custom settings / 5s AI timeout: %v", pc)
	}
	if _, hasConn := pc["connectivity"]; hasConn {
		t.Fatalf("client burstObservatory must not include direct connectivity probe: %v", pc)
	}
	cBals := customTpl["routing"].(map[string]any)["balancers"].([]any)
	if cBals[0].(map[string]any)["strategy"].(map[string]any)["type"] != "leastLoad" {
		t.Fatalf("expected primary balancer strategy leastLoad, got %v", cBals[0])
	}
	// Single-exit AI balancer should use leastPing and final balancers must never blackhole into axo-block.
	for _, b := range cBals {
		bm := b.(map[string]any)
		if bm["fallbackTag"] == "axo-block" {
			t.Fatalf("final client balancer must not blackhole to axo-block: %v", bm)
		}
		if bm["tag"] == "axo-ai" && bm["strategy"].(map[string]any)["type"] != "leastPing" {
			t.Fatalf("single-exit axo-ai balancer should use leastPing, got %v", bm)
		}
	}

	// Relays-only template (RF cascades): must inject R + AI_R groups, 2 balancers (axo-primary + axo-ai), and AXO-CLIENT-AI rule!
	relayTpl := buildInjectHostsTemplate("6eec5da2535abf6bd5ed329bd5c6dd24", ConfiguratorModeInjectHostsRelays, topo, bundleBalancerSettings{})
	rInj := relayTpl["remnawave"].(map[string]any)["injectHosts"].([]any)
	if len(rInj) != 2 {
		t.Fatalf("expected 2 injectHosts groups (R + AI_R) for relays-only mode with AI pool, got %d", len(rInj))
	}
	rBals := relayTpl["routing"].(map[string]any)["balancers"].([]any)
	if len(rBals) != 2 || rBals[0].(map[string]any)["tag"] != "axo-primary" || rBals[1].(map[string]any)["tag"] != "axo-ai" {
		t.Fatalf("expected axo-primary + axo-ai balancers in relays-only mode, got %v", rBals)
	}
	hasClientAIRule := false
	for _, r := range relayTpl["routing"].(map[string]any)["rules"].([]any) {
		rm := r.(map[string]any)
		if rm["ruleTag"] == "AXO-CLIENT-AI" && rm["balancerTag"] == "axo-ai" {
			hasClientAIRule = true
		}
	}
	if !hasClientAIRule {
		t.Fatalf("expected AXO-CLIENT-AI routing rule in relays-only mode")
	}

	// Server-balancer template: must have NO remnawave.injectHosts and MUST have catch-all outboundTag=proxy.
	srvTpl := buildServerBalancerTemplate()
	if _, hasRW := srvTpl["remnawave"]; hasRW {
		t.Fatalf("server-balancer template must not include remnawave.injectHosts")
	}
	srvRules := srvTpl["routing"].(map[string]any)["rules"].([]any)
	lastRule := srvRules[len(srvRules)-1].(map[string]any)
	if lastRule["outboundTag"] != "proxy" || lastRule["network"] != "tcp,udp" {
		t.Fatalf("server-balancer template missing catch-all proxy rule: %v", lastRule)
	}
}

func TestIPv6CascadePreservesIPv6AddressAndCustomPingConfig(t *testing.T) {
	k, _ := ecdh.X25519().GenerateKey(rand.Reader)
	priv := base64.RawURLEncoding.EncodeToString(k.Bytes())
	entry := &compiledProfile{
		Role:            "entry",
		NodeIDs:         []string{"ru5"},
		OutboundNodeIDs: map[string][]string{"tr-ge4": {"ge4"}},
		Body: map[string]any{
			"outbounds": []any{
				map[string]any{
					"tag":         "tr-ge4",
					"protocol":    "vless",
					"sendThrough": "2a04:bac0:2000:4a0::1",
					"settings": map[string]any{
						"vnext": []any{map[string]any{"address": "<auto>", "port": float64(2053), "users": []any{map[string]any{"id": "<auto>"}}}},
					},
					"streamSettings": map[string]any{
						"network":         "raw",
						"security":        "reality",
						"realitySettings": map[string]any{"serverName": "ge4.surverssss.pro", "shortId": "82f9a18dc918eccf"},
					},
				},
			},
			"routing": map[string]any{
				"balancers": []any{map[string]any{"tag": "bal-1", "selector": []any{"tr-ge4"}, "strategy": map[string]any{"type": "random"}}},
				"rules":     []any{map[string]any{"type": "field", "inboundTag": []any{"in-1"}, "network": "tcp,udp", "balancerTag": "bal-1"}},
			},
		},
	}
	active := map[string][]activeTransitInbound{
		"ge4": {{NodeID: "ge4", Tag: "exit-GE-4-2053-direct", Port: 2053, ServerName: "ge4.surverssss.pro", ShortID: "82f9a18dc918eccf", PrivateKey: priv, ClientUUID: "21b88467-4093-4dc4-a9e7-79557ee86c7b"}},
	}
	nodes := map[string]nodeMeta{
		"ge4": {ID: "ge4", Name: "GE-4", IP: "194.87.24.221", IPv6: "2a12:bec4:1460:468::2", Domain: "ge4.surverssss.pro"},
	}
	outs, _, bals, _, err := rebindTransitOutbounds(entry, nil, active, nodes)
	if err != nil {
		t.Fatal(err)
	}
	vnext := outs[0].(map[string]any)["settings"].(map[string]any)["vnext"].([]any)[0].(map[string]any)
	if vnext["address"] != "2a12:bec4:1460:468::2" {
		t.Fatalf("expected IPv6 dial address 2a12:bec4:1460:468::2 when sendThrough is IPv6, got %v", vnext["address"])
	}
	rs := outs[0].(map[string]any)["streamSettings"].(map[string]any)["realitySettings"].(map[string]any)
	if rs["serverName"] != "ge4.surverssss.pro" {
		t.Fatalf("expected TLS SNI to stay ge4.surverssss.pro, got %v", rs["serverName"])
	}

	balCfg := bundleBalancerSettings{
		Strategy:   map[string]any{"type": "leastPing"},
		PingConfig: map[string]any{"sampling": 3, "interval": "1m", "timeout": "3s", "httpMethod": "HEAD"},
	}
	bals = applyBundleBalancerStrategy(bals, balCfg)
	if bals[0].(map[string]any)["strategy"].(map[string]any)["type"] != "leastPing" {
		t.Fatalf("expected bundle strategy leastPing applied, got %v", bals[0])
	}
	pc, explicit := resolveBundlePingConfig(entry, balCfg)
	if !explicit || intVal(pc["sampling"]) != 3 {
		t.Fatalf("expected explicit sampling=3, got explicit=%v pc=%v", explicit, pc)
	}
	frag := map[string]any{
		"inbounds":            []any{map[string]any{"tag": "in-1", "listen": "0.0.0.0", "port": 443, "protocol": "vless"}},
		"outbounds":           outs,
		"routing":             map[string]any{"rules": []any{}, "balancers": bals},
		"burstObservatory":    map[string]any{"pingConfig": pc},
		"_explicitPingConfig": true,
	}
	merged, _, err := mergeSharedEntryConfig(nil, frag, "ru1.rubube.pro", "in-1", 443, "61495")
	if err != nil {
		t.Fatal(err)
	}
	mergedDNS := merged["dns"].(map[string]any)
	if mergedDNS["queryStrategy"] != "UseIP" {
		t.Fatalf("expected entry DNS queryStrategy UseIP for IPv6 cascades, got %v", mergedDNS["queryStrategy"])
	}
	mergedPC := merged["burstObservatory"].(map[string]any)["pingConfig"].(map[string]any)
	if intVal(mergedPC["sampling"]) != 3 || mergedPC["interval"] != "1m" || mergedPC["httpMethod"] != "HEAD" {
		t.Fatalf("expected merged burstObservatory pingConfig sampling=3/1m/HEAD, got %v", mergedPC)
	}
}

func TestBuildPerExitNodeConfigOrdersWarpPsiphonDispatchRulesCorrectly(t *testing.T) {
	// Even when existingCfg has reversed (broken) _dispatch rules with catch-all _cf FIRST,
	// buildPerExitNodeConfig MUST heal them into strict order:
	//   [0] google/gemini UDP -> _udp_block
	//   [1] google/gemini TCP -> _psiphon (with gemini domains)
	//   [2] catch-all _dispatch -> _cf
	transit := &compiledProfile{
		Role:    "transit",
		NodeIDs: []string{"ne1"},
		InboundNodeIDs: map[string][]string{
			"tr-ne1-warp": {"ne1"},
		},
		Body: map[string]any{
			"inbounds": []any{
				map[string]any{
					"tag": "tr-ne1-warp", "listen": "::", "port": float64(2053), "protocol": "vless",
					"streamSettings": map[string]any{
						"network": "raw", "security": "reality",
						"realitySettings": map[string]any{
							"target": "ne1.hidenet.xyz:443", "serverNames": []any{"ne1.hidenet.xyz"},
							"shortIds": []any{"2d6a74b813f8fc8e"}, "privateKey": "<secret:reality_private_key>",
						},
					},
				},
			},
			"outbounds": []any{
				map[string]any{"tag": "DIRECT", "protocol": "freedom"},
				map[string]any{"tag": "warp-ai", "protocol": "loopback"},
				map[string]any{"tag": "warp-ai_cf", "protocol": "freedom"},
				map[string]any{"tag": "warp-ai_psiphon", "protocol": "socks"},
				map[string]any{"tag": "warp-ai_udp_block", "protocol": "blackhole"},
			},
			"routing": map[string]any{
				"rules": []any{
					map[string]any{"type": "field", "inboundTag": []any{"warp-ai_dispatch"}, "domain": []any{"domain:google.com"}, "network": "udp", "outboundTag": "warp-ai_udp_block"},
					map[string]any{"type": "field", "inboundTag": []any{"warp-ai_dispatch"}, "domain": []any{"domain:google.com"}, "network": "tcp", "outboundTag": "warp-ai_psiphon"},
					map[string]any{"type": "field", "inboundTag": []any{"warp-ai_dispatch"}, "outboundTag": "warp-ai_cf"},
					map[string]any{"type": "field", "inboundTag": []any{"tr-ne1-warp"}, "network": "tcp,udp", "outboundTag": "warp-ai"},
				},
			},
		},
	}
	brokenExisting := map[string]any{
		"inbounds": []any{},
		"outbounds": []any{
			map[string]any{"tag": "DIRECT", "protocol": "freedom"},
		},
		"routing": map[string]any{
			"rules": []any{
				// Broken order from earlier version: catch-all _cf first!
				map[string]any{"type": "field", "inboundTag": []any{"warp-ai_dispatch"}, "outboundTag": "warp-ai_cf"},
				map[string]any{"type": "field", "inboundTag": []any{"warp-ai_dispatch"}, "domain": []any{"domain:google.com"}, "network": "tcp", "outboundTag": "warp-ai_psiphon"},
			},
		},
	}

	cfg, _, _, _, err := buildPerExitNodeConfig(
		"ne1",
		nodeMeta{ID: "ne1", Name: "NE-1", Domain: "ne1.hidenet.xyz", IP: "147.45.61.148"},
		transit,
		brokenExisting,
		nil,
		"21b88467-4093-4dc4-a9e7-79557ee86c7b",
		true,
		clientTransportSpec{Network: "xhttp", Path: "/", Fingerprint: "firefox"},
	)
	if err != nil {
		t.Fatal(err)
	}
	rules := cfg["routing"].(map[string]any)["rules"].([]any)
	if len(rules) < 3 {
		t.Fatalf("expected >=3 rules, got %d", len(rules))
	}
	r0 := rules[0].(map[string]any)
	r1 := rules[1].(map[string]any)
	r2 := rules[2].(map[string]any)
	if r0["outboundTag"] != "warp-ai_udp_block" || r1["outboundTag"] != "warp-ai_psiphon" || r2["outboundTag"] != "warp-ai_cf" {
		t.Fatalf("WARP dispatch rules in wrong order: [0]=%v [1]=%v [2]=%v", r0["outboundTag"], r1["outboundTag"], r2["outboundTag"])
	}
	psiphonDoms := sliceStrings(r1["domain"])
	foundGemini := false
	for _, d := range psiphonDoms {
		if d == "domain:gemini.google.com" {
			foundGemini = true
		}
	}
	if !foundGemini {
		t.Fatalf("expected psiphon dispatch rule to include domain:gemini.google.com, got %v", psiphonDoms)
	}
}

func TestApplyBundleBalancerStrategyProtectsSingleMemberPoolFromFailClosed(t *testing.T) {
	balancers := []any{
		map[string]any{
			"tag":         "bal-ai-single",
			"selector":    []any{"transit-ne1-ai"},
			"fallbackTag": "AXOTTLE_FAIL_CLOSED",
			"strategy":    map[string]any{"type": "leastLoad"},
		},
		map[string]any{
			"tag":         "bal-eu-multi",
			"selector":    []any{"transit-ge4", "transit-ne1", "transit-po1"},
			"fallbackTag": "AXOTTLE_FAIL_CLOSED",
			"strategy":    map[string]any{"type": "leastPing"},
		},
	}
	cfg := bundleBalancerSettings{
		Strategy: map[string]any{
			"type": "leastLoad",
			"settings": map[string]any{
				"expected": 1,
				"maxRTT":   "1s",
			},
		},
	}
	got := applyBundleBalancerStrategy(balancers, cfg)
	if len(got) != 2 {
		t.Fatalf("expected 2 balancers, got %d", len(got))
	}
	single := got[0].(map[string]any)
	if st := single["strategy"].(map[string]any); st["type"] != "leastPing" {
		t.Fatalf("single-member balancer should fall back to leastPing, got %+v", st)
	}
	if single["fallbackTag"] != "transit-ne1-ai" {
		t.Fatalf("single-member balancer should use sole outbound as fallbackTag, got %v", single["fallbackTag"])
	}
	multi := got[1].(map[string]any)
	if st := multi["strategy"].(map[string]any); st["type"] != "leastLoad" {
		t.Fatalf("multi-member balancer should keep configured leastLoad, got %+v", st)
	}
	if multi["fallbackTag"] != "AXOTTLE_FAIL_CLOSED" {
		t.Fatalf("multi-member balancer should keep AXOTTLE_FAIL_CLOSED, got %v", multi["fallbackTag"])
	}
}

func TestBuildPerExitNodeConfigPreservesAndSelfHealsWarpDispatchAcrossMultipleFlows(t *testing.T) {
	// Flow 2 (TEST #3) reuses NE-1's existing exit-NE-1-2053-warp (owned by Flow 1's warp-flow1 prefix)
	// while Flow 2's compiled transit profile uses warp-flow2 prefix AND existingCfg has already lost
	// its _dispatch rules (exact production bug observed on axottle-exit-NE-1).
	flow2Transit := &compiledProfile{
		Role:    "transit",
		NodeIDs: []string{"ne1"},
		InboundNodeIDs: map[string][]string{
			"tr-ne1-flow2-warp": {"ne1"},
		},
		Body: map[string]any{
			"inbounds": []any{
				map[string]any{
					"tag": "tr-ne1-flow2-warp", "listen": "::", "port": float64(2053), "protocol": "vless",
					"streamSettings": map[string]any{
						"network": "raw", "security": "reality",
						"realitySettings": map[string]any{
							"target": "ne1.hidenet.xyz:443", "serverNames": []any{"ne1.hidenet.xyz"},
							"shortIds": []any{"aaaaaaaaaaaaaaaa"}, "privateKey": "<secret:reality_private_key>",
						},
					},
				},
			},
			"outbounds": []any{
				map[string]any{"tag": "DIRECT", "protocol": "freedom"},
				map[string]any{"tag": "warp-flow2", "protocol": "loopback"},
				map[string]any{"tag": "warp-flow2_cf", "protocol": "freedom"},
				map[string]any{"tag": "warp-flow2_psiphon", "protocol": "socks"},
				map[string]any{"tag": "warp-flow2_udp_block", "protocol": "blackhole"},
			},
			"routing": map[string]any{
				"rules": []any{
					map[string]any{"type": "field", "inboundTag": []any{"warp-flow2_dispatch"}, "domain": []any{"domain:google.com"}, "network": "udp", "outboundTag": "warp-flow2_udp_block"},
					map[string]any{"type": "field", "inboundTag": []any{"warp-flow2_dispatch"}, "domain": []any{"domain:google.com"}, "network": "tcp", "outboundTag": "warp-flow2_psiphon"},
					map[string]any{"type": "field", "inboundTag": []any{"warp-flow2_dispatch"}, "outboundTag": "warp-flow2_cf"},
					map[string]any{"type": "field", "inboundTag": []any{"tr-ne1-flow2-warp"}, "network": "tcp,udp", "outboundTag": "warp-flow2"},
				},
			},
		},
	}

	priv1, sid1, err := generateRealityCredentials()
	if err != nil {
		t.Fatal(err)
	}
	priv2, sid2, err := generateRealityCredentials()
	if err != nil {
		t.Fatal(err)
	}
	brokenExisting := map[string]any{
		"inbounds": []any{
			map[string]any{
				"tag": "exit-NE-1-2053-direct", "listen": "::", "port": float64(2053), "protocol": "vless",
				"streamSettings": map[string]any{
					"network": "raw", "security": "reality",
					"realitySettings": map[string]any{"target": "127.0.0.1:12053", "serverNames": []any{"ne1.hidenet.xyz"}, "privateKey": priv1, "shortIds": []any{sid1}},
				},
			},
			map[string]any{
				"tag": "exit-NE-1-2053-warp", "listen": "127.0.0.1", "port": float64(12053), "protocol": "vless",
				"streamSettings": map[string]any{
					"network": "raw", "security": "reality",
					"realitySettings": map[string]any{"target": "ne1.hidenet.xyz:443", "serverNames": []any{"ne1.hidenet.xyz"}, "privateKey": priv2, "shortIds": []any{sid2}},
				},
			},
		},
		"outbounds": []any{
			map[string]any{"tag": "DIRECT", "protocol": "freedom"},
			map[string]any{"tag": "warp-flow1", "protocol": "loopback", "settings": map[string]any{"inboundTag": "warp-flow1_dispatch"}},
			map[string]any{"tag": "warp-flow1_cf", "protocol": "freedom"},
			map[string]any{"tag": "warp-flow1_psiphon", "protocol": "socks"},
			map[string]any{"tag": "warp-flow1_udp_block", "protocol": "blackhole"},
		},
		"routing": map[string]any{
			// Note: warp-flow1_dispatch rules are MISSING (wiped by earlier bug)!
			"rules": []any{
				map[string]any{"type": "field", "inboundTag": []any{"exit-NE-1-2053-warp"}, "network": "tcp,udp", "outboundTag": "warp-flow1"},
				map[string]any{"type": "field", "inboundTag": []any{"exit-NE-1-2053-direct"}, "outboundTag": "DIRECT"},
			},
		},
	}

	cfg, _, _, _, err := buildPerExitNodeConfig(
		"ne1",
		nodeMeta{ID: "ne1", Name: "NE-1", Domain: "ne1.hidenet.xyz", IP: "147.45.61.148"},
		flow2Transit,
		brokenExisting,
		nil,
		"21b88467-4093-4dc4-a9e7-79557ee86c7b",
		false, // inject_hosts_relays mode!
		clientTransportSpec{Network: "xhttp", Path: "/", Fingerprint: "firefox"},
	)
	if err != nil {
		t.Fatal(err)
	}
	rules := cfg["routing"].(map[string]any)["rules"].([]any)
	if len(rules) < 5 {
		t.Fatalf("expected >=5 rules (3 self-healed dispatch + 2 inbound rules), got %d: %+v", len(rules), rules)
	}
	r0 := rules[0].(map[string]any)
	r1 := rules[1].(map[string]any)
	r2 := rules[2].(map[string]any)
	if r0["outboundTag"] != "warp-flow1_udp_block" || r1["outboundTag"] != "warp-flow1_psiphon" || r2["outboundTag"] != "warp-flow1_cf" {
		t.Fatalf("self-healed warp-flow1 dispatch rules wrong: [0]=%v [1]=%v [2]=%v", r0["outboundTag"], r1["outboundTag"], r2["outboundTag"])
	}
	if !slices.Contains(sliceStrings(r1["inboundTag"]), "warp-flow1_dispatch") {
		t.Fatalf("expected inboundTag warp-flow1_dispatch, got %v", r1["inboundTag"])
	}
}

func TestMergeSharedEntryConfigPreservesPerExitVlessRoutesAndExpandsAI(t *testing.T) {
	outs := []any{
		map[string]any{"tag": "DIRECT", "protocol": "freedom"},
		map[string]any{"tag": "transit-member-eu-ge4", "protocol": "vless"},
		map[string]any{"tag": "transit-member-ai-ne1", "protocol": "vless"},
	}
	exitRoutes := buildExitRouteMap("7d71cb19e2525212273b902f0638925a", outs)
	baseRules := []any{
		map[string]any{"type": "field", "inboundTag": []any{"entry-3"}, "domain": []any{"geosite:google-gemini", "domain:google.com"}, "balancerTag": "bal-ai"},
		map[string]any{"type": "field", "inboundTag": []any{"entry-3"}, "network": "tcp,udp", "balancerTag": "bal-eu"},
	}
	nodeRules := appendPerExitVlessRouteRules(baseRules, "entry-3", outs, exitRoutes)
	frag := map[string]any{
		"inbounds": []any{
			map[string]any{"tag": "entry-3", "listen": "0.0.0.0", "port": float64(443), "protocol": "vless", "streamSettings": map[string]any{"network": "xhttp", "security": "reality", "realitySettings": map[string]any{"target": "ru1.rubube.pro:8443", "serverNames": []any{"ru1.rubube.pro"}}}},
		},
		"outbounds": outs,
		"routing": map[string]any{
			"rules": nodeRules,
			"balancers": []any{
				map[string]any{"tag": "bal-ai", "selector": []any{"transit-member-ai-ne1"}},
				map[string]any{"tag": "bal-eu", "selector": []any{"transit-member-eu-ge4"}},
			},
		},
	}

	merged, _, err := mergeSharedEntryConfig(nil, frag, "ru1.rubube.pro", "entry-3", 443, "61495")
	if err != nil {
		t.Fatal(err)
	}
	rules := merged["routing"].(map[string]any)["rules"].([]any)
	foundPerExitGE4 := false
	foundPerExitNE1 := false
	foundExpandedAI := false
	for _, r := range rules {
		rm := r.(map[string]any)
		if rm["outboundTag"] == "transit-member-eu-ge4" && rm["vlessRoute"] == fmt.Sprintf("%d", exitRoutes["transit-member-eu-ge4"]) {
			foundPerExitGE4 = true
		}
		if rm["outboundTag"] == "transit-member-ai-ne1" && rm["vlessRoute"] == fmt.Sprintf("%d", exitRoutes["transit-member-ai-ne1"]) {
			foundPerExitNE1 = true
		}
		if rm["balancerTag"] == "bal-ai" && rm["vlessRoute"] == "61495" {
			doms := sliceStrings(rm["domain"])
			if slices.Contains(doms, "domain:gemini.google.com") && slices.Contains(doms, "full:appsgenaiserver-pa.clients6.google.com") {
				foundExpandedAI = true
			}
		}
	}
	if !foundPerExitGE4 || !foundPerExitNE1 || !foundExpandedAI {
		t.Fatalf("missing expected rules: ge4=%v ne1=%v ai=%v rules=%+v", foundPerExitGE4, foundPerExitNE1, foundExpandedAI, rules)
	}
	// Idempotent re-apply must produce exact same rule count.
	again, _, err := mergeSharedEntryConfig(merged, frag, "ru1.rubube.pro", "entry-3", 443, "61495")
	if err != nil {
		t.Fatal(err)
	}
	if len(again["routing"].(map[string]any)["rules"].([]any)) != len(rules) {
		t.Fatalf("re-apply duplicated rules: got %d want %d", len(again["routing"].(map[string]any)["rules"].([]any)), len(rules))
	}
}

func TestResolveSafeEntryPortAvoidsNginxAndReusesExitPort(t *testing.T) {
	po1Meta := nodeMeta{ID: "po1", Name: "PO-1", IP: "201.58.139.6", Domain: "po1.surverssss.pro"}
	po1ExitCfg := map[string]any{
		"inbounds": []any{
			map[string]any{
				"tag":    "exit-PO-1-2053-direct",
				"listen": "::",
				"port":   float64(2053),
				"streamSettings": map[string]any{
					"realitySettings": map[string]any{"target": "127.0.0.1:12053"},
				},
			},
			map[string]any{
				"tag":    "exit-PO-1-2053-client-xhttp-direct",
				"listen": "127.0.0.1",
				"port":   float64(12053),
				"streamSettings": map[string]any{
					"realitySettings": map[string]any{"target": "po1.surverssss.pro:443"},
				},
			},
		},
	}

	// Case 1: config signal alone (no agent inspect) detects 443 is SelfSteal -> reuses 2053.
	port, reason := resolveSafeEntryPort(443, po1ExitCfg, po1Meta, nil)
	if port != 2053 || reason != "reused_existing_xray_port" {
		t.Fatalf("expected port 2053 (reused_existing_xray_port), got %d (%s)", port, reason)
	}

	// Case 2: live listener.inspect shows nginx on 443 & 8443, xray on 2053 -> reuses 2053.
	inspected := map[int]portInspectState{
		443:  {OccupiedByOther: true},
		2053: {OwnedByXray: true},
		8443: {OccupiedByOther: true},
		9443: {Free: true},
	}
	port, reason = resolveSafeEntryPort(443, po1ExitCfg, po1Meta, inspected)
	if port != 2053 || reason != "reused_existing_xray_port" {
		t.Fatalf("expected port 2053 with inspect, got %d (%s)", port, reason)
	}

	// Case 3: fresh node (no existing Xray profile) with nginx on 443 & 2053 & 8443 -> picks 9443.
	freshInspect := map[int]portInspectState{
		443:  {OccupiedByOther: true},
		2053: {OccupiedByOther: true},
		8443: {OccupiedByOther: true},
		9443: {Free: true},
	}
	port, reason = resolveSafeEntryPort(443, nil, po1Meta, freshInspect)
	if port != 9443 || reason != "avoided_occupied_port" {
		t.Fatalf("expected free port 9443, got %d (%s)", port, reason)
	}

	// Case 4: RU-5 style node where Xray owns 443 -> keeps 443 untouched!
	ru5Inspect := map[int]portInspectState{
		443:  {OwnedByXray: true},
		8443: {OccupiedByOther: true},
	}
	port, reason = resolveSafeEntryPort(443, nil, nodeMeta{Name: "RU-5", Domain: "ru1.rubube.pro"}, ru5Inspect)
	if port != 443 || reason != "" {
		t.Fatalf("expected RU-5 to keep 443, got %d (%s)", port, reason)
	}
}

func TestMultiRoleNodeCoexistenceEntryAndExitRoundTrip(t *testing.T) {
	privExit1, sidExit1, err := generateRealityCredentials()
	if err != nil {
		t.Fatal(err)
	}
	privExit2, sidExit2, err := generateRealityCredentials()
	if err != nil {
		t.Fatal(err)
	}
	privEntry, sidEntry, err := generateRealityCredentials()
	if err != nil {
		t.Fatal(err)
	}

	// Start with live axottle-exit-PO-1 (from Auto Flow).
	po1ExitCfg := map[string]any{
		"log": map[string]any{"loglevel": "info"},
		"inbounds": []any{
			map[string]any{
				"tag":      "exit-PO-1-2053-direct",
				"listen":   "::",
				"port":     float64(2053),
				"protocol": "vless",
				"settings": map[string]any{"clients": []any{map[string]any{"id": "21b88467-4093-4dc4-a9e7-79557ee86c7b", "flow": "xtls-rprx-vision"}}, "decryption": "none"},
				"streamSettings": map[string]any{
					"network":  "raw",
					"security": "reality",
					"realitySettings": map[string]any{
						"target":      "127.0.0.1:12053",
						"privateKey":  privExit1,
						"shortIds":    []any{sidExit1},
						"serverNames": []any{"po1.surverssss.pro"},
					},
				},
			},
			map[string]any{
				"tag":      "exit-PO-1-2053-client-xhttp-direct",
				"listen":   "127.0.0.1",
				"port":     float64(12053),
				"protocol": "vless",
				"settings": map[string]any{"clients": []any{}, "decryption": "none"},
				"streamSettings": map[string]any{
					"network":       "xhttp",
					"security":      "reality",
					"xhttpSettings": map[string]any{"path": "/", "mode": "auto"},
					"realitySettings": map[string]any{
						"target":      "po1.surverssss.pro:443",
						"privateKey":  privExit2,
						"shortIds":    []any{sidExit2},
						"serverNames": []any{"po1.surverssss.pro"},
					},
				},
			},
		},
		"outbounds": []any{
			map[string]any{"tag": "DIRECT", "protocol": "freedom", "settings": map[string]any{"domainStrategy": "ForceIPv4"}},
		},
		"routing": map[string]any{
			"domainStrategy": "IPIfNonMatch",
			"rules": []any{
				map[string]any{"type": "field", "inboundTag": []any{"exit-PO-1-2053-direct"}, "outboundTag": "DIRECT"},
				map[string]any{"type": "field", "inboundTag": []any{"exit-PO-1-2053-client-xhttp-direct"}, "outboundTag": "DIRECT"},
			},
		},
	}

	// Step 1: Apply standalone direct Poland Flow onto PO-1 (chained onto existing Xray port 2053).
	polandFrag := map[string]any{
		"inbounds": []any{
			map[string]any{
				"tag":      "entry-poland",
				"listen":   "0.0.0.0",
				"port":     float64(2053),
				"protocol": "vless",
				"settings": map[string]any{"clients": []any{}, "decryption": "none"},
				"streamSettings": map[string]any{
					"network":       "xhttp",
					"security":      "reality",
					"xhttpSettings": map[string]any{"path": "/", "mode": "auto"},
					"realitySettings": map[string]any{
						"target":      "po1.surverssss.pro:443",
						"privateKey":  privEntry,
						"shortIds":    []any{sidEntry},
						"serverNames": []any{"po1.surverssss.pro"},
					},
				},
			},
		},
		"outbounds": []any{
			map[string]any{"tag": "DIRECT", "protocol": "freedom", "settings": map[string]any{"domainStrategy": "ForceIPv4"}},
		},
		"routing": map[string]any{
			"rules": []any{
				map[string]any{"type": "field", "inboundTag": []any{"entry-poland"}, "network": "tcp,udp", "outboundTag": "DIRECT"},
			},
		},
	}

	merged, activeTag, err := mergeSharedEntryConfig(po1ExitCfg, polandFrag, "po1.surverssss.pro", "entry-poland", 2053, "62345")
	if err != nil {
		t.Fatal(err)
	}
	if activeTag != "entry-poland" {
		t.Fatalf("expected activeTag entry-poland, got %s", activeTag)
	}

	// Verify 3-hop REALITY chain on port 2053:
	// exit-PO-1-2053-direct (::2053 -> 127.0.0.1:12053)
	// exit-PO-1-2053-client-xhttp-direct (127.0.0.1:12053 -> 127.0.0.1:12054)
	// entry-poland (127.0.0.1:12054 -> po1.surverssss.pro:443)
	inByTag := map[string]map[string]any{}
	for _, item := range sliceAny(merged["inbounds"]) {
		m := item.(map[string]any)
		inByTag[stringVal(m["tag"])] = m
	}
	if len(inByTag) != 3 {
		t.Fatalf("expected 3 inbounds, got %d: %+v", len(inByTag), merged["inbounds"])
	}
	if stringVal(inByTag["exit-PO-1-2053-direct"]["listen"]) != "::" || intVal(inByTag["exit-PO-1-2053-direct"]["port"]) != 2053 {
		t.Fatalf("outer exit inbound mutated: %+v", inByTag["exit-PO-1-2053-direct"])
	}
	if realityTargetOf(inByTag["exit-PO-1-2053-client-xhttp-direct"]) != "127.0.0.1:12054" {
		t.Fatalf("expected middle exit inbound to chain to 127.0.0.1:12054, got %s", realityTargetOf(inByTag["exit-PO-1-2053-client-xhttp-direct"]))
	}
	if stringVal(inByTag["entry-poland"]["listen"]) != "127.0.0.1" || intVal(inByTag["entry-poland"]["port"]) != 12054 {
		t.Fatalf("expected entry-poland on 127.0.0.1:12054, got %+v", inByTag["entry-poland"])
	}
	if realityTargetOf(inByTag["entry-poland"]) != "po1.surverssss.pro:443" {
		t.Fatalf("expected entry-poland fallback po1.surverssss.pro:443, got %s", realityTargetOf(inByTag["entry-poland"]))
	}

	// Verify both exit rules, vlessRoute entry rule, AND non-vlessRoute DIRECT fallback rule exist.
	hasExitRule := false
	hasVlessRouteRule := false
	hasDirectFallback := false
	for _, r := range sliceAny(merged["routing"].(map[string]any)["rules"]) {
		rm := r.(map[string]any)
		inTags := sliceStrings(rm["inboundTag"])
		if slices.Contains(inTags, "exit-PO-1-2053-direct") && rm["outboundTag"] == "DIRECT" {
			hasExitRule = true
		}
		if slices.Contains(inTags, "entry-poland") && rm["vlessRoute"] == "62345" && rm["outboundTag"] == "DIRECT" {
			hasVlessRouteRule = true
		}
		if slices.Contains(inTags, "entry-poland") && stringVal(rm["vlessRoute"]) == "" && rm["outboundTag"] == "DIRECT" {
			hasDirectFallback = true
		}
	}
	if !hasExitRule || !hasVlessRouteRule || !hasDirectFallback {
		t.Fatalf("missing routing rules: exit=%v vlessRoute=%v fallback=%v", hasExitRule, hasVlessRouteRule, hasDirectFallback)
	}

	// Step 2: Re-apply Poland Flow (idempotency check — must NOT add a 4th inbound!).
	mergedAgain, activeTag2, err := mergeSharedEntryConfig(merged, polandFrag, "po1.surverssss.pro", "entry-poland", 2053, "62345")
	if err != nil {
		t.Fatal(err)
	}
	if activeTag2 != "entry-poland" || len(sliceAny(mergedAgain["inbounds"])) != 3 {
		t.Fatalf("idempotent re-apply broke inbounds: tag=%s count=%d", activeTag2, len(sliceAny(mergedAgain["inbounds"])))
	}

	// Step 3: Re-apply Auto Flow (buildPerExitNodeConfig) onto the combined profile —
	// MUST keep entry-poland chained at 127.0.0.1:12054 with its keys, rules, and DNS intact!
	transitProf := &compiledProfile{
		Role:           "transit",
		NodeIDs:        []string{"po1"},
		InboundNodeIDs: map[string][]string{"transit-auto-1": {"po1"}},
		Body: map[string]any{
			"inbounds": []any{
				map[string]any{
					"tag":      "transit-auto-1",
					"listen":   "::",
					"port":     float64(2053),
					"protocol": "vless",
					"streamSettings": map[string]any{
						"network":         "raw",
						"security":        "reality",
						"realitySettings": map[string]any{"serverNames": []any{"po1.surverssss.pro"}},
					},
				},
			},
			"outbounds": []any{map[string]any{"tag": "DIRECT", "protocol": "freedom"}},
			"routing": map[string]any{
				"rules": []any{map[string]any{"type": "field", "inboundTag": []any{"transit-auto-1"}, "outboundTag": "DIRECT"}},
			},
		},
	}
	rebuilt, activeExits, _, _, err := buildPerExitNodeConfig(
		"po1",
		nodeMeta{ID: "po1", Name: "PO-1", IP: "201.58.139.6", Domain: "po1.surverssss.pro"},
		transitProf,
		mergedAgain,
		nil,
		"21b88467-4093-4dc4-a9e7-79557ee86c7b",
		true,
		clientTransportSpec{Network: "xhttp", SettingsKey: "xhttpSettings", SettingsValue: map[string]any{"path": "/", "mode": "auto"}, Path: "/", Fingerprint: "firefox"},
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(activeExits) != 2 {
		t.Fatalf("expected 2 exit activeTransitInbounds (excluding entry-poland), got %d", len(activeExits))
	}
	rebuiltByTag := map[string]map[string]any{}
	for _, item := range sliceAny(rebuilt["inbounds"]) {
		m := item.(map[string]any)
		rebuiltByTag[stringVal(m["tag"])] = m
	}
	if len(rebuiltByTag) != 3 {
		t.Fatalf("expected 3 inbounds after Auto re-apply, got %d: %+v", len(rebuiltByTag), rebuilt["inbounds"])
	}
	if rebuiltByTag["entry-poland"] == nil {
		t.Fatal("Auto re-apply dropped entry-poland inbound!")
	}
	if intVal(rebuiltByTag["entry-poland"]["port"]) != 12054 || realityTargetOf(rebuiltByTag["entry-poland"]) != "po1.surverssss.pro:443" {
		t.Fatalf("Auto re-apply broke entry-poland chain: %+v", rebuiltByTag["entry-poland"])
	}
	if realityTargetOf(rebuiltByTag["exit-PO-1-2053-client-xhttp-direct"]) != "127.0.0.1:12054" {
		t.Fatalf("Auto re-apply broke exit->entry link: %s", realityTargetOf(rebuiltByTag["exit-PO-1-2053-client-xhttp-direct"]))
	}
	// Verify entry-poland privateKey & clients:[] were NOT overwritten by transit credentials!
	entryRS := rebuiltByTag["entry-poland"]["streamSettings"].(map[string]any)["realitySettings"].(map[string]any)
	if stringVal(entryRS["privateKey"]) != privEntry {
		t.Fatalf("Auto re-apply rotated entry-poland privateKey!")
	}
	if len(sliceAny(rebuiltByTag["entry-poland"]["settings"].(map[string]any)["clients"])) != 0 {
		t.Fatalf("Auto re-apply injected transit client into entry-poland!")
	}
	// Verify entry-poland routing rule and DNS survived Auto re-apply.
	foundEntryRule := false
	for _, r := range sliceAny(rebuilt["routing"].(map[string]any)["rules"]) {
		rm := r.(map[string]any)
		if slices.Contains(sliceStrings(rm["inboundTag"]), "entry-poland") && rm["vlessRoute"] == "62345" {
			foundEntryRule = true
		}
	}
	if !foundEntryRule {
		t.Fatal("Auto re-apply dropped entry-poland vlessRoute rule!")
	}
	if rebuilt["dns"] == nil {
		t.Fatal("Auto re-apply dropped dns section!")
	}
}

func TestMergeSharedEntryConfigPreservesWarpExitOutboundsAndDispatchRules(t *testing.T) {
	privExit, sidExit, _ := generateRealityCredentials()
	privEntry, sidEntry, _ := generateRealityCredentials()

	ne1WarpCfg := map[string]any{
		"inbounds": []any{
			map[string]any{
				"tag":      "exit-NE-1-2053-warp",
				"listen":   "::",
				"port":     float64(2053),
				"protocol": "vless",
				"streamSettings": map[string]any{
					"network":         "raw",
					"security":        "reality",
					"realitySettings": map[string]any{"target": "ne1.hidenet.xyz:443", "privateKey": privExit, "shortIds": []any{sidExit}},
				},
			},
		},
		"outbounds": []any{
			map[string]any{"tag": "DIRECT", "protocol": "freedom"},
			map[string]any{"tag": "warp-ai_dispatch", "protocol": "loopback"},
			map[string]any{"tag": "warp-ai_psiphon", "protocol": "socks"},
			map[string]any{"tag": "warp-ai_cf", "protocol": "wireguard"},
		},
		"routing": map[string]any{
			"rules": []any{
				map[string]any{"type": "field", "inboundTag": []any{"warp-ai_dispatch"}, "domain": []any{"domain:gemini.google.com"}, "network": "tcp", "outboundTag": "warp-ai_psiphon"},
				map[string]any{"type": "field", "inboundTag": []any{"warp-ai_dispatch"}, "outboundTag": "warp-ai_cf"},
				map[string]any{"type": "field", "inboundTag": []any{"exit-NE-1-2053-warp"}, "network": "tcp,udp", "outboundTag": "warp-ai_dispatch"},
			},
		},
	}

	entryFrag := map[string]any{
		"inbounds": []any{
			map[string]any{
				"tag":      "entry-nl",
				"listen":   "0.0.0.0",
				"port":     float64(2053),
				"protocol": "vless",
				"streamSettings": map[string]any{
					"network":         "xhttp",
					"security":        "reality",
					"realitySettings": map[string]any{"target": "ne1.hidenet.xyz:443", "privateKey": privEntry, "shortIds": []any{sidEntry}},
				},
			},
		},
		"outbounds": []any{map[string]any{"tag": "DIRECT", "protocol": "freedom"}},
		"routing": map[string]any{
			"rules": []any{map[string]any{"type": "field", "inboundTag": []any{"entry-nl"}, "network": "tcp,udp", "outboundTag": "DIRECT"}},
		},
	}

	merged, _, err := mergeSharedEntryConfig(ne1WarpCfg, entryFrag, "ne1.hidenet.xyz", "entry-nl", 2053, "63111")
	if err != nil {
		t.Fatal(err)
	}
	outTags := map[string]bool{}
	for _, o := range sliceAny(merged["outbounds"]) {
		outTags[stringVal(o.(map[string]any)["tag"])] = true
	}
	if !outTags["warp-ai_dispatch"] || !outTags["warp-ai_psiphon"] || !outTags["warp-ai_cf"] {
		t.Fatalf("mergeSharedEntryConfig stripped warp exit outbounds: %+v", outTags)
	}
	hasDispatch := false
	hasExitWarp := false
	for _, r := range sliceAny(merged["routing"].(map[string]any)["rules"]) {
		rm := r.(map[string]any)
		if slices.Contains(sliceStrings(rm["inboundTag"]), "warp-ai_dispatch") && rm["outboundTag"] == "warp-ai_psiphon" {
			hasDispatch = true
		}
		if slices.Contains(sliceStrings(rm["inboundTag"]), "exit-NE-1-2053-warp") && rm["outboundTag"] == "warp-ai_dispatch" {
			hasExitWarp = true
		}
	}
	if !hasDispatch || !hasExitWarp {
		t.Fatalf("mergeSharedEntryConfig dropped warp rules: dispatch=%v exitWarp=%v", hasDispatch, hasExitWarp)
	}
}
