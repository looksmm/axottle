package flowtools

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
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

func TestMergeSharedEntryConfigChainsPort443ForkIdempotently(t *testing.T) {
	existing := map[string]any{
		"inbounds": []any{
			map[string]any{
				"tag":      "entry-flow1",
				"listen":   "0.0.0.0",
				"port":     float64(443),
				"protocol": "vless",
				"streamSettings": map[string]any{
					"network":  "xhttp",
					"security": "reality",
					"realitySettings": map[string]any{
						"target":      "ru1.rubube.pro:8443",
						"serverNames": []any{"ru1.rubube.pro"},
					},
				},
			},
		},
		"outbounds": []any{
			map[string]any{"tag": "DIRECT", "protocol": "freedom"},
			map[string]any{"tag": "transit-f1", "protocol": "vless"},
		},
		"routing": map[string]any{
			"rules": []any{
				map[string]any{"inboundTag": []any{"entry-flow1"}, "outboundTag": "transit-f1"},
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
				map[string]any{"inboundTag": []any{"entry-flow2"}, "outboundTag": "transit-f2"},
			},
			"balancers": []any{
				map[string]any{"tag": "bal-f2", "selector": []any{"transit-f2"}},
			},
		},
	}

	merged, err := mergeSharedEntryConfig(existing, frag2, "45.144.179.78", "entry-flow2", 443)
	if err != nil {
		t.Fatal(err)
	}
	inbs := merged["inbounds"].([]any)
	if len(inbs) != 2 {
		t.Fatalf("expected 2 inbounds, got %d", len(inbs))
	}
	in1 := inbs[0].(map[string]any)
	in2 := inbs[1].(map[string]any)
	if in1["listen"] != "45.144.179.78" || realityTargetOf(in1) != "127.0.0.1:443" {
		t.Fatalf("outer inbound not chained properly: listen=%v target=%v", in1["listen"], realityTargetOf(in1))
	}
	if in2["listen"] != "127.0.0.1" || realityTargetOf(in2) != "ru1.rubube.pro:8443" {
		t.Fatalf("inner inbound not chained properly: listen=%v target=%v", in2["listen"], realityTargetOf(in2))
	}
	if len(merged["outbounds"].([]any)) != 3 {
		t.Fatalf("expected deduplicated 3 outbounds, got %d", len(merged["outbounds"].([]any)))
	}

	// Re-applying flow2 must be idempotent and keep the exact 2 inbounds and targets.
	again, err := mergeSharedEntryConfig(merged, frag2, "45.144.179.78", "entry-flow2", 443)
	if err != nil {
		t.Fatal(err)
	}
	againInbs := again["inbounds"].([]any)
	if len(againInbs) != 2 {
		t.Fatalf("re-apply duplicated inbound: %d", len(againInbs))
	}
	if againInbs[0].(map[string]any)["listen"] != "45.144.179.78" || realityTargetOf(againInbs[0].(map[string]any)) != "127.0.0.1:443" {
		t.Fatalf("re-apply altered outer inbound: %+v", againInbs[0])
	}
	if againInbs[1].(map[string]any)["listen"] != "127.0.0.1" || realityTargetOf(againInbs[1].(map[string]any)) != "ru1.rubube.pro:8443" {
		t.Fatalf("re-apply broke inner target: listen=%v target=%v", againInbs[1].(map[string]any)["listen"], realityTargetOf(againInbs[1].(map[string]any)))
	}

	// Adding a 3rd Flow on port 443 chains cleanly onto 127.0.0.2:443.
	frag3 := cloneMap(frag2)
	frag3["inbounds"].([]any)[0].(map[string]any)["tag"] = "entry-flow3"
	merged3, err := mergeSharedEntryConfig(again, frag3, "45.144.179.78", "entry-flow3", 443)
	if err != nil {
		t.Fatal(err)
	}
	inbs3 := merged3["inbounds"].([]any)
	if len(inbs3) != 3 {
		t.Fatalf("expected 3 inbounds, got %d", len(inbs3))
	}
	if realityTargetOf(inbs3[1].(map[string]any)) != "127.0.0.2:443" || inbs3[2].(map[string]any)["listen"] != "127.0.0.2" || realityTargetOf(inbs3[2].(map[string]any)) != "ru1.rubube.pro:8443" {
		t.Fatalf("3rd inbound chain mismatch: in2_target=%v in3_listen=%v in3_target=%v",
			realityTargetOf(inbs3[1].(map[string]any)), inbs3[2].(map[string]any)["listen"], realityTargetOf(inbs3[2].(map[string]any)))
	}

	// Re-applying flow2 (middle of 3-hop chain) must preserve its hop to flow3.
	midReapply, err := mergeSharedEntryConfig(merged3, frag2, "45.144.179.78", "entry-flow2", 443)
	if err != nil {
		t.Fatal(err)
	}
	var foundFlow2 map[string]any
	for _, x := range midReapply["inbounds"].([]any) {
		m := x.(map[string]any)
		if m["tag"] == "entry-flow2" {
			foundFlow2 = m
		}
	}
	if foundFlow2 == nil || foundFlow2["listen"] != "127.0.0.1" || realityTargetOf(foundFlow2) != "127.0.0.2:443" {
		t.Fatalf("middle re-apply severed chain: %+v", foundFlow2)
	}

	// If nodePublicIP is empty, wildcard 0.0.0.0 cannot be pinned, so fallback uses ::1 with V6Only.
	v6Merged, err := mergeSharedEntryConfig(existing, frag2, "", "entry-flow2", 443)
	if err != nil {
		t.Fatal(err)
	}
	v6Inbs := v6Merged["inbounds"].([]any)
	if v6Inbs[1].(map[string]any)["listen"] != "::1" || realityTargetOf(v6Inbs[0].(map[string]any)) != "[::1]:443" {
		t.Fatalf("expected ::1 fallback when outer stays 0.0.0.0: in1_target=%v in2_listen=%v",
			realityTargetOf(v6Inbs[0].(map[string]any)), v6Inbs[1].(map[string]any)["listen"])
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
	active := map[string][]activeTransitInbound{
		"ne1": {{NodeID: "ne1", Listen: "::1", Port: 2053}},
		"ge4": {{NodeID: "ge4", Listen: "::1", Port: 2053}},
	}
	out, changed, err := rewriteSharedTransitPlanJSON(raw, plan, active, func(nodeID string, port int, srcIP string) bool {
		return nodeID == "ge4" && port == 2053
	})
	if err != nil || !changed {
		t.Fatalf("expected rewrite, changed=%v err=%v", changed, err)
	}
	var got map[string]any
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	if got["status"] != "compiled" {
		t.Fatalf("expected status=compiled, got %v", got["status"])
	}
	if got["reality_preflight"].(map[string]any)["status"] != "ready" {
		t.Fatalf("expected reality_preflight=ready, got %+v", got["reality_preflight"])
	}
	if got["firewall_preflight"].(map[string]any)["status"] != "ready" {
		t.Fatalf("expected firewall_preflight=ready, got %+v", got["firewall_preflight"])
	}
	if len(got["issues"].([]any)) != 1 {
		t.Fatalf("expected only balanced.single_entry info issue, got %+v", got["issues"])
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
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(neCfg2["inbounds"].([]any)) != 2 || neLive2[0].PublicKey != neLive[0].PublicKey || neLive2[1].PublicKey != neLive[1].PublicKey {
		t.Fatalf("expected idempotent reuse of NE-1 exit inbounds: before=%+v after=%+v", neLive, neLive2)
	}
}
