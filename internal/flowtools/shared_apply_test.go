package flowtools

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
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
	if rs["publicKey"] != wantPub || rs["shortId"] != "2d6a74b813f8fc8e" {
		t.Fatalf("wrong reality credentials: %+v", rs)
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
