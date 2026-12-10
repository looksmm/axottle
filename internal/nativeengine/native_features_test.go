package nativeengine

import (
	"testing"
)

func TestComputeGeminiVerdict(t *testing.T) {
	cases := []struct {
		name string
		row  RegionRow
		want string
	}{
		{"german_ok", RegionRow{Mode: "psiphon", IP: "1.2.3.4", Google: "Germany", YouTube: "DE", Cloudflare: "DE"}, "ok"},
		{"russian_crit", RegionRow{Mode: "psiphon", IP: "1.2.3.4", Google: "Russia", YouTube: "RU", Cloudflare: "DE"}, "crit"},
		{"warp_off_muted", RegionRow{Mode: "warp", Warp: "off"}, "muted"},
		{"yt_only_warn", RegionRow{Mode: "direct", IP: "1.2.3.4", YouTube: "NL"}, "warn"},
		{"cf_ru_crit", RegionRow{Mode: "direct", IP: "1.2.3.4", Cloudflare: "RU"}, "crit"},
		{"empty_psiphon_muted", RegionRow{Mode: "psiphon"}, "muted"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ComputeGeminiVerdict(tc.row)
			if got.State != tc.want {
				t.Fatalf("ComputeGeminiVerdict(%+v) = %+v, want state %q", tc.row, got, tc.want)
			}
		})
	}
}

func TestExtractPoolEgressModes(t *testing.T) {
	graph := map[string]any{
		"blocks": []any{
			map[string]any{"id": "b1", "type": "transit_node", "data": map[string]any{"assigned_node_id": "n1"}},
			map[string]any{"id": "b2", "type": "transit_node", "data": map[string]any{"assigned_node_id": "n2"}},
			map[string]any{"id": "b3", "type": "transit_node", "data": map[string]any{"assigned_node_id": "n3"}},
			map[string]any{"id": "w1", "type": "warp", "data": map[string]any{"with_psiphon": true}},
			map[string]any{"id": "w2", "type": "warp", "data": map[string]any{}},
		},
		"edges": []any{
			map[string]any{"source_block_id": "b1", "target_block_id": "w1"},
			map[string]any{"source_block_id": "b2", "target_block_id": "w2"},
		},
	}
	modes := extractPoolEgressModes(graph)
	if modes["n1"] != "WARP + Psiphon" {
		t.Fatalf("n1 mode = %q, want WARP + Psiphon", modes["n1"])
	}
	if modes["n2"] != "WARP" {
		t.Fatalf("n2 mode = %q, want WARP", modes["n2"])
	}
	if modes["n3"] != "Напрямую" {
		t.Fatalf("n3 mode = %q, want Напрямую", modes["n3"])
	}
}

func TestIPv6BlockMutationsAndRestore(t *testing.T) {
	orig := map[string]any{
		"address": "147.45.61.148",
		"advanced": map[string]any{
			"port":        2053,
			"listen":      "0.0.0.0",
			"sendThrough": "45.144.179.78",
		},
		"reality": map[string]any{
			"dest":        "[::1]:2053",
			"serverNames": []any{"ne1.hidenet.xyz"},
		},
	}
	sources := []IPv6SourceNode{{
		NodeID:        "ru5",
		Name:          "RU-5",
		HasIPv6:       true,
		IPv6Addresses: []string{"2a04:bac0:2000:4a0::1"},
		IPv4Addresses: []string{"45.144.179.78"},
	}}
	enabled, changed := applyIPv6ToBlockData(orig, "2a05:541:176:3a::1", sources, 2053)
	if !changed {
		t.Fatalf("expected enable to report changed=true")
	}
	if !blockUsesIPv6(enabled) {
		t.Fatalf("expected enabled block to report blockUsesIPv6=true")
	}
	if enabled["address"] != "2a05:541:176:3a::1" {
		t.Fatalf("address = %v, want 2a05:541:176:3a::1", enabled["address"])
	}
	adv := enabled["advanced"].(map[string]any)
	if adv["listen"] != "2a05:541:176:3a::1" || adv["sendThrough"] != "2a04:bac0:2000:4a0::1" {
		t.Fatalf("unexpected advanced after enable: %+v", adv)
	}
	reality := enabled["reality"].(map[string]any)
	if reality["dest"] != "ne1.hidenet.xyz:443" {
		t.Fatalf("expected legacy loopback dest to be cleaned to ne1.hidenet.xyz:443, got %v", reality["dest"])
	}

	restored, changed := disableIPv6OnBlockData(enabled, &nodeNetInfo{v4: []string{"147.45.61.148"}}, sources, 2053)
	if !changed {
		t.Fatalf("expected disable to report changed=true")
	}
	if blockUsesIPv6(restored) {
		t.Fatalf("expected restored block to report blockUsesIPv6=false")
	}
	if restored["address"] != "147.45.61.148" {
		t.Fatalf("restored address = %v, want 147.45.61.148", restored["address"])
	}
	radv := restored["advanced"].(map[string]any)
	if radv["listen"] != "0.0.0.0" || radv["sendThrough"] != "45.144.179.78" {
		t.Fatalf("unexpected advanced after restore: %+v", radv)
	}
	if _, hasBackup := restored["axottle_transit_v1"]; hasBackup {
		t.Fatalf("expected backup key to be removed after restore")
	}
}

func TestPublicIPValidators(t *testing.T) {
	if !isPublicGlobalV6("2a05:541:176:3a::1") || isPublicGlobalV6("fe80::1") || isPublicGlobalV6("::1") || isPublicGlobalV6("fd00::1") {
		t.Fatalf("unexpected isPublicGlobalV6 results")
	}
	if !isPublicGlobalV4("147.45.61.148") || isPublicGlobalV4("172.16.0.2") || isPublicGlobalV4("127.0.0.1") {
		t.Fatalf("unexpected isPublicGlobalV4 results")
	}
}
