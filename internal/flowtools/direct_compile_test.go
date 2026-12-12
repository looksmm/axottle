package flowtools

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

func balancedPoolInput() dcCompileInput {
	return dcCompileInput{
		Bundle: dcBundle{
			ID:              "7d71cb19e2525212273b902f0638925a",
			Name:            "TEST #3",
			DisplayName:     "TEST #3",
			Mode:            "balanced",
			Status:          "draft",
			ProjectID:       "project_1",
			DraftVersionID:  "ver_draft_1",
			InternalSquadID: "squad_1",
			BalancerSettings: map[string]any{
				"strategy": map[string]any{"type": "leastPing"},
				"pingConfig": map[string]any{
					"destination": "http://www.gstatic.com/generate_204",
					"interval":    "1m",
					"sampling":    3,
					"timeout":     "3s",
				},
			},
		},
		GraphID: "graph_1",
		Nodes: map[string]nodeMeta{
			"node-ru5": {ID: "node-ru5", Name: "RU-5", IP: "45.144.179.78", Domain: "ru1.rubube.pro", IPv6: "2a04:bac0:2000:4a0::1"},
			"node-ne1": {ID: "node-ne1", Name: "NE-1", IP: "1.2.3.4", Domain: "ne1.hidenet.xyz", IPv6: "2a05:541:176:3a::1"},
			"node-ne2": {ID: "node-ne2", Name: "NE-2", IP: "1.2.3.5", Domain: "ne2.hidenet.xyz", IPv6: "2a05:541:176:801c::1"},
			"node-ge4": {ID: "node-ge4", Name: "GE-4", IP: "1.2.3.6", Domain: "ge4.surverssss.pro", IPv6: "2a12:bec4:1460:468::2"},
		},
		Blocks: []dcBlock{
			{ID: "gw-1", Type: "gateway_root", Data: map[string]any{"mode": "balanced"}},
			{
				ID:   "entry-1",
				Type: "entry_node",
				Data: map[string]any{
					"transport":          "xhttp",
					"security":           "reality",
					"flow":               "",
					"node_domain":        "ru1.rubube.pro",
					"assigned_node_ids":  []any{"node-ru5"},
					"advanced":           map[string]any{"port": 443},
					"transport_settings": map[string]any{"mode": "packet-up", "path": "/"},
					"reality": map[string]any{
						"dest":        "ru1.rubube.pro:8443",
						"serverNames": []any{"ru1.rubube.pro"},
						"fingerprint": "firefox",
						"shortIds":    []any{},
					},
				},
			},
			{
				ID:   "pool-ai",
				Type: "transit_node",
				Data: map[string]any{"assignment_mode": "node_group", "node_group_id": "grp-ai"},
			},
			{
				ID:   "pool-eu",
				Type: "transit_node",
				Data: map[string]any{"assignment_mode": "node_group", "node_group_id": "grp-eu"},
			},
			{ID: "inet-1", Type: "internet", Data: map[string]any{"domainStrategy": "ForceIPv4"}},
		},
		Edges: []dcEdge{
			{ID: "e-gw", SourceBlockID: "gw-1", TargetBlockID: "entry-1", Priority: 100},
			{
				ID:            "e-eu",
				SourceBlockID: "entry-1",
				TargetBlockID: "pool-eu",
				Priority:      100,
				Condition:     map[string]any{"route_mode": "all", "priority": 100},
			},
			{
				ID:            "e-ai",
				SourceBlockID: "entry-1",
				TargetBlockID: "pool-ai",
				Priority:      200,
				Condition: map[string]any{
					"route_mode": "conditions",
					"priority":   200,
					"conditions": []any{
						map[string]any{"type": "geosite", "values": []any{"google-gemini"}},
						map[string]any{"type": "domain", "values": []any{"elevenlabs.io", "google.com"}},
					},
				},
			},
			{ID: "e-ai-out", SourceBlockID: "pool-ai", TargetBlockID: "inet-1", Priority: 100},
			{ID: "e-eu-out", SourceBlockID: "pool-eu", TargetBlockID: "inet-1", Priority: 100},
		},
		Pools: map[string]dcPool{
			"grp-ai": {
				ID:   "grp-ai",
				Name: "NEO",
				Policy: map[string]any{
					"strategy":     "leastLoad",
					"failure_mode": "fail_closed",
				},
				Blocks: []dcBlock{
					{
						ID:   "ai-t1",
						Type: "transit_node",
						Data: map[string]any{
							"assigned_node_ids": []any{"node-ne1"},
							"transport":         "tcp",
							"flow":              "xtls-rprx-vision",
							"advanced":          map[string]any{"port": 2053, "listen": "::1", "sendThrough": "2a04:bac0:2000:4a0::1"},
							"sockopt":           map[string]any{"v6only": true},
							"reality": map[string]any{
								"dest":        "ne1.hidenet.xyz:443",
								"serverNames": []any{"ne1.hidenet.xyz"},
								"shortIds":    []any{"2d6a74b813f8fc8e"},
								"fingerprint": "firefox",
							},
						},
					},
					{
						ID:   "ai-w1",
						Type: "warp",
						Data: map[string]any{
							"backend":      "native_wireguard",
							"interface":    "warp",
							"with_psiphon": true,
							"psiphon_host": "127.0.0.1",
							"psiphon_port": 1080,
						},
					},
				},
				Edges: []dcEdge{
					{ID: "pe-1", SourceBlockID: "ai-t1", TargetBlockID: "ai-w1"},
				},
				Members: map[string]dcPoolMember{
					"node-ne1": {NodeID: "node-ne1", Enabled: true, Drained: false},
				},
			},
			"grp-eu": {
				ID:   "grp-eu",
				Name: "EU",
				Policy: map[string]any{
					"strategy":     "leastPing",
					"failure_mode": "fail_closed",
				},
				Blocks: []dcBlock{
					{
						ID:   "eu-t1",
						Type: "transit_node",
						Data: map[string]any{
							"assigned_node_ids": []any{"node-ne1"},
							"advanced":          map[string]any{"port": 2053, "listen": "2a05:541:176:3a::1", "sendThrough": "2a04:bac0:2000:4a0::1"},
							"reality":           map[string]any{"dest": "[::1]:2053", "serverNames": []any{"ne1.hidenet.xyz"}, "fingerprint": "firefox"},
						},
					},
					{
						ID:   "eu-t2",
						Type: "transit_node",
						Data: map[string]any{
							"assigned_node_ids": []any{"node-ne2"},
							"advanced":          map[string]any{"port": 2053, "listen": "2a05:541:176:801c::1", "sendThrough": "2a04:bac0:2000:4a0::1"},
							"reality":           map[string]any{"dest": "ne2.hidenet.xyz:443", "serverNames": []any{"ne2.hidenet.xyz"}, "fingerprint": "firefox"},
						},
					},
					{
						ID:   "eu-t3",
						Type: "transit_node",
						Data: map[string]any{
							"assigned_node_ids": []any{"node-ge4"},
							"advanced":          map[string]any{"port": 2053, "listen": "2a12:bec4:1460:468::2", "sendThrough": "2a04:bac0:2000:4a0::1"},
							"reality":           map[string]any{"dest": "ge4.surverssss.pro:443", "serverNames": []any{"ge4.surverssss.pro"}, "fingerprint": "firefox"},
						},
					},
				},
				Members: map[string]dcPoolMember{
					"node-ne1": {NodeID: "node-ne1", Enabled: true, Drained: false},
					"node-ne2": {NodeID: "node-ne2", Enabled: true, Drained: false},
					// GE-4 drained: should be excluded from compiled plan!
					"node-ge4": {NodeID: "node-ge4", Enabled: true, Drained: true},
				},
			},
		},
	}
}

func TestDirectCompileBalancedTopologyWithWarpPsiphonAndIPv6Pool(t *testing.T) {
	in := balancedPoolInput()
	doc, supported, err := buildDirectCompilePlan(in)
	if err != nil || !supported {
		t.Fatalf("buildDirectCompilePlan failed: supported=%v err=%v", supported, err)
	}
	if stringVal(doc["status"]) != "compiled" {
		t.Fatalf("expected status=compiled, got %v (issues=%v)", doc["status"], doc["issues"])
	}

	// Verify JSON round-trips cleanly into SharedTransitApply's compiledPlanDoc!
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal failed: %v", err)
	}
	var parsed compiledPlanDoc
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("unmarshal into compiledPlanDoc failed: %v", err)
	}
	if len(parsed.Profiles) != 2 || parsed.Profiles[0].Role != "entry" || parsed.Profiles[1].Role != "transit" {
		t.Fatalf("unexpected profiles: %d", len(parsed.Profiles))
	}
	var plan realityPlan
	if err := json.Unmarshal(raw, &plan); err != nil {
		t.Fatal(err)
	}
	targets := plan.directLoopbacks()
	if len(targets) != 1 || targets[0].Block != "pool-eu/pool/eu-t1" || targets[0].Node != "node-ne1" || targets[0].Target.Address != "[::1]:2053" || targets[0].Target.Fingerprint != "firefox" {
		t.Fatalf("wrong pool target: %+v", targets)
	}

	entry := parsed.Profiles[0]
	transit := parsed.Profiles[1]

	// Check entry transport (xhttp + packet-up preserved) & burstObservatory sampling=3.
	spec := extractEntryClientTransport(&entry)
	if spec.Network != "xhttp" || spec.Fingerprint != "firefox" {
		t.Fatalf("unexpected entry transport spec: %+v", spec)
	}
	obs, _ := entry.Body["burstObservatory"].(map[string]any)
	pc, _ := obs["pingConfig"].(map[string]any)
	if intVal(pc["sampling"]) != 3 || stringVal(pc["interval"]) != "1m" {
		t.Fatalf("expected sampling=3 interval=1m in burstObservatory, got %+v", pc)
	}

	// Verify drained GE-4 was excluded (only NE-1 + NE-2 in transit profile = 2 nodes, 3 transit inbounds).
	if len(transit.NodeIDs) != 2 {
		t.Fatalf("expected 2 active transit nodes (GE-4 drained), got %v", transit.NodeIDs)
	}

	// Verify entry routing rule order: priority 200 AI conditions rule MUST come before priority 100 catch-all!
	entryRouting, _ := entry.Body["routing"].(map[string]any)
	entryRules := sliceAny(entryRouting["rules"])
	if len(entryRules) != 2 {
		t.Fatalf("expected 2 entry rules, got %d", len(entryRules))
	}
	firstRule, _ := entryRules[0].(map[string]any)
	if !strings.HasPrefix(stringVal(firstRule["balancerTag"]), "pool-selector-pool-ai-") {
		t.Fatalf("expected AI rule first, got %+v", firstRule)
	}

	// Verify 1-member AI pool leastLoad was safely downgraded to leastPing with no AXOTTLE_FAIL_CLOSED deadlock.
	balancers := sliceAny(entryRouting["balancers"])
	for _, b := range balancers {
		bm, _ := b.(map[string]any)
		if strings.HasPrefix(stringVal(bm["tag"]), "pool-selector-pool-ai-") {
			st, _ := bm["strategy"].(map[string]any)
			if stringVal(st["type"]) != "leastPing" {
				t.Fatalf("expected 1-member leastLoad guard -> leastPing, got %+v", st)
			}
			if stringVal(bm["fallbackTag"]) != sliceStrings(bm["selector"])[0] {
				t.Fatalf("expected no fail_closed deadlock on 1-member balancer, got %+v", bm)
			}
		}
	}

	// Verify transit WARP+Psiphon strict-order _dispatch rules come FIRST: [0] udp_block, [1] psiphon, [2] cf.
	transitRouting, _ := transit.Body["routing"].(map[string]any)
	transitRules := sliceAny(transitRouting["rules"])
	if len(transitRules) < 4 {
		t.Fatalf("expected >=4 transit rules, got %d", len(transitRules))
	}
	r0, _ := transitRules[0].(map[string]any)
	r1, _ := transitRules[1].(map[string]any)
	r2, _ := transitRules[2].(map[string]any)
	if !strings.HasSuffix(stringVal(r0["outboundTag"]), "_udp_block") || stringVal(r0["network"]) != "udp" {
		t.Fatalf("rule[0] should be udp_block, got %+v", r0)
	}
	if !strings.HasSuffix(stringVal(r1["outboundTag"]), "_psiphon") || stringVal(r1["network"]) != "tcp" {
		t.Fatalf("rule[1] should be psiphon tcp, got %+v", r1)
	}
	if !strings.HasSuffix(stringVal(r2["outboundTag"]), "_cf") {
		t.Fatalf("rule[2] should be cf default, got %+v", r2)
	}
	// Override the first block's Firefox even for XHTTP. Every transit
	// outbound and preflight fingerprint must agree with the public host.
	for _, fp := range []string{"chrome", "safari"} {
		in.Configurator.Fingerprint = fp
		next, supported, err := buildDirectCompilePlan(in)
		if !supported || err != nil || next["revision"] == doc["revision"] {
			t.Fatal("fingerprint missing from revision", err)
		}
		buf, err := json.Marshal(next)
		var cfg compiledPlanDoc
		if err != nil || json.Unmarshal(buf, &cfg) != nil || len(cfg.Profiles) != 2 {
			t.Fatal("invalid configuration")
		}
		if extractEntryClientTransport(&cfg.Profiles[0]).Fingerprint != fp {
			t.Errorf("entry did not use %s", fp)
		}
		for _, profile := range cfg.Profiles {
			if len(profile.Fingerprints) == 0 {
				t.Fatal("missing fingerprints", profile.Role)
			}
			for _, got := range profile.Fingerprints {
				if got != fp {
					t.Fatalf("%s uses %s", profile.Role, got)
				}
			}
		}
		count := 0
		for _, raw := range sliceAny(cfg.Profiles[0].Body["outbounds"]) {
			out := raw.(map[string]any)
			if len(cfg.Profiles[0].OutboundNodeIDs[stringVal(out["tag"])]) == 0 {
				continue
			}
			rs := out["streamSettings"].(map[string]any)["realitySettings"].(map[string]any)
			if rs["fingerprint"] != fp {
				t.Errorf("outbound fingerprint = %v", rs["fingerprint"])
			}
			count++
		}
		if count != 3 {
			t.Fatalf("checked %d outbounds", count)
		}
	}
	in.Configurator.Fingerprint = ""
	restored, _, _ := buildDirectCompilePlan(in)
	if restored["revision"] != doc["revision"] {
		t.Fatal("block settings were overwritten")
	}

}

func TestDirectCompileFallsBackForUnsupportedBlocks(t *testing.T) {
	in := dcCompileInput{
		Bundle: dcBundle{ID: "b1", ProjectID: "p1", DraftVersionID: "v1"},
		Blocks: []dcBlock{
			{ID: "e1", Type: "entry_node"},
			{ID: "h1", Type: "haproxy"},
		},
	}
	_, supported, err := buildDirectCompilePlan(in)
	if err != nil || supported {
		t.Fatalf("expected unsupported fallback for haproxy block, got supported=%v err=%v", supported, err)
	}
}

func TestDirectLoopbackReadiness(t *testing.T) {
	var plan realityPlan
	if err := json.Unmarshal([]byte(realityFixture), &plan); err != nil {
		t.Fatal(err)
	}
	targets := plan.directLoopbacks()
	if len(targets) != 1 || targets[0].Node != "node" || targets[0].Block != "outer" || targets[0].Target.Address != "[::1]:2053" {
		t.Fatalf("bad local assignments: %+v", targets)
	}
	for _, state := range []string{"ready", "listener_missing", "agent_unavailable", "node_check_required"} {
		doc := map[string]any{"status": "compiled"}
		setDirectRealityResults(doc, resultStates(targets, state))
		pre := doc["reality_preflight"].(map[string]any)
		record := pre["targets"].([]map[string]any)[0]
		_, measured := doc["local_reality_checked_at"]
		if record["status"] != state || (doc["status"] == "compiled") != (state == "ready") || measured != (state == "ready") {
			t.Fatalf("%s: %+v", state, doc)
		}
		if state != "ready" {
			issues := doc["issues"].([]map[string]any)
			if len(issues) != 1 || issues[0]["code"] != "flow.node_reality_check_failed" || !strings.Contains(stringVal(issues[0]["message"]), nodeReasons[state]) {
				t.Fatalf("misleading panel diagnosis: %v", issues)
			}
		}
	}
}

func TestCachedPoolCheckStillRequiresFreshResult(t *testing.T) {
	raw := []byte(`{"compiler":"direct-go","status":"failed","reality_preflight":{"status":"blocked"},"issues":[{"code":"flow.reality_target_preflight_failed","severity":"error","field":"reality.dest","block_id":"parent/pool/member","params":{"server_name":"node.example","status":"node_check_required"}}]}`)
	revised, changed, err := rewriteSharedTransitPlanJSON(raw, compiledPlanDoc{Compiler: "direct-go"}, nil)
	var p realityPlan
	if err != nil || !changed || json.Unmarshal(revised, &p) != nil || p.Status != "failed" || len(p.Issues) != 1 || p.Issues[0].Code != "flow.node_reality_check_failed" || p.Issues[0].Params.Status != "node_check_required" || p.Issues[0].Block != "parent/pool/member" || !strings.Contains(string(revised), nodeReasons["node_check_required"]) {
		t.Fatalf("incorrect cached check: %s (%v)", revised, err)
	}
}

func TestDirectBlockIDs(t *testing.T) {
	maxID := strings.Repeat("x", 80)
	for _, id := range []string{"entry_1", "group-1/pool/transit_2", maxID + "/pool/" + maxID} {
		if !validDirectBlockID(id) {
			t.Errorf("rejected block %q", id)
		}
	}
	for _, id := range []string{"", "/pool/x", "x/pool/", "a/b", "a/pool/..", "a/pool/b/c", "a/pool/b/pool/c", "a%2fpool%2fb", maxID + "x/pool/b", "a/pool/" + maxID + "x"} {
		if validDirectBlockID(id) {
			t.Errorf("accepted invalid block %q", id)
		}
	}
	if identifier.MatchString("a/pool/b") {
		t.Fatal("pool reference accepted as a node or URL identifier")
	}
}

func TestDirectPoolRealityProbe(t *testing.T) {
	const block = "11111111-2222-4333-8444-555555555555/pool/66666666-7777-4888-8999-aaaaaaaaaaaa"
	input := localSelection{Node: "node", Block: block, Target: localTarget{
		Address: "[::1]:2053", SNI: "node.example", Fingerprint: "firefox", Limit: 8192,
	}}
	p := realityPlan{Project: "project", Flow: "flow", Draft: "draft", ID: "plan", Revision: "rev"}
	req := httptest.NewRequest("POST", "https://panel.test/api/v1/connection-units/flow/compile", nil)
	req.Header.Set("X-Axottle-Project", "project")
	req.Header.Set("Content-Type", "application/json")
	t.Run("permission required", func(t *testing.T) {
		var s LocalReality
		db := testPreflight{denied: true}
		got := s.checkDirectTargets(req, db.read, p, []localSelection{input})
		if len(got) != 1 || got[0].passed() || len(s.jobs) != 0 {
			t.Fatal("unauthorized probe")
		}
	})
	for _, response := range []string{"ready", "tls_failed", "listener_missing"} {
		t.Run(response, func(t *testing.T) {
			var s LocalReality
			var db testPreflight
			done := make(chan []nodeResult, 1)
			go func() {
				done <- s.checkDirectTargets(req.WithContext(t.Context()), db.read, p, []localSelection{input})
			}()
			answerNode(t, &s, "node", response)
			got := <-done
			if len(got) != 1 || got[0].state != response || got[0].job == "" || got[0].target.Block != block || got[0].target.Target != input.Target {
				t.Fatalf("pool result: %+v", got)
			}
			doc := map[string]any{"status": "compiled"}
			setDirectRealityResults(doc, got)
			if (doc["status"] == "compiled") != (response == "ready") {
				t.Fatalf("incorrect preflight decision for %s", response)
			}
		})
	}
}
