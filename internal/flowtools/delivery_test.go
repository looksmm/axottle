package flowtools

import (
	"encoding/json"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/looksmm/axottle/internal/flowconfig"
	"github.com/looksmm/axottle/internal/nativeengine"
)

func TestClientTemplatePreviewAndApply(t *testing.T) {
	in := balancedPoolInput()
	in.Bundle.BalancerSettings["strategy"] = map[string]any{"type": "leastLoad", "settings": map[string]any{"expected": 2, "maxRTT": "2s", "tolerance": 0.4}}
	for _, mode := range []string{ConfiguratorModeInjectHosts, ConfiguratorModeInjectHostsRelays, ConfiguratorModeServerBalancer} {
		t.Run(mode, func(t *testing.T) {
			in.Configurator.Mode = mode
			doc, ok, err := buildDirectCompilePlan(in)
			if err != nil || !ok || doc["status"] != "compiled" {
				t.Fatal("compile", err)
			}
			raw, _ := json.Marshal(doc)
			var plan compiledPlanDoc
			if err := json.Unmarshal(raw, &plan); err != nil {
				t.Fatal(err)
			}
			e, tr := &plan.Profiles[0], &plan.Profiles[1]
			summary := doc["balancer_template"].(map[string]any)
			if summary["name"] != clientTemplateName(in.Bundle.ID, mode) {
				t.Fatal("template name mismatch")
			}
			template := summary["body"].(map[string]any)
			if mode == ConfiguratorModeServerBalancer {
				if !reflect.DeepEqual(template, buildServerBalancerTemplate()) {
					t.Fatal("unexpected client balancer in server mode")
				}
				return
			}
			settings := bundleBalancerSettings{Strategy: in.Bundle.BalancerSettings["strategy"].(map[string]any), PingConfig: in.Bundle.BalancerSettings["pingConfig"].(map[string]any)}
			spec := extractEntryClientTransport(e)
			exits := map[string][]activeTransitInbound{}
			for _, node := range tr.NodeIDs {
				_, list, _, _, err := buildPerExitNodeConfig(node, in.Nodes[node], tr, nil, nil, "11111111-2222-4333-8444-555555555555", mode == ConfiguratorModeInjectHosts, spec)
				if err != nil {
					t.Fatal(err)
				}
				for i := range list {
					list[i].ProfileUUID = node
					list[i].InboundUUID = list[i].Tag
				}
				exits[node] = list
			}
			// The two inbounds on one node have the same port and SNI. Model a
			// credential rotation so the role must come from the compiled pool.
			for _, out := range sliceAny(e.Body["outbounds"]) {
				o := out.(map[string]any)
				if o["protocol"] == "vless" {
					o["streamSettings"].(map[string]any)["realitySettings"].(map[string]any)["shortId"] = "<auto>"
				}
			}
			outs, rules, bals, _, err := rebindTransitOutbounds(e, tr, exits, in.Nodes, &transitAccess{vless: "11111111-2222-4333-8444-555555555555"})
			if err != nil {
				t.Fatal(err)
			}
			if applied := applyBundleBalancerStrategy(bals, settings); !reflect.DeepEqual(applied, bals) {
				t.Fatal("Apply changed compiled server strategy", applied, bals)
			}
			for _, v := range bals {
				b := v.(map[string]any)
				if len(sliceStrings(b["selector"])) > 1 && !reflect.DeepEqual(b["strategy"], cloneMap(settings.Strategy)) {
					t.Fatal("pool overrode Flow strategy", b)
				}
			}
			topo := extractInjectTopology(e, outs, rules, bals, exits, in.Nodes, []injectRelayTarget{{NodeID: "node-ru5"}}, spec, buildExitRouteMap(in.Bundle.ID, outs))
			if len(topo.PrimaryExits) != 2 || len(topo.AIExits) != 1 || !topo.AIExits[0].IsWarp {
				t.Fatalf("incorrect split: %d / %d", len(topo.PrimaryExits), len(topo.AIExits))
			}
			for _, ex := range topo.PrimaryExits {
				if ex.IsWarp {
					t.Fatal("primary exit bound to WARP")
				}
			}
			published := buildInjectHostsTemplate(in.Bundle.ID, mode, topo, settings)
			if !reflect.DeepEqual(template, published) {
				t.Fatal("client preview differs from Apply")
			}
			pre := template["burstObservatory"].(map[string]any)
			if pre["pingConfig"].(map[string]any)["timeout"] != "3s" {
				t.Fatal("custom probe timeout lost")
			}
			expected := map[string]string{"axo-primary": "R", "axo-ai": "AI_R"}
			if mode == ConfiguratorModeInjectHosts {
				expected = map[string]string{"axo-primary": "axo-to-reserve", "axo-ai": "axo-ai-to-reserve", "axo-reserve": "R", "axo-ai-reserve": "AI_R"}
			}
			routing := template["routing"].(map[string]any)
			for _, v := range sliceAny(routing["balancers"]) {
				b := v.(map[string]any)
				name := stringVal(b["tag"])
				target := expected[name]
				if target == "" {
					t.Fatal(name)
				}
				if !strings.HasPrefix(target, "axo-") {
					target = injectTagPrefix(in.Bundle.ID, target)
				}
				if b["fallbackTag"] != target {
					t.Fatalf("%s escaped its own group: %v", name, b)
				}
				if !strings.Contains(name, "-ai") && !reflect.DeepEqual(b["strategy"], cloneMap(settings.Strategy)) {
					t.Fatalf("lost leastLoad settings: %+v", b)
				}
				delete(expected, name)
			}
			if len(expected) != 0 {
				t.Fatal("missing groups", expected)
			}
		})
	}
}

func TestProjectDeliveryPresets(t *testing.T) {
	db := engineFixture(t, "connection_bundles connection_bundle_nodes node_config_contributions health_unit_status core_flow_apply_operations flow_compile_plans")
	fixtureSQL(t, db, `INSERT INTO projects(id,name) VALUES ('other','Other');
 INSERT INTO connection_bundles(id,project_id,name,draft_version_id,active_version_id,internal_squad_id,balancer_settings_json)
 VALUES ('a','project','A','draft','active','squad-a','{"strategy":{"type":"leastPing"},"pingConfig":{"sampling":6,"timeout":"9s","interval":"45s","httpMethod":"GET","destination":"https://test.example/path","connectivity":"https://test.example/check"}}'),
 ('b','project','B','draft','active','squad-b','{}'), ('c','other','C','draft','active','squad-c','{}')`)
	api := nativeengine.NewAPIPlane(db, nil)
	call := func(flow, project, body string, want int) map[string]any {
		t.Helper()
		method := "PUT"
		if body == "" {
			method = "GET"
		}
		req := fixtureRequest(method, "connection-units/"+flow+"/configurator", body)
		req.Header.Set("X-Axottle-Project", project)
		w := httptest.NewRecorder()
		if !api.Handle(w, req) || w.Code != want {
			t.Fatalf("preset %s status %d: %s", body, w.Code, w.Body)
		}
		var data map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &data); err != nil {
			t.Fatal(err)
		}
		return data
	}
	saved := call("a", "project", `{"mode":"inject_hosts_relays","fingerprint":"safari"}`, 200)
	create := `{"preset":{"action":"create","name":"Рабочий"}}`
	apply := `{"preset":{"action":"apply","name":"Рабочий"}}`
	call("a", "project", create, 200)
	call("a", "project", create, 409)
	call("a", "project", `{"preset":{"action":"create","name":" "}}`, 400)
	call("c", "other", apply, 404)
	if got := call("c", "other", "", 200); len(sliceAny(got["presets"])) != 0 {
		t.Fatal("project leak")
	}
	call("b", "project", `{"mode":"server_balancer","preset":{"action":"apply","name":"Рабочий"}}`, 400)
	fixtureSQL(t, db, `UPDATE connection_bundles SET status='applied',work_state='applied' WHERE id='b'`)
	data := call("b", "project", apply, 200)
	var dirty bool
	if err := db.QueryRow("SELECT status='ready_to_apply' AND work_state='dirty' FROM connection_bundles WHERE id='b'").Scan(&dirty); err != nil || !dirty {
		t.Fatal("unpublished settings shown as applied", err)
	}
	for _, key := range []string{"mode", "fingerprint", "balancer_settings"} {
		if !reflect.DeepEqual(data[key], saved[key]) {
			t.Fatalf("not restored: %s", key)
		}
	}
	recommended := call("b", "project", `{"preset":{"action":"recommend"}}`, 200)
	if recommended["mode"] != "inject_hosts" || recommended["fingerprint"] != "firefox" || !reflect.DeepEqual(recommended["balancer_settings"], recommended["recommended"].(map[string]any)["balancer_settings"]) {
		t.Fatal("incomplete recommendation")
	}
	call("b", "project", `{"preset":{"action":"update","name":"Рабочий"}}`, 200)
	data = call("a", "project", apply, 200)
	if !reflect.DeepEqual(data["balancer_settings"], recommended["balancer_settings"]) {
		t.Fatal("update lost")
	}
	call("a", "project", `{"preset":{"action":"delete","name":"Рабочий"}}`, 200)
	call("a", "project", apply, 404)
	w := httptest.NewRecorder()
	flowconfig.Serve(w, fixtureRequest("PUT", "x", create), db, "project", "a", false)
	if w.Code != 403 {
		t.Fatal("preset mutation allowed without edit")
	}
	var count int
	if err := db.QueryRow(`SELECT count(*) FROM connection_bundles WHERE active_version_id='active' AND draft_version_id='draft' AND internal_squad_id='squad-'||id`).Scan(&count); err != nil || count != 3 {
		t.Fatal("preset modified identity", err)
	}
}

func TestDeliveryRejectsIncompleteBindingsBeforeHostWrites(t *testing.T) {
	// A nil client makes any accidental remote write fail this test.
	for _, topo := range []injectTopology{
		{},
		{Relays: []injectRelayTarget{{NodeID: "entry"}}, missingBindings: []string{"missing"}},
		{Relays: []injectRelayTarget{{NodeID: "entry"}}, missingTransports: []string{"raw-only"}},
	} {
		if _, _, err := reconcileConfiguratorClientDelivery(t.Context(), nil, nil, "flow", ConfiguratorModeInjectHosts, bundleMeta{}, nil, topo, clientTransportSpec{Network: "xhttp"}); err == nil {
			t.Fatal("partial client template accepted")
		}
	}
}

func TestDeliveryCacheRequiresCurrentBalancer(t *testing.T) {
	db := engineFixture(t, "connection_bundles flow_compile_plans")
	fixtureSQL(t, db, `INSERT INTO connection_bundles(id,project_id,name,draft_version_id,balancer_settings_json)
 VALUES ('flow','project','Demo','draft','{"strategy":{"type":"leastLoad"}}');
 INSERT INTO flow_compile_plans(id,bundle_id,version_id,summary_json)
 VALUES ('id','flow','draft','{"compiler":"direct-go","delivery_version":2,"configurator":{"mode":"inject_hosts"},"bundle_snapshot":{"balancer_settings":{"strategy":{"type":"leastLoad"}}}}')`)
	if _, ok := loadLatestCompilePlanJSON(t.Context(), db, "project", "flow"); ok {
		t.Fatal("returned a cached plan from before transit account verification")
	}
	fixtureSQL(t, db, `UPDATE flow_compile_plans SET summary_json=jsonb_set(summary_json,'{delivery_version}',to_jsonb($1::int)) WHERE id='id'`, directDeliveryVersion)
	if _, ok := loadLatestCompilePlanJSON(t.Context(), db, "project", "flow"); !ok {
		t.Fatal("valid plan not returned")
	}
	fixtureSQL(t, db, `UPDATE connection_bundles SET balancer_settings_json='{"strategy":{"type":"leastPing"}}' WHERE id='flow'`)
	if _, ok := loadLatestCompilePlanJSON(t.Context(), db, "project", "flow"); ok {
		t.Fatal("old strategy displayed after settings change")
	}
}

func TestPresetWriteRollsBackOnBalancerError(t *testing.T) {
	db := engineFixture(t, "connection_bundles")
	fixtureSQL(t, db, `INSERT INTO connection_bundles(id,project_id,name,balancer_settings_json) VALUES ('flow','project','Demo','{}');
 ALTER TABLE connection_bundles ADD CONSTRAINT fixture_reject_balancer CHECK(balancer_settings_json='{}'::jsonb)`)
	w := httptest.NewRecorder()
	flowconfig.Serve(w, fixtureRequest("PUT", "x", `{"preset":{"action":"recommend"}}`), db, "project", "flow", true)
	if w.Code != 503 {
		t.Fatalf("expected failed recommendation, got %d", w.Code)
	}
	cfg, at, err := flowconfig.Load(t.Context(), db, "flow")
	if err != nil || !at.IsZero() || cfg.Fingerprint != "" {
		t.Fatal("partial recommendation persisted", err)
	}
}
