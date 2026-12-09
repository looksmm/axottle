package flowtools

import (
	"encoding/json"
	"fmt"
	"sync/atomic"

	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func grantFixture(t *testing.T) string {
	t.Helper()
	var plan map[string]any
	if err := json.Unmarshal([]byte(realityFixture), &plan); err != nil {
		t.Fatal(err)
	}
	grant := map[string]any{"status": "will_open", "node_id": "node", "node_name": "NE", "source_node_id": "ru", "source_name": "RU", "source_mode": "upstream_node", "source_address": "198.51.100.10", "target_address": "node.example", "block_type": "transit_node", "block_ids": []string{"inner", "outer"}, "ufw_enabled": true, "port": 2053, "protocol": "tcp"}
	plan["firewall_preflight"] = map[string]any{"status": "changes_required", "rules": []any{map[string]any{"status": "ready", "source_mode": "public", "port": 443}, grant}}
	entry := map[string]any{"node_ids": []string{"ru"}, "outbound_block_ids": map[string]string{"a": "outer", "b": "inner"}, "outbound_node_ids": map[string][]string{"a": {"node"}, "b": {"node"}}}
	outs := []any{}
	for _, tag := range []string{"a", "b"} {
		outs = append(outs, map[string]any{"tag": tag, "sendThrough": "2001:db8:2::1", "settings": map[string]any{"vnext": []any{map[string]any{"port": 2053, "address": "<auto>"}}}})
	}
	entry["body"] = map[string]any{"outbounds": outs}
	plan["profiles"] = append(plan["profiles"].([]any), entry)
	data, _ := json.Marshal(plan)
	return string(data)
}

func TestIPv6GrantScope(t *testing.T) {
	for _, tc := range []struct {
		name, from, to string
		ok             bool
	}{
		{"scoped", "unmatched", "", true}, {"public", "upstream_node", "public", false}, {"disabled", `"ufw_enabled":true`, `"ufw_enabled":false`, false}, {"unowned", `"node_ids":["ru"]`, `"node_ids":["other"]`, false}, {"other family", "2001:db8:2::1", "198.51.100.10", false}, {"range", "198.51.100.10", "198.51.100.0/24", false}, {"other port", `"port":2053`, `"port":22`, false}, {"ineligible", "will_open", "blocked", false}, {"foreign target", `"target_address":"node.example"`, `"target_address":"other.example"`, false}, {"wrong peer", `\u003cauto\u003e`, "2001:db8:ffff::1", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var p realityPlan
			if e := json.Unmarshal([]byte(strings.ReplaceAll(grantFixture(t), tc.from, tc.to)), &p); e != nil {
				t.Fatal(e)
			}
			gs, ok := p.firewallGrants()
			if ok != tc.ok {
				t.Fatal(gs, ok)
			}
			if ok && (len(gs) != 1 || gs[0].Source.String() != "2001:db8:2::1" || gs[0].Destination.String() != "2001:db8::1") {
				t.Fatal(gs)
			}
		})
	}
}

func TestScopedFirewallNativeApply(t *testing.T) {
	for _, scenario := range []string{"missing rule", "single entry notice", "existing rule", "unreviewed", "changed plan", "denied", "unsafe preview", "readback missing", "bad body", "timeout recovers", "timeout persists", "slow firewall", "edited canvas", "native ready"} {
		t.Run(scenario, func(t *testing.T) {
			db := testPreflight{raw: grantFixture(t)}
			if scenario == "single entry notice" {
				db.raw = strings.Replace(db.raw, `"issues":[`, `"issues":[{"code":"balanced.single_entry","severity":"info"},`, 1)
			}
			var s LocalReality
			var calls, writes, native, nativePlans int
			var lastError string
			installed := scenario == "existing rule"
			read := func(r *http.Request, path string, out any) int {
				if strings.HasSuffix(path, "/compile-plan") {
					nativePlans++
					if scenario == "timeout persists" || scenario == "timeout recovers" && nativePlans == 1 {
						blocked := strings.NewReplacer(`"status":"changes_required"`, `"status":"blocked"`, `"status":"will_open"`, `"status":"check_failed","message":"Agent: context deadline exceeded"`).Replace(db.raw)
						*out.(*json.RawMessage) = []byte(blocked)
						return 200
					}
					if scenario == "native ready" {
						*out.(*json.RawMessage) = []byte(strings.NewReplacer("changes_required", "ready", "will_open", "ready").Replace(db.raw))
						return 200
					}
				}
				if strings.HasSuffix(path, "/graph") && scenario == "edited canvas" && calls > 0 {
					if json.Unmarshal([]byte(`{"id":"graph","bundle_id":"flow","version_id":"draft","updated_at":"new-stamp"}`), out) != nil {
						t.Fatal("invalid graph")
					}
					return 200
				}
				if !strings.HasSuffix(path, "/network") {
					return db.read(r, path, out)
				}
				id := strings.Split(path, "/")[4]
				addresses := []string{"2001:db8::1"}
				if id == "ru" {
					addresses = []string{"198.51.100.10", "2001:db8:2::1"}
				}
				var net cascadeNetwork
				net.Node = id
				net.Availability = "ready"
				net.Status = "ok"
				for _, ip := range addresses {
					net.Addresses = append(net.Addresses, struct {
						IP               string
						Present, Standby bool
					}{ip, true, false})
				}
				*out.(*cascadeNetwork) = net
				return 200
			}
			s.PostTask = func(_ *http.Request, path string, body, out any) int {
				calls++
				if path != "/api/v1/nodes/node/agent/tasks" {
					t.Fatal(path)
				}
				b := body.(map[string]any)
				var result any
				switch b["kind"] {
				case "ufw.status":
					rules := []any{}
					if installed {
						rules = append(rules, map[string]string{"action": "ALLOW IN", "from": "2001:db8:2::1", "to": "2001:db8::1 2053/tcp"})
					}
					result = map[string]any{"enabled": true, "rules": rules}
				case "ufw.preview", "ufw.apply_rule":
					payload := b["payload"].(map[string]any)
					if payload["source"] != "2001:db8:2::1" || payload["destination"] != "2001:db8::1" || payload["port"] != 2053 {
						t.Fatal(payload)
					}
					if b["kind"] == "ufw.preview" {
						cmd := "ufw allow in from 2001:db8:2::1 to 2001:db8::1 port 2053 proto tcp"
						if scenario == "unsafe preview" {
							cmd = "ufw allow 2053/tcp"
						}
						result = map[string]any{"commands": []string{cmd}, "action": "allow_port", "requires_enhanced_confirmation": false}
					} else {
						writes++
						if payload["confirmed"] != true {
							t.Fatal("unconfirmed")
						}
						installed = scenario != "readback missing"
						if scenario == "slow firewall" {
							s.mu.Lock()
							for _, job := range s.jobs {
								job.expires = time.Now().Add(-time.Second)
							}
							s.mu.Unlock()
						}
						result = map[string]bool{"applied": true}
					}
				default:
					t.Fatal(b["kind"])
				}
				raw, _ := json.Marshal(map[string]any{"id": "task", "kind": b["kind"], "node_id": "node", "status": "succeeded", "result": result})
				if json.Unmarshal(raw, out) != nil {
					t.Fatal("invalid agent response")
				}
				return 200
			}
			done := make(chan realityPlan, 1)
			go func() { done <- db.compile(t, &s, "POST") }()
			answerNode(t, &s, "node", "ready")
			view := <-done
			if view.Status != "compiled" || calls != 0 {
				t.Fatal("compile must only plan rules", view.Status, calls, view.Issues)
			}
			if scenario == "single entry notice" && (len(view.Issues) != 1 || !view.Issues[0].singleEntryNotice()) {
				t.Fatal("lost the topology notice", view.Issues)
			}
			gs, ok := view.firewallGrants()
			if !ok {
				t.Fatal("preview not bound")
			}
			token := cascadeReviewToken(view.Project, view.Flow, view.ID, view.Revision, gs)
			body := `{"expected_compile_plan_id":"plan","expected_compile_revision":"rev"}`
			switch scenario {
			case "unreviewed":
				token = ""
			case "denied":
				db.denied = true
			case "changed plan":
				db.raw = strings.ReplaceAll(db.raw, "2001:db8::1", "2001:db8::9")
			case "bad body":
				body = strings.TrimSuffix(body, "}") + `,"extra":true}`
			}
			apply := func() int {
				r := httptest.NewRequest("POST", "https://panel.test/api/v1/connection-units/flow/apply", strings.NewReader(body))
				r.Header.Set("Content-Type", "application/json")
				r.Header.Set("X-Axottle-Project", "project")
				r.Header.Set(cascadeReviewHeader, token)
				w := httptest.NewRecorder()
				if !s.ApplyPreview(w, r, read, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { native++; w.WriteHeader(200) })) {
					t.Fatal("not handled")
				}
				lastError = w.Body.String()
				return w.Code
			}
			var code int
			if scenario == "slow firewall" {
				done := make(chan int, 1)
				go func() { done <- apply() }()
				answerNode(t, &s, "node", "ready")
				code = <-done
			} else {
				code = apply()
			}
			switch scenario {
			case "missing rule", "single entry notice", "existing rule", "slow firewall", "timeout recovers", "native ready":
				wantWrites := 0
				if scenario != "existing rule" {
					wantWrites = 1
				}
				if code != 200 || native != 1 || writes != wantWrites {
					t.Fatal(code, native, writes)
				}
				wantPlans := 1
				if scenario == "timeout recovers" {
					wantPlans = 2
				}
				if nativePlans != wantPlans {
					t.Fatalf("expensive preflight count %d want %d", nativePlans, wantPlans)
				}
				if apply() == 200 || native != 1 {
					t.Fatal("duplicate dispatch")
				}
			case "timeout persists":
				if nativePlans != 2 || code != 422 || native != 0 || calls != 0 || !strings.Contains(lastError, "deadline exceeded") || !strings.Contains(lastError, "NE") {
					t.Fatal(code, nativePlans, lastError)
				}
			case "edited canvas":
				if code != 409 || writes != 0 || native != 0 || !strings.Contains(lastError, "холст") {
					t.Fatal(code, writes, native, lastError)
				}
			case "readback missing":
				if code != 409 || native != 0 || writes != 1 {
					t.Fatal(code, native, writes)
				}
			default:
				if code == 200 || writes != 0 || native != 0 {
					t.Fatalf("unverified dispatch %d %d %d", code, writes, native)
				}
			}
		})
	}
}

func TestAllFirewallPreviewsPrecedeWrites(t *testing.T) {
	var p realityPlan
	if err := json.Unmarshal([]byte(grantFixture(t)), &p); err != nil {
		t.Fatal(err)
	}
	gs, _ := p.firewallGrants()
	other := gs[0]
	other.Name = "GE"
	other.Node = "other"
	gs = append(gs, other)
	s := LocalReality{}
	read := func(_ *http.Request, path string, out any) int {
		id := strings.Split(path, "/")[4]
		value := fmt.Sprintf(`{"node_id":%q,"status":"ok","availability":"ready","addresses":[{"ip":"2001:db8:2::1","present":true},{"ip":"198.51.100.10","present":true},{"ip":"2001:db8::1","present":true}]}`, id)
		if json.Unmarshal([]byte(value), out) != nil {
			t.Fatal("invalid fixture")
		}
		return 200
	}
	var previews, writes atomic.Int32
	s.PostTask = func(_ *http.Request, path string, body, out any) int {
		var value string
		switch body.(map[string]any)["kind"] {
		case "ufw.status":
			value = `{"ok":true,"result":{"enabled":true,"rules":[]}}`
		case "ufw.preview":
			previews.Add(1)
			if strings.Contains(path, "/other/") {
				return 403
			}
			value = `{"ok":true,"result":{"action":"allow_port","requires_enhanced_confirmation":false,"commands":["ufw allow in from 2001:db8:2::1 to 2001:db8::1 port 2053 proto tcp"]}}`
		case "ufw.apply_rule":
			writes.Add(1)
			return 403
		}
		value = strings.Replace(value, `"ok":true`, fmt.Sprintf(`"id":"job","node_id":%q,"status":"succeeded","kind":%q`, strings.Split(path, "/")[4], body.(map[string]any)["kind"]), 1)
		if json.Unmarshal([]byte(value), out) != nil {
			t.Fatal("bad result")
		}
		return 200
	}
	err := s.prepareGrants(httptest.NewRequest("POST", "/", nil), read, gs, func() error { return nil })
	if err == nil || !strings.Contains(err.Error(), "GE") || previews.Load() != 2 || writes.Load() != 0 {
		t.Fatal(err, previews.Load(), writes.Load())
	}
}

func TestQueuedFirewallTaskUsesOneID(t *testing.T) {
	var s LocalReality
	var posts, reads int
	s.PostTask = func(r *http.Request, path string, body, out any) int {
		posts++
		if path != "/api/v1/nodes/dest/agent/tasks" {
			t.Fatal(path)
		}
		*out.(*firewallTask) = firewallTask{ID: "one", Node: "dest", Kind: "ufw.status", Status: "leased"}
		return 201
	}
	read := func(r *http.Request, path string, out any) int {
		reads++
		if path != "/api/v1/nodes/dest/agent/tasks/one" {
			t.Fatal(path)
		}
		if reads == 1 {
			return 503
		}
		*out.(*firewallTask) = firewallTask{ID: "one", Node: "dest", Kind: "ufw.status", Status: "succeeded", Result: json.RawMessage(`{"enabled":true}`)}
		return 200
	}
	var result struct{ Enabled bool }
	err := s.ufwTask(httptest.NewRequest("POST", "/", nil), read, cascadeGrant{Node: "dest"}, "status", struct{}{}, &result)
	if posts != 1 || reads != 2 || err != nil || !result.Enabled {
		t.Fatal(posts, reads, err)
	}
}

func TestPoolEditInvalidatesFirewallApproval(t *testing.T) {
	rev := "first"
	read := func(_ *http.Request, path string, out any) int {
		raw := `{"id":"graph","version_id":"draft","bundle_id":"flow","updated_at":"same","blocks":[{"data":{"node_group_id":"pool"}}]}`
		if path == "/api/v1/node-groups/pool" {
			raw = fmt.Sprintf(`{"id":"pool","revision":%q}`, rev)
		}
		if json.Unmarshal([]byte(raw), out) != nil {
			t.Fatal("invalid fixture")
		}
		return 200
	}
	req := httptest.NewRequest("POST", "/", nil)
	scope, err := readGraphScope(req, read, "flow", "draft")
	if err != nil {
		t.Fatal(err)
	}
	key := planKey{flow: "flow", draft: "draft"}
	if err = scope.check(req, read, key); err != nil {
		t.Fatal(err)
	}
	rev = "second"
	if err = scope.check(req, read, key); err == nil || !strings.Contains(err.Error(), "пул") {
		t.Fatal("stale pool", err)
	}
}
