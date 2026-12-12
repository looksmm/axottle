package flowtools

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
)

const (
	testServiceID    = "11111111-2222-4333-8444-555555555555"
	testServiceSquad = "22222222-2222-4333-8444-555555555555"
	testPreviousID   = "aaaaaaaa-2222-4333-8444-555555555555"
)

func testTransitPlan(t *testing.T) (dcCompileInput, *compiledProfile, *compiledProfile) {
	t.Helper()
	in := balancedPoolInput()
	in.Configurator.Mode = ConfiguratorModeInjectHosts
	// Four ordinary exits and a second role on the first node.
	pool := in.Pools["grp-eu"]
	pool.Members["node-ge4"] = dcPoolMember{NodeID: "node-ge4", Enabled: true}
	pool.Members["node-four"] = dcPoolMember{NodeID: "node-four", Enabled: true}
	fourth := pool.Blocks[2]
	fourth.ID = "eu-t4"
	fourth.Data = cloneMap(fourth.Data)
	fourth.Data["assigned_node_ids"] = []any{"node-four"}
	fourth.Data["reality"] = map[string]any{"dest": "four.example.org:443", "serverNames": []any{"four.example.org"}}
	pool.Blocks = append(pool.Blocks, fourth)
	in.Pools["grp-eu"] = pool
	in.Nodes["node-four"] = nodeMeta{ID: "node-four", Name: "four", Domain: "four.example.org", IPv6: "2001:db8::4"}
	doc, supported, err := buildDirectCompilePlan(in)
	if err != nil || !supported || doc["status"] != "compiled" {
		t.Fatal(err, doc["issues"])
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	var plan compiledPlanDoc
	if err = json.Unmarshal(raw, &plan); err != nil {
		t.Fatal(err)
	}
	return in, &plan.Profiles[0], &plan.Profiles[1]
}

func TestCascadeUsesCurrentFlowServiceOnEveryExit(t *testing.T) {
	in, entry, transit := testTransitPlan(t)
	name := "axottle-cu-" + shortIDPrefix(in.Bundle.ID) + "-transit"
	own := remnaSquadRef{UUID: testServiceSquad, Name: name}
	refs := []remnaSquadRef{{UUID: testPreviousID, Name: "axottle-cu-another-transit"}, own, {UUID: testServiceID, Name: "axottle-transit"}}
	for _, scenario := range []string{"existing", "fresh", "ignored-patch", "rotated"} {
		t.Run(scenario, func(t *testing.T) {
			var created, patches atomic.Int32
			var stored []string
			var expected []string
			mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var reply any
				switch r.Method + " " + r.URL.Path {
				case "GET /api/users/by-username/" + name:
					if scenario == "fresh" && created.Load() != 2 {
						http.Error(w, `{"errorCode":"A063"}`, 404)
						return
					}
					id := testServiceID
					if scenario == "rotated" && patches.Load() > 0 {
						id = testPreviousID
					}
					reply = map[string]any{"username": name, "status": "ACTIVE", "expireAt": "2099-01-01T00:00:00.000Z", "vlessUuid": id, "activeInternalSquads": []remnaSquadRef{own}}
				case "GET /api/internal-squads/" + testServiceSquad:
					ids := []map[string]string{}
					for _, id := range stored {
						ids = append(ids, map[string]string{"uuid": id})
					}
					reply = map[string]any{"uuid": testServiceSquad, "name": name, "info": map[string]int{"membersCount": 1}, "inbounds": ids}
				case "POST /api/internal-squads":
					var req struct {
						Name     string
						Inbounds []string
					}
					if json.NewDecoder(r.Body).Decode(&req) != nil || req.Name != name || req.Inbounds == nil || len(req.Inbounds) > 0 || !created.CompareAndSwap(0, 1) {
						t.Error("wrong service squad creation")
					}
					reply = own
				case "POST /api/users":
					var req struct {
						Username             string
						ActiveInternalSquads []string
						VlessUUID            string
					}
					if json.NewDecoder(r.Body).Decode(&req) != nil || req.Username != name || req.VlessUUID != "" || !slices.Equal(req.ActiveInternalSquads, []string{testServiceSquad}) || !created.CompareAndSwap(1, 2) {
						t.Error("wrong service user creation")
					}
				case "PATCH /api/internal-squads":
					var req struct {
						UUID     string
						Inbounds []string
					}
					if json.NewDecoder(r.Body).Decode(&req) != nil || req.UUID != testServiceSquad {
						t.Error("wrong service squad")
					}
					patches.Add(1)
					slices.Sort(req.Inbounds)
					if !slices.Equal(req.Inbounds, expected) {
						t.Errorf("unexpected grants %v", req.Inbounds)
					}
					if scenario != "ignored-patch" {
						stored = req.Inbounds
					}
				default:
					t.Errorf("unexpected call %s %s", r.Method, r.URL.Path)
					w.WriteHeader(400)
					return
				}
				json.NewEncoder(w).Encode(map[string]any{"response": reply})
			}))
			defer mock.Close()
			rw := &remnawaveClient{base: mock.URL, http: mock.Client()}
			squads := refs
			if scenario == "fresh" {
				squads = refs[:1]
			}
			access, err := inspectTransitAccess(t.Context(), rw, in.Bundle.ID, squads)
			if err != nil || created.Load() != 0 || patches.Load() != 0 {
				t.Fatal("preflight", err)
			}
			if err = access.provision(t.Context(), rw); err != nil {
				t.Fatal(err)
			}
			active := map[string][]activeTransitInbound{}
			idx := 0
			for _, node := range transit.NodeIDs {
				// The profile can contain a perfectly valid but obsolete UUID and a
				// separate client transport for each role. Neither authorizes transit.
				_, listeners, _, _, err := buildPerExitNodeConfig(node, in.Nodes[node], transit, nil, nil, testPreviousID, true, extractEntryClientTransport(entry))
				if err != nil {
					t.Fatal(err)
				}
				for i := range listeners {
					idx++
					listeners[i].InboundUUID = fmt.Sprintf("44444444-2222-4333-8444-%012d", idx)
					listeners[i].ProfileUUID = node
					if listeners[i].isTransit() {
						expected = append(expected, listeners[i].InboundUUID)
					}
				}
				active[node] = listeners
			}
			if len(expected) != 5 || idx != 10 {
				t.Fatal(len(expected), idx)
			}
			outs, _, _, _, err := rebindTransitOutbounds(entry, transit, active, in.Nodes, &access)
			if err != nil {
				t.Fatal(err)
			}
			count := 0
			for _, raw := range outs {
				out := raw.(map[string]any)
				if out["protocol"] != "vless" {
					continue
				}
				count++
				user := out["settings"].(map[string]any)["vnext"].([]any)[0].(map[string]any)["users"].([]any)[0].(map[string]any)
				if user["id"] != testServiceID {
					t.Fatal("inherited stale transit credentials")
				}
			}
			if count != 5 {
				t.Fatal(count)
			}
			err = access.attach(t.Context(), rw, in.Nodes)
			if scenario == "ignored-patch" || scenario == "rotated" {
				if err == nil {
					t.Fatal("accepted unusable transit")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			again, err := inspectTransitAccess(t.Context(), rw, in.Bundle.ID, refs)
			if err != nil {
				t.Fatal(err)
			}
			again.selected = access.selected
			if err = again.attach(t.Context(), rw, in.Nodes); err != nil || patches.Load() != 1 {
				t.Fatal("non-idempotent attachment", err)
			}
		})
	}
}

func TestTransitRejectsUnverifiedService(t *testing.T) {
	const name = "axottle-cu-12345678-transit"
	own := remnaSquadRef{UUID: testServiceSquad, Name: name}
	for _, scenario := range []string{"expired", "disabled", "foreign", "wrong-squad", "invalid-id", "two-members", "not-user-404", "missing-in-use", "permission"} {
		t.Run(scenario, func(t *testing.T) {
			mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" {
					t.Error("mutation during preflight")
				}
				if r.URL.Path == "/api/internal-squads/"+testServiceSquad {
					fmt.Fprintf(w, `{"uuid":"%s","name":"%s","info":{"membersCount":2},"inbounds":[]}`, testServiceSquad, name)
					return
				}
				user := map[string]any{"username": name, "status": "ACTIVE", "expireAt": "2099-01-01T00:00:00Z", "vlessUuid": testServiceID, "activeInternalSquads": []remnaSquadRef{own}}
				switch scenario {
				case "expired":
					user["expireAt"] = "2020-01-01T00:00:00Z"
				case "disabled":
					user["status"] = "DISABLED"
				case "foreign":
					user["username"] = "other"
				case "wrong-squad":
					user["activeInternalSquads"] = nil
				case "invalid-id":
					user["vlessUuid"] = "<auto>"
				case "not-user-404":
					http.Error(w, `{"errorCode":"A118"}`, 404)
					return
				case "missing-in-use":
					http.Error(w, `{"errorCode":"A063"}`, 404)
					return
				case "permission":
					http.Error(w, `{"errorCode":"A063"}`, 403)
					return
				}
				json.NewEncoder(w).Encode(user)
			}))
			defer mock.Close()
			_, err := inspectTransitAccess(t.Context(), &remnawaveClient{base: mock.URL, http: mock.Client()}, "12345678-flow", []remnaSquadRef{own})
			if err == nil {
				t.Fatal("accepted unverified service")
			}
		})
	}
}

func TestTransitEntryReadback(t *testing.T) {
	a := transitAccess{vless: testServiceID, selected: map[string]transitBinding{"cascade": {tag: "exit-node"}}}
	out := func(tag, id string) map[string]any {
		return map[string]any{"tag": tag, "protocol": "vless", "settings": map[string]any{"vnext": []any{map[string]any{"users": []any{map[string]any{"id": id}}}}}}
	}
	for _, scenario := range []string{"ok", "stale", "missing", "duplicate"} {
		t.Run(scenario, func(t *testing.T) {
			outs := []any{out("other-flow", testPreviousID)}
			switch scenario {
			case "ok":
				outs = append(outs, out("cascade", testServiceID))
			case "stale":
				outs = append(outs, out("cascade", testPreviousID))
			case "duplicate":
				outs = append(outs, out("cascade", testServiceID), out("cascade", testPreviousID))
			}
			mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" || r.URL.Path != "/api/config-profiles/session" {
					t.Error("wrong profile readback")
				}
				json.NewEncoder(w).Encode(map[string]any{"uuid": "session", "config": map[string]any{"outbounds": outs}})
			}))
			defer mock.Close()
			err := a.verifyEntry(t.Context(), &remnawaveClient{base: mock.URL, http: mock.Client()}, "session")
			if (err == nil) != (scenario == "ok") {
				t.Fatal("incorrect verification result", err)
			}
		})
	}
}

func TestTransitTransportFlow(t *testing.T) {
	for _, network := range []string{"raw", "tcp", "xhttp", "grpc"} {
		settings := map[string]any{"clients": []any{map[string]any{"id": testPreviousID, "flow": "xtls-rprx-vision"}}}
		in := map[string]any{"settings": settings, "streamSettings": map[string]any{"network": network}}
		ensureTransitInboundCredentials(in, nil, testServiceID, "")
		client := settings["clients"].([]any)[0].(map[string]any)
		if client["id"] != testServiceID || (client["flow"] == "xtls-rprx-vision") != (network == "raw" || network == "tcp") {
			t.Fatal(network)
		}
	}
}
