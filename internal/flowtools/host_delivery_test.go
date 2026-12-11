package flowtools

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
)

// A pending Apply can leave the new host in Remnawave while the committed
// version still references only the old host. Simulate both sides of that gap.
func TestInjectHostReconciliation(t *testing.T) {
	const route = 61774
	params := hostUpsertParams{Remark: "Poland", InboundUUID: "in-new", ProfileUUID: "profile-new", VlessRouteID: route, XrayJSONTemplateUUID: "tpl", Fingerprint: "safari", IncludeSquadID: "selected"}
	for _, tc := range []struct {
		name                           string
		hasNew, failWrite, failDisable bool
		want                           []string
	}{
		{"move existing carrier", false, false, false, []string{"update old"}},
		{"recover interrupted apply", true, false, false, []string{"update new", "disable old"}},
		{"keep old on failure", true, true, false, []string{"update new"}},
		{"propagate disable failure", true, false, true, []string{"update new", "disable old"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hosts := []map[string]any{}
			add := func(id, inbound, template string, routeID int, hidden bool) {
				hosts = append(hosts, map[string]any{"uuid": id, "remark": "Poland", "isHidden": hidden, "vlessRouteId": routeID, "xrayJsonTemplateUuid": template, "inbound": map[string]string{"configProfileInboundUuid": inbound}})
			}
			add("other", "in-new", "other-template", route, false)
			add("unrelated", "in-new", "tpl", 61001, false)
			add("hidden", "in-new", "tpl", route, true)
			add("old", "in-old", "tpl", route, false)
			if tc.hasNew {
				add("new", "in-new", "tpl", route, false)
			}
			var writes []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/api/hosts" {
					t.Errorf("path %s", r.URL.Path)
					w.WriteHeader(404)
					return
				}
				switch r.Method {
				case "GET":
					json.NewEncoder(w).Encode(map[string]any{"response": hosts})
				case "PATCH":
					var patch map[string]any
					if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
						t.Error(err)
						w.WriteHeader(400)
						return
					}
					id, _ := patch["uuid"].(string)
					if patch["isDisabled"] == true {
						writes = append(writes, "disable "+id)
						if len(patch) != 2 {
							t.Error("unexpected changes on stale host")
						}
						if tc.failDisable {
							w.WriteHeader(500)
							return
						}
					} else {
						writes = append(writes, "update "+id)
						if !reflect.DeepEqual(patch["internalSquads"], map[string]any{"mode": "ALLOW_ONLY", "squads": []any{"selected"}}) {
							t.Error("public host must allow only the assigned squad")
						}
						if patch["fingerprint"] != "safari" || patch["inbound"].(map[string]any)["configProfileInboundUuid"] != "in-new" {
							t.Error("target lost")
						}
						if tc.failWrite {
							w.WriteHeader(503)
							return
						}
					}
					json.NewEncoder(w).Encode(map[string]any{"response": map[string]any{"uuid": id}})
				default:
					t.Errorf("unexpected %s", r.Method)
					w.WriteHeader(400)
				}
			}))
			defer srv.Close()
			rw := remnawaveClient{base: srv.URL, http: srv.Client()}
			id, err := rw.publishInjectHost(t.Context(), map[string]string{"old-node": "old"}, params)
			if (err != nil) != (tc.failWrite || tc.failDisable) || !reflect.DeepEqual(writes, tc.want) {
				t.Fatalf("writes %v, error %v", writes, err)
			}
			if err == nil && id == "" {
				t.Fatal("missing host ID")
			}
		})
	}
}

func TestInjectFingerprintForAllHiddenHosts(t *testing.T) {
	for _, mode := range []string{ConfiguratorModeInjectHosts, ConfiguratorModeInjectHostsRelays} {
		t.Run(mode, func(t *testing.T) {
			var writes int
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var response any = map[string]any{"uuid": "template"}
				switch r.Method + " " + r.URL.Path {
				case "GET /api/hosts":
					response = []any{}
				case "POST /api/hosts":
					var p struct {
						Fingerprint    string
						IsHidden       bool
						InternalSquads struct {
							Mode   string
							Squads []string
						}
					}
					if json.NewDecoder(r.Body).Decode(&p) != nil || !p.IsHidden || p.Fingerprint != "edge" {
						t.Errorf("unexpected hidden host: %+v", p)
					}
					if p.InternalSquads.Mode != "ALLOW_ONLY" || !reflect.DeepEqual(p.InternalSquads.Squads, []string{"selected"}) {
						t.Error("hidden host must allow only the assigned squad")
					}
					writes++
					response = map[string]any{"uuid": "hidden"}
				case "GET /api/subscription-templates", "POST /api/subscription-templates", "PATCH /api/subscription-templates":
				default:
					t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
					w.WriteHeader(400)
					return
				}
				json.NewEncoder(w).Encode(map[string]any{"response": response})
			}))
			defer server.Close()
			rw := remnawaveClient{base: server.URL, http: server.Client()}
			topo := injectTopology{
				PrimaryExits: []injectExitTarget{{NodeName: "exit1", Fingerprint: "chrome", RelayVlessRoute: 55101, InboundUUID: "i1", ProfileUUID: "p1"}},
				AIExits:      []injectExitTarget{{NodeName: "exit2", Fingerprint: "firefox", RelayVlessRoute: 55102, InboundUUID: "i2", ProfileUUID: "p2"}},
				AIDomains:    []string{"example.org"},
				Relays:       []injectRelayTarget{{NodeName: "relay", InboundUUID: "i3", ProfileUUID: "p3"}},
			}
			_, n, err := reconcileConfiguratorClientDelivery(t.Context(), &rw, nil, "flow-123456", mode, bundleMeta{InternalSquadID: "selected"}, nil, topo, clientTransportSpec{Fingerprint: "edge"})
			want := 2
			if mode == ConfiguratorModeInjectHosts {
				want = 4
			}
			if err != nil || n != want || writes != want {
				t.Fatalf("expected %d, got %d writes=%d err=%v", want, n, writes, err)
			}
		})
	}
}

func TestPublicHostPositionRecovery(t *testing.T) {
	route := 61774
	host := func(id string, pos int) remnaHostSummary {
		return remnaHostSummary{UUID: id, Remark: "Poland", VlessRouteID: &route, ViewPosition: &pos}
	}
	old, current, other := host("old", 1), host("current", 298), host("other", 0)
	retired := old
	retired.IsDisabled = true
	hidden := host("hidden", 2)
	hidden.IsHidden = true
	previous := map[string]string{"old-node": "old"}
	entries := []pushedEntry{{HostUUID: "current"}, {}}
	swap := []hostPosition{{"current", 1}, {"old", 298}}
	for _, tc := range []struct {
		name            string
		before, after   []remnaHostSummary
		want            []hostPosition
		ignore, wantErr bool
	}{
		{"unchanged", []remnaHostSummary{current, other}, []remnaHostSummary{current, other}, nil, false, false},
		{"manual zero position", []remnaHostSummary{host("current", 0)}, []remnaHostSummary{current}, []hostPosition{{"current", 0}}, false, false},
		{"replacement after interruption", []remnaHostSummary{other, old, hidden, current}, []remnaHostSummary{retired, other, hidden, current}, swap, false, false},
		{"previously disabled", []remnaHostSummary{retired, current}, []remnaHostSummary{retired, current}, nil, false, false},
		{"new host", []remnaHostSummary{other, hidden}, []remnaHostSummary{current, other, hidden}, nil, false, false},
		{"foreign occupant", []remnaHostSummary{host("current", 1)}, []remnaHostSummary{current, host("other", 1)}, nil, false, true},
		{"reorder ignored", []remnaHostSummary{old, current}, []remnaHostSummary{retired, current}, swap, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rows := append([]remnaHostSummary(nil), tc.after...)
			var changes []hostPosition
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.Method + " " + r.URL.Path {
				case "GET /api/hosts":
					json.NewEncoder(w).Encode(map[string]any{"response": rows})
				case "POST /api/hosts/actions/reorder":
					var body struct{ Hosts []hostPosition }
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
						t.Error(err)
					}
					changes = append(changes, body.Hosts...)
					for _, p := range body.Hosts {
						for i := range rows {
							if !tc.ignore && rows[i].UUID == p.UUID {
								rows[i].ViewPosition = &p.ViewPosition
							}
						}
					}
					json.NewEncoder(w).Encode(map[string]any{"response": map[string]bool{"isUpdated": true}})
				default:
					t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
					w.WriteHeader(400)
				}
			}))
			defer srv.Close()
			rw := remnawaveClient{base: srv.URL, http: srv.Client()}
			err := rw.restorePublicHostOrder(t.Context(), tc.before, entries, previous, route, true)
			if (err != nil) != tc.wantErr || !reflect.DeepEqual(changes, tc.want) {
				t.Fatalf("order changes %v, error %v", changes, err)
			}
		})
	}
}
