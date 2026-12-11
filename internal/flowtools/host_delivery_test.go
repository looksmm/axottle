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
	params := hostUpsertParams{Remark: "Poland", InboundUUID: "in-new", ProfileUUID: "profile-new", VlessRouteID: route, XrayJSONTemplateUUID: "tpl", Fingerprint: "safari"}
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
						Fingerprint string
						IsHidden    bool
					}
					if json.NewDecoder(r.Body).Decode(&p) != nil || !p.IsHidden || p.Fingerprint != "edge" {
						t.Errorf("unexpected hidden host: %+v", p)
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
			_, n, err := reconcileConfiguratorClientDelivery(t.Context(), &rw, nil, "flow-123456", mode, bundleMeta{}, nil, topo, clientTransportSpec{Fingerprint: "edge"})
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
