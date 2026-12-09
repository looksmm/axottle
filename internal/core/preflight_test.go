package core

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Exercise the native public URLs and the Unix Engine proxy, without loading
// any browser extensions. Both clients must see the same terminal decision.
func TestNativePlanPreflightThroughCore(t *testing.T) {
	const plan = `{
	  "id":"plan","revision":"rev","version_id":"draft","project_id":"project","bundle_id":"flow","status":"failed",
	  "issues":[{"code":"flow.reality_target_preflight_failed","severity":"error","field":"reality.dest","block_id":"outer",
	    "params":{"probe_source":"panel","status":"tcp_failed","target":"[::1]:2053"}}],
	  "dns_preflight":{"status":"ready"},"firewall_preflight":{"status":"ready"},
	  "reality_preflight":{"status":"blocked","targets":[
	    {"status":"tcp_failed","target":"[::1]:2053","server_name":"node.example","fingerprint":"firefox","block_ids":["outer"]},
	    {"status":"ready","target":"node.example:443","server_name":"node.example","fingerprint":"firefox","server_record_limit_bytes":8192}]},
	  "profiles":[{"inbound_block_ids":{"a":"outer","b":"inner"},"inbound_node_ids":{"a":["node"],"b":["node"]},"body":{"inbounds":[
	    {"tag":"a","listen":"2001:db8::1","port":2053,"protocol":"vless","streamSettings":{"network":"raw","security":"reality","realitySettings":{"target":"[::1]:2053","serverNames":["node.example"]}}},
	    {"tag":"b","listen":"::1","port":2053,"protocol":"vless","streamSettings":{"network":"raw","security":"reality","realitySettings":{"target":"node.example:443","serverNames":["node.example"]}}}]}}]}`
	const root = "/api/v1/connection-units/flow"
	socket := engineFixture(t, "v1", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") != "session=example" || r.Header.Get("X-Axottle-Project") != "project" {
			http.Error(w, "forbidden", 403)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case root + "/compile", root + "/compile-plan":
			io.WriteString(w, plan)
		case root:
			io.WriteString(w, `{"draft_version_id":"draft","state":{"applied":{"transition":"idle"}}}`)
		case root + "/graph":
			io.WriteString(w, `{"id":"graph","bundle_id":"flow","version_id":"draft","updated_at":"stamp","blocks":[]}`)
		case "/api/v1/auth/me":
			io.WriteString(w, `{"permissions":["nodes.operate"]}`)
		case "/api/v1/nodes/node":
			io.WriteString(w, `{"id":"node","name":"NE-2"}`)
		case "/api/v1/nodes/node/agent":
			io.WriteString(w, `{"agent":null}`)
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	srv, err := New(Config{Version: "v1", EngineSocket: socket})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	for _, req := range []struct{ method, action string }{{"POST", "compile"}, {"GET", "compile-plan"}} {
		r := httptest.NewRequest(req.method, "http://panel.example"+root+"/"+req.action, nil)
		r.Header.Set("X-Axottle-Project", "project")
		r.Header.Set("Cookie", "session=example")
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, r)
		if w.Code != 200 || !strings.Contains(w.Body.String(), `"status":"agent_unavailable"`) || strings.Contains(w.Body.String(), `"status":"tcp_failed"`) {
			t.Fatalf("%s: code=%d body=%s", req.method, w.Code, w.Body.String())
		}
	}
}
