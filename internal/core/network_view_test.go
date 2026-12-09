package core

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const observedNetwork = `{"node_id":"ge4","availability":"ready","status":"ok","checked_at":"2026-12-09T13:47:58Z","primary_ip":"194.87.24.221","addresses":[{"ip":"194.87.24.221","managed":false,"source":"observed","present":true,"standby":false,"role":"none"},{"ip":"2a12:bec4:1460:468::2","managed":false,"source":"observed","present":true,"standby":false,"role":"none"}],"apply":{"status":"drift","version":0,"persistent":false,"desired_hash":"EMPTY","applied_hash":"EMPTY","checked_at":"2026-12-08T10:37:41Z","reason":"Agent observed or desired address set differs from the reviewed plan"},"routes":[{"metric":9007199254740993}]}`

func TestNodeAddressInventoryIgnoresOnlyAnUnmanagedEmptyPlan(t *testing.T) {
	const empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	doc := strings.ReplaceAll(observedNetwork, "EMPTY", empty)
	reply := doc
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") != "session=example" || r.Header.Get("X-Axottle-Project") != "p" {
			http.Error(w, "forbidden", 403)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("ETag", `"original"`)
		fmt.Fprint(w, reply)
	})
	srv, err := New(Config{Version: "v1", EngineSocket: engineFixture(t, "v1", upstream)})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	for _, tc := range []struct {
		name, method, suffix, old, new string
		normalize                      bool
	}{
		{"load", "GET", "", "", "", true},
		{"refresh", "POST", "/refresh", "", "", true},
		{"reconcile", "POST", "/reconcile", "", "", true},
		{"managed address missing", "GET", "", `"managed":false,"source":"observed","present":true`, `"managed":true,"source":"managed","present":false`, false},
		{"observed IPv6 disappeared", "GET", "", `"ip":"2a12:bec4:1460:468::2","managed":false,"source":"observed","present":true`, `"ip":"2a12:bec4:1460:468::2","managed":false,"source":"observed","present":false`, false},
		{"reserved address", "GET", "", `"standby":false`, `"standby":true`, false},
		{"assigned role", "GET", "", `"role":"none"`, `"role":"out"`, false},
		{"plan was edited", "GET", "", `"version":0`, `"version":1`, false},
		{"version missing", "GET", "", `"version":0,`, "", false},
		{"different applied hash", "GET", "", `"applied_hash":"` + empty, `"applied_hash":"0`, false},
		{"stale inventory", "GET", "", "2026-12-09T13:47:58Z", "2026-12-07T10:00:00Z", false},
		{"primary missing", "GET", "", `"primary_ip":"194.87.24.221"`, `"primary_ip":"192.0.2.1"`, false},
		{"failed inventory", "GET", "", `"status":"ok"`, `"status":"failed"`, false},
		{"verification failed", "GET", "", `"status":"drift"`, `"status":"failed"`, false},
		{"unrelated reason", "GET", "", "Agent observed or desired address set differs from the reviewed plan", "unexpected routes", false},
		{"incomplete row", "GET", "", `"managed":false,`, "", false},
		{"different node", "GET", "", `"node_id":"ge4"`, `"node_id":"other"`, false},
		{"plan preview", "POST", "/plan", "", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reply = doc
			if tc.old != "" {
				reply = strings.Replace(reply, tc.old, tc.new, 1)
			}
			r := httptest.NewRequest(tc.method, "/api/v1/nodes/ge4/network"+tc.suffix, nil)
			r.Header.Set("Cookie", "session=example")
			r.Header.Set("X-Axottle-Project", "p")
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, r)
			if w.Code != 200 {
				t.Fatalf("status %d", w.Code)
			}
			if !tc.normalize {
				if w.Body.String() != reply {
					t.Fatal("unexpected change to native network response")
				}
				return
			}
			var v struct {
				Apply struct {
					Status  string
					Desired string `json:"desired_hash"`
					Applied string `json:"applied_hash"`
					Reason  string
				}
				Routes    json.RawMessage
				Addresses json.RawMessage
			}
			if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
				t.Fatal(err)
			}
			if v.Apply.Status != "applied" || v.Apply.Applied != "" || v.Apply.Desired != "" || v.Apply.Reason != "" {
				t.Fatalf("empty plan was not normalized: %+v", v.Apply)
			}
			if w.Header().Get("ETag") != "" || !strings.Contains(string(v.Routes), "9007199254740993") || !strings.Contains(string(v.Addresses), "2a12:bec4:1460:468::2") {
				t.Fatal("incorrect representation or validators")
			}
		})
	}
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/nodes/ge4/network", nil))
	if w.Code != 403 {
		t.Fatalf("unauthorized response %d", w.Code)
	}
}
