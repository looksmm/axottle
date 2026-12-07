package core

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDiagnosticsUsesScopedEngineAndProjectsOnlyListenerFields(t *testing.T) {
	var calls int
	backend := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Header.Get("Cookie") != "session=example" || r.Header.Get("X-Axottle-Project") != "project-1" {
			http.Error(w, "private error", 403)
			return
		}
		if r.Method == "POST" {
			data, _ := io.ReadAll(r.Body)
			if string(data) != `{"kind":"listener.inspect","payload":{"targets":[{"port":2053,"protocol":"tcp"}]}}` {
				t.Errorf("unexpected task %s", data)
			}
		}
		switch r.URL.Path {
		case "/api/v1/nodes/ne1/agent/tasks", "/api/v1/nodes/ne1/agent/tasks/tk_one":
			fmt.Fprint(w, `{"id":"tk_one","node_id":"ne1","kind":"listener.inspect","status":"succeeded","result":{"targets":[{"port":2053,"free":false,"protocol":"tcp","supported":true,"owners":[{"pid":35,"process":"rw-core","cmdline":"private argument"}]}]}}`)
		case "/api/v1/nodes/ne1/agent/tasks/tk_other":
			fmt.Fprint(w, `{"id":"tk_other","node_id":"ne1","kind":"other","result":{"private":"data"}}`)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
		}
	})
	srv, err := New(Config{Version: "v1.2.3", EngineSocket: engineFixture(t, "v1.2.3", backend)})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	path := "/hidepanel/api/nodes/ne1/listeners"
	for _, tc := range []struct {
		method, path, body string
		auth               bool
		status             int
	}{
		{"POST", path, `{"port":2053}`, true, 200}, {"GET", path + "/tk_one", "", true, 200},
		{"POST", path, `{"port":0}`, true, 400}, {"POST", path, `{"port":2053,"kind":"service.restart"}`, true, 400},
		{"POST", path, `{"port":2053}{}`, true, 400}, {"GET", path + "/tk_other", "", true, 404},
		{"GET", path + "/tk_one", "", false, 403},
	} {
		r := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		r.Header.Set("Content-Type", "application/json")
		if tc.auth {
			r.Header.Set("Cookie", "session=example")
			r.Header.Set("X-Axottle-Project", "project-1")
		}
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, r)
		result := w.Body.String()
		if w.Code != tc.status || strings.Contains(result, "private") || (w.Code == 200 && !strings.Contains(result, "rw-core")) {
			t.Errorf("%s %s: %d %s", tc.method, tc.path, w.Code, result)
		}
	}
	if calls != 4 {
		t.Errorf("unexpected engine dispatch count %d", calls)
	}
}

func TestNodeDiagnosticsPage(t *testing.T) {
	srv, err := New(Config{Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	for path, want := range map[string]int{"/hidepanel/": 200, "/hidepanel": 307, "/hidepanel/panel.js": 200, "/hidepanel/missing.js": 404, "/hidepanel/api/nodes/ne1/listeners": 503} {
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != want {
			t.Errorf("%s: %d", path, w.Code)
		}
	}
}

func TestSiteCheckUsesSessionAndProjectOnEngineSocket(t *testing.T) {
	backend := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/api/v1/nodes/ne1/selfsteal" || r.Header.Get("Cookie") != "session=example" || r.Header.Get("X-Axottle-Project") != "project-1" {
			t.Fatalf("unexpected engine request %s %s", r.Method, r.URL.Path)
		}
		http.Error(w, "internal engine message", http.StatusForbidden)
	})
	srv, err := New(Config{Version: "v1.2.3", EngineSocket: engineFixture(t, "v1.2.3", backend)})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	r := httptest.NewRequest("POST", "/hidepanel/api/nodes/ne1/site-check", nil)
	r.Header.Set("Cookie", "session=example")
	r.Header.Set("X-Axottle-Project", "project-1")
	r.Header.Set("X-HidePanel-Check", "site")
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, r)
	if w.Code != 403 || strings.Contains(w.Body.String(), "internal engine message") {
		t.Errorf("%d %s", w.Code, w.Body.String())
	}
}
