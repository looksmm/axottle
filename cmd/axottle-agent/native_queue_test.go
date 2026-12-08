package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/looksmm/axottle/internal/networkstatus"
)

func TestNativeQueueReportsFailuresToTheSameTask(t *testing.T) {
	paths := []string{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.Method+" "+r.URL.RequestURI())
		if r.Header.Get("Authorization") != "Bearer fixture" {
			t.Error("wrong credentials")
		}
		switch r.URL.Path {
		case "/agent/v1/heartbeat":
			var body map[string]any
			if json.NewDecoder(r.Body).Decode(&body) != nil || body["agent_version"] == nil || body["version"] != nil {
				t.Error("heartbeat uses wrong protocol")
			}
		case "/agent/v1/tasks/poll":
			io.WriteString(w, `{"id":"tk_fixture","kind":"unimplemented","payload":{}}`)
		case "/agent/v1/tasks/tk_fixture/result":
			var v productionResult
			if json.NewDecoder(r.Body).Decode(&v) != nil || v.Status != "failed" || v.Error == "" || v.Result != nil || v.StartedAt.IsZero() || v.FinishedAt.Before(v.StartedAt) {
				t.Error("invalid task result")
			}
			w.WriteHeader(204)
		default:
			t.Error("unexpected request")
		}
	}))
	defer server.Close()
	if nativeQueueOnce(t.Context(), server.Client(), server.URL, "fixture") == nil || len(paths) != 3 || paths[1] != "GET /agent/v1/tasks/poll?wait=25" {
		t.Fatal(paths)
	}
}

func TestNativeQueueRefusesUnsafeTaskIDsAndCredentials(t *testing.T) {
	for _, s := range []string{`{"auth_token":"axa_real_state"}`, `{"purpose":"isolated-queue-check","token":"short","panel":"https://example.invalid"}`} {
		if checkNativeQueue(t.Context(), strings.NewReader(s), false) == nil {
			t.Error("accepted incompatible registration")
		}
	}
	posts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/agent/v1/tasks/poll" {
			io.WriteString(w, `{"id":"../heartbeat","kind":"service.status","payload":{}}`)
		} else {
			posts++
		}
	}))
	defer server.Close()
	if nativeQueueOnce(t.Context(), server.Client(), server.URL, "fixture") == nil || posts != 1 {
		t.Error("unsafe task id accepted")
	}
}

func TestServiceRequestValidation(t *testing.T) {
	for _, raw := range []string{`{"services":["docker:../other"]}`, `{"services":["nginx.service"],"command":"arbitrary"}`} {
		if _, err := productionServices(context.Background(), json.RawMessage(raw)); err == nil {
			t.Error("unsupported payload accepted")
		}
	}
}

func TestGuardOnlyAcknowledgesTheLivePolicy(t *testing.T) {
	payload := []byte(`{"node_id":"id","version":1,"hash":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","rules":[{"id":"smtp","enabled":true,"action":"reject","protocol":"tcp","ports":[25,587]}]}`)
	present := true
	observation := networkstatus.Egress{Status: networkstatus.OK, Present: &present, OutputHook: true, Policy: "accept", Rules: []networkstatus.PortRule{{Action: "reject", Protocol: "tcp", Ports: []uint16{587, 25}}}}
	inspect := func() networkstatus.Egress { return observation }
	if r, err := inspectGuard(payload, inspect); err != nil || r.Status != "applied" || len(r.AppliedRules) != 1 {
		t.Fatal(r, err)
	}
	observation.Policy = "drop"
	if r, err := inspectGuard(payload, inspect); err == nil || r.AppliedHash != "" {
		t.Fatal("different baseline policy acknowledged")
	}
	observation.Policy = "accept"
	observation.Rules[0].Ports = []uint16{25}
	if r, err := inspectGuard(payload, inspect); err == nil || r.AppliedHash != "" {
		t.Fatal("partial firewall acknowledged")
	}
}

func TestNativeServiceRetriesResultWithoutPollingAnotherTask(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	var receipts []string
	var polls int
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/agent/v1/heartbeat":
		case "/agent/v1/tasks/poll":
			polls++
			io.WriteString(w, `{"id":"retry","kind":"unsupported","payload":{}}`)
		case "/agent/v1/tasks/retry/result":
			raw, _ := io.ReadAll(r.Body)
			receipts = append(receipts, string(raw))
			if len(receipts) == 1 {
				http.Error(w, "test outage", 503)
				return
			}
			w.WriteHeader(204)
			cancel()
		}
	}))
	defer s.Close()
	if err := serveNativeQueue(ctx, s.Client(), s.URL, "fixture"); err != nil {
		t.Fatal(err)
	}
	if polls != 1 || len(receipts) != 2 || receipts[0] != receipts[1] {
		t.Fatal(polls, receipts)
	}
}
