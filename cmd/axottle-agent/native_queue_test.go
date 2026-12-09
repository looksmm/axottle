package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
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
	if nativeQueueOnce(t.Context(), server.Client(), server.URL, "fixture", nativePolicy{}) == nil || len(paths) != 3 || paths[1] != "GET /agent/v1/tasks/poll?wait=25" {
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
	if nativeQueueOnce(t.Context(), server.Client(), server.URL, "fixture", nativePolicy{}) == nil || posts != 1 {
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

func TestReplayCannotModifyFirewall(t *testing.T) {
	r := executeProductionTask(t.Context(), productionTask{Kind: "egress_guard.apply", Payload: json.RawMessage(`{}`)}, nativePolicy{})
	if r.Status != "failed" || r.Result != nil || !strings.Contains(r.Error, "disabled") {
		t.Fatal(r)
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
	if err := serveNativeQueue(ctx, s.Client(), s.URL, "fixture", nativePolicy{}); err != nil {
		t.Fatal(err)
	}
	if polls != 1 || len(receipts) != 2 || receipts[0] != receipts[1] {
		t.Fatal(polls, receipts)
	}
}

func TestNativeTaskMustMatchAddressedRegistration(t *testing.T) {
	calls := 0
	p := nativePolicy{agentID: "ag_local", publishMetrics: func(context.Context) error { calls++; return nil }}
	for _, tc := range []struct{ value, status string }{
		{`"ag_local"`, "succeeded"}, {`"ag_elsewhere"`, "failed"}, {`""`, "failed"}, {`null`, "failed"},
	} {
		r := executeProductionTask(t.Context(), productionTask{ID: "scope", Kind: "metrics.collect_now", Payload: json.RawMessage(`{"reason":"scheduled","axottle_expected_agent_id":` + tc.value + `}`)}, p)
		if r.Status != tc.status {
			t.Fatalf("address %s: %s (%s)", tc.value, r.Status, r.Error)
		}
	}
	if calls != 1 {
		t.Fatalf("executed %d jobs", calls)
	}
}

func TestClosedTaskReleasesQueue(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	var polls int
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/agent/v1/tasks/poll":
			polls++
			fmt.Fprintf(w, `{"id":"job%d","kind":"placeholder","payload":{}}`, polls)
		case "/agent/v1/tasks/job1/result":
			w.WriteHeader(http.StatusGone)
		case "/agent/v1/tasks/job2/result":
			w.WriteHeader(204)
			cancel()
		}
	}))
	defer s.Close()
	if e := serveNativeQueue(ctx, s.Client(), s.URL, "fixture", nativePolicy{}); e != nil || polls != 2 {
		t.Fatal(e, polls)
	}
}
