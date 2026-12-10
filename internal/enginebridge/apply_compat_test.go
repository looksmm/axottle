package enginebridge

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/looksmm/axottle/internal/applyreceipt"
)

// Use a real http.Server write deadline on the upstream Unix socket. The
// native handler successfully writes a small buffered JSON result after its
// deadline; the proxy actually reads EOF when net/http flushes that buffer.
func TestApplyAcrossEditorUpdates(t *testing.T) {
	for _, tc := range []struct {
		name, mode                                              string
		internalID, force, otherActor, wrongDraft, missingAudit bool
		want                                                    int
	}{
		{name: "already open browser without fork or project header", want: 200},
		{name: "current editor", mode: "2", want: 200},
		{name: "flow-15 editor", mode: "1", want: 409},
		{name: "Engine assigned another ID", internalID: true, want: 200},
		{name: "forced operation needs exact receipt", internalID: true, force: true, want: 503},
		{name: "another operator", internalID: true, otherActor: true, want: 503},
		{name: "unrelated version", internalID: true, wrongDraft: true, want: 503},
		{name: "only version was committed", internalID: true, missingAudit: true, want: 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			socket := shortSocket(t)
			l, err := ListenUnix(socket)
			if err != nil {
				t.Fatal(err)
			}
			var writes atomic.Int32
			var stamped atomic.Value
			committed := make(chan time.Time, 1)
			body := fmt.Sprintf(`{"expected_compile_plan_id":"preview","expected_compile_revision":"revision","force_apply":%t}`, tc.force)
			engine := &http.Server{WriteTimeout: 25 * time.Millisecond, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Cookie") != "session=local" {
					t.Error("original session lost")
				}
				switch r.URL.Path {
				case "/api/v1/connection-units/f/apply":
					b, _ := io.ReadAll(r.Body)
					if r.Method != "POST" || string(b) != body {
						t.Error("submitted apply changed")
					}
					writes.Add(1)
					stamped.Store(r.Header.Get("X-Request-ID"))
					time.Sleep(65 * time.Millisecond)
					committed <- time.Now().UTC()
					fmt.Fprint(w, `{"status":"partial"}`)
				case "/api/v1/connection-units/f":
					active := "v37"
					if writes.Load() != 0 {
						active = "v38"
					}
					fmt.Fprintf(w, `{"id":"f","project_id":"p","draft_version_id":"draft","active_version_id":"%s"}`, active)
				case "/api/v1/connection-units/f/versions/v38":
					draft := "draft"
					if tc.wrongDraft {
						draft = "other"
					}
					fmt.Fprintf(w, `{"id":"v38","status":"applied","bundle_id":"f","compile_plan_id":"rebuilt","created_by":"admin","applied_at":"%s","normalized_model":{"source_draft_version_id":"%s","compile_revision":"revision"}}`, (<-committed).Format(time.RFC3339Nano), draft)
				case "/api/v1/auth/me":
					actor := "admin"
					if tc.otherActor {
						actor = "someone_else"
					}
					fmt.Fprintf(w, `{"username":"%s"}`, actor)
				default:
					t.Errorf("unexpected request %s", r.URL.Path)
				}
			})}
			go engine.Serve(l)
			defer engine.Close()
			c, err := NewClient(socket)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.ApplyReceipt = func(_ context.Context, project, flow, id, version string) (*applyreceipt.Result, error) {
				if project != "p" || flow != "f" {
					t.Fatalf("incorrect scope %q %q", project, flow)
				}
				if tc.missingAudit {
					return nil, nil
				}
				if id != "" && (tc.internalID || id != stamped.Load()) {
					return nil, nil
				}
				if id == "" && version != "v38" {
					t.Fatal("looked up unrelated receipt")
				}
				return &applyreceipt.Result{Version: "v38", Number: 38, Plan: "rebuilt", Status: "partial", Issues: []string{"remnawave_sync_timeout"}}, nil
			}
			in := httptest.NewRequest("POST", "https://panel.test/api/v1/connection-units/f/apply", strings.NewReader(body))
			in.Header.Set("Origin", "https://panel.test")
			in.Header.Set("Sec-Fetch-Site", "same-origin")
			in.Header.Set("Cookie", "session=local")
			if tc.mode != "" {
				in.Header.Set(receiptHeader, tc.mode)
			}
			w := httptest.NewRecorder()
			c.Proxy().ServeHTTP(w, in)
			if writes.Load() != 1 || w.Code != tc.want {
				t.Fatalf("writes=%d, HTTP %d: %s", writes.Load(), w.Code, w.Body.String())
			}
			if tc.want == 200 {
				var o applyreceipt.Result
				if json.Unmarshal(w.Body.Bytes(), &o) != nil || o.Status != "partial" || o.Number != 38 || len(o.Issues) != 1 {
					t.Fatalf("partial result lost: %s", w.Body)
				}
			}
			if w.Header().Get(receiptHeader) == "verified" && tc.want == 503 {
				t.Fatal("falsely confirmed")
			}
		})
	}
}

func TestOverlappingApplies(t *testing.T) {
	c := &Client{}
	a, b := &applyAttempt{flow: "f"}, &applyAttempt{flow: "f"}
	finishA := c.trackApply("f")
	if c.overlapped(a) {
		t.Fatal("single request")
	}
	finishB := c.trackApply("f")
	if !c.overlapped(a) || !c.overlapped(b) {
		t.Fatal("overlap not detected")
	}
	finishB()
	if !c.overlapped(a) {
		t.Fatal("overlap forgotten")
	}
	finishA()
	if len(c.activeApplies) != 0 {
		t.Fatal("completed requests retained")
	}
}

func TestNativePartialResponseKeepsItsBody(t *testing.T) {
	c := &Client{ApplyReceipt: func(context.Context, string, string, string, string) (*applyreceipt.Result, error) {
		return &applyreceipt.Result{Version: "v38", Number: 38, Status: "partial"}, nil
	}}
	a := &applyAttempt{mode: "2", flow: "f", id: "request"}
	r := &http.Request{URL: &url.URL{}, Header: make(http.Header)}
	r = r.WithContext(context.WithValue(context.Background(), applyContextKey{}, a))
	native := `{"result":{"status":"partial"},"native_detail":"preserve"}`
	resp := &http.Response{StatusCode: 200, Request: r, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(native))}
	c.projectApplyResult(resp)
	got, _ := io.ReadAll(resp.Body)
	var warning applyreceipt.Result
	if resp.StatusCode != 200 || string(got) != native || json.Unmarshal([]byte(resp.Header.Get("X-Axottle-Apply-Warning")), &warning) != nil || warning.Number != 38 {
		t.Fatal("native response or verified warning lost")
	}
}

func TestRecoverApplyWaitsWhileEngineIsStillApplyingAndSupportsVerifiedForce(t *testing.T) {
	socket := shortSocket(t)
	l, err := ListenUnix(socket)
	if err != nil {
		t.Fatal(err)
	}
	var appliedAt atomic.Value
	var flowReads atomic.Int32
	const body = `{"expected_compile_plan_id":"preview","expected_compile_revision":"revision","force_apply":true}`
	engine := &http.Server{WriteTimeout: 25 * time.Millisecond, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/connection-units/f/apply":
			time.Sleep(60 * time.Millisecond)
			// Simulate Engine finishing commit AFTER WriteTimeout closed the socket.
			go func() {
				time.Sleep(80 * time.Millisecond)
				appliedAt.Store(time.Now().UTC())
			}()
			fmt.Fprint(w, `{"status":"applied"}`)
		case "/api/v1/connection-units/f":
			n := flowReads.Add(1)
			if n == 1 {
				// Before apply starts.
				fmt.Fprint(w, `{"id":"f","project_id":"p","draft_version_id":"draft","active_version_id":"v37","state":{"applied":{"transition":"idle"}}}`)
				return
			}
			if appliedAt.Load() == nil {
				// Still applying in Engine after socket EOF!
				fmt.Fprint(w, `{"id":"f","project_id":"p","draft_version_id":"draft","active_version_id":"v37","state":{"applied":{"transition":"applying"}}}`)
				return
			}
			fmt.Fprint(w, `{"id":"f","project_id":"p","draft_version_id":"draft","active_version_id":"v38","state":{"applied":{"transition":"idle"}}}`)
		case "/api/v1/connection-units/f/versions/v38":
			ts := appliedAt.Load().(time.Time)
			fmt.Fprintf(w, `{"id":"v38","status":"applied","bundle_id":"f","compile_plan_id":"rebuilt","created_by":"admin","applied_at":"%s","normalized_model":{"source_draft_version_id":"draft","compile_revision":"revision"}}`, ts.Format(time.RFC3339Nano))
		case "/api/v1/auth/me":
			fmt.Fprint(w, `{"username":"admin"}`)
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
		}
	})}
	go engine.Serve(l)
	defer engine.Close()
	c, err := NewClient(socket)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.ApplyReceipt = func(_ context.Context, project, flow, id, version string) (*applyreceipt.Result, error) {
		if id != "" || version != "v38" || appliedAt.Load() == nil {
			return nil, nil
		}
		return &applyreceipt.Result{Version: "v38", Number: 38, Plan: "rebuilt", Status: "applied"}, nil
	}
	in := httptest.NewRequest("POST", "https://panel.test/api/v1/connection-units/f/apply", strings.NewReader(body))
	in = in.WithContext(WithVerifiedLocalApply(in.Context()))
	in.Header.Set("Origin", "https://panel.test")
	in.Header.Set("Sec-Fetch-Site", "same-origin")
	in.Header.Set("Cookie", "session=local")
	in.Header.Set(receiptHeader, "2")
	w := httptest.NewRecorder()
	c.Proxy().ServeHTTP(w, in)
	if w.Code != 200 {
		t.Fatalf("expected 200 after waiting for Engine commit, got HTTP %d: %s", w.Code, w.Body.String())
	}
	if w.Header().Get(receiptHeader) != "verified" {
		t.Fatal("missing verified receipt header")
	}
}

func TestFastCommitReturnsEarlyWhenEngineStallsInPostChecks(t *testing.T) {
	oldInit, oldPoll, oldGrace := fastCommitInitialDelay, fastCommitPollInterval, fastCommitGracePeriod
	fastCommitInitialDelay = 30 * time.Millisecond
	fastCommitPollInterval = 20 * time.Millisecond
	fastCommitGracePeriod = 30 * time.Millisecond
	t.Cleanup(func() {
		fastCommitInitialDelay, fastCommitPollInterval, fastCommitGracePeriod = oldInit, oldPoll, oldGrace
	})

	socket := shortSocket(t)
	l, err := ListenUnix(socket)
	if err != nil {
		t.Fatal(err)
	}
	releaseEngine := make(chan struct{})
	t.Cleanup(func() { close(releaseEngine) })
	var committedAt atomic.Value
	const body = `{"expected_compile_plan_id":"preview","expected_compile_revision":"revision","force_apply":true}`
	engine := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/connection-units/f/apply":
			// Commit version quickly, then stall in slow post-checks.
			time.Sleep(15 * time.Millisecond)
			committedAt.Store(time.Now().UTC())
			<-releaseEngine
			w.WriteHeader(200)
			fmt.Fprint(w, `{"status":"applied"}`)
		case "/api/v1/connection-units/f":
			if committedAt.Load() == nil {
				fmt.Fprint(w, `{"id":"f","project_id":"p","draft_version_id":"draft","active_version_id":"v37","state":{"applied":{"transition":"idle"}}}`)
				return
			}
			fmt.Fprint(w, `{"id":"f","project_id":"p","draft_version_id":"draft","active_version_id":"v38","state":{"applied":{"transition":"applying"}}}`)
		case "/api/v1/connection-units/f/versions/v38":
			ts := committedAt.Load().(time.Time)
			fmt.Fprintf(w, `{"id":"v38","version_number":38,"status":"applied","bundle_id":"f","compile_plan_id":"preview","created_by":"admin","applied_at":"%s","normalized_model":{"source_draft_version_id":"draft","compile_revision":"revision"}}`, ts.Format(time.RFC3339Nano))
		case "/api/v1/auth/me":
			fmt.Fprint(w, `{"username":"admin"}`)
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
		}
	})}
	go engine.Serve(l)
	defer engine.Close()

	c, err := NewClient(socket)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.ApplyReceipt = func(_ context.Context, _, _, _, _ string) (*applyreceipt.Result, error) {
		// Post-checks audit row not written yet.
		return nil, nil
	}

	in := httptest.NewRequest("POST", "https://panel.test/api/v1/connection-units/f/apply", strings.NewReader(body))
	in = in.WithContext(WithVerifiedLocalApply(in.Context()))
	in.Header.Set("Origin", "https://panel.test")
	in.Header.Set("Sec-Fetch-Site", "same-origin")
	in.Header.Set("Cookie", "session=local")
	in.Header.Set(receiptHeader, "2")
	w := httptest.NewRecorder()
	started := time.Now()
	c.Proxy().ServeHTTP(w, in)
	if w.Code != 200 || w.Header().Get(receiptHeader) != "verified" {
		t.Fatalf("expected fast-commit 200, got %d (%s)", w.Code, w.Body.String())
	}
	if time.Since(started) > 2*time.Second {
		t.Fatalf("fast-commit took too long: %s", time.Since(started))
	}
	var res applyreceipt.Result
	if json.Unmarshal(w.Body.Bytes(), &res) != nil || res.Version != "v38" || res.Number != 38 || res.Status != "applied" {
		t.Fatalf("unexpected body: %s", w.Body.String())
	}
}

func TestApplyRecoversConfirmedFailureOnEOF(t *testing.T) {
	body := `{"expected_compile_plan_id":"p1","expected_compile_revision":"rev-1","force_apply":true}`
	socket := shortSocket(t)
	ln, err := ListenUnix(socket)
	if err != nil {
		t.Fatal(err)
	}
	var gotReqID atomic.Value
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/connection-units/f":
			io.WriteString(w, `{"id":"f","project_id":"p","active_version_id":"","draft_version_id":"d1","state":{"applied":{"transition":"failed"}}}`)
		case "/api/v1/connection-units/f/apply":
			gotReqID.Store(r.Header.Get("X-Request-ID"))
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				conn.Close()
			}
		default:
			w.WriteHeader(404)
		}
	})}
	go srv.Serve(ln)
	defer func() { srv.Close(); ln.Close() }()

	c, err := NewClient(socket)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.ApplyReceipt = func(context.Context, string, string, string, string) (*applyreceipt.Result, error) {
		return nil, nil
	}
	c.ApplyFailure = func(_ context.Context, project, flow, reqID string) (*applyreceipt.Failure, error) {
		if project != "p" || flow != "f" || reqID == "" {
			return nil, nil
		}
		return &applyreceipt.Failure{
			HTTPStatus:    400,
			Code:          "flow.apply_failed",
			Message:       "NODE_LISTENER_CONFLICT",
			CorrelationID: reqID,
		}, nil
	}

	in := httptest.NewRequest("POST", "https://panel.test/api/v1/connection-units/f/apply", strings.NewReader(body))
	in = in.WithContext(WithVerifiedLocalApply(in.Context()))
	in.Header.Set("Origin", "https://panel.test")
	in.Header.Set("Sec-Fetch-Site", "same-origin")
	in.Header.Set("Cookie", "session=local")
	in.Header.Set(receiptHeader, "2")
	w := httptest.NewRecorder()
	c.Proxy().ServeHTTP(w, in)
	if w.Code != 400 || w.Header().Get(receiptHeader) != "verified-failure" {
		t.Fatalf("expected recovered 400 failure, got %d (%s)", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "NODE_LISTENER_CONFLICT") {
		t.Fatalf("expected failure details in body, got %s", w.Body.String())
	}
}

func TestApplyFastCommitUsesActiveVersionProbe(t *testing.T) {
	origDelay, origPoll, origGrace := fastCommitInitialDelay, fastCommitPollInterval, fastCommitGracePeriod
	fastCommitInitialDelay = 20 * time.Millisecond
	fastCommitPollInterval = 20 * time.Millisecond
	fastCommitGracePeriod = 20 * time.Millisecond
	defer func() {
		fastCommitInitialDelay, fastCommitPollInterval, fastCommitGracePeriod = origDelay, origPoll, origGrace
	}()

	body := `{"expected_compile_plan_id":"p1","expected_compile_revision":"rev-1","force_apply":true}`
	socket := shortSocket(t)
	ln, err := ListenUnix(socket)
	if err != nil {
		t.Fatal(err)
	}
	var unitGets atomic.Int32
	var activeVersion atomic.Value
	activeVersion.Store("v37")
	releaseEngine := make(chan struct{})
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/connection-units/f":
			unitGets.Add(1)
			v := activeVersion.Load().(string)
			io.WriteString(w, `{"id":"f","project_id":"p","active_version_id":"`+v+`","draft_version_id":"d1","state":{"applied":{"transition":"applying"}}}`)
		case "/api/v1/connection-units/f/versions/v38":
			io.WriteString(w, `{"id":"v38","bundle_id":"f","version_number":38,"compile_plan_id":"p1","status":"applied","created_by":"admin","applied_at":"`+time.Now().UTC().Format(time.RFC3339Nano)+`","normalized_model":{"compile_revision":"rev-1","source_draft_version_id":"d1"}}`)
		case "/api/v1/auth/me":
			io.WriteString(w, `{"username":"admin"}`)
		case "/api/v1/connection-units/f/apply":
			time.Sleep(100 * time.Millisecond)
			activeVersion.Store("v38")
			<-releaseEngine
			w.WriteHeader(200)
			io.WriteString(w, `{"status":"applied"}`)
		default:
			w.WriteHeader(404)
		}
	})}
	go srv.Serve(ln)
	defer func() { close(releaseEngine); srv.Close(); ln.Close() }()

	c, err := NewClient(socket)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.ApplyReceipt = func(context.Context, string, string, string, string) (*applyreceipt.Result, error) {
		return nil, nil
	}
	var dbProbes atomic.Int32
	c.ActiveVersion = func(_ context.Context, project, flow string) (string, bool) {
		if project == "p" && flow == "f" {
			dbProbes.Add(1)
			return activeVersion.Load().(string), true
		}
		return "", false
	}

	in := httptest.NewRequest("POST", "https://panel.test/api/v1/connection-units/f/apply", strings.NewReader(body))
	in = in.WithContext(WithVerifiedLocalApply(in.Context()))
	in.Header.Set("Origin", "https://panel.test")
	in.Header.Set("Sec-Fetch-Site", "same-origin")
	in.Header.Set("Cookie", "session=local")
	in.Header.Set(receiptHeader, "2")
	w := httptest.NewRecorder()
	c.Proxy().ServeHTTP(w, in)
	if w.Code != 200 || w.Header().Get(receiptHeader) != "verified" {
		t.Fatalf("expected fast-commit 200, got %d (%s)", w.Code, w.Body.String())
	}
	if dbProbes.Load() < 2 {
		t.Fatalf("expected DB probes to run, got %d", dbProbes.Load())
	}
	// Only 2 HTTP GET /connection-units/f calls should happen: before apply + final verification after DB detected change.
	if got := unitGets.Load(); got > 2 {
		t.Fatalf("expected at most 2 HTTP unit reads with DB probe active, got %d", got)
	}
}
