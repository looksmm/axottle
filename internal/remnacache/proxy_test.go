package remnacache

import (
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestBulkUsersCachedWhileOtherEndpointsPassLive(t *testing.T) {
	var usersHits, nodesHits, byUserHits, postHits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/users":
			n := usersHits.Add(1)
			io.WriteString(w, `{"response":{"total":25023,"users":[{"uuid":"u1"}],"hit":`+string(rune('0'+n))+`}}`)
		case r.Method == http.MethodPost && r.URL.Path == "/api/users":
			postHits.Add(1)
			w.WriteHeader(http.StatusCreated)
			io.WriteString(w, `{"response":{"uuid":"u-new"}}`)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/users/by-username/"):
			byUserHits.Add(1)
			io.WriteString(w, `{"response":{"uuid":"u-svc"}}`)
		case r.Method == http.MethodGet && r.URL.Path == "/api/nodes":
			nodesHits.Add(1)
			io.WriteString(w, `{"response":[{"uuid":"n1"}]}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer upstream.Close()

	var applyActive atomic.Bool
	p, err := New(Config{
		Upstream:      upstream.URL,
		FreshTTL:      50 * time.Millisecond,
		ApplyStaleTTL: 5 * time.Second,
		IsApplyActive: applyActive.Load,
	})
	if err != nil {
		t.Fatal(err)
	}

	get := func(path, auth, ae string) (int, string, string) {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18089"+path, nil)
		req.Header.Set("Authorization", auth)
		if ae != "" {
			req.Header.Set("Accept-Encoding", ae)
		}
		w := httptest.NewRecorder()
		p.ServeHTTP(w, req)
		body := w.Body.String()
		if w.Header().Get("Content-Encoding") == "gzip" {
			gr, err := gzip.NewReader(w.Body)
			if err != nil {
				t.Fatal(err)
			}
			raw, _ := io.ReadAll(gr)
			gr.Close()
			body = string(raw)
		}
		return w.Code, w.Header().Get("X-Axottle-Remna-Cache"), body
	}

	// First bulk /api/users call misses, second hits (both plain and gzip).
	code, state, body1 := get("/api/users?size=100&start=0", "Bearer tok1", "")
	if code != 200 || state != "miss" || !strings.Contains(body1, "25023") {
		t.Fatalf("unexpected first response: %d %s %s", code, state, body1)
	}
	code, state, body2 := get("/api/users?size=100&start=0", "Bearer tok1", "gzip")
	if code != 200 || state != "hit" || body2 != body1 || usersHits.Load() != 1 {
		t.Fatalf("expected cache hit: %d %s hits=%d", code, state, usersHits.Load())
	}

	// Different auth token does not share cache.
	code, state, _ = get("/api/users?size=100&start=0", "Bearer tok2", "")
	if code != 200 || state != "miss" || usersHits.Load() != 2 {
		t.Fatalf("auth isolation broken: %d %s hits=%d", code, state, usersHits.Load())
	}

	// Infrastructure & single-user reads + mutations ALWAYS pass live.
	for i := 0; i < 2; i++ {
		if code, state, _ := get("/api/nodes", "Bearer tok1", ""); code != 200 || state != "" {
			t.Fatalf("/api/nodes should never be cached: %d %s", code, state)
		}
		if code, state, _ := get("/api/users/by-username/axottle-svc", "Bearer tok1", ""); code != 200 || state != "" {
			t.Fatalf("/api/users/by-username should never be cached: %d %s", code, state)
		}
	}
	if nodesHits.Load() != 2 || byUserHits.Load() != 2 {
		t.Fatalf("expected live passthrough, got nodes=%d byUser=%d", nodesHits.Load(), byUserHits.Load())
	}

	postReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18089/api/users", strings.NewReader(`{"username":"svc"}`))
	postReq.Header.Set("Authorization", "Bearer tok1")
	pw := httptest.NewRecorder()
	p.ServeHTTP(pw, postReq)
	if pw.Code != 201 || postHits.Load() != 1 {
		t.Fatalf("POST /api/users failed: %d hits=%d", pw.Code, postHits.Load())
	}

	// After FreshTTL expires, during active Flow Apply stale cache is still served.
	time.Sleep(70 * time.Millisecond)
	applyActive.Store(true)
	code, state, _ = get("/api/users?size=100&start=0", "Bearer tok1", "")
	if code != 200 || state != "hit" || usersHits.Load() != 2 {
		t.Fatalf("expected stale hit during apply: %d %s hits=%d", code, state, usersHits.Load())
	}

	// Outside Flow Apply, expired entry refreshes from upstream.
	applyActive.Store(false)
	code, state, _ = get("/api/users?size=100&start=0", "Bearer tok1", "")
	if code != 200 || state != "miss" || usersHits.Load() != 3 {
		t.Fatalf("expected refresh outside apply: %d %s hits=%d", code, state, usersHits.Load())
	}
}

func TestValidateLoopback(t *testing.T) {
	if err := ValidateLoopback("127.0.0.1:18089"); err != nil {
		t.Fatal(err)
	}
	if err := ValidateLoopback("[::1]:18089"); err != nil {
		t.Fatal(err)
	}
	if err := ValidateLoopback("0.0.0.0:18089"); err == nil {
		t.Fatal("expected non-loopback address to fail")
	}
}
