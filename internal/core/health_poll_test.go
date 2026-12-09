package core

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func badgeRequest(project, cookie string) *http.Request {
	r := httptest.NewRequest("GET", "https://panel.test/api/v1/health/summary", nil)
	r.Header.Set(healthPollHeader, "1")
	r.Header.Set("X-Axottle-Project", project)
	r.Header.Set("Cookie", cookie)
	return r
}

func TestHealthPollReusesLiveReportOnlyWithinAuthorizedScope(t *testing.T) {
	var reports, checks atomic.Int32
	var admin atomic.Bool
	admin.Store(true)
	const body = `{"summary":{"nodes":3}}`
	socket := engineFixture(t, "v1", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/auth/me":
			checks.Add(1)
			if admin.Load() {
				io.WriteString(w, `{"is_bootstrap_superuser":true}`)
			} else {
				io.WriteString(w, `{"is_admin":true,"is_bootstrap_superuser":false,"permissions":["health.view"]}`)
			}
		case "/api/v1/health/summary":
			reports.Add(1)
			if !admin.Load() {
				w.WriteHeader(403)
				return
			}
			io.WriteString(w, body)
		}
	}))
	s, err := New(Config{Version: "v1", EngineSocket: socket})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	req := func(r *http.Request) (int, string, string) {
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w.Code, w.Header().Get("X-Axottle-Health-Read"), w.Body.String()
	}
	first := badgeRequest("p", "session=a")
	for i, want := range []string{"origin", "shared"} {
		code, how, got := req(first.Clone(t.Context()))
		if code != 200 || how != want || got != body || checks.Load() != int32(i) {
			t.Fatal(code, how, got, checks.Load())
		}
	}
	for _, r := range []*http.Request{badgeRequest("q", "session=a"), badgeRequest("p", "session=b")} {
		if _, how, _ := req(r); how != "origin" {
			t.Fatal("cross-scope result", how)
		}
	}
	exact := first.Clone(t.Context())
	exact.Header.Del(healthPollHeader)
	if _, how, _ := req(exact); how != "" {
		t.Fatal("ordinary request changed", how)
	}
	admin.Store(false)
	if code, how, _ := req(first.Clone(t.Context())); code != 403 || how != "" {
		t.Fatal("revoked session", code, how)
	}
	admin.Store(true)
	req(httptest.NewRequest("POST", "https://panel.test/api/v1/connection-units/f/apply-test", nil))
	if _, how, _ := req(first.Clone(t.Context())); how != "origin" {
		t.Fatal("reused after edit", how)
	}
	if reports.Load() != 6 {
		t.Fatal(reports.Load())
	}
}

func TestHealthPollBoundsAndPreservesEngineStream(t *testing.T) {
	for _, test := range []struct {
		name, body string
		cookie     bool
		allow      bool
	}{
		{"small", `{"incidents":[]}`, false, true}, {"sets cookie", "{}", true, false}, {"large", strings.Repeat("x", 257<<10), false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			p := healthPoll{}
			res := &http.Response{StatusCode: 200, ContentLength: -1, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(test.body))}
			res.Header.Set("Content-Type", "application/json")
			if test.cookie {
				res.Header.Add("Set-Cookie", "session=renew")
			}
			if err := p.capture(res); err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(res.Body)
			res.Body.Close()
			if err != nil || !bytes.Equal(got, []byte(test.body)) || (p.header != nil) != test.allow {
				t.Fatal("invalid snapshot or stream")
			}
		})
	}
}

func TestHealthPollJoinsPendingReadAndExpires(t *testing.T) {
	start, release := make(chan struct{}), make(chan struct{})
	var reads atomic.Int32
	socket := engineFixture(t, "v1", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/v1/auth/me" {
			io.WriteString(w, `{"is_bootstrap_superuser":true}`)
			return
		}
		if reads.Add(1) == 1 {
			close(start)
			<-release
		}
		io.WriteString(w, "{}")
	}))
	s, err := New(Config{Version: "v1", EngineSocket: socket})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	call := func() string {
		w := httptest.NewRecorder()
		s.ServeHTTP(w, badgeRequest("p", "session=one"))
		return w.Header().Get("X-Axottle-Health-Read")
	}
	one, two := make(chan string, 1), make(chan string, 1)
	go func() { one <- call() }()
	<-start
	go func() { two <- call() }()
	close(release)
	if <-one != "origin" || <-two != "shared" || reads.Load() != 1 {
		t.Fatal("failed to share result")
	}
	s.healthPolls.mu.Lock()
	for _, e := range s.healthPolls.entries {
		e.until = time.Now().Add(-time.Millisecond)
	}
	s.healthPolls.mu.Unlock()
	if call() != "origin" || reads.Load() != 2 {
		t.Fatal("expired report served")
	}
}

func TestBadgeScopeKeepsEffectiveAddressAndHeaders(t *testing.T) {
	a := badgeRequest("p", "session=s")
	a.RemoteAddr = "[2001:db8::1]:1000"
	b := a.Clone(t.Context())
	b.RemoteAddr = "[2001:db8::1]:2000"
	if badgeKey(a) != badgeKey(b) {
		t.Fatal("source ports partitioned one user")
	}
	b.RemoteAddr = "[2001:db8::2]:1000"
	if badgeKey(a) == badgeKey(b) {
		t.Fatal("different client address matched")
	}
	b = a.Clone(t.Context())
	b.Header.Add("Cookie", "other=value")
	if badgeKey(a) == badgeKey(b) {
		t.Fatal("additional cookie ignored")
	}
}
