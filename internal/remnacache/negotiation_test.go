package remnacache

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestPrefixedPageSharedAcrossReaders(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/panel/api/users" || r.URL.Query().Get("tenant") != "test" || r.URL.Query().Get("start") != "0" {
			t.Errorf("upstream URL %s", r.URL)
		}
		if hits.Add(1) == 1 {
			close(started)
		}
		<-release
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"users":[]}`)
	}))
	defer upstream.Close()
	proxy, err := New(Config{Upstream: upstream.URL + "/panel?tenant=test", FreshTTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	get := func(ctx context.Context) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "/api/users?start=0", nil).WithContext(ctx)
		r.Header.Set("Accept-Encoding", "gzip;q=0.000")
		w := httptest.NewRecorder()
		proxy.ServeHTTP(w, r)
		return w
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	replies := make(chan *httptest.ResponseRecorder, 12)
	go func() { replies <- get(ctx) }()
	<-started
	for range 11 {
		go func() { replies <- get(context.Background()) }()
	}
	cancel()
	close(release)
	for range 12 {
		w := <-replies
		if w.Code != 200 || w.Header().Get("Content-Encoding") != "" || !strings.Contains(w.Body.String(), "users") {
			t.Fatalf("page %d %q", w.Code, w.Body.String())
		}
	}
	if hits.Load() != 1 {
		t.Fatal("upstream calls", hits.Load())
	}
}

func TestStalePageAgeLimit(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, "{}")
	}))
	defer upstream.Close()
	proxy, err := New(Config{Upstream: upstream.URL, FreshTTL: time.Second, ApplyStaleTTL: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "/api/users", nil)
	proxy.ServeHTTP(httptest.NewRecorder(), r)
	upstream.Close()
	entry := proxy.entries[cacheKey(r)]
	for _, tc := range []struct {
		age    time.Duration
		status int
	}{{time.Second * 10, 200}, {time.Minute * 2, 502}} {
		entry.storedAt = time.Now().Add(-tc.age)
		w := httptest.NewRecorder()
		proxy.ServeHTTP(w, r)
		if w.Code != tc.status {
			t.Errorf("%v: %d", tc.age, w.Code)
		}
	}
}
