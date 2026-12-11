// Package remnacache provides an opt-in loopback reverse proxy in front of a
// Remnawave API endpoint that caches bulk paginated GET /api/users responses
// while passing all mutations and infrastructure/single-user reads straight
// through to the live upstream. This avoids 60-90s full-user refetches during
// Flow Apply on large Remnawave installations (25k+ users).
package remnacache

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"fmt"
	"github.com/looksmm/axottle/internal/httpencoding"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	defaultFreshTTL     = 30 * time.Minute
	defaultApplyStale   = 2 * time.Hour
	defaultMaxCacheSize = 16 << 20 // 16 MiB compressed (~100+ MiB raw JSON)
	maxSingleEntryBytes = 4 << 20  // 4 MiB uncompressed per page
)

type Config struct {
	Listen        string
	Upstream      string
	FreshTTL      time.Duration
	ApplyStaleTTL time.Duration
	MaxBytes      int
	IsApplyActive func() bool
	Transport     http.RoundTripper
}

type cacheEntry struct {
	status      int
	contentType string
	gzipped     []byte
	storedAt    time.Time
}

type Proxy struct {
	upstream      *url.URL
	freshTTL      time.Duration
	applyStaleTTL time.Duration
	maxBytes      int
	isApplyActive func() bool
	client        *http.Client
	reverse       *httputil.ReverseProxy

	mu         sync.RWMutex
	loading    map[[32]byte]chan struct{}
	entries    map[[32]byte]*cacheEntry
	totalBytes int
}

func New(cfg Config) (*Proxy, error) {
	u, err := url.Parse(strings.TrimSpace(cfg.Upstream))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("invalid remnawave upstream URL %q", cfg.Upstream)
	}
	freshTTL := cfg.FreshTTL
	if freshTTL <= 0 {
		freshTTL = defaultFreshTTL
	}
	applyStaleTTL := cfg.ApplyStaleTTL
	if applyStaleTTL <= 0 {
		applyStaleTTL = defaultApplyStale
	}
	maxBytes := cfg.MaxBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxCacheSize
	}
	tr := cfg.Transport
	if tr == nil {
		tr = &http.Transport{
			DialContext: (&net.Dialer{
				Timeout:   15 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          16,
			MaxIdleConnsPerHost:   16,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   15 * time.Second,
			ResponseHeaderTimeout: 60 * time.Second,
		}
	}
	rp := &httputil.ReverseProxy{
		Transport: tr,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(u)
			pr.Out.Host = u.Host
		},
	}
	return &Proxy{
		upstream:      u,
		freshTTL:      freshTTL,
		applyStaleTTL: applyStaleTTL,
		maxBytes:      maxBytes,
		isApplyActive: cfg.IsApplyActive,
		client: &http.Client{
			Transport: tr,
			Timeout:   90 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		reverse: rp,
		loading: make(map[[32]byte]chan struct{}),
		entries: make(map[[32]byte]*cacheEntry),
	}, nil
}

// ValidateLoopback ensures the cache proxy binds only on loopback so it is
// never exposed on a public interface.
func ValidateLoopback(addr string) error {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return fmt.Errorf("invalid remnawave cache listen address %q: %w", addr, err)
	}
	if host == "localhost" {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("remnawave cache listen address %q must be loopback", addr)
	}
	return nil
}

func Start(ctx context.Context, cfg Config) (*http.Server, error) {
	if err := ValidateLoopback(cfg.Listen); err != nil {
		return nil, err
	}
	p, err := New(cfg)
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return nil, fmt.Errorf("listen remnawave cache proxy on %s: %w", cfg.Listen, err)
	}
	srv := &http.Server{
		Handler:           p,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       90 * time.Second,
	}
	go func() {
		if err := srv.Serve(ln); err != nil && !strings.Contains(err.Error(), "Server closed") {
			log.Printf("remnawave cache proxy stopped: %v", err)
		}
	}()
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()
	log.Printf("Remnawave user-list cache proxy listening on http://%s -> %s", ln.Addr().String(), p.upstream.String())
	return srv, nil
}

func isBulkUsersRead(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	p := strings.TrimSuffix(r.URL.Path, "/")
	return p == "/api/users"
}

func cacheKey(r *http.Request) [32]byte {
	h := sha256.New()
	io.WriteString(h, r.URL.Path)
	h.Write([]byte{0})
	io.WriteString(h, r.URL.RawQuery)
	h.Write([]byte{0})
	io.WriteString(h, r.Header.Get("Authorization"))
	h.Write([]byte{0})
	io.WriteString(h, r.Header.Get("Cookie"))
	var k [32]byte
	h.Sum(k[:0])
	return k
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !isBulkUsersRead(r) {
		p.reverse.ServeHTTP(w, r)
		return
	}
	key := cacheKey(r)
	for {
		now := time.Now()
		applyActive := p.isApplyActive != nil && p.isApplyActive()

		p.mu.Lock()
		entry := p.entries[key]

		if entry != nil {
			age := now.Sub(entry.storedAt)
			if age < p.freshTTL || (applyActive && age < p.applyStaleTTL) {
				p.mu.Unlock()
				writeCached(w, r, entry, "hit")
				return
			}
		}

		if done := p.loading[key]; done != nil {
			p.mu.Unlock()
			select {
			case <-r.Context().Done():
				return
			case <-done:
				continue
			}
		}
		done := make(chan struct{})
		p.loading[key] = done
		p.mu.Unlock()
		defer func() { p.mu.Lock(); delete(p.loading, key); close(done); p.mu.Unlock() }()
		p.fetchPage(w, r, key, entry)
		return
	}
}

func (p *Proxy) fetchPage(w http.ResponseWriter, r *http.Request, key [32]byte, entry *cacheEntry) {
	// A disconnected first reader must not cancel the fill for other waiters.
	upReq := r.Clone(context.WithoutCancel(r.Context()))
	upReq.Header = make(http.Header)
	upReq.RequestURI = ""
	pr := httputil.ProxyRequest{In: r, Out: upReq}
	pr.SetURL(p.upstream)
	upReq.Host = p.upstream.Host
	for _, hdr := range []string{"Authorization", "Cookie", "Accept", "User-Agent", "X-Forwarded-Proto", "X-Forwarded-For"} {
		if vals := r.Header.Values(hdr); len(vals) > 0 {
			upReq.Header[hdr] = append([]string(nil), vals...)
		}
	}
	// Let Go's transport negotiate gzip transparently so we always decode clean JSON.
	upReq.Header.Del("Accept-Encoding")

	resp, err := p.client.Do(upReq)
	if err != nil {
		if entry != nil && time.Since(entry.storedAt) < p.applyStaleTTL {
			writeCached(w, r, entry, "stale-error")
			return
		}
		http.Error(w, "remnawave upstream unavailable", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK || !strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "application/json") {
		copyHeaders(w.Header(), resp.Header)
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
		return
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxSingleEntryBytes+1))
	if err != nil {
		if entry != nil && time.Since(entry.storedAt) < p.applyStaleTTL {
			writeCached(w, r, entry, "stale-read-error")
			return
		}
		http.Error(w, "remnawave read error", http.StatusBadGateway)
		return
	}
	if len(raw) > maxSingleEntryBytes {
		copyHeaders(w.Header(), resp.Header)
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(raw)
		_, _ = io.Copy(w, resp.Body)
		return
	}

	var buf bytes.Buffer
	gz, err := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
	if err == nil {
		_, err = gz.Write(raw)
		if closeErr := gz.Close(); err == nil {
			err = closeErr
		}
	}
	if err == nil {
		newEntry := &cacheEntry{
			status:      resp.StatusCode,
			contentType: resp.Header.Get("Content-Type"),
			gzipped:     append([]byte(nil), buf.Bytes()...),
			storedAt:    time.Now(),
		}
		p.store(key, newEntry)
	}

	w.Header().Set("Content-Type", resp.Header.Get("Content-Type"))
	w.Header().Add("Vary", "Accept-Encoding")
	w.Header().Set("X-Axottle-Remna-Cache", "miss")
	if httpencoding.AcceptsGzip(r) && err == nil {
		w.Header().Set("Content-Encoding", "gzip")
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(buf.Bytes())
		return
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(raw)
}

func (p *Proxy) store(key [32]byte, entry *cacheEntry) {
	sz := len(entry.gzipped)
	if sz > p.maxBytes {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if old, ok := p.entries[key]; ok {
		p.totalBytes -= len(old.gzipped)
		delete(p.entries, key)
	}
	if p.totalBytes+sz > p.maxBytes {
		// Evict expired entries first, then oldest entries until under budget.
		now := time.Now()
		for k, e := range p.entries {
			if now.Sub(e.storedAt) >= p.applyStaleTTL {
				p.totalBytes -= len(e.gzipped)
				delete(p.entries, k)
			}
		}
		for p.totalBytes+sz > p.maxBytes && len(p.entries) > 0 {
			var oldestKey [32]byte
			var oldestTime time.Time
			first := true
			for k, e := range p.entries {
				if first || e.storedAt.Before(oldestTime) {
					oldestKey, oldestTime, first = k, e.storedAt, false
				}
			}
			p.totalBytes -= len(p.entries[oldestKey].gzipped)
			delete(p.entries, oldestKey)
		}
	}
	p.entries[key] = entry
	p.totalBytes += sz
}

func writeCached(w http.ResponseWriter, r *http.Request, entry *cacheEntry, state string) {
	if entry.contentType != "" {
		w.Header().Set("Content-Type", entry.contentType)
	}
	w.Header().Add("Vary", "Accept-Encoding")
	w.Header().Set("X-Axottle-Remna-Cache", state)
	if httpencoding.AcceptsGzip(r) {
		w.Header().Set("Content-Encoding", "gzip")
		w.WriteHeader(entry.status)
		_, _ = w.Write(entry.gzipped)
		return
	}
	gr, err := gzip.NewReader(bytes.NewReader(entry.gzipped))
	if err != nil {
		http.Error(w, "cache decode error", http.StatusInternalServerError)
		return
	}
	defer gr.Close()
	w.WriteHeader(entry.status)
	_, _ = io.Copy(w, gr)
}

func copyHeaders(dst, src http.Header) {
	for k, vals := range src {
		if strings.EqualFold(k, "Content-Length") || strings.EqualFold(k, "Transfer-Encoding") {
			continue
		}
		dst[k] = append([]string(nil), vals...)
	}
}
