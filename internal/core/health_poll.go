package core

import (
	"bytes"
	"crypto/sha256"
	"io"
	"mime"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// The native header polls these two JSON reports in every open tab. Keep at
// most one short-lived reply per exact authenticated request. Direct health
// checks and any response that changes session state use the ordinary proxy.
type healthPolls struct {
	mu      sync.Mutex
	entries map[[32]byte]*healthPoll
}

type healthPoll struct {
	done   chan struct{}
	header http.Header
	body   []byte
	until  time.Time
}

const healthPollHeader = "X-Axottle-Health-Poll"

func isBadgeRead(r *http.Request) bool {
	if r.Method != "GET" || r.URL.RawPath != "" || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || r.Header.Get(healthPollHeader) != "1" ||
		r.Header.Get("Cookie") == "" || r.Header.Get("X-Axottle-Project") == "" || r.Header.Get("Authorization") != "" ||
		r.Header.Get("Range") != "" || r.Header.Get("If-None-Match") != "" || r.Header.Get("If-Modified-Since") != "" {
		return false
	}
	switch r.URL.Path {
	case "/api/v1/health/summary":
		return r.URL.RawQuery == "" && !r.URL.ForceQuery
	case "/api/v1/health/incidents":
		return r.URL.RawQuery == "since=24h&limit=100" || r.URL.RawQuery == "limit=100&since=24h"
	}
	return false
}

func badgeKey(r *http.Request) [32]byte {
	h := sha256.New()
	peer, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		peer = r.RemoteAddr
	}
	for _, s := range []string{r.Host, r.URL.Scheme, peer, r.URL.RequestURI()} {
		io.WriteString(h, s)
		h.Write([]byte{0})
	}
	// Header.Write sorts names and keeps value order, including all cookies.
	r.Header.Write(h)
	var key [32]byte
	h.Sum(key[:0])
	return key
}

// A mutation invalidates both stored and currently computing snapshots. A
// reader already waiting on an invalidated response will go back to Engine.
func (p *healthPolls) invalidate() {
	p.mu.Lock()
	clear(p.entries)
	p.mu.Unlock()
}

func (s *Server) serveHealthPoll(w http.ResponseWriter, r *http.Request) {
	key := badgeKey(r)
	polls := &s.healthPolls
	polls.mu.Lock()
	if polls.entries == nil {
		polls.entries = make(map[[32]byte]*healthPoll)
	}
	for id, entry := range polls.entries {
		if !entry.until.IsZero() && !time.Now().Before(entry.until) {
			delete(polls.entries, id)
		}
	}
	entry := polls.entries[key]
	if entry == nil {
		if len(polls.entries) >= 16 {
			polls.mu.Unlock()
			s.proxy.ServeHTTP(w, r)
			return
		}
		entry = &healthPoll{done: make(chan struct{})}
		polls.entries[key] = entry
		polls.mu.Unlock()
		defer func() {
			polls.mu.Lock()
			if polls.entries[key] == entry {
				if entry.header == nil {
					delete(polls.entries, key)
				} else {
					entry.until = time.Now().Add(5 * time.Second)
					time.AfterFunc(5*time.Second, func() {
						polls.mu.Lock()
						if polls.entries[key] == entry {
							delete(polls.entries, key)
						}
						polls.mu.Unlock()
					})
				}
			}
			close(entry.done)
			polls.mu.Unlock()
		}()
		s.engine.ProjectedProxy(entry.capture).ServeHTTP(w, r)
		return
	}
	polls.mu.Unlock()

	select {
	case <-r.Context().Done():
		return
	case <-entry.done:
	}
	if entry.header != nil {
		// Check the current native session again so logout and role changes take
		// effect before another request can use this administrator snapshot.
		var account struct {
			Admin bool `json:"is_admin"`
		}
		if s.engine.ReadJSON(r, "/api/v1/auth/me", &account) == 200 && account.Admin {
			polls.mu.Lock()
			valid := polls.entries[key] == entry && time.Now().Before(entry.until)
			polls.mu.Unlock()
			if valid {
				for name, values := range entry.header {
					w.Header()[name] = append([]string(nil), values...)
				}
				w.Header().Set("X-Axottle-Health-Read", "shared")
				w.Header().Set("Cache-Control", "private, no-store")
				w.Write(entry.body)
				return
			}
		}
	}
	s.proxy.ServeHTTP(w, r)
}

func (p *healthPoll) capture(resp *http.Response) error {
	const limit = 256 << 10
	mimeType, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if resp.StatusCode != 200 || mimeType != "application/json" || resp.ContentLength > limit || resp.Body == nil ||
		len(resp.Header.Values("Set-Cookie")) != 0 || len(resp.Trailer) != 0 || strings.Contains(resp.Header.Get("Vary"), "*") {
		return nil
	}
	old := resp.Body
	raw, err := io.ReadAll(io.LimitReader(old, limit+1))
	if err != nil {
		old.Close()
		return err
	}
	if len(raw) > limit {
		resp.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(raw), old), old}
		return nil
	}
	old.Close()
	resp.Body = io.NopCloser(bytes.NewReader(raw))
	p.header, p.body = resp.Header.Clone(), raw
	resp.Header.Set("X-Axottle-Health-Read", "origin")
	return nil
}
