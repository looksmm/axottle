package nodediag

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// A legacy enrollment can run the fork's read-only collector beside its Agent.
// Engine still issues the lease and authenticates the result directly. Nothing
// other than listener.inspect may leave the original task queue this way.
type ListenerWorkers struct {
	mu      sync.Mutex
	waiting map[[32]byte]*listenerSession
}
type listenerSession struct {
	agent    string
	dispatch chan listenerLease
	ack      chan bool
	nonce    string
}
type listenerLease struct {
	ID  string          `json:"id"`
	Job json.RawMessage `json:"job"`
}

func listenerCredential(r *http.Request) ([32]byte, string, bool) {
	s, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	return sha256.Sum256([]byte(s)), s, ok && len(s) >= 12 && len(s) <= 256
}
func (b *ListenerWorkers) Serve(w http.ResponseWriter, r *http.Request, authenticate func(context.Context, string, string) bool) {
	w.Header().Set("Cache-Control", "no-store")
	agent := strings.TrimPrefix(r.URL.Path, "/agent-policy/v1/listener-worker/")
	key, token, ok := listenerCredential(r)
	if !ok || !id.MatchString(agent) {
		w.WriteHeader(401)
		return
	}
	if r.Method == "POST" {
		var reply struct {
			ID        string
			Submitted bool
		}
		d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256))
		d.DisallowUnknownFields()
		if d.Decode(&reply) != nil || d.Decode(&struct{}{}) != io.EOF || len(reply.ID) != 32 {
			w.WriteHeader(400)
			return
		}
		b.mu.Lock()
		defer b.mu.Unlock()
		s := b.waiting[key]
		if s == nil || s.agent != agent || s.nonce != reply.ID {
			w.WriteHeader(409)
			return
		}
		s.ack <- reply.Submitted
		delete(b.waiting, key)
		w.WriteHeader(204)
		return
	}
	if r.Method != "GET" {
		w.WriteHeader(405)
		return
	}
	if !authenticate(r.Context(), agent, token) {
		w.WriteHeader(401)
		return
	}
	session := &listenerSession{agent: agent, dispatch: make(chan listenerLease, 1), ack: make(chan bool, 1)}
	b.mu.Lock()
	if b.waiting == nil {
		b.waiting = make(map[[32]byte]*listenerSession)
	}
	if b.waiting[key] != nil || len(b.waiting) >= 256 {
		b.mu.Unlock()
		w.WriteHeader(409)
		return
	}
	b.waiting[key] = session
	b.mu.Unlock()
	select {
	case lease := <-session.dispatch:
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(lease)
		return
	case <-r.Context().Done():
	case <-time.After(22 * time.Second):
	}
	b.remove(key, session)
	w.WriteHeader(204)
}
func (b *ListenerWorkers) remove(key [32]byte, s *listenerSession) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.waiting[key] == s {
		delete(b.waiting, key)
	}
}
func (b *ListenerWorkers) Poll(r *http.Request) bool {
	if r.Method != "GET" || r.URL.Path != "/agent/v1/tasks/poll" {
		return false
	}
	_, _, ok := listenerCredential(r)
	return ok
}
func listenerEnvelope(raw []byte, agent string) bool {
	var t struct {
		ID, Kind string
		Payload  json.RawMessage
	}
	if json.Unmarshal(raw, &t) != nil || !id.MatchString(t.ID) || t.Kind != "listener.inspect" {
		return false
	}
	var p struct {
		Expected string `json:"axottle_expected_agent_id"`
		Targets  []struct {
			Port     uint16
			Protocol string
		}
	}
	dec := json.NewDecoder(bytes.NewReader(t.Payload))
	dec.DisallowUnknownFields()
	if dec.Decode(&p) != nil || p.Expected != "" && p.Expected != agent || len(p.Targets) == 0 || len(p.Targets) > 64 {
		return false
	}
	for _, t := range p.Targets {
		if t.Port == 0 || t.Protocol != "tcp" && t.Protocol != "udp" {
			return false
		}
	}
	return true
}
func (b *ListenerWorkers) Forward(r *http.Request, resp *http.Response) error {
	if resp.StatusCode != 200 || resp.ContentLength > 65536 {
		return nil
	}
	if e := resp.Header.Get("Content-Encoding"); e != "" && e != "identity" {
		return nil
	}
	key, _, ok := listenerCredential(r)
	if !ok {
		return nil
	}
	b.mu.Lock()
	s := b.waiting[key]
	b.mu.Unlock()
	if s == nil {
		return nil
	}
	body := resp.Body
	raw, e := io.ReadAll(io.LimitReader(body, 65537))
	resp.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(raw), body), body}
	if e != nil {
		return e
	}
	if len(raw) > 65536 || !listenerEnvelope(raw, s.agent) {
		return nil
	}
	nonce := make([]byte, 16)
	if _, e = rand.Read(nonce); e != nil {
		return nil
	}
	b.mu.Lock()
	if b.waiting[key] != s || s.nonce != "" {
		b.mu.Unlock()
		return nil
	}
	s.nonce = hex.EncodeToString(nonce)
	s.dispatch <- listenerLease{s.nonce, raw}
	b.mu.Unlock()
	defer b.remove(key, s)
	select {
	case success := <-s.ack:
		if !success {
			return nil
		}
	case <-time.After(5 * time.Second):
		return nil
	case <-r.Context().Done():
		return nil
	}
	_ = body.Close()
	resp.Body = http.NoBody
	resp.StatusCode = 204
	resp.Status = "204 No Content"
	resp.ContentLength = 0
	resp.Header.Del("Content-Length")
	resp.Header.Del("Content-Type")
	return nil
}
