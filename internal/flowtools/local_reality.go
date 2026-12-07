package flowtools

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// All dial parameters come from the current Engine plan. The browser only
// identifies the revision it is showing; the node receives no Flow secrets.
type localTarget struct {
	Address     string `json:"address"`
	SNI         string `json:"sni"`
	Fingerprint string `json:"fingerprint"`
	Limit       int    `json:"limit"`
}
type realityPlan struct {
	ID, Revision, Status string
	Draft                string `json:"version_id"`
	Project              string `json:"project_id"`
	Flow                 string `json:"bundle_id"`
	Issues               []struct {
		Code, Severity, Field string
		Block                 string `json:"block_id"`
		Params                struct {
			Source         string `json:"probe_source"`
			Status, Target string
		}
	}
	DNS      struct{ Status string } `json:"dns_preflight"`
	Firewall struct{ Status string } `json:"firewall_preflight"`
	Reality  struct {
		Status  string
		Targets []struct {
			Status, Target, Fingerprint string
			SNI                         string   `json:"server_name"`
			Blocks                      []string `json:"block_ids"`
			Limit                       int      `json:"server_record_limit_bytes"`
		}
	} `json:"reality_preflight"`
	Profiles []struct {
		Block map[string]string   `json:"inbound_block_ids"`
		Nodes map[string][]string `json:"inbound_node_ids"`
		Body  struct {
			Inbounds []struct {
				Tag, Listen, Protocol string
				Port                  int
				Stream                struct {
					Security, Network string
					Reality           struct {
						Target string
						Names  []string `json:"serverNames"`
					} `json:"realitySettings"`
				} `json:"streamSettings"`
			}
		}
	}
}
type localSelection struct {
	Node, Name, Agent, Version string
	Target                     localTarget
	Changed                    bool
}

var localName = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func (p *realityPlan) selectTarget() (localSelection, bool) {
	var s localSelection
	if p.Status != "failed" || p.DNS.Status != "ready" || p.Firewall.Status != "ready" || p.Reality.Status != "blocked" || len(p.Issues) != 1 {
		return s, false
	}
	i := p.Issues[0]
	if i.Code != "flow.reality_target_preflight_failed" || i.Severity != "error" || i.Field != "reality.dest" || i.Params.Source != "panel" || i.Params.Status != "tcp_failed" || i.Block == "" {
		return s, false
	}
	addr, err := netip.ParseAddrPort(i.Params.Target)
	if err != nil || addr.String() != i.Params.Target || addr.Port() == 0 || (addr.Addr() != netip.IPv6Loopback() && addr.Addr() != netip.AddrFrom4([4]byte{127, 0, 0, 1})) {
		return s, false
	}
	failed := 0
	for _, t := range p.Reality.Targets {
		if t.Status == "ready" {
			continue
		}
		failed++
		if t.Target != addr.String() || t.Status != "tcp_failed" || len(t.Blocks) != 1 || t.Blocks[0] != i.Block || !localName.MatchString(t.SNI) || len(t.SNI) > 253 {
			return s, false
		}
		switch t.Fingerprint {
		case "chrome", "firefox", "safari", "ios", "edge", "android":
		default:
			return s, false
		}
		s.Target = localTarget{Address: t.Target, SNI: t.SNI, Fingerprint: t.Fingerprint}
	}
	if failed != 1 {
		return s, false
	}
	// The outer listener and the loopback backend must be distinct managed
	// listeners on the same physical node. Reject ambiguous ownership and chains.
	outer, inner := 0, 0
	backend := ""
	for _, pr := range p.Profiles {
		for _, in := range pr.Body.Inbounds {
			if pr.Block[in.Tag] != i.Block {
				continue
			}
			nodes := pr.Nodes[in.Tag]
			if in.Protocol != "vless" || (in.Stream.Network != "raw" && in.Stream.Network != "tcp") || len(nodes) != 1 || !identifier.MatchString(nodes[0]) || in.Listen == addr.Addr().String() || in.Stream.Security != "reality" || in.Stream.Reality.Target != addr.String() || !slices.Contains(in.Stream.Reality.Names, s.Target.SNI) {
				return s, false
			}
			s.Node = nodes[0]
			outer++
		}
	}
	if outer != 1 {
		return s, false
	}
	for _, pr := range p.Profiles {
		for _, in := range pr.Body.Inbounds {
			if !slices.Contains(pr.Nodes[in.Tag], s.Node) || in.Listen != addr.Addr().String() || in.Port != int(addr.Port()) {
				continue
			}
			if (in.Stream.Network != "raw" && in.Stream.Network != "tcp") || len(pr.Nodes[in.Tag]) != 1 || pr.Block[in.Tag] == "" || pr.Block[in.Tag] == i.Block || in.Protocol != "vless" || in.Stream.Security != "reality" || !slices.Contains(in.Stream.Reality.Names, s.Target.SNI) {
				return s, false
			}
			backend = in.Stream.Reality.Target
			inner++
		}
	}
	if inner != 1 || backend == s.Target.Address {
		return s, false
	}
	for _, t := range p.Reality.Targets {
		if t.Target == backend && t.SNI == s.Target.SNI && t.Fingerprint == s.Target.Fingerprint && t.Status == "ready" && t.Limit > 0 && t.Limit <= 8192 {
			s.Target.Limit = t.Limit
			return s, true
		}
	}
	return s, false
}

type localJob struct {
	ID                                                  string      `json:"id"`
	State                                               string      `json:"state"`
	Name                                                string      `json:"name"`
	Target                                              localTarget `json:"target"`
	Largest                                             int         `json:"largest,omitempty"`
	Changed                                             bool        `json:"changes"`
	project, flow, plan, revision, node, agent, version string
	expires                                             time.Time
}
type LocalReality struct {
	mu   sync.Mutex
	jobs map[string]*localJob
}

func localPlan(r *http.Request, read Reader, flow string) (realityPlan, localSelection, int) {
	var p realityPlan
	var s localSelection
	root := "/api/v1/connection-units/" + flow
	if c := read(r, root+"/compile-plan", &p); c != 200 {
		return p, s, c
	}
	if p.Flow != flow || p.Project != r.Header.Get("X-Axottle-Project") || !identifier.MatchString(p.ID) || !identifier.MatchString(p.Revision) {
		return p, s, 409
	}
	s, ok := p.selectTarget()
	if !ok {
		return p, s, 422
	}
	var n node
	if c := read(r, "/api/v1/nodes/"+s.Node, &n); c != 200 {
		return p, s, c
	}
	if n.ID != s.Node {
		return p, s, 409
	}
	s.Name = n.Name
	var a struct {
		Agent *struct {
			ID   string
			Node string `json:"node_id"`
		}
	}
	if c := read(r, "/api/v1/nodes/"+s.Node+"/agent", &a); c != 200 {
		return p, s, c
	}
	if a.Agent == nil || a.Agent.Node != s.Node || !identifier.MatchString(a.Agent.ID) {
		return p, s, 424
	}
	s.Agent = a.Agent.ID
	var u struct {
		Active string `json:"active_version_id"`
		Draft  string `json:"draft_version_id"`
		State  struct {
			Desired struct {
				Changes bool `json:"has_unapplied_changes"`
			}
			Applied struct{ Transition string }
		}
	}
	if c := read(r, root, &u); c != 200 {
		return p, s, c
	}
	if u.State.Applied.Transition != "idle" || !identifier.MatchString(p.Draft) || p.Draft != u.Draft {
		return p, s, 409
	}
	s.Version = u.Active
	s.Changed = u.State.Desired.Changes
	if s.Changed && s.Version != "" {
		if !identifier.MatchString(s.Version) {
			return p, s, 409
		}
		var v struct {
			Model struct {
				Revision string `json:"compile_revision"`
			} `json:"normalized_model"`
		}
		if code := read(r, root+"/versions/"+s.Version, &v); code != 200 {
			return p, s, code
		}
		if v.Model.Revision == p.Revision {
			s.Changed = false
		}
	}
	return p, s, 200
}
func (s *LocalReality) expire(now time.Time) {
	for key, j := range s.jobs {
		if now.After(j.expires) {
			delete(s.jobs, key)
		}
	}
}
func (s *LocalReality) Panel(w http.ResponseWriter, r *http.Request, read Reader, apply http.Handler) {
	w.Header().Set("Cache-Control", "no-store")
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/v1/flow-tools/local-reality/"), "/")
	project := r.Header.Get("X-Axottle-Project")
	if len(parts) != 2 || !identifier.MatchString(parts[0]) || !identifier.MatchString(project) {
		http.NotFound(w, r)
		return
	}
	flow, op := parts[0], parts[1]
	get := r.Method == "GET" && (op == "plan" || op == "status")
	if !get && (r.Method != "POST" || (op != "check" && op != "apply")) {
		w.WriteHeader(405)
		return
	}
	if !get && !sameSite(r) {
		w.WriteHeader(403)
		return
	}
	perm := "nodes.operate"
	if op == "apply" {
		perm = "connection_units.apply"
	}
	if c := authorize(r, read, perm); c != 200 {
		w.WriteHeader(c)
		return
	}
	var input struct{ Plan, Revision, Job string }
	if !get && !readOnlyJSON(r, w, &input) {
		w.WriteHeader(400)
		return
	}
	if op == "status" {
		if c := read(r, "/api/v1/connection-units/"+flow, nil); c != 200 {
			w.WriteHeader(c)
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		s.expire(time.Now())
		j := s.jobs[r.URL.Query().Get("job")]
		if j == nil || j.project != project || j.flow != flow {
			w.WriteHeader(410)
			return
		}
		response(w, 200, j)
		return
	}
	p, t, c := localPlan(r, read, flow)
	if c != 200 {
		response(w, c, map[string]string{"error": "ineligible"})
		return
	}
	if op == "plan" {
		response(w, 200, map[string]any{"plan": p.ID, "revision": p.Revision, "name": t.Name, "target": t.Target, "changes": t.Changed, "active": t.Version})
		return
	}
	if input.Plan != p.ID || input.Revision != p.Revision {
		w.WriteHeader(409)
		return
	}
	s.mu.Lock()
	now := time.Now()
	s.expire(now)
	if op == "check" {
		defer s.mu.Unlock()
		for _, j := range s.jobs {
			if j.project == project && j.flow == flow && j.plan == p.ID && j.State == "submitted" {
				w.WriteHeader(409)
				return
			}
			if j.agent == t.Agent && j.State == "pending" {
				if j.project == project && j.flow == flow && j.plan == p.ID {
					response(w, 202, j)
				} else {
					w.WriteHeader(409)
				}
				return
			}
		}
		if len(s.jobs) >= 256 {
			w.WriteHeader(429)
			return
		}
		var nonce [16]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			w.WriteHeader(500)
			return
		}
		j := &localJob{ID: hex.EncodeToString(nonce[:]), State: "pending", Name: t.Name, Target: t.Target, Changed: t.Changed, project: project, flow: flow, plan: p.ID, revision: p.Revision, node: t.Node, agent: t.Agent, version: t.Version, expires: now.Add(95 * time.Second)}
		if s.jobs == nil {
			s.jobs = make(map[string]*localJob)
		}
		s.jobs[j.ID] = j
		response(w, 202, j)
		return
	}
	j := s.jobs[input.Job]
	if j == nil || j.State != "ready" || j.project != project || j.flow != flow || j.plan != p.ID || j.revision != p.Revision || j.node != t.Node || j.agent != t.Agent || j.Target != t.Target || j.version != t.Version || !t.Changed || !j.Changed {
		s.mu.Unlock()
		w.WriteHeader(409)
		return
	}
	// One dispatch per plan, including concurrent tabs. A lost response must
	// be reconciled with the active version before another action.
	for _, other := range s.jobs {
		if other.flow == flow && other.project == project && other.plan == p.ID {
			other.State = "submitted"
			other.expires = now.Add(8 * time.Minute)
		}
	}
	s.mu.Unlock()
	payload, _ := json.Marshal(map[string]any{"expected_compile_plan_id": p.ID, "expected_compile_revision": p.Revision, "force_apply": true})
	next := r.Clone(r.Context())
	next.URL.Path = "/api/v1/connection-units/" + flow + "/apply"
	next.URL.RawPath = ""
	next.URL.RawQuery = ""
	next.RequestURI = next.URL.RequestURI()
	next.Body = io.NopCloser(bytes.NewReader(payload))
	next.ContentLength = int64(len(payload))
	next.Header.Set("Content-Type", "application/json")
	next.Header.Set("X-Axottle-Apply-Receipt", "2")
	apply.ServeHTTP(w, next)
}

func (s *LocalReality) Agent(w http.ResponseWriter, r *http.Request, verify verifyRegionAgent) {
	w.Header().Set("Cache-Control", "no-store")
	id := strings.TrimPrefix(r.URL.Path, "/agent-policy/v1/local-reality/")
	if !identifier.MatchString(id) || (r.Method != "GET" && r.Method != "POST") {
		http.NotFound(w, r)
		return
	}
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || len(token) < 12 || len(token) > 256 {
		w.WriteHeader(401)
		return
	}
	s.mu.Lock()
	s.expire(time.Now())
	var job localJob
	for _, j := range s.jobs {
		if j.agent == id && j.State == "pending" {
			job = *j
			break
		}
	}
	s.mu.Unlock()
	if job.ID == "" {
		w.WriteHeader(204)
		return
	}
	select {
	case regionWorkers <- struct{}{}:
		defer func() { <-regionWorkers }()
	default:
		w.WriteHeader(429)
		return
	}
	if !verify(r.Context(), id, job.node, job.project, token) {
		w.WriteHeader(401)
		return
	}
	if r.Method == "GET" {
		response(w, 200, map[string]any{"id": job.ID, "target": job.Target})
		return
	}
	var in struct {
		ID, Status string
		Largest    int
	}
	if !readOnlyJSON(r, w, &in) || in.ID != job.ID {
		w.WriteHeader(400)
		return
	}
	switch in.Status {
	case "ready":
		if in.Largest <= 0 || in.Largest > job.Target.Limit {
			w.WriteHeader(422)
			return
		}
	case "unsupported", "tcp_failed", "certificate", "tls_failed", "tls_version", "h2_unsupported", "record_size", "worker_missing", "listener_missing":
	default:
		w.WriteHeader(422)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	j := s.jobs[in.ID]
	if j == nil || j.State != "pending" || time.Now().After(j.expires) {
		w.WriteHeader(409)
		return
	}
	j.State = in.Status
	j.Largest = in.Largest
	j.expires = time.Now().Add(90 * time.Second)
	w.WriteHeader(204)
}
