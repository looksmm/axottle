package flowtools

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"github.com/looksmm/axottle/internal/secretstore"
	"io"
	"log"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/looksmm/axottle/internal/enginebridge"
)

// All dial parameters come from the current Engine plan. The browser only
// identifies the revision it is showing; the node receives no Flow secrets.
type localTarget struct {
	Address     string `json:"address"`
	SNI         string `json:"sni"`
	Fingerprint string `json:"fingerprint"`
	Limit       int    `json:"limit"`
}
type compileIssue struct {
	Code, Severity, Field string
	Block                 string `json:"block_id"`
	Params                struct {
		Source         string `json:"probe_source"`
		Status, Target string
	}
}

// Native Engine includes this advisory in balanced plans with one entry.
// Only this code at info severity is known to be safe on a reviewed apply.
func (i compileIssue) singleEntryNotice() bool {
	return i.Severity == "info" && i.Code == "balanced.single_entry"
}

type realityInbound struct {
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

type realityListeners struct {
	Inbounds []realityInbound
	Routing  struct {
		Rules []map[string]any
	}
}

type realityPlan struct {
	Compiler             string
	Configurator         struct{ Mode string }
	document             json.RawMessage
	ID, Revision, Status string
	Draft                string `json:"version_id"`
	Project              string `json:"project_id"`
	Flow                 string `json:"bundle_id"`
	Issues               []compileIssue
	DNS                  struct{ Status string } `json:"dns_preflight"`
	Firewall             cascadeFirewallPlan     `json:"firewall_preflight"`
	Reality              struct {
		Status  string
		Targets []struct {
			Status, Target, Fingerprint string
			SNI                         string   `json:"server_name"`
			Blocks                      []string `json:"block_ids"`
			Limit                       int      `json:"server_record_limit_bytes"`
		}
	} `json:"reality_preflight"`
	peerInbounds map[string][]peerInbound
	Profiles     []struct {
		Role           string
		Fingerprints   map[string]string   `json:"inbound_client_fingerprints"`
		SourceNodes    []string            `json:"node_ids"`
		OutboundBlocks map[string]string   `json:"outbound_block_ids"`
		DestNodes      map[string][]string `json:"outbound_node_ids"`
		Block          map[string]string   `json:"inbound_block_ids"`
		Nodes          map[string][]string `json:"inbound_node_ids"`
		Body           struct {
			Outbounds []struct {
				Tag, SendThrough string
				Settings         struct {
					VNext []struct {
						Port    int
						Address string
					}
				}
			}
			realityListeners
		}
	}
}
type localSelection struct {
	Node, Name, Agent, Version, Block, SiteIP string
	Target                                    localTarget
	Changed                                   bool
	mergedPort                                int
	configuredTarget                          string
}

var localName = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

type peerInbound struct {
	Listen, Protocol, Network, Security, Target string
	Port                                        int
	Names                                       []string
}

func supportedRealityNetwork(network string) bool {
	return network == "raw" || network == "tcp" || network == "xhttp"
}

func parseLoopbackAddrPort(raw string) (netip.AddrPort, bool) {
	addr, err := netip.ParseAddrPort(raw)
	if err != nil || addr.String() != raw || addr.Port() == 0 || !addr.Addr().IsLoopback() {
		return netip.AddrPort{}, false
	}
	return addr, true
}

func (s *LocalReality) attachPeerInbounds(ctx context.Context, p *realityPlan) {
	if s == nil || s.Database == nil || p == nil || p.Project == "" || p.Flow == "" {
		return
	}
	qctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	rows, err := s.Database.QueryContext(qctx, `
		SELECT c.node_id, c.body_fragment_json::text
		FROM node_config_contributions c
		JOIN connection_bundles b ON b.id = c.bundle_id
		WHERE c.status = 'active' AND b.project_id = $1 AND c.bundle_id <> $2`,
		p.Project, p.Flow,
	)
	if err != nil {
		return
	}
	defer rows.Close()
	peers := make(map[string][]peerInbound)
	for rows.Next() {
		var nodeID, raw string
		if rows.Scan(&nodeID, &raw) != nil {
			continue
		}
		var frag struct{ Inbounds []realityInbound }
		if json.Unmarshal([]byte(raw), &frag) != nil {
			continue
		}
		for _, in := range frag.Inbounds {
			peers[nodeID] = append(peers[nodeID], peerInbound{
				Listen:   in.Listen,
				Port:     in.Port,
				Protocol: in.Protocol,
				Network:  in.Stream.Network,
				Security: in.Stream.Security,
				Target:   in.Stream.Reality.Target,
				Names:    in.Stream.Reality.Names,
			})
		}
	}
	if len(peers) > 0 {
		p.peerInbounds = peers
	}
}

func (p *realityPlan) otherChecksReady() bool {
	return p.DNS.Status == "ready" && (p.Firewall.Status == "ready" || p.Firewall.Status == "changes_required")
}
func (p *realityPlan) nodeTarget() (localSelection, bool) {
	var s localSelection
	if p.Status != "failed" || p.Reality.Status != "blocked" || len(p.Issues) != 1 {
		return s, false
	}
	i := p.Issues[0]
	s.Block = i.Block
	if i.Code != "flow.reality_target_preflight_failed" || i.Severity != "error" || i.Field != "reality.dest" || i.Params.Source != "panel" || i.Params.Status != "tcp_failed" || i.Block == "" {
		return s, false
	}
	addr, ok := parseLoopbackAddrPort(i.Params.Target)
	if !ok {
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
	// The outer listener and each loopback backend must be distinct managed
	// listeners on the same physical node (within this Flow or active peer Flows).
	outer := 0
	for _, pr := range p.Profiles {
		for _, in := range pr.Body.Inbounds {
			if pr.Block[in.Tag] != i.Block {
				continue
			}
			nodes := pr.Nodes[in.Tag]
			if in.Protocol != "vless" || !supportedRealityNetwork(in.Stream.Network) || len(nodes) != 1 || !identifier.MatchString(nodes[0]) || in.Listen == addr.Addr().String() || in.Stream.Security != "reality" || in.Stream.Reality.Target != addr.String() || !slices.Contains(in.Stream.Reality.Names, s.Target.SNI) {
				return s, false
			}
			s.Node = nodes[0]
			ip, e := netip.ParseAddr(in.Listen)
			if e == nil && ip.Is6() && ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.Is4In6() && ip.Zone() == "" && in.Port == int(addr.Port()) {
				s.SiteIP = ip.String()
			}
			outer++
		}
	}
	if outer != 1 {
		return s, false
	}
	// Walk up to 8 loopback hops on the same physical node until reaching a
	// non-loopback REALITY backend. Reject ambiguous ownership and cycles.
	cur := addr
	visited := map[netip.AddrPort]bool{cur: true}
	backend := ""
	fromPeer := false
	for hop := 0; hop < 8; hop++ {
		matches := 0
		nextTarget := ""
		hopPeer := false
		for _, pr := range p.Profiles {
			for _, in := range pr.Body.Inbounds {
				if !slices.Contains(pr.Nodes[in.Tag], s.Node) || in.Listen != cur.Addr().String() || in.Port != int(cur.Port()) {
					continue
				}
				if !supportedRealityNetwork(in.Stream.Network) || len(pr.Nodes[in.Tag]) != 1 || pr.Block[in.Tag] == "" || pr.Block[in.Tag] == i.Block || in.Protocol != "vless" || in.Stream.Security != "reality" || !slices.Contains(in.Stream.Reality.Names, s.Target.SNI) {
					return s, false
				}
				nextTarget = in.Stream.Reality.Target
				matches++
			}
		}
		if matches == 0 {
			for _, pin := range p.peerInbounds[s.Node] {
				if pin.Listen != cur.Addr().String() || pin.Port != int(cur.Port()) {
					continue
				}
				if !supportedRealityNetwork(pin.Network) || pin.Protocol != "vless" || pin.Security != "reality" || !slices.Contains(pin.Names, s.Target.SNI) {
					return s, false
				}
				nextTarget = pin.Target
				hopPeer = true
				matches++
			}
		}
		if matches != 1 || nextTarget == "" {
			return s, false
		}
		if nextAddr, isLoop := parseLoopbackAddrPort(nextTarget); isLoop {
			if visited[nextAddr] {
				return s, false
			}
			visited[nextAddr] = true
			cur = nextAddr
			if hopPeer {
				fromPeer = true
			}
			continue
		}
		backend = nextTarget
		if hopPeer {
			fromPeer = true
		}
		break
	}
	if backend == "" || backend == s.Target.Address {
		return s, false
	}
	for _, t := range p.Reality.Targets {
		if t.Target == backend && t.SNI == s.Target.SNI && t.Fingerprint == s.Target.Fingerprint && t.Status == "ready" && t.Limit > 0 && t.Limit <= 8192 {
			if backend != s.Target.SNI+":443" {
				s.SiteIP = ""
			}
			s.Target.Limit = t.Limit
			return s, true
		}
	}
	if fromPeer && (backend == s.Target.SNI+":443" || backend == s.Target.SNI+":8443") {
		if backend != s.Target.SNI+":443" {
			s.SiteIP = ""
		}
		s.Target.Limit = 8192
		return s, true
	}
	return s, false
}

// Each failed target must map to exactly one issue and a distinct physical
// node. A proof for ::1 on one node says nothing about ::1 on its neighbour.
func (p *realityPlan) selections() ([]localSelection, bool) {
	if !p.otherChecksReady() || len(p.Issues) == 0 || len(p.Issues) > 32 {
		return nil, false
	}
	failed := 0
	for _, target := range p.Reality.Targets {
		if target.Status != "ready" {
			failed++
		}
	}
	blocking := 0
	for _, issue := range p.Issues {
		if !issue.singleEntryNotice() {
			blocking++
		}
	}
	if failed == 0 || failed != blocking {
		return nil, false
	}
	targets := p.diagnosticSelections()
	return targets, len(targets) == blocking
}

// Unrelated blockers must not suppress a node-local diagnosis. Review and
// apply still require a strict one-to-one match for every issue on the plan.
func (p *realityPlan) diagnosticSelections() []localSelection {
	if len(p.Issues) > 32 {
		return nil
	}
	var targets []localSelection
	type nodeTargetKey struct{ node, target string }
	counts := make(map[nodeTargetKey]int)
	for n, issue := range p.Issues {
		part := *p
		part.Issues = p.Issues[n : n+1]
		part.Reality.Targets = nil
		for _, t := range p.Reality.Targets {
			if t.Status == "ready" || len(t.Blocks) == 1 && t.Blocks[0] == issue.Block {
				part.Reality.Targets = append(part.Reality.Targets, t)
			}
		}
		if selected, ok := part.nodeTarget(); ok {
			counts[nodeTargetKey{selected.Node, selected.Target.Address}]++
			targets = append(targets, selected)
		}
	}
	return slices.DeleteFunc(targets, func(t localSelection) bool { return counts[nodeTargetKey{t.Node, t.Target.Address}] != 1 })
}

type localJob struct {
	done                                                chan struct{}
	siteIP                                              string
	ID                                                  string      `json:"id"`
	State                                               string      `json:"state"`
	Name                                                string      `json:"name"`
	Target                                              localTarget `json:"target"`
	Largest                                             int         `json:"largest,omitempty"`
	Changed                                             bool        `json:"changes"`
	Block                                               string      `json:"block"`
	project, flow, plan, revision, node, agent, version string
	expires                                             time.Time
}
type LocalReality struct {
	Secrets  *secretstore.Service
	Database *sql.DB
	PostTask func(*http.Request, string, any, any) int
	mu       sync.Mutex
	jobs     map[string]*localJob
	previews map[planKey]*preflightRun
}

func (s *LocalReality) localPlan(r *http.Request, read Reader, flow string, diagnostic bool) (realityPlan, []localSelection, int) {
	var p realityPlan
	var selected []localSelection
	root := "/api/v1/connection-units/" + flow
	if c := read(r, root+"/compile-plan", &p.document); c != 200 {
		return p, nil, c
	}
	if json.Unmarshal(p.document, &p) != nil {
		return p, nil, 502
	}
	if p.Flow != flow || p.Project != r.Header.Get("X-Axottle-Project") || !identifier.MatchString(p.ID) || !identifier.MatchString(p.Revision) {
		return p, nil, 409
	}
	s.attachPeerInbounds(r.Context(), &p)
	if diagnostic {
		selected = p.diagnosticSelections()
	} else if strict, ok := p.selections(); ok {
		selected = strict
	}
	if len(selected) == 0 {
		return p, nil, 422
	}
	var (
		agentCodes  []int
		versionCode int
		versionSlot = make([]localSelection, 1)
		wg          sync.WaitGroup
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
		versionCode = bindRealityVersion(r, read, &p, versionSlot)
	}()
	agentCodes = s.bindRealityAgents(r, read, selected, nil)
	wg.Wait()
	for _, code := range agentCodes {
		if code != 200 {
			return p, nil, code
		}
	}
	if versionCode == 200 {
		for i := range selected {
			selected[i].Version = versionSlot[0].Version
			selected[i].Changed = versionSlot[0].Changed
		}
	}
	return p, selected, versionCode
}

// Limit concurrent reads against the same Engine. Results remain indexed in
// plan order so partial failures are reported against the correct block.
func parallelNodeReads(count int, work func(int)) {
	if count <= 1 {
		if count == 1 {
			work(0)
		}
		return
	}
	jobs := make(chan int)
	var workers sync.WaitGroup
	for range min(8, count) {
		workers.Go(func() {
			for i := range jobs {
				work(i)
			}
		})
	}
	for i := range count {
		jobs <- i
	}
	close(jobs)
	workers.Wait()
}

// An optional callback can enqueue a read-only probe as soon as its own
// binding is known. Each index is owned by a single worker.
func (s *LocalReality) bindRealityAgents(r *http.Request, read Reader, selected []localSelection, onBound func(int)) []int {
	groups := make(map[string][]int)
	var nodes []string
	for i, t := range selected {
		if len(groups[t.Node]) == 0 {
			nodes = append(nodes, t.Node)
		}
		groups[t.Node] = append(groups[t.Node], i)
	}
	var names map[string]string
	if len(nodes) > 1 {
		names = s.operatorNodeNames(r, read)
	}
	codes := make([]int, len(selected))
	parallelNodeReads(len(nodes), func(n int) {
		indexes := groups[nodes[n]]
		binding := localSelection{Node: nodes[n]}
		code := bindRealityAgent(r, read, &binding, names)
		for _, i := range indexes {
			codes[i] = code
			if code == 200 {
				selected[i].Agent, selected[i].Name = binding.Agent, binding.Name
				if onBound != nil {
					onBound(i)
				}
			}
		}
	})
	return codes
}

// A privileged catalog read replaces the full monitoring and security document
// for each node. A missing row or unavailable database falls back to native reads.
func (s *LocalReality) operatorNodeNames(r *http.Request, read Reader) map[string]string {
	project := r.Header.Get("X-Axottle-Project")
	if s.Database == nil || !identifier.MatchString(project) {
		return nil
	}
	if !IsBootstrap(r, read) {
		return nil
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	rows, err := directoryRows(ctx, s.Database, project)
	if err != nil {
		return nil
	}
	names := make(map[string]string, len(rows))
	for _, row := range rows {
		names[row.ID] = row.Name
	}
	return names
}

func bindRealityAgent(r *http.Request, read Reader, s *localSelection, names map[string]string) int {
	if name, ok := names[s.Node]; ok {
		s.Name = name
	} else {
		var n node
		if c := read(r, "/api/v1/nodes/"+s.Node, &n); c != 200 {
			return c
		}
		if n.ID != s.Node {
			return 409
		}
		s.Name = n.Name
	}
	var a struct {
		Agent *struct {
			ID   string
			Node string `json:"node_id"`
		}
	}
	if c := read(r, "/api/v1/nodes/"+s.Node+"/agent", &a); c != 200 {
		return c
	}
	if a.Agent == nil || a.Agent.Node != s.Node || !identifier.MatchString(a.Agent.ID) {
		return 424
	}
	s.Agent = a.Agent.ID
	return 200
}

func readWithRetry(r *http.Request, read Reader, path string, out any) int {
	var code int
	for attempt := 0; attempt < 3; attempt++ {
		code = read(r, path, out)
		if code != 502 && code != 503 && code != 504 {
			return code
		}
		if attempt < 2 {
			select {
			case <-r.Context().Done():
				return code
			case <-time.After(time.Duration(attempt+1) * 250 * time.Millisecond):
			}
		}
	}
	return code
}

func bindRealityVersionDetail(r *http.Request, read Reader, p *realityPlan, selected []localSelection) (int, string) {
	root := "/api/v1/connection-units/" + p.Flow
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
	if c := readWithRetry(r, read, root, &u); c != 200 {
		log.Printf("local-reality bind version failed: flow=%s stage=unit code=%d", p.Flow, c)
		return c, "plan_unavailable"
	}
	switch u.State.Applied.Transition {
	case "", "idle", "failed", "partial", "degraded", "rolled_back":
	default:
		log.Printf("local-reality bind version blocked: flow=%s transition=%q", p.Flow, u.State.Applied.Transition)
		return 409, "apply_in_progress"
	}
	if !identifier.MatchString(p.Draft) || p.Draft != u.Draft {
		log.Printf("local-reality bind version mismatch: flow=%s plan_draft=%q unit_draft=%q", p.Flow, p.Draft, u.Draft)
		return 409, "draft_changed"
	}
	changed := u.State.Desired.Changes
	if changed && u.Active != "" {
		if !identifier.MatchString(u.Active) {
			return 409, "plan_unavailable"
		}
		var v struct {
			Model struct {
				Revision string `json:"compile_revision"`
			} `json:"normalized_model"`
		}
		if code := readWithRetry(r, read, root+"/versions/"+u.Active, &v); code != 200 {
			log.Printf("local-reality bind version failed: flow=%s stage=active_version version=%s code=%d", p.Flow, u.Active, code)
			return code, "plan_unavailable"
		}
		if v.Model.Revision == p.Revision {
			changed = false
		}
	}
	for i := range selected {
		selected[i].Version = u.Active
		selected[i].Changed = changed
	}
	return 200, ""
}

func bindRealityVersion(r *http.Request, read Reader, p *realityPlan, selected []localSelection) int {
	code, _ := bindRealityVersionDetail(r, read, p, selected)
	return code
}
func (s *LocalReality) expire(now time.Time) {
	for key, j := range s.jobs {
		if now.After(j.expires) {
			delete(s.jobs, key)
		}
	}
}
func (s *LocalReality) Panel(w http.ResponseWriter, r *http.Request, read Reader) {
	w.Header().Set("Cache-Control", "no-store")
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/v1/flow-tools/local-reality/"), "/")
	project := r.Header.Get("X-Axottle-Project")
	if len(parts) != 2 || !identifier.MatchString(parts[0]) || !identifier.MatchString(project) {
		http.NotFound(w, r)
		return
	}
	flow, op := parts[0], parts[1]
	get := r.Method == "GET" && (op == "plan" || op == "status" || op == "statuses" || op == "review")
	if !get && (r.Method != "POST" || op != "check" && op != "checks") {
		w.WriteHeader(405)
		return
	}
	if !get && !sameSite(r) {
		w.WriteHeader(403)
		return
	}
	if c := authorize(r, read, "nodes.operate"); c != 200 {
		w.WriteHeader(c)
		return
	}
	var input struct{ Plan, Revision, Block string }
	if !get && !readOnlyJSON(r, w, &input) {
		w.WriteHeader(400)
		return
	}
	if op == "status" || op == "statuses" {
		if c := read(r, "/api/v1/connection-units/"+flow, nil); c != 200 {
			w.WriteHeader(c)
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		s.expire(time.Now())
		ids := strings.Split(r.URL.Query().Get("job"), ",")
		if len(ids) > 32 || op == "status" && len(ids) != 1 {
			w.WriteHeader(400)
			return
		}
		jobs := make([]*localJob, 0, len(ids))
		for _, id := range ids {
			j := s.jobs[id]
			if j == nil || j.project != project || j.flow != flow {
				w.WriteHeader(410)
				return
			}
			jobs = append(jobs, j)
		}
		if op == "status" {
			response(w, 200, jobs[0])
		} else {
			response(w, 200, jobs)
		}
		return
	}
	p, targets, c := s.localPlan(r, read, flow, op == "checks")
	if c != 200 {
		response(w, c, map[string]string{"error": "ineligible"})
		return
	}
	if op == "plan" {
		type target struct {
			Block   string `json:"block"`
			Name    string `json:"name"`
			Address string `json:"address"`
		}
		list := []target{}
		for _, t := range targets {
			list = append(list, target{t.Block, t.Name, t.Target.Address})
		}
		t := targets[0]
		response(w, 200, map[string]any{"plan": p.ID, "revision": p.Revision, "name": t.Name, "target": t.Target, "changes": t.Changed, "active": t.Version, "nodes": list})
		return
	}
	if op == "review" {
		s.mu.Lock()
		now := time.Now()
		s.expire(now)
		jobs, ok := s.proofs(r.URL.Query().Get("job"), p, targets)
		s.mu.Unlock()
		if !ok {
			http.Error(w, "Проверка устарела. Проверьте текущий план ещё раз.", 409)
			return
		}
		writeLocalReview(w, p, jobs, now)
		return
	}
	if input.Plan != p.ID || input.Revision != p.Revision {
		w.WriteHeader(409)
		return
	}
	if op == "check" && (input.Block != "" || len(targets) > 1) {
		index := slices.IndexFunc(targets, func(t localSelection) bool { return t.Block == input.Block })
		if index < 0 {
			w.WriteHeader(409)
			return
		}
		targets = targets[index : index+1]
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	s.expire(now)
	jobs, code := s.queueChecks(p, targets, now)
	if code != 202 {
		w.WriteHeader(code)
		return
	}
	if op == "check" {
		response(w, code, jobs[0])
	} else {
		response(w, code, jobs)
	}
}

// Validate the whole group before publishing any jobs to the node workers.
func (s *LocalReality) queueChecks(p realityPlan, targets []localSelection, now time.Time) ([]*localJob, int) {
	type agentBlockKey struct{ agent, block string }
	pendingByBlock := make(map[agentBlockKey]*localJob)
	pendingByAgent := make(map[string][]*localJob)
	for _, j := range s.jobs {
		if j.project == p.Project && j.flow == p.Flow && j.plan == p.ID && j.State == "submitted" {
			return nil, 409
		}
		if j.State == "pending" {
			pendingByBlock[agentBlockKey{j.agent, j.Block}] = j
			pendingByAgent[j.agent] = append(pendingByAgent[j.agent], j)
		}
	}
	jobs := make([]*localJob, 0, len(targets))
	added := 0
	for _, t := range targets {
		for _, existing := range pendingByAgent[t.Agent] {
			if existing.project != p.Project || existing.flow != p.Flow || existing.plan != p.ID || existing.revision != p.Revision {
				return nil, 409
			}
		}
		if j := pendingByBlock[agentBlockKey{t.Agent, t.Block}]; j != nil {
			if j.node != t.Node || j.siteIP != t.SiteIP || j.Target != t.Target || j.version != t.Version || j.Changed != t.Changed {
				return nil, 409
			}
			jobs = append(jobs, j)
			continue
		}
		added++
		if len(s.jobs)+added > 256 {
			return nil, 429
		}
		var nonce [16]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return nil, 500
		}
		jobs = append(jobs, &localJob{done: make(chan struct{}), ID: hex.EncodeToString(nonce[:]), State: "pending", Block: t.Block, siteIP: t.SiteIP, Name: t.Name, Target: t.Target, Changed: t.Changed, project: p.Project, flow: p.Flow, plan: p.ID, revision: p.Revision, node: t.Node, agent: t.Agent, version: t.Version, expires: now.Add(95 * time.Second)})
	}
	if s.jobs == nil {
		s.jobs = make(map[string]*localJob)
	}
	for _, j := range jobs {
		s.jobs[j.ID] = j
	}
	return jobs, 202
}

// A review is a read-only projection of the native preview, bound to the
// existing Engine plan. Its status cannot authorize a subsequent application.
func writeLocalReview(w http.ResponseWriter, p realityPlan, jobs []localJob, now time.Time) {
	results := make([]nodeResult, 0, len(jobs))
	expiry := jobs[0].expires
	for _, j := range jobs {
		if j.expires.Before(expiry) {
			expiry = j.expires
		}
		t := localSelection{Node: j.node, SiteIP: j.siteIP, Block: j.Block, Target: j.Target}
		results = append(results, nodeResult{target: t, job: j.ID, state: j.State, largest: j.Largest})
	}
	out, err := renderNodeResults(p.document, p, p.diagnosticSelections(), results)
	if err != nil {
		w.WriteHeader(502)
		return
	}
	w.Header().Set("X-Axottle-Review-Ms", strconv.FormatInt(expiry.Sub(now).Milliseconds(), 10))
	response(w, 200, json.RawMessage(out))
}

func (j *localJob) matches(p realityPlan, t localSelection) bool {
	return j != nil && (j.State == "ready" || j.State == "planned_ready" && j.siteIP != "" && j.Changed) && j.project == p.Project && j.flow == p.Flow && j.plan == p.ID && j.revision == p.Revision && j.node == t.Node && j.agent == t.Agent && j.Block == t.Block && j.siteIP == t.SiteIP && j.Target == t.Target && j.version == t.Version && t.Changed && j.Changed
}

// A review or apply requires a fresh proof for every failing block.
func (s *LocalReality) proofs(ids string, p realityPlan, targets []localSelection) ([]localJob, bool) {
	if p.Firewall.Status != "ready" {
		return nil, false
	}
	return s.nodeProofs(ids, p, targets)
}
func (s *LocalReality) nodeProofs(ids string, p realityPlan, targets []localSelection) ([]localJob, bool) {
	if len(ids) > 32*33 {
		return nil, false
	}
	parts := strings.Split(ids, ",")
	if len(parts) != len(targets) {
		return nil, false
	}
	jobs := make([]localJob, 0, len(parts))
	byBlock := map[string]*localJob{}
	for _, id := range parts {
		j := s.jobs[id]
		if j == nil || byBlock[j.Block] != nil {
			return nil, false
		}
		byBlock[j.Block] = j
	}
	for _, t := range targets {
		j := byBlock[t.Block]
		if !j.matches(p, t) {
			return nil, false
		}
		jobs = append(jobs, *j)
	}
	return jobs, true
}

// Only the standard confirmation endpoint may consume the node's proof.
// Preserve the operator's native options and the normal Engine receipt.
const LocalProofHeader = "X-Axottle-Local-Reality-Proof"

type localApplyInput struct {
	Plan         string `json:"expected_compile_plan_id"`
	Revision     string `json:"expected_compile_revision"`
	Force        bool   `json:"force_apply"`
	Subscription bool   `json:"enable_remnawave_serve_json_at_base_subscription,omitempty"`
	Recreate     bool   `json:"force_recreate_remnawave_resources,omitempty"`
	ConfirmDNS   bool   `json:"confirm_unresolved_dns,omitempty"`
}

func (s *LocalReality) Apply(w http.ResponseWriter, r *http.Request, read Reader, apply http.Handler) {
	w.Header().Set("Cache-Control", "no-store")
	flow := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/connection-units/"), "/apply")
	if !identifier.MatchString(flow) || r.Method != "POST" || r.URL.Path != "/api/v1/connection-units/"+flow+"/apply" || !sameSite(r) {
		w.WriteHeader(403)
		return
	}
	if c := authorize(r, read, "connection_units.apply"); c != 200 {
		w.WriteHeader(c)
		return
	}
	var input localApplyInput
	if !readOnlyJSON(r, w, &input) {
		w.WriteHeader(400)
		return
	}
	p, targets, c := s.localPlan(r, read, flow, false)
	if c != 200 {
		w.WriteHeader(c)
		return
	}
	if input.Plan != p.ID || input.Revision != p.Revision {
		w.WriteHeader(409)
		return
	}
	if p.Firewall.Status != "ready" {
		response(w, 409, map[string]string{"message": "Для каскада требуется подтверждение правил сетевого экрана."})
		return
	}
	s.dispatchChecked(w, r, apply, input, p, targets)
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	if r.status == 0 {
		r.status = code
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

func (s *LocalReality) dispatchChecked(w http.ResponseWriter, r *http.Request, apply http.Handler, input localApplyInput, p realityPlan, targets []localSelection) {
	if !targets[0].Changed {
		response(w, 409, map[string]string{"message": "Эта конфигурация уже активна."})
		return
	}
	s.mu.Lock()
	now := time.Now()
	s.expire(now)
	if _, ok := s.nodeProofs(r.Header.Get(LocalProofHeader), p, targets); !ok {
		s.mu.Unlock()
		http.Error(w, "Проверка устарела или план уже отправлен. Откройте актуальный план.", 409)
		return
	}
	// One dispatch per plan, including concurrent tabs. A lost response must
	// be reconciled with the active version before another action.
	var submittedIDs []string
	for id, other := range s.jobs {
		if other.flow == p.Flow && other.project == p.Project && other.plan == p.ID {
			other.State = "submitted"
			other.expires = now.Add(8 * time.Minute)
			submittedIDs = append(submittedIDs, id)
		}
	}
	s.mu.Unlock()
	input.Force = true
	payload, _ := json.Marshal(input)
	next := r.Clone(enginebridge.WithVerifiedLocalApply(r.Context()))
	next.Header.Del(LocalProofHeader)
	next.Header.Del(cascadeReviewHeader)
	next.Body = io.NopCloser(bytes.NewReader(payload))
	next.ContentLength = int64(len(payload))
	next.Header.Set("Content-Type", "application/json")
	next.Header.Set("X-Axottle-Apply-Receipt", "2")
	rec := &statusRecorder{ResponseWriter: w}
	apply.ServeHTTP(rec, next)
	// If Engine definitively rejected the apply (4xx without a verified partial
	// receipt), release the 8-minute submitted lock so the user can retry.
	if rec.status >= 400 && rec.status < 500 && w.Header().Get("X-Axottle-Apply-Receipt") != "verified" {
		s.mu.Lock()
		for _, id := range submittedIDs {
			if j := s.jobs[id]; j != nil && j.State == "submitted" {
				delete(s.jobs, id)
			}
		}
		s.mu.Unlock()
	}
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
	var in struct {
		ID, Status string
		Largest    int
	}
	if r.Method == "POST" && (!readOnlyJSON(r, w, &in) || in.ID == "") {
		w.WriteHeader(400)
		return
	}
	s.mu.Lock()
	s.expire(time.Now())
	var job localJob
	if r.Method == "POST" {
		// Multiple pool blocks can share an agent. Bind the report to the
		// job it actually measured, not the next pending job in map order.
		if j := s.jobs[in.ID]; j != nil && j.agent == id && j.State == "pending" {
			job = *j
		}
	} else {
		for _, j := range s.jobs {
			if j.agent == id && j.State == "pending" {
				job = *j
				break
			}
		}
	}
	s.mu.Unlock()
	if job.ID == "" {
		if r.Method == "POST" {
			w.WriteHeader(409)
			return
		}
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
		reply := map[string]any{"id": job.ID, "target": job.Target}
		if job.Changed && job.siteIP != "" {
			reply["planned_site_ip"] = job.siteIP
		}
		response(w, 200, reply)
		return
	}
	switch in.Status {
	case "ready", "planned_ready":
		if in.Status == "planned_ready" && (job.siteIP == "" || !job.Changed) {
			w.WriteHeader(422)
			return
		}
		if in.Largest <= 0 || in.Largest > job.Target.Limit {
			w.WriteHeader(422)
			return
		}
	case "unsupported", "tcp_failed", "certificate", "tls_failed", "tls_version", "h2_unsupported", "record_size", "worker_missing", "listener_missing", "port_occupied", "site_address":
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
	if j.done != nil {
		close(j.done)
	}
	j.Largest = in.Largest
	j.expires = time.Now().Add(5 * time.Minute)
	w.WriteHeader(204)
}
