package flowtools

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/looksmm/axottle/internal/networkstatus"
)

type cascadeFirewallPlan struct {
	Status string
	Rules  []struct {
		Status, Protocol, Message string
		Port                      int
		Enabled                   bool     `json:"ufw_enabled"`
		Type                      string   `json:"block_type"`
		Blocks                    []string `json:"block_ids"`
		Node                      string   `json:"node_id"`
		Name                      string   `json:"node_name"`
		Target                    string   `json:"target_address"`
		Mode                      string   `json:"source_mode"`
		Upstream                  string   `json:"source_node_id"`
		SourceName                string   `json:"source_name"`
		NativeSource              string   `json:"source_address"`
	}
}

type cascadeGrant struct {
	Node, Upstream, Name, SourceName  string
	Source, Destination, NativeSource netip.Addr
	Port                              int
}

const cascadeReviewHeader = "X-Axottle-Cascade-Review"

func cascadeReviewToken(project, flow, id, revision string, grants []cascadeGrant) string {
	raw, _ := json.Marshal([]any{project, flow, id, revision, grants})
	return fmt.Sprintf("%x", sha256.Sum256(raw))
}

func (g cascadeGrant) summary() string {
	s := fmt.Sprintf("%s → %s · %s → %s", g.SourceName, g.Name, g.Source, netip.AddrPortFrom(g.Destination, uint16(g.Port)))
	if g.NativeSource != g.Source {
		s += fmt.Sprintf(" · Engine также планирует доступ от %s на TCP/%d", g.NativeSource, g.Port)
	}
	return s
}
func publicHost(s string) netip.Addr {
	a, err := netip.ParseAddr(s)
	if err != nil || !a.IsGlobalUnicast() || a.IsPrivate() || a.Zone() != "" || a.Is4In6() {
		return netip.Addr{}
	}
	return a
}

// Native UFW preflight can group the public and loopback roles in one rule.
// The effective source is the entry outbound's sendThrough. The public bind
// identifies the destination even when vnext.address is a compiler placeholder.
func (p *realityPlan) firewallGrants() ([]cascadeGrant, bool) {
	if p.Firewall.Status == "ready" {
		return nil, true
	}
	if p.Firewall.Status != "changes_required" || len(p.Firewall.Rules) > 128 {
		return nil, false
	}
	var grants []cascadeGrant
	for _, r := range p.Firewall.Rules {
		if r.Status == "ready" {
			continue
		}
		if r.Status != "will_open" || r.Type != "transit_node" || r.Mode != "upstream_node" || !r.Enabled || r.Protocol != "tcp" || r.Port < 1024 || r.Port > 65535 || !identifier.MatchString(r.Node) || !identifier.MatchString(r.Upstream) || r.Node == r.Upstream || len(r.Blocks) == 0 || len(r.Blocks) > 32 {
			return nil, false
		}
		g := cascadeGrant{Node: r.Node, Upstream: r.Upstream, Name: r.Name, SourceName: r.SourceName, NativeSource: publicHost(r.NativeSource), Port: r.Port}
		if !g.NativeSource.IsValid() {
			return nil, false
		}
		var peerAddress string
		for _, block := range r.Blocks {
			if block == "" {
				return nil, false
			}
			var binds, peers int
			for _, pr := range p.Profiles {
				for _, in := range pr.Body.Inbounds {
					if pr.Block[in.Tag] != block {
						continue
					}
					if !slices.Equal(pr.Nodes[in.Tag], []string{r.Node}) || in.Port != r.Port || in.Protocol != "vless" || in.Stream.Security != "reality" || !slices.Contains([]string{"raw", "tcp"}, in.Stream.Network) {
						return nil, false
					}
					binds++
					if in.Listen == "::1" {
						continue
					}
					ip := publicHost(in.Listen)
					if !ip.Is6() || g.Destination.IsValid() && ip != g.Destination || (r.Target != ip.String() && (!localName.MatchString(r.Target) || !slices.Contains(in.Stream.Reality.Names, r.Target))) {
						return nil, false
					}
					g.Destination = ip
				}
				for _, out := range pr.Body.Outbounds {
					if pr.OutboundBlocks[out.Tag] != block {
						continue
					}
					if !slices.Equal(pr.SourceNodes, []string{r.Upstream}) || !slices.Equal(pr.DestNodes[out.Tag], []string{r.Node}) || len(out.Settings.VNext) != 1 || out.Settings.VNext[0].Port != r.Port {
						return nil, false
					}
					address := out.Settings.VNext[0].Address
					if address != "<auto>" && address != r.Target {
						if !publicHost(address).Is6() || peerAddress != "" && peerAddress != address {
							return nil, false
						}
						peerAddress = address
					}
					src := publicHost(out.SendThrough)
					if !src.Is6() || g.Source.IsValid() && g.Source != src {
						return nil, false
					}
					g.Source = src
					peers++
				}
			}
			if binds != 1 || peers == 0 {
				return nil, false
			}
		}
		if peerAddress != "" && publicHost(peerAddress) != g.Destination || !g.Destination.Is6() || g.Source == g.Destination || g.SourceName == "" || g.Name == "" {
			return nil, false
		}
		if !slices.Contains(grants, g) {
			grants = append(grants, g)
		}
	}
	slices.SortFunc(grants, func(a, b cascadeGrant) int {
		if c := strings.Compare(a.Node, b.Node); c != 0 {
			return c
		}
		if c := strings.Compare(a.Upstream, b.Upstream); c != 0 {
			return c
		}
		if c := a.Source.Compare(b.Source); c != 0 {
			return c
		}
		if c := a.Destination.Compare(b.Destination); c != 0 {
			return c
		}
		return a.Port - b.Port
	})
	return grants, len(grants) > 0 && len(grants) <= 32
}

// A rule may already have been installed while the operator was reviewing
// the plan. Reconstruct the approved tuple even for that ready row, because
// a native IPv4 rule alone does not establish that the IPv6 rule is present.
func (p realityPlan) acceptsGrants(reviewed []cascadeGrant) bool {
	if p.Firewall.Status != "ready" && p.Firewall.Status != "changes_required" {
		return false
	}
	if len(reviewed) > 0 {
		p.Firewall.Rules = slices.Clone(p.Firewall.Rules)
		for i, r := range p.Firewall.Rules {
			if r.Status == "ready" && slices.ContainsFunc(reviewed, func(g cascadeGrant) bool { return r.Node == g.Node && r.Upstream == g.Upstream && r.Port == g.Port }) {
				p.Firewall.Rules[i].Status = "will_open"
			}
		}
		p.Firewall.Status = "changes_required"
	}
	grants, ok := p.firewallGrants()
	return ok && slices.Equal(grants, reviewed)
}

type cascadeNetwork struct {
	Node                 string `json:"node_id"`
	Availability, Status string
	Addresses            []struct {
		IP               string
		Present, Standby bool
	}
}

func (n cascadeNetwork) assigned(ip netip.Addr) bool {
	if n.Availability != "ready" || n.Status != "ok" {
		return false
	}
	for _, a := range n.Addresses {
		if a.Present && !a.Standby && publicHost(a.IP) == ip {
			return true
		}
	}
	return false
}

type firewallTask struct {
	ID, Kind, Status string
	Node             string `json:"node_id"`
	ErrorMessage     string `json:"error_message"`
	Result           json.RawMessage
}

// Each native task has a durable ID. A busy agent may lease it after the
// /tasks/sync wait has timed out. Poll the same job; never resubmit a write.
func (s *LocalReality) ufwTask(r *http.Request, read Reader, g cascadeGrant, kind string, payload, result any) error {
	if s.PostTask == nil {
		return fmt.Errorf("%s: проверка UFW недоступна", g.Name)
	}
	ctx, cancel := context.WithTimeout(r.Context(), 75*time.Second)
	defer cancel()
	req := r.WithContext(ctx)
	path := "/api/v1/nodes/" + g.Node + "/agent/tasks"
	kind = "ufw." + kind
	var t firewallTask
	code := s.PostTask(req, path, map[string]any{"kind": kind, "payload": payload}, &t)
	if code < 200 || code >= 300 || !identifier.MatchString(t.ID) {
		return fmt.Errorf("%s: не удалось подтвердить создание задачи %s (HTTP %d)", g.Name, kind, code)
	}
	id := t.ID
	pollDelay := 250 * time.Millisecond
	for {
		if t.ID != id || t.Node != g.Node || t.Kind != kind {
			return fmt.Errorf("%s: ответ агента не соответствует задаче %s", g.Name, id)
		}
		switch t.Status {
		case "succeeded":
			if len(t.Result) == 0 || string(t.Result) == "null" || result != nil && json.Unmarshal(t.Result, result) != nil {
				return fmt.Errorf("%s: некорректный результат задачи %s", g.Name, id)
			}
			return nil
		case "queued", "leased", "running", "pending", "sent", "dispatched", "in_progress", "assigned", "processing", "claimed":
		case "failed":
			// Only expose recognized diagnostics. Agent errors can contain command output.
			switch t.ErrorMessage {
			case "UFW status unavailable or incomplete":
				return fmt.Errorf("%s: агент не смог прочитать полную таблицу UFW (%s)", g.Name, id)
			case "UFW policy changed while reading", "inconsistent UFW rule list", "incomplete UFW rule list":
				return fmt.Errorf("%s: списки правил UFW разошлись при проверке (%s)", g.Name, id)
			}
			fallthrough
		default:
			return fmt.Errorf("%s: задача %s завершилась со статусом %s (%s)", g.Name, kind, t.Status, id)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%s: агент не подтвердил %s за отведённое время (%s)", g.Name, kind, id)
		case <-time.After(pollDelay):
		}
		if pollDelay < 1500*time.Millisecond {
			pollDelay = min(pollDelay*2, 1500*time.Millisecond)
		}
		var latest firewallTask
		code = read(req, path+"/"+id, &latest)
		if code == 502 || code == 503 || code == 504 {
			continue
		}
		if code != 200 {
			return fmt.Errorf("%s: не удалось получить результат %s (HTTP %d)", g.Name, id, code)
		}
		t = latest
	}
}
func ufwHost(s string) netip.Addr {
	if p, e := netip.ParsePrefix(s); e == nil && p.Bits() == p.Addr().BitLen() {
		return p.Addr()
	}
	return publicHost(s)
}
func (s *LocalReality) hasGrant(r *http.Request, read Reader, g cascadeGrant) (bool, error) {
	rules, err := s.grantRules(r, read, g)
	return matchesGrant(rules, g), err
}

func (s *LocalReality) grantRules(r *http.Request, read Reader, g cascadeGrant) ([]networkstatus.Rule, error) {
	var v struct {
		Enabled bool
		Rules   []networkstatus.Rule
	}
	if err := s.ufwTask(r, read, g, "status", struct{}{}, &v); err != nil {
		return nil, err
	}
	if !v.Enabled || v.Rules == nil {
		return nil, fmt.Errorf("%s: агент не подтвердил действующие правила UFW", g.Name)
	}
	return v.Rules, nil
}

func matchesGrant(rules []networkstatus.Rule, g cascadeGrant) bool {
	for _, rule := range rules {
		to := strings.Fields(strings.TrimSuffix(rule.To, " (v6)"))
		if rule.Action == "ALLOW IN" && ufwHost(rule.From) == g.Source && len(to) == 2 && ufwHost(to[0]) == g.Destination && to[1] == strconv.Itoa(g.Port)+"/tcp" {
			return true
		}
	}
	return false
}
func (g cascadeGrant) payload() map[string]any {
	return map[string]any{"action": "allow_port", "direction": "in", "protocol": "tcp", "port": g.Port, "source": g.Source.String(), "destination": g.Destination.String(), "protected_ports": []int{22}}
}

// Validate every participant and agent preview before the first write. The
// native Engine retains ownership of its own scoped will_open operations.
func (s *LocalReality) prepareGrants(r *http.Request, read Reader, grants []cascadeGrant, current func() error) error {
	index := map[string]int{}
	var endpoints []string
	for _, grant := range grants {
		for _, id := range []string{grant.Upstream, grant.Node} {
			if _, seen := index[id]; !seen {
				index[id] = len(endpoints)
				endpoints = append(endpoints, id)
			}
		}
	}
	networks := make([]cascadeNetwork, len(endpoints))
	parallelNodeReads(len(endpoints), func(i int) {
		id := endpoints[i]
		var n cascadeNetwork
		if read(r, "/api/v1/nodes/"+id+"/network", &n) == 200 && n.Node == id {
			networks[i] = n
		}
	})
	byNode := map[string][]int{}
	var nodes []string
	for i, g := range grants {
		from, to := networks[index[g.Upstream]], networks[index[g.Node]]
		if from.Node == "" || to.Node == "" {
			return fmt.Errorf("%s → %s: не удалось подтвердить адреса нод", g.SourceName, g.Name)
		}
		if !from.assigned(g.Source) || !from.assigned(g.NativeSource) || !to.assigned(g.Destination) {
			return fmt.Errorf("%s → %s: адрес в плане отсутствует на интерфейсе ноды", g.SourceName, g.Name)
		}
		if len(byNode[g.Node]) == 0 {
			nodes = append(nodes, g.Node)
		}
		byNode[g.Node] = append(byNode[g.Node], i)
	}
	missing := make([]bool, len(grants))
	errors := make([]error, len(grants))
	parallelNodeReads(len(nodes), func(n int) {
		indexes := byNode[nodes[n]]
		rules, err := s.grantRules(r, read, grants[indexes[0]])
		if err != nil {
			errors[indexes[0]] = err
			return
		}
		for _, i := range indexes {
			g := grants[i]
			if matchesGrant(rules, g) {
				continue
			}
			if err := s.previewGrant(r, read, g); err != nil {
				errors[i] = err
				return
			}
			missing[i] = true
		}
	})
	for _, err := range errors {
		if err != nil {
			return err
		}
	}
	var missingNodes []string
	missingByNode := map[string][]int{}
	for i, g := range grants {
		if !missing[i] {
			continue
		}
		if len(missingByNode[g.Node]) == 0 {
			missingNodes = append(missingNodes, g.Node)
		}
		missingByNode[g.Node] = append(missingByNode[g.Node], i)
	}
	if len(missingNodes) == 0 {
		return nil
	}
	if err := current(); err != nil {
		return err
	}
	var (
		mu        sync.Mutex
		confirmed []string
		firstErr  error
	)
	parallelNodeReads(len(missingNodes), func(n int) {
		nodeID := missingNodes[n]
		for _, i := range missingByNode[nodeID] {
			mu.Lock()
			failed := firstErr != nil
			mu.Unlock()
			if failed {
				return
			}
			g := grants[i]
			if err := s.installGrant(r, read, g); err != nil {
				mu.Lock()
				if firstErr == nil {
					firstErr = err
				}
				mu.Unlock()
				return
			}
			mu.Lock()
			confirmed = append(confirmed, g.Name)
			mu.Unlock()
		}
	})
	if firstErr != nil {
		if len(confirmed) > 0 {
			return fmt.Errorf("%w. Уже подтверждены правила на нодах: %s", firstErr, strings.Join(confirmed, ", "))
		}
		return firstErr
	}
	return nil
}

func (s *LocalReality) previewGrant(r *http.Request, read Reader, g cascadeGrant) error {
	var v struct {
		Action   string
		Enhanced *bool `json:"requires_enhanced_confirmation"`
		Commands []string
	}
	if err := s.ufwTask(r, read, g, "preview", g.payload(), &v); err != nil {
		return err
	}
	want := fmt.Sprintf("ufw allow in from %s to %s port %d proto tcp", g.Source, g.Destination, g.Port)
	if v.Action != "allow_port" || v.Enhanced == nil || *v.Enhanced || !slices.Equal(v.Commands, []string{want}) {
		return fmt.Errorf("%s: предварительная проверка агента не подтвердила адресное правило %s", g.Name, want)
	}
	return nil
}

// An agent can lose the write response after committing the change. Inspect
// the actual tuple once before deciding whether another attempt is needed.
func (s *LocalReality) installGrant(r *http.Request, read Reader, g cascadeGrant) error {
	payload := g.payload()
	payload["confirmed"] = true
	payload["enhanced_confirmed"] = false
	writeErr := s.ufwTask(r, read, g, "apply_rule", payload, nil)
	found, checkErr := s.hasGrant(r, read, g)
	if found && checkErr == nil {
		return nil
	}
	if writeErr != nil {
		return writeErr
	}
	if checkErr != nil {
		return checkErr
	}
	return fmt.Errorf("%s: UFW не подтвердил новое правило для %s", g.Name, g.Source)
}
