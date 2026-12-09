package flowtools

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/looksmm/axottle/internal/networkstatus"
)

type cascadeFirewallPlan struct {
	Status string
	Rules  []struct {
		Status, Protocol string
		Port             int
		Enabled          bool     `json:"ufw_enabled"`
		Type             string   `json:"block_type"`
		Blocks           []string `json:"block_ids"`
		Node             string   `json:"node_id"`
		Name             string   `json:"node_name"`
		Target           string   `json:"target_address"`
		Mode             string   `json:"source_mode"`
		Upstream         string   `json:"source_node_id"`
		SourceName       string   `json:"source_name"`
		NativeSource     string   `json:"source_address"`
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
	return grants, len(grants) > 0 && len(grants) <= 32
}
func (p *realityPlan) samePendingGrants(grants []cascadeGrant) bool {
	actual, ok := p.firewallGrants()
	return ok && len(grants) > 0 && slices.Equal(actual, grants)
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
func (s *LocalReality) ufwTask(r *http.Request, g cascadeGrant, kind string, payload any, result any) error {
	if s.PostTask == nil {
		return fmt.Errorf("%s: проверка UFW недоступна", g.Name)
	}
	reply := struct {
		OK     bool
		Result any
	}{Result: result}
	if c := s.PostTask(r, "/api/v1/nodes/"+g.Node+"/agent/tasks/sync", map[string]any{"kind": "ufw." + kind, "payload": payload}, &reply); c != 200 || !reply.OK || reply.Result == nil {
		return fmt.Errorf("%s: агент не подтвердил ufw.%s (HTTP %d). Подробности в журнале задач ноды", g.Name, kind, c)
	}
	return nil
}
func ufwHost(s string) netip.Addr {
	if p, e := netip.ParsePrefix(s); e == nil && p.Bits() == p.Addr().BitLen() {
		return p.Addr()
	}
	return publicHost(s)
}
func (s *LocalReality) hasGrant(r *http.Request, g cascadeGrant) (bool, error) {
	var v struct {
		Enabled bool
		Rules   []networkstatus.Rule
	}
	if err := s.ufwTask(r, g, "status", struct{}{}, &v); err != nil {
		return false, err
	}
	if !v.Enabled || v.Rules == nil {
		return false, fmt.Errorf("%s: агент не подтвердил действующие правила UFW", g.Name)
	}
	for _, rule := range v.Rules {
		to := strings.Fields(strings.TrimSuffix(rule.To, " (v6)"))
		if rule.Action == "ALLOW IN" && ufwHost(rule.From) == g.Source && len(to) == 2 && ufwHost(to[0]) == g.Destination && to[1] == strconv.Itoa(g.Port)+"/tcp" {
			return true, nil
		}
	}
	return false, nil
}
func (g cascadeGrant) payload() map[string]any {
	return map[string]any{"action": "allow_port", "direction": "in", "protocol": "tcp", "port": g.Port, "source": g.Source.String(), "destination": g.Destination.String(), "protected_ports": []int{22}}
}

// Validate every participant and agent preview before the first write. The
// native Engine retains ownership of its own scoped will_open operations.
func (s *LocalReality) prepareGrants(r *http.Request, read Reader, grants []cascadeGrant, current func() bool) error {
	nets := map[string]cascadeNetwork{}
	var missing []cascadeGrant
	for _, g := range grants {
		for _, id := range []string{g.Upstream, g.Node} {
			if _, ok := nets[id]; ok {
				continue
			}
			var n cascadeNetwork
			if read(r, "/api/v1/nodes/"+id+"/network", &n) != 200 || n.Node != id {
				return fmt.Errorf("%s → %s: не удалось подтвердить адреса нод", g.SourceName, g.Name)
			}
			nets[id] = n
		}
		if !nets[g.Upstream].assigned(g.Source) || !nets[g.Upstream].assigned(g.NativeSource) || !nets[g.Node].assigned(g.Destination) {
			return fmt.Errorf("%s → %s: адрес в плане отсутствует на интерфейсе ноды", g.SourceName, g.Name)
		}
		found, err := s.hasGrant(r, g)
		if err != nil {
			return err
		}
		if found {
			continue
		}
		var v struct {
			Action   string
			Enhanced *bool `json:"requires_enhanced_confirmation"`
			Commands []string
		}
		if err := s.ufwTask(r, g, "preview", g.payload(), &v); err != nil {
			return err
		}
		want := fmt.Sprintf("ufw allow in from %s to %s port %d proto tcp", g.Source, g.Destination, g.Port)
		if v.Action != "allow_port" || v.Enhanced == nil || *v.Enhanced || !slices.Equal(v.Commands, []string{want}) {
			return fmt.Errorf("%s: предварительная проверка агента не подтвердила адресное правило %s", g.Name, want)
		}
		missing = append(missing, g)
	}
	var confirmed []string
	for _, g := range missing {
		var err error
		if !current() {
			err = fmt.Errorf("План изменился. Откройте свежий предварительный просмотр.")
		} else {
			err = s.installGrant(r, g)
		}
		if err != nil {
			if len(confirmed) > 0 {
				return fmt.Errorf("%w. Уже подтверждены правила на нодах: %s", err, strings.Join(confirmed, ", "))
			}
			return err
		}
		confirmed = append(confirmed, g.Name)
	}
	return nil
}

// An agent can lose the write response after committing the change. Inspect
// the actual tuple once before deciding whether another attempt is needed.
func (s *LocalReality) installGrant(r *http.Request, g cascadeGrant) error {
	payload := g.payload()
	payload["confirmed"] = true
	payload["enhanced_confirmed"] = false
	writeErr := s.ufwTask(r, g, "apply_rule", payload, nil)
	found, checkErr := s.hasGrant(r, g)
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
