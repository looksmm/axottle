// Package networkstatus contains the read-only, node-local network inventory.
package networkstatus

import (
	"net/netip"
	"regexp"
	"slices"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	MaxSockets = 256
	MaxOwners  = 8
	MaxRules   = 256
	MaxBytes   = 1 << 20
)

type Status string

const (
	OK      Status = "ok"
	Partial Status = "partial"
	Missing Status = "missing_tool"
	Denied  Status = "permission_denied"
	Timeout Status = "timeout"
	Failed  Status = "unavailable"
)

func (s Status) valid() bool {
	return slices.Contains([]Status{OK, Partial, Missing, Denied, Timeout, Failed}, s)
}

type Owner struct {
	Name string `json:"name"`
	PID  int    `json:"pid"`
}
type Socket struct {
	descriptors map[int]string
	inode       string  // Local kernel identity, omitted from periodic inventory reports.
	Protocol    string  `json:"protocol"`
	Address     string  `json:"address"`
	Interface   string  `json:"interface,omitempty"`
	Port        uint16  `json:"port"`
	Owners      []Owner `json:"owners,omitempty"`
	MoreOwners  bool    `json:"more_owners,omitempty"`
}
type Family struct {
	Status  Status   `json:"status"`
	Sockets []Socket `json:"sockets"`
}
type Rule struct {
	To     string `json:"to"`
	Action string `json:"action"`
	From   string `json:"from"`
}
type UFW struct {
	Status   Status `json:"status"`
	Enabled  *bool  `json:"enabled,omitempty"`
	Incoming string `json:"incoming,omitempty"`
	Outgoing string `json:"outgoing,omitempty"`
	Routed   string `json:"routed,omitempty"`
	Rules    []Rule `json:"rules,omitempty"`
}
type PortRule struct {
	Protocol string   `json:"protocol"`
	Action   string   `json:"action"`
	Ports    []uint16 `json:"ports"`
}
type Egress struct {
	Status       Status     `json:"status"`
	Present      *bool      `json:"present,omitempty"`
	OutputHook   bool       `json:"output_hook"`
	Policy       string     `json:"policy,omitempty"`
	Rules        []PortRule `json:"rules,omitempty"`
	Unrecognized int        `json:"unrecognized,omitempty"`
}
type Report struct {
	CheckedAt time.Time `json:"checked_at"`
	IPv4      Family    `json:"ipv4"`
	IPv6      Family    `json:"ipv6"`
	UFW       UFW       `json:"ufw"`
	Egress    Egress    `json:"egress"`
}

var processName = regexp.MustCompile(`^[a-zA-Z0-9._+@:/ -]{1,63}$`)

func safeText(v string, limit int) bool {
	return v != "" && len(v) <= limit && utf8.ValidString(v) && !slices.ContainsFunc([]rune(v), func(r rune) bool { return !unicode.IsPrint(r) })
}
func (f Family) valid(ipv6 bool) bool {
	if !f.Status.valid() || f.Sockets == nil || len(f.Sockets) > MaxSockets {
		return false
	}
	for _, v := range f.Sockets {
		ip, err := netip.ParseAddr(v.Address)
		if err != nil || len(v.Address) > 100 || ip.Zone() != "" || (v.Interface != "" && !safeText(v.Interface, 32)) || ip.Is6() != ipv6 || v.Port == 0 || !slices.Contains([]string{"tcp", "udp"}, v.Protocol) || len(v.Owners) > MaxOwners {
			return false
		}
		for _, o := range v.Owners {
			if o.PID <= 0 || o.PID > 1<<30 || !processName.MatchString(o.Name) {
				return false
			}
		}
	}
	return true
}

var actions = regexp.MustCompile(`^(ALLOW|DENY|REJECT|LIMIT)( IN| OUT| FWD)?$`)

func (r Report) Valid(now time.Time) bool {
	if r.CheckedAt.After(now.Add(2*time.Minute)) || r.CheckedAt.Before(now.Add(-20*time.Minute)) || !r.IPv4.valid(false) || !r.IPv6.valid(true) {
		return false
	}
	u, e := r.UFW, r.Egress
	if !u.Status.valid() || !e.Status.valid() || len(u.Rules) > MaxRules || len(e.Rules) > MaxRules || e.Unrecognized < 0 || e.Unrecognized > 100000 {
		return false
	}
	for _, p := range []string{u.Incoming, u.Outgoing, u.Routed} {
		if !slices.Contains([]string{"", "allow", "deny", "reject", "disabled"}, p) {
			return false
		}
	}
	if u.Status == OK && u.Enabled == nil || len(u.Rules) > 0 && (u.Enabled == nil || !*u.Enabled) {
		return false
	}
	for _, v := range u.Rules {
		if !safeText(v.To, 160) || !safeText(v.From, 160) || !actions.MatchString(v.Action) {
			return false
		}
	}
	if !slices.Contains([]string{"", "accept", "drop"}, e.Policy) || e.Status == OK && e.Present == nil || e.OutputHook && (e.Present == nil || !*e.Present) || len(e.Rules) > 0 && !e.OutputHook {
		return false
	}
	for _, v := range e.Rules {
		if !v.Valid() {
			return false
		}
	}
	return true
}

func (r PortRule) Valid() bool {
	return slices.Contains([]string{"tcp", "udp"}, r.Protocol) && slices.Contains([]string{"drop", "reject", "accept"}, r.Action) && len(r.Ports) > 0 && len(r.Ports) <= 128 && !slices.Contains(r.Ports, 0)
}

// CompareRules checks active rule order and the destination ports in each rule.
func (e Egress) CompareRules(rules []PortRule) string {
	if rules == nil || e.Status != OK || e.Unrecognized != 0 || e.Present == nil {
		return "unverified"
	}
	if !*e.Present || !e.OutputHook {
		return "no_chain"
	}
	if len(e.Rules) != len(rules) {
		return "different"
	}
	for i, a := range e.Rules {
		b := rules[i]
		if b.Protocol != a.Protocol || b.Action != a.Action {
			return "different"
		}
		x, y := slices.Clone(a.Ports), slices.Clone(b.Ports)
		slices.Sort(x)
		slices.Sort(y)
		if !slices.Equal(slices.Compact(x), slices.Compact(y)) {
			return "different"
		}
	}
	return "match"
}
