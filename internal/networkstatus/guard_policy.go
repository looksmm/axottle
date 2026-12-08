package networkstatus

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// GuardRule IDs are written as nftables rule comments by the native Agent.
type GuardRule struct {
	ID      string `json:"id"`
	Enabled *bool  `json:"enabled"`
	PortRule
}
type GuardPolicy struct {
	Node    string      `json:"node_id"`
	Version *int64      `json:"version"`
	Hash    string      `json:"hash"`
	Rules   []GuardRule `json:"rules"`
}
type GuardReport struct {
	Backend      string      `json:"backend"`
	CheckedAt    time.Time   `json:"checked_at"`
	Status       string      `json:"status"`
	DesiredHash  string      `json:"desired_hash"`
	AppliedHash  string      `json:"applied_hash"`
	AppliedRules []GuardRule `json:"applied_rules"`
	Reason       string      `json:"reason,omitempty"`
}

var guardID = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
var errNftMissing = errors.New("nftables utility is not installed")

func guardPorts(ports []uint16) []uint16 {
	p := slices.Clone(ports)
	slices.Sort(p)
	return slices.Compact(p)
}
func formatPorts(ports []uint16, separator string) string {
	values := make([]string, len(ports))
	for i, port := range ports {
		values[i] = strconv.Itoa(int(port))
	}
	return strings.Join(values, separator)
}
func sortedGuardRules(rules []GuardRule) []GuardRule {
	out := slices.Clone(rules)
	slices.SortFunc(out, func(a, b GuardRule) int { return strings.Compare(a.ID, b.ID) })
	return out
}
func guardDigest(rules []GuardRule) string {
	h := sha256.New()
	for _, r := range sortedGuardRules(rules) {
		fmt.Fprintf(h, "%s|%s|%s|%s\n", r.ID, r.Protocol, r.Action, formatPorts(r.Ports, ","))
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}
func decodeGuard(raw json.RawMessage) (GuardPolicy, error) {
	var p GuardPolicy
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if !json.Valid(raw) || d.Decode(&p) != nil || p.Node == "" || len(p.Node) > 128 || p.Version == nil || *p.Version < 0 || p.Rules == nil || len(p.Rules) > MaxRules {
		return p, errors.New("invalid egress policy")
	}
	enabled := []GuardRule{}
	seen := map[string]bool{}
	for _, r := range p.Rules {
		if r.Enabled == nil || !guardID.MatchString(r.ID) || seen[r.ID] || !r.Valid() || (r.Action != "drop" && r.Action != "reject") {
			return p, errors.New("invalid or duplicate egress guard rule")
		}
		seen[r.ID] = true
		if *r.Enabled {
			r.Ports = guardPorts(r.Ports)
			enabled = append(enabled, r)
		}
	}
	if digest, err := hex.DecodeString(p.Hash); err != nil || len(digest) != 32 || strings.ToLower(p.Hash) != p.Hash {
		return p, errors.New("invalid requested egress checksum")
	}
	p.Rules = enabled
	return p, nil
}

type guardSnapshot struct {
	present bool
	rules   []GuardRule
	handles []uint64
}

func loadGuard(ctx context.Context, run runner) (guardSnapshot, error) {
	var s guardSnapshot
	raw, st := run(ctx, "nft", "-j", "list", "tables")
	if st == Missing {
		return s, errNftMissing
	}
	items, ok := nftItems(raw)
	if st != OK || !ok {
		return s, errors.New("cannot read nftables inventory")
	}
	for _, v := range items {
		if v.Table != nil && v.Table.Family == "inet" && v.Table.Name == "axo_egress" {
			s.present = true
			break
		}
	}
	if !s.present {
		return s, nil
	}
	raw, st = run(ctx, "nft", "-a", "-j", "list", "table", "inet", "axo_egress")
	items, ok = nftItems(raw)
	if st != OK || !ok {
		return s, errors.New("cannot read managed nftables table")
	}
	validChain := false
	seen := map[string]bool{}
	for _, v := range items {
		if c := v.Chain; c != nil && c.Name == "output" {
			if validChain || c.Family != "inet" || c.Table != "axo_egress" || c.Type != "filter" || c.Hook != "output" || c.Policy != "accept" || c.Priority == nil || *c.Priority != 0 {
				return s, errors.New("unexpected egress guard output chain")
			}
			validChain = true
		}
		r := v.Rule
		if r == nil || r.Chain != "output" {
			continue
		}
		if r.Family != "inet" || r.Table != "axo_egress" || r.Handle == 0 || !guardID.MatchString(r.Comment) || seen[r.Comment] || len(s.rules) >= MaxRules {
			return s, errors.New("unrecognized egress guard rule")
		}
		// Native rules contain exactly one destination-port match, an anonymous
		// packet counter, and a verdict. A named counter may belong to an operator.
		if len(r.Expr) != 3 || !anonymousCounter(r.Expr[1]["counter"]) {
			return s, errors.New("unrecognized egress guard expression")
		}
		rule, ok := portRule(r.Expr)
		if !ok || !rule.Valid() || (rule.Action != "reject" && rule.Action != "drop") {
			return s, errors.New("unrecognized egress guard verdict")
		}
		// A reject with another ICMP code or a TCP reset is a different policy.
		if rule.Action == "reject" {
			var reject struct {
				Type string
				Expr string
			}
			if json.Unmarshal(r.Expr[len(r.Expr)-1]["reject"], &reject) != nil || reject.Type != "icmpx" || reject.Expr != "port-unreachable" {
				return s, errors.New("unrecognized egress reject policy")
			}
		}
		seen[r.Comment] = true
		rule.Ports = guardPorts(rule.Ports)
		s.rules = append(s.rules, GuardRule{ID: r.Comment, Enabled: boolRef(true), PortRule: rule})
		s.handles = append(s.handles, r.Handle)
	}
	if !validChain {
		return s, errors.New("managed table has no recognized output chain")
	}
	return s, nil
}
func anonymousCounter(raw json.RawMessage) bool {
	if len(raw) == 0 || raw[0] != '{' {
		return false
	}
	var fields struct {
		Packets *uint64 `json:"packets"`
		Bytes   *uint64 `json:"bytes"`
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	return d.Decode(&fields) == nil && fields.Packets != nil && fields.Bytes != nil
}
func (s guardSnapshot) report(p GuardPolicy) GuardReport {
	digest := guardDigest(s.rules)
	status := "drift"
	if s.present && digest == p.Hash && guardDigest(p.Rules) == p.Hash {
		status = "applied"
	}
	return GuardReport{Backend: "nft", CheckedAt: time.Now().UTC(), Status: status, DesiredHash: p.Hash, AppliedHash: digest, AppliedRules: sortedGuardRules(s.rules)}
}
func guardEqual(a, b []GuardRule) bool {
	return slices.EqualFunc(a, b, func(x, y GuardRule) bool {
		return x.ID == y.ID && x.Protocol == y.Protocol && x.Action == y.Action && slices.Equal(x.Ports, y.Ports)
	})
}

// Build one nft transaction. Deleting only handles from the verified snapshot
// avoids clearing rules added concurrently or touching other chains.
func (s guardSnapshot) transaction(p GuardPolicy) string {
	var b strings.Builder
	if !s.present {
		b.WriteString("create table inet axo_egress\ncreate chain inet axo_egress output { type filter hook output priority 0; policy accept; }\n")
	}
	for _, h := range s.handles {
		fmt.Fprintf(&b, "delete rule inet axo_egress output handle %d\n", h)
	}
	for _, r := range p.Rules {
		fmt.Fprintf(&b, "add rule inet axo_egress output %s dport { %s } counter %s comment \"%s\"\n", r.Protocol, formatPorts(r.Ports, ", "), r.Action, r.ID)
	}
	return b.String()
}

func runGuardTransaction(ctx context.Context, batch string) error {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "nft", "-f", "-")
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	cmd.Stdin = strings.NewReader(batch)
	cmd.WaitDelay = time.Second
	if err := cmd.Run(); err != nil {
		return errors.New("nftables transaction was not confirmed")
	}
	return nil
}

// NativeGuardStatus and ApplyNativeGuard operate on the reserved output chain
// only. The node identity for an apply comes from the local registration.
func NativeGuardStatus(ctx context.Context, raw json.RawMessage) (GuardReport, error) {
	p, e := decodeGuard(raw)
	if e != nil {
		return GuardReport{}, e
	}
	s, e := loadGuard(ctx, command)
	if errors.Is(e, errNftMissing) {
		return GuardReport{Status: "unsupported", CheckedAt: time.Now().UTC(), DesiredHash: p.Hash, Reason: e.Error()}, nil
	}
	if e != nil {
		return GuardReport{}, e
	}
	return s.report(p), nil
}
func ApplyNativeGuard(ctx context.Context, node string, raw json.RawMessage) (GuardReport, error) {
	p, e := decodeGuard(raw)
	if e != nil {
		return GuardReport{}, e
	}
	if node == "" || p.Node != node || guardDigest(p.Rules) != p.Hash {
		return GuardReport{}, errors.New("egress target or checksum differs from the requested policy")
	}
	s, e := loadGuard(ctx, command)
	if e != nil {
		return GuardReport{}, e
	}
	if s.present && guardEqual(s.rules, p.Rules) {
		return s.report(p), nil
	}
	if e = runGuardTransaction(ctx, s.transaction(p)); e != nil {
		return GuardReport{}, e
	}
	s, e = loadGuard(ctx, command)
	if e != nil {
		return GuardReport{}, e
	}
	if !s.present || !guardEqual(s.rules, p.Rules) {
		return GuardReport{}, errors.New("installed nftables output chain did not match the ordered policy")
	}
	return s.report(p), nil
}
