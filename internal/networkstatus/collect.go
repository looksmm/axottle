package networkstatus

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Commands and arguments are fixed locally. Output can include comments or other
// private fields, so only parsed values cross the agent boundary.
type runner func(context.Context, string, ...string) ([]byte, Status)
type limitedBuffer struct {
	buf       bytes.Buffer
	remaining int
	truncated bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	n := min(len(p), b.remaining)
	b.buf.Write(p[:n])
	b.remaining -= n
	b.truncated = b.truncated || n < len(p)
	return len(p), nil
}
func command(ctx context.Context, program string, args ...string) ([]byte, Status) {
	deadline, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	cmd := exec.CommandContext(deadline, program, args...)
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	cmd.WaitDelay = time.Second
	out, diagnostic := limitedBuffer{remaining: 2 << 20}, limitedBuffer{remaining: 2048}
	cmd.Stdout = &out
	cmd.Stderr = &diagnostic
	if err := cmd.Run(); err != nil {
		msg := strings.ToLower(diagnostic.buf.String())
		switch {
		case deadline.Err() != nil:
			return nil, Timeout
		case errors.Is(err, os.ErrNotExist), errors.Is(err, exec.ErrNotFound):
			return nil, Missing
		case errors.Is(err, os.ErrPermission), strings.Contains(msg, "permission denied"), strings.Contains(msg, "operation not permitted"), strings.Contains(msg, "must be root"):
			return nil, Denied
		default:
			return nil, Failed
		}
	}
	if out.truncated {
		return nil, Partial
	}
	return out.buf.Bytes(), OK
}

var ownerPattern = regexp.MustCompile(`\("([^"\\]+)",pid=([0-9]+),(?:fd=([0-9]+))?`)

var socketInode = regexp.MustCompile(`(?:^|\s)ino:([1-9][0-9]{0,19})(?:\s|$)`)

func sockets(ctx context.Context, run runner, ipv6 bool, filter ...string) Family {
	family, wild := "-4", "0.0.0.0"
	if ipv6 {
		family, wild = "-6", "::"
	}
	args := append([]string{"-H", "-n", "-l", "-t", "-u", "-peO", family}, filter...)
	data, st := run(ctx, "ss", args...)
	f := Family{Status: st, Sockets: []Socket{}}
	if st != OK {
		return f
	}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 6 || !slices.Contains([]string{"tcp", "udp"}, fields[0]) {
			f.Status = Partial
			continue
		}
		address, port, err := net.SplitHostPort(fields[4])
		if address == "*" {
			address = wild
		}
		n, perr := strconv.ParseUint(port, 10, 16)
		address, iface, _ := strings.Cut(address, "%")
		ip, ierr := netip.ParseAddr(address)
		if err != nil || perr != nil || ierr != nil || ip.Is6() != ipv6 || n == 0 {
			f.Status = Partial
			continue
		}
		if len(f.Sockets) == MaxSockets {
			f.Status = Partial
			break
		}
		s := Socket{Protocol: fields[0], Address: ip.String(), Interface: iface, Port: uint16(n)}
		if inode := socketInode.FindStringSubmatch(line); len(inode) == 2 {
			s.inode = inode[1]
		}
		for _, m := range ownerPattern.FindAllStringSubmatch(line, -1) {
			pid, err := strconv.Atoi(m[2])
			if err != nil || pid <= 0 || !processName.MatchString(m[1]) {
				s.MoreOwners = true
				continue
			}
			if s.inode != "" {
				if s.descriptors == nil {
					s.descriptors = make(map[int]string)
				}
				s.descriptors[pid] = m[3]
			}
			owner := Owner{m[1], pid}
			if slices.Contains(s.Owners, owner) {
				continue
			}
			if len(s.Owners) == MaxOwners {
				s.MoreOwners = true
				break
			}
			s.Owners = append(s.Owners, owner)
		}
		f.Sockets = append(f.Sockets, s)
	}
	return f
}

var defaultPolicies = regexp.MustCompile(`^Default: (allow|deny|reject|disabled) \(incoming\), (allow|deny|reject|disabled) \(outgoing\), (allow|deny|reject|disabled) \(routed\)$`)

// UFW leaves one space after a destination that fills its display column.
var ruleLine = regexp.MustCompile(`^(.+?)[ \t]+(ALLOW|DENY|REJECT|LIMIT)( IN| OUT| FWD)?\s{2,}(.+)$`)

func boolRef(v bool) *bool { return &v }
func firewall(ctx context.Context, run runner) UFW {
	raw, st := run(ctx, "ufw", "status", "verbose")
	return parseFirewall(raw, st)
}

func parseFirewall(raw []byte, st Status) UFW {
	u := UFW{Status: st}
	if st != OK {
		return u
	}
	inTable := false
	for _, line := range strings.Split(string(raw), "\n") {
		line, _, _ = strings.Cut(line, "#")
		line = strings.TrimSpace(line)
		switch {
		case line == "":
		case line == "Status: inactive":
			u.Enabled = boolRef(false)
		case line == "Status: active":
			u.Enabled = boolRef(true)
		case strings.HasPrefix(line, "Default:"):
			m := defaultPolicies.FindStringSubmatch(line)
			if m == nil {
				u.Status = Partial
			} else {
				u.Incoming, u.Outgoing, u.Routed = m[1], m[2], m[3]
			}
		case strings.Join(strings.Fields(line), " ") == "To Action From":
			inTable = true
		case inTable && strings.Trim(line, "- ") != "":
			m := ruleLine.FindStringSubmatch(line)
			if m == nil {
				u.Status = Partial
				continue
			}
			from, to := strings.TrimSpace(m[4]), strings.TrimSpace(m[1])
			if !safeText(from, 160) || !safeText(to, 160) {
				u.Status = Partial
				continue
			}
			if len(u.Rules) == MaxRules {
				u.Status = Partial
				break
			}
			u.Rules = append(u.Rules, Rule{to, m[2] + m[3], from})
		}
	}
	if u.Enabled != nil && *u.Enabled && u.Incoming == "" {
		u.Status = Partial
	}
	if u.Enabled == nil {
		u.Status = Failed
	}
	return u
}

type nftItem struct {
	Table *struct{ Family, Name string } `json:"table"`
	Chain *struct {
		Family, Table, Name, Type, Hook, Policy string
		Priority                                *int `json:"prio"`
	} `json:"chain"`
	Rule *struct {
		Family, Table, Chain, Comment string
		Handle                        uint64
		Expr                          []map[string]json.RawMessage
	} `json:"rule"`
}

func nftItems(data []byte) ([]nftItem, bool) {
	var doc struct {
		Items []nftItem `json:"nftables"`
	}
	ok := json.Unmarshal(data, &doc) == nil && doc.Items != nil
	return doc.Items, ok
}
func portRule(expr []map[string]json.RawMessage) (PortRule, bool) {
	var r PortRule
	for i, op := range expr {
		if len(op) != 1 {
			return r, false
		}
		switch {
		case op["match"] != nil:
			if i != 0 {
				return r, false
			}
			var m struct {
				Op   string
				Left struct {
					Payload struct{ Protocol, Field string }
				}
				Right json.RawMessage
			}
			if json.Unmarshal(op["match"], &m) != nil || m.Op != "==" || m.Left.Payload.Field != "dport" || !slices.Contains([]string{"tcp", "udp"}, m.Left.Payload.Protocol) {
				return r, false
			}
			var port uint16
			if json.Unmarshal(m.Right, &port) == nil && port != 0 {
				r.Ports = []uint16{port}
			} else {
				var set struct{ Set []uint16 }
				if json.Unmarshal(m.Right, &set) != nil || len(set.Set) == 0 || len(set.Set) > 128 || slices.Contains(set.Set, 0) {
					return r, false
				}
				r.Ports = set.Set
			}
			r.Protocol = m.Left.Payload.Protocol
		case op["counter"] != nil:
		default:
			if i != len(expr)-1 {
				return r, false
			}
			for key := range op {
				if !slices.Contains([]string{"drop", "reject", "accept"}, key) {
					return r, false
				}
				r.Action = key
			}
		}
	}
	return r, r.Protocol != "" && r.Action != ""
}
func egress(ctx context.Context, run runner) Egress {
	raw, st := run(ctx, "nft", "-j", "list", "tables")
	e := Egress{Status: st}
	if st != OK {
		return e
	}
	items, ok := nftItems(raw)
	if !ok {
		e.Status = Failed
		return e
	}
	present := slices.ContainsFunc(items, func(i nftItem) bool {
		return i.Table != nil && i.Table.Family == "inet" && i.Table.Name == "axo_egress"
	})
	e.Present = boolRef(present)
	if !present {
		return e
	}
	raw, e.Status = run(ctx, "nft", "-j", "list", "table", "inet", "axo_egress")
	if e.Status != OK {
		return e
	}
	items, ok = nftItems(raw)
	if !ok {
		e.Status = Failed
		return e
	}
	for _, i := range items {
		c := i.Chain
		if c != nil && c.Family == "inet" && c.Table == "axo_egress" && c.Name == "output" && c.Type == "filter" && c.Hook == "output" {
			e.OutputHook = true
			if slices.Contains([]string{"drop", "accept"}, c.Policy) {
				e.Policy = c.Policy
			} else {
				e.Status = Partial
			}
		}
	}
	if !e.OutputHook {
		e.Status = Partial
		return e
	}
	for _, i := range items {
		r := i.Rule
		if r == nil || r.Family != "inet" || r.Table != "axo_egress" || r.Chain != "output" {
			continue
		}
		v, ok := portRule(r.Expr)
		if !ok || len(e.Rules) >= MaxRules {
			e.Status = Partial
			e.Unrecognized++
			continue
		}
		e.Rules = append(e.Rules, v)
	}
	return e
}
func ReadEgress(ctx context.Context) Egress {
	return egress(ctx, command)
}

func Collect(ctx context.Context) Report {
	var r Report
	var wg sync.WaitGroup
	wg.Go(func() { r.IPv4 = sockets(ctx, command, false) })
	wg.Go(func() { r.IPv6 = sockets(ctx, command, true) })
	wg.Go(func() { r.UFW = firewall(ctx, command) })
	wg.Go(func() { r.Egress = ReadEgress(ctx) })
	wg.Wait()
	r.CheckedAt = time.Now().UTC()
	return r
}
