package networkstatus

import (
	"context"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// NativeUFW preserves the rule numbers used by the stable Engine. Management
// ownership is deliberately unknown for an existing, externally installed UFW.
type NativeUFW struct {
	CheckedAt time.Time        `json:"checked_at"`
	Enabled   bool             `json:"enabled"`
	Logging   string           `json:"logging,omitempty"`
	Incoming  string           `json:"default_incoming,omitempty"`
	Outgoing  string           `json:"default_outgoing,omitempty"`
	Routed    string           `json:"default_routed,omitempty"`
	Profiles  []string         `json:"app_profiles"`
	Rules     []numberedRule   `json:"rules"`
	Presence  firewallPresence `json:"presence"`
}
type numberedRule struct {
	Rule
	Number string `json:"number"`
	Raw    string `json:"raw"`
}
type firewallPresence struct {
	Installed     bool   `json:"installed"`
	Running       bool   `json:"running"`
	EnabledOnBoot bool   `json:"enabled_on_boot"`
	Managed       *bool  `json:"managed,omitempty"`
	UnitFileState string `json:"unit_file_state,omitempty"`
	State         string `json:"state"`
	Version       string `json:"version,omitempty"`
}

var numberedPrefix = regexp.MustCompile(`^\[\s*([0-9]{1,5})\]\s+(.+)$`)

func InspectNativeUFW(ctx context.Context) (NativeUFW, error) { return inspectNativeUFW(ctx, command) }
func inspectNativeUFW(ctx context.Context, run runner) (NativeUFW, error) {
	r := NativeUFW{CheckedAt: time.Now().UTC(), Rules: []numberedRule{}, Profiles: []string{}}
	raw, st := run(ctx, "ufw", "status", "verbose")
	if st == Missing {
		r.Presence.State = "absent"
		r.Presence.Managed = boolRef(false)
		return r, nil
	}
	state := parseFirewall(raw, st)
	if state.Status != OK || state.Enabled == nil {
		return r, errors.New("UFW status unavailable or incomplete")
	}
	r.Enabled, r.Incoming, r.Outgoing, r.Routed = *state.Enabled, state.Incoming, state.Outgoing, state.Routed
	for _, l := range strings.Split(string(raw), "\n") {
		if v, ok := strings.CutPrefix(l, "Logging: "); ok && safeText(v, 32) {
			r.Logging = v
		}
	}
	numbered, st := run(ctx, "ufw", "status", "numbered")
	if st != OK {
		return r, errors.New("UFW numbered rules unavailable")
	}
	// The numbered view groups rules by address family. Verbose groups them
	// by direction and omits the numbered view's "(out)" suffix.
	remaining := make(map[Rule]int, len(state.Rules))
	for _, rule := range state.Rules {
		remaining[rule]++
	}
	for _, line := range strings.Split(string(numbered), "\n") {
		l := strings.TrimSpace(line)
		if !strings.HasPrefix(l, "[") {
			continue
		}
		l, _, _ = strings.Cut(l, "#")
		m := numberedPrefix.FindStringSubmatch(strings.TrimSpace(l))
		if m == nil || len(r.Rules) >= len(state.Rules) {
			return r, errors.New("inconsistent UFW rule list")
		}
		fields := ruleLine.FindStringSubmatch(m[2])
		index := len(r.Rules)
		if fields == nil || m[1] != strconv.Itoa(index+1) {
			return r, errors.New("invalid numbered UFW rule")
		}
		rule := Rule{To: strings.TrimSpace(fields[1]), Action: fields[2] + fields[3], From: strings.Join(strings.Fields(fields[4]), " ")}
		if !safeText(rule.To, 160) || !safeText(rule.From, 160) {
			return r, errors.New("invalid UFW endpoint")
		}
		key := rule
		if strings.HasSuffix(key.Action, " OUT") {
			key.From = strings.TrimSuffix(key.From, " (out)")
		}
		if remaining[key] < 1 {
			return r, errors.New("UFW policy changed while reading")
		}
		remaining[key]--
		r.Rules = append(r.Rules, numberedRule{Rule: rule, Number: m[1], Raw: strings.TrimSpace(m[2])})
	}
	if len(r.Rules) != len(state.Rules) {
		return r, errors.New("incomplete UFW rule list")
	}
	raw, st = run(ctx, "ufw", "app", "list")
	if st != OK {
		return r, errors.New("UFW profiles unavailable")
	}
	for _, l := range strings.Split(string(raw), "\n") {
		if v := strings.TrimSpace(l); v != "" && v != "Available applications:" && v != "Available applications" {
			if !safeText(v, 160) || len(r.Profiles) >= 256 {
				return r, errors.New("invalid UFW profiles")
			}
			r.Profiles = append(r.Profiles, v)
		}
	}
	raw, st = run(ctx, "ufw", "--version")
	if st != OK {
		return r, errors.New("UFW version unavailable")
	}
	first, _, _ := strings.Cut(string(raw), "\n")
	v, ok := strings.CutPrefix(first, "ufw ")
	if !ok || !safeText(v, 64) {
		return r, errors.New("unrecognized UFW version")
	}
	r.Presence.Version = v
	r.Presence.Installed = true
	raw, st = run(ctx, "systemctl", "show", "--no-pager", "--property=ActiveState,UnitFileState", "--", "ufw.service")
	if st != OK {
		return r, errors.New("UFW systemd status unavailable")
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if v, ok := strings.CutPrefix(line, "ActiveState="); ok && safeText(v, 32) {
			r.Presence.State = v

		}
		if v, ok := strings.CutPrefix(line, "UnitFileState="); ok && safeText(v, 32) {
			r.Presence.UnitFileState = v
			r.Presence.EnabledOnBoot = v == "enabled"
		}
	}
	if r.Presence.State == "" || r.Presence.UnitFileState == "" {
		return r, errors.New("incomplete UFW systemd status")
	}
	r.Presence.Running = r.Enabled
	r.Presence.State = "inactive"
	if r.Enabled {
		r.Presence.State = "active"
	}
	return r, nil
}

// ReadActiveFirewall returns the kernel-facing UFW status used to verify a grant.
func ReadActiveFirewall(ctx context.Context) (UFW, error) {
	fw := firewall(ctx, command)
	if fw.Status != OK || fw.Enabled == nil || !*fw.Enabled {
		return fw, errors.New("cannot confirm an active and readable UFW firewall")
	}
	return fw, nil
}
