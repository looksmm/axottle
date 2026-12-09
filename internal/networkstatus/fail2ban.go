package networkstatus

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type Fail2Ban struct {
	Presence  firewallPresence `json:"presence"`
	Available bool             `json:"client_available"`
	Error     string           `json:"client_error,omitempty"`
	Jails     []failJail       `json:"jails"`
	CheckedAt time.Time        `json:"checked_at"`
}
type failJail struct {
	Name     string   `json:"name"`
	Enabled  bool     `json:"enabled"`
	Current  int      `json:"currently_banned"`
	Total    int      `json:"total_banned"`
	Banned   []string `json:"banned_ips,omitempty"`
	BanTime  string   `json:"bantime,omitempty"`
	FindTime string   `json:"findtime,omitempty"`
	MaxRetry string   `json:"maxretry,omitempty"`
	Ignore   []string `json:"ignoreip,omitempty"`
}

var jailPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,99}$`)

func InspectFail2Ban(ctx context.Context) (Fail2Ban, error) { return inspectFail2Ban(ctx, command) }
func inspectFail2Ban(ctx context.Context, run runner) (Fail2Ban, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	r := Fail2Ban{CheckedAt: time.Now().UTC(), Jails: []failJail{}}
	raw, st := run(ctx, "systemctl", "show", "--property=LoadState,ActiveState,UnitFileState", "--", "fail2ban.service")
	if st != OK {
		return r, errors.New("Fail2Ban systemd state unavailable")
	}
	prop := map[string]string{}
	for l := range strings.SplitSeq(string(raw), "\n") {
		k, v, ok := strings.Cut(l, "=")
		if ok {
			prop[k] = v
		}
	}
	switch prop["LoadState"] {
	case "not-found":
		r.Presence.State = "absent"
	case "loaded", "masked":
		r.Presence.Installed = true
		r.Presence.State = prop["ActiveState"]
		if !safeText(r.Presence.State, 32) {
			return r, errors.New("incomplete Fail2Ban service state")
		}
		r.Presence.Running = r.Presence.State == "active"
		r.Presence.UnitFileState = prop["UnitFileState"]
		r.Presence.EnabledOnBoot = r.Presence.UnitFileState == "enabled"
	default:
		return r, errors.New("unknown Fail2Ban unit state")
	}
	r.Presence.Managed = boolRef(false)
	raw, st = run(ctx, "fail2ban-client", "--version")
	if st == Missing {
		if r.Presence.Installed {
			r.Error = "fail2ban-client missing"
		}
		return r, nil
	}
	if st != OK {
		return r, errors.New("Fail2Ban client version unavailable")
	}
	r.Available = true
	r.Presence.Installed = true
	if r.Presence.State == "absent" {
		r.Presence.State = "inactive"
	}
	v := strings.TrimPrefix(strings.TrimSpace(string(raw)), "Fail2Ban ")
	if safeText(v, 64) {
		r.Presence.Version = v
	}
	raw, st = run(ctx, "fail2ban-client", "status")
	if st != OK {
		r.Error = "Fail2Ban daemon did not return jail status"
		return r, nil
	}
	inventory := banFields(raw)
	n, e := strconv.Atoi(inventory["Number of jail"])
	list, ok := inventory["Jail list"]
	if !ok || e != nil || n < 0 || n > 128 {
		return r, errors.New("invalid or oversized Fail2Ban jail inventory")
	}
	if n == 0 && list == "" {
		return r, nil
	}
	names := strings.Split(list, ",")
	if len(names) != n {
		return r, errors.New("inconsistent Fail2Ban jail count")
	}
	seen := map[string]bool{}
	for _, name := range names {
		name = strings.TrimSpace(name)
		if !jailPattern.MatchString(name) || seen[name] {
			return r, errors.New("invalid or duplicate jail name")
		}
		seen[name] = true
		jail, e := inspectJail(ctx, run, name)
		if e != nil {
			return r, e
		}
		r.Jails = append(r.Jails, jail)
	}
	return r, nil
}
func banFields(raw []byte) map[string]string {
	result := map[string]string{}
	for l := range strings.SplitSeq(string(raw), "\n") {
		k, v, ok := strings.Cut(strings.TrimLeft(l, " \t|`-"), ":")
		if ok {
			result[k] = strings.TrimSpace(v)
		}
	}
	return result
}
func banAddresses(raw string, allowNet bool) []string {
	var result []string
	for _, v := range strings.Fields(raw) {
		if len(result) >= 4096 {
			break
		}
		if _, e := netip.ParseAddr(v); e == nil {
			result = append(result, v)
			continue
		}
		if allowNet {
			if _, e := netip.ParsePrefix(v); e == nil {
				result = append(result, v)
			}
		}
	}
	return result
}
func inspectJail(ctx context.Context, run runner, name string) (failJail, error) {
	jail := failJail{Name: name, Enabled: true}
	raw, st := run(ctx, "fail2ban-client", "status", name)
	if st != OK {
		return jail, fmt.Errorf("could not read jail %s", name)
	}
	f := banFields(raw)
	var e error
	jail.Current, e = strconv.Atoi(f["Currently banned"])
	if e != nil || jail.Current < 0 {
		return jail, errors.New("invalid current ban count")
	}
	jail.Total, e = strconv.Atoi(f["Total banned"])
	if e != nil || jail.Total < 0 {
		return jail, errors.New("invalid total ban count")
	}
	jail.Banned = banAddresses(f["Banned IP list"], false)
	for _, item := range []struct {
		name  string
		value *string
	}{{"bantime", &jail.BanTime}, {"findtime", &jail.FindTime}, {"maxretry", &jail.MaxRetry}} {
		raw, st = run(ctx, "fail2ban-client", "get", name, item.name)
		if st == OK {
			v := strings.TrimSpace(string(raw))
			if _, e = strconv.ParseInt(v, 10, 64); e == nil {
				*item.value = v
			}
		}
	}
	if raw, st = run(ctx, "fail2ban-client", "get", name, "ignoreip"); st == OK {
		jail.Ignore = banAddresses(string(raw), true)
	}
	return jail, ctx.Err()
}
