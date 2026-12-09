package networkstatus

import (
	"context"
	"testing"
)

func TestFail2BanJailState(t *testing.T) {
	run := func(_ context.Context, cmd string, args ...string) ([]byte, Status) {
		switch {
		case cmd == "systemctl":
			return []byte("LoadState=loaded\nActiveState=active\nUnitFileState=enabled"), OK
		case args[0] == "--version":
			return []byte("Fail2Ban v1.1.0"), OK
		case args[0] == "status" && len(args) == 1:
			return []byte("Status\n|- Number of jail: 1\n`- Jail list: sshd"), OK
		case args[0] == "status":
			return []byte("   |- Currently banned: 1\n   |- Total banned: 3\n   `- Banned IP list: 2001:db8::33"), OK
		case args[2] == "ignoreip":
			return []byte("These IP addresses/networks are ignored:\n|- 127.0.0.0/8\n`- ::1"), OK
		default:
			return []byte("900"), OK
		}
	}
	r, e := inspectFail2Ban(t.Context(), run)
	if e != nil || len(r.Jails) != 1 {
		t.Fatal(r, e)
	}
	j := r.Jails[0]
	if !r.Presence.Running || !r.Available || r.Presence.Version != "v1.1.0" || j.BanTime != "900" || len(j.Ignore) != 2 || len(j.Banned) != 1 || j.Total != 3 || j.Current != 1 {
		t.Fatal(r)
	}
	absent := func(_ context.Context, cmd string, args ...string) ([]byte, Status) {
		if cmd == "systemctl" {
			return []byte("LoadState=not-found\nActiveState=inactive"), OK
		}
		return nil, Missing
	}
	r, e = inspectFail2Ban(t.Context(), absent)
	if e != nil || r.Available || r.Presence.State != "absent" {
		t.Fatal(r, e)
	}
}
