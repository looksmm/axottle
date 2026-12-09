package networkstatus

import (
	"context"
	"strings"
	"testing"
)

func TestNativeUFWRequiresMatchingNumberedRules(t *testing.T) {
	reply := map[string]string{
		"status verbose":  "Status: active\nLogging: on (low)\nDefault: deny (incoming), allow (outgoing), deny (routed)\nTo  Action  From\n--  ------  ----\n443/tcp   ALLOW IN   Anywhere\n",
		"status numbered": "Status: active\n[ 1] 443/tcp   ALLOW IN   Anywhere # private remark\n",
		"--version":       "ufw 0.36.2\n",
		"app list":        "Available applications:\n  OpenSSH\n",
		"show --no-pager --property=ActiveState,UnitFileState -- ufw.service": "ActiveState=inactive\nUnitFileState=enabled\n",
	}
	read := func(_ context.Context, _ string, args ...string) ([]byte, Status) {
		v, ok := reply[strings.Join(args, " ")]
		if !ok {
			return nil, Missing
		}
		return []byte(v), OK
	}
	got, err := inspectNativeUFW(t.Context(), read)
	if err != nil || len(got.Rules) != 1 || got.Rules[0].Number != "1" || strings.Contains(got.Rules[0].Raw, "private") || !got.Enabled || !got.Presence.Running || got.Presence.State != "active" || !got.Presence.EnabledOnBoot || got.Presence.Managed != nil {
		t.Fatal(got, err)
	}
	reply["status verbose"] += "25/tcp   DENY OUT   Anywhere\n"
	reply["status numbered"] = "[ 1] 25/tcp  DENY OUT   Anywhere    (out)\n[ 2] 443/tcp   ALLOW IN   Anywhere\n"
	got, err = inspectNativeUFW(t.Context(), read)
	if err != nil || got.Rules[0].From != "Anywhere (out)" || got.Rules[0].To != "25/tcp" {
		t.Fatal("outgoing rules must keep their actual UFW number", got, err)
	}
	reply["status numbered"] = "[ 1] 80/tcp   ALLOW IN   Anywhere"
	if _, err = inspectNativeUFW(t.Context(), read); err == nil {
		t.Error("UFW rule reordering was silently accepted")
	}
	delete(reply, "status verbose")
	got, err = inspectNativeUFW(t.Context(), read)
	if err != nil || got.Presence.State != "absent" || got.Enabled {
		t.Error(got, err)
	}
}
