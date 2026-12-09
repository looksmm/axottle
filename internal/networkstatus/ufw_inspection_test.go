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

func TestNativeUFWLongIPv6Destination(t *testing.T) {
	// UFW 0.36 prints the destination in a 26-character, left-aligned
	// column followed by a single space, even when it overflows that column.
	const destination = "2a12:bec4:1460:468::2 2053/tcp"
	const source = "2a04:bac0:2000:4a0::1"
	const row = destination + " ALLOW IN    " + source
	numbered := "[ 1] " + row
	read := func(_ context.Context, _ string, args ...string) ([]byte, Status) {
		switch strings.Join(args, " ") {
		case "status verbose":
			return []byte("Status: active\nDefault: deny (incoming), allow (outgoing), deny (routed)\nTo  Action  From\n" + row), OK
		case "status numbered":
			return []byte("Status: active\n" + numbered), OK
		case "app list":
			return []byte("Available applications:"), OK
		case "--version":
			return []byte("ufw 0.36.2"), OK
		case "show --no-pager --property=ActiveState,UnitFileState -- ufw.service":
			return []byte("ActiveState=active\nUnitFileState=enabled"), OK
		}
		return nil, Failed
	}
	got, err := inspectNativeUFW(t.Context(), read)
	want := Rule{To: destination, Action: "ALLOW IN", From: source}
	if err != nil || !got.Enabled || len(got.Rules) != 1 || got.Rules[0].Rule != want || got.Rules[0].Number != "1" {
		t.Fatalf("IPv6 rule not confirmed: %+v, %v", got.Rules, err)
	}
	numbered = strings.Replace(numbered, "ALLOW IN", "DENY IN", 1)
	if _, err := inspectNativeUFW(t.Context(), read); err == nil {
		t.Fatal("mismatched action accepted")
	}
}
