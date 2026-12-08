package networkstatus

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func output(s string) runner {
	return func(context.Context, string, ...string) ([]byte, Status) { return []byte(s), OK }
}
func TestSocketsReadOnlyOwnerProjection(t *testing.T) {
	raw := "tcp LISTEN 0 128 127.0.0.53%lo:2053 0.0.0.0:* users:((\"rw-core\",pid=34,fd=8),(\"rw-core\",pid=34,fd=7))\n" +
		"udp UNCONN 0 4 0.0.0.0:53 0.0.0.0:*\nunexpected row"
	s := sockets(t.Context(), output(raw), false)
	if s.Status != Partial || len(s.Sockets) != 2 || s.Sockets[0].Port != 2053 || s.Sockets[0].Interface != "lo" || len(s.Sockets[0].Owners) != 1 || s.Sockets[0].Owners[0].PID != 34 || len(s.Sockets[1].Owners) != 0 {
		t.Fatal(s)
	}
	v6 := sockets(t.Context(), output("tcp LISTEN 0 1 *:443 *:*"), true)
	if len(v6.Sockets) != 1 || v6.Sockets[0].Address != "::" {
		t.Fatal(v6)
	}
	empty := sockets(t.Context(), output(""), false)
	if empty.Status != OK || empty.Sockets == nil {
		t.Fatal(empty)
	}
	if sockets(t.Context(), output(strings.Repeat("tcp LISTEN 0 1 0.0.0.0:443 *:*\n", MaxSockets+1)), false).Status != Partial {
		t.Fatal("truncation presented as complete")
	}
}
func TestUFWStates(t *testing.T) {
	raw := "Status: active\nLogging: on (low)\nDefault: deny (incoming), allow (outgoing), deny (routed)\nNew profiles: skip\n\nTo        Action      From\n--        ------      ----\n22/tcp    ALLOW IN    192.0.2.1    # omitted label\nNginx Full (v6)   ALLOW IN   Anywhere (v6)\n"
	got := firewall(t.Context(), output(raw))
	if got.Status != OK || got.Enabled == nil || !*got.Enabled || got.Incoming != "deny" || len(got.Rules) != 2 || got.Rules[0].From != "192.0.2.1" {
		t.Fatal(got)
	}
	if firewall(t.Context(), output(raw+"unexpected entry")).Status != Partial {
		t.Fatal("silently omitted a rule")
	}
	absent := firewall(t.Context(), func(context.Context, string, ...string) ([]byte, Status) { return nil, Missing })
	if absent.Enabled != nil || absent.Status != Missing {
		t.Fatal(absent)
	}
	inactive := firewall(t.Context(), output("Status: inactive"))
	if inactive.Enabled == nil || *inactive.Enabled || inactive.Status != OK {
		t.Fatal(inactive)
	}
}
func TestEgressReportsOnlyLiveOutputRules(t *testing.T) {
	root := "{\"nftables\":[{\"table\":{\"family\":\"inet\",\"name\":\"axo_egress\"}}]}"
	table := `{"nftables":[{"chain":{"family":"inet","table":"axo_egress","name":"output","type":"filter","hook":"output","policy":"accept"}},{"rule":{"family":"inet","table":"axo_egress","chain":"output","comment":"private-note","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":{"set":[25,587]}}},{"counter":{"packets":1}},{"reject":null}]}},{"rule":{"family":"inet","table":"axo_egress","chain":"output","expr":[{"jump":{"target":"other"}}]}}]}`
	run := func(_ context.Context, _ string, a ...string) ([]byte, Status) {
		if a[len(a)-1] == "tables" {
			return []byte(root), OK
		}
		return []byte(table), OK
	}
	got := egress(t.Context(), run)
	if !got.OutputHook || got.Status != Partial || len(got.Rules) != 1 || got.Unrecognized != 1 || got.Rules[0].Protocol != "tcp" {
		t.Fatal(got)
	}
	b, _ := json.Marshal(got)
	if strings.Contains(string(b), "private-note") {
		t.Fatal("leaked nft comment")
	}
	none := egress(t.Context(), output(`{"nftables":[]}`))
	if none.Present == nil || *none.Present || none.Status != OK {
		t.Fatal(none)
	}
	bad := egress(t.Context(), output(`{}`))
	if bad.Present != nil || bad.Status != Failed {
		t.Fatal(bad)
	}
}
func TestValidateReport(t *testing.T) {
	now := time.Now()
	r := Report{CheckedAt: now, IPv4: Family{OK, []Socket{}}, IPv6: Family{Denied, []Socket{}}, UFW: UFW{Status: Missing}, Egress: Egress{Status: Failed}}
	if !r.Valid(now) {
		t.Fatal("explicitly unavailable sections should be reportable")
	}
	r.IPv4.Sockets = nil
	if r.Valid(now) {
		t.Fatal("accepted invalid JSON array shape")
	}
	r.IPv4.Sockets = []Socket{{Address: "::", Protocol: "tcp", Port: 443}}
	if r.Valid(now) {
		t.Fatal("wrong address family accepted")
	}
}
