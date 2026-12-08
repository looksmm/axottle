package networkstatus

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

const smtpPolicy = `{"node_id":"test","version":1,"hash":"aa83864a11581a443b6fcfd1cbe64e511f960454fc16d9a93c344f954c173c6f","rules":[{"id":"smtp","enabled":true,"ports":[587,25,465,2525,25],"protocol":"tcp","action":"reject"}]}`

func TestNativeGuardPolicyAndDrift(t *testing.T) {
	p, err := decodeGuard([]byte(smtpPolicy))
	if err != nil {
		t.Fatal(err)
	}
	if guardDigest(p.Rules) != p.Hash {
		t.Fatal("wire checksum mismatch")
	}
	live := guardSnapshot{present: true, rules: p.Rules, handles: []uint64{13}}
	if r := live.report(p); r.AppliedHash != p.Hash || r.Status != "applied" {
		t.Fatal(r)
	}
	wrong := p
	wrong.Rules = nil
	if r := live.report(wrong); r.Status != "drift" {
		t.Fatal("request digest inconsistent with requested rules", r)
	}
	live.rules[0].ID = "other"
	if r := live.report(p); r.AppliedHash == p.Hash || r.Status != "drift" {
		t.Fatal("caller hash echoed", r)
	}
	if _, err := ApplyNativeGuard(t.Context(), "other", json.RawMessage(smtpPolicy)); err == nil {
		t.Fatal("policy for another node accepted")
	}
	batch := live.transaction(p)
	if strings.Contains(batch, "flush") || !strings.Contains(batch, "delete rule inet axo_egress output handle 13") {
		t.Fatal(batch)
	}
}
func TestAnonymousCounter(t *testing.T) {
	if !anonymousCounter([]byte(`{"packets":1,"bytes":42}`)) {
		t.Fatal("native counter rejected")
	}
	for _, invalid := range []string{`null`, `"shared"`, `{}`, `{"packets":1,"bytes":42,"name":"shared"}`} {
		if anonymousCounter([]byte(invalid)) {
			t.Fatal("accepted", invalid)
		}
	}
}
func TestNativeGuardUnmanagedRule(t *testing.T) {
	const tbl = `{"nftables":[{"table":{"name":"axo_egress","family":"inet"}}]}`
	const data = `{"nftables":[{"chain":{"name":"output","table":"axo_egress","family":"inet","type":"filter","hook":"output","policy":"accept","prio":0}},{"rule":{"chain":"output","table":"axo_egress","family":"inet","handle":10,"expr":[{"counter":{}},{"drop":null}]}}]}`
	run := func(_ context.Context, _ string, args ...string) ([]byte, Status) {
		if args[len(args)-1] == "tables" {
			return []byte(tbl), OK
		}
		return []byte(data), OK
	}
	if _, err := loadGuard(t.Context(), run); err == nil {
		t.Fatal("unrecognized admin rule accepted for replacement")
	}
}
