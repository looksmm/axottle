//go:build linux

package networkstatus

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// Run this regression as root on Linux with AXOTTLE_TEST_NFT=1. The child
// verifies its new network namespace before creating any real nftables rules.
func TestNativeGuardKernel(t *testing.T) {
	if os.Getenv("AXOTTLE_TEST_NFT") != "1" {
		t.Skip("requires nftables and an isolated network namespace")
	}
	id, e := os.Readlink("/proc/self/ns/net")
	if e != nil {
		t.Fatal(e)
	}
	if parent := os.Getenv("AXOTTLE_NFT_PARENT"); parent == "" {
		cmd := exec.Command("unshare", "--net", "--", os.Args[0], "-test.run=^TestNativeGuardKernel$", "-test.v")
		cmd.Env = append(os.Environ(), "AXOTTLE_NFT_PARENT="+id)
		if out, e := cmd.CombinedOutput(); e != nil {
			t.Fatalf("%v: %s", e, out)
		}
		return
	} else {
		actual, e := os.Readlink(fmt.Sprintf("/proc/%d/ns/net", os.Getppid()))
		if e != nil || actual != parent || actual == id {
			t.Fatal("network namespace was not isolated from the parent")
		}
	}
	out, e := exec.Command("nft", "list", "tables").Output()
	if e != nil || len(strings.TrimSpace(string(out))) != 0 {
		t.Fatal("expected an empty namespace")
	}
	nft := func(args ...string) string {
		b, e := exec.Command("nft", args...).CombinedOutput()
		if e != nil {
			t.Fatal(e, string(b))
		}
		return string(b)
	}
	nft("add", "table", "inet", "unrelated")
	p := []byte(smtpPolicy)
	ctx := t.Context()
	apply := func() guardSnapshot {
		report, e := ApplyNativeGuard(ctx, "test", p)
		if e != nil || report.Status != "applied" {
			t.Fatal(e, report)
		}
		s, e := loadGuard(ctx, command)
		if e != nil || len(s.handles) != 1 {
			t.Fatal(e, s)
		}
		return s
	}
	before := apply()
	if apply().handles[0] != before.handles[0] {
		t.Fatal("idempotent apply replaced the rule")
	}
	if _, e := ApplyNativeGuard(ctx, "other", p); e == nil {
		t.Fatal("applied another node's request")
	}
	nft("add", "rule", "inet", "axo_egress", "output", "tcp", "dport", "65432", "counter", "accept", "comment", `"manual"`)
	state := nft("-a", "list", "table", "inet", "axo_egress")
	if _, e := ApplyNativeGuard(ctx, "test", p); e == nil {
		t.Fatal("adopted a foreign rule")
	}
	if state != nft("-a", "list", "table", "inet", "axo_egress") || !strings.Contains(nft("list", "tables"), "unrelated") {
		t.Fatal("changed a foreign rule or table")
	}
}
