package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNativeEnrollmentRequiresMatchingLocalPolicy(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	policy := filepath.Join(dir, "policy")
	body := `{"agent_id":"ag_1","node_id":"test","auth_token":"axa_` + strings.Repeat("x", 40) + `","role":"node"}`
	if e := os.WriteFile(state, []byte(body), 0600); e != nil {
		t.Fatal(e)
	}
	set := func(s string) {
		if e := os.WriteFile(policy, []byte(s), 0600); e != nil {
			t.Fatal(e)
		}
	}
	set(`{"node_id":"test","agent_id":"ag_1","report_node_health":true}`)
	if _, _, e := parseNativeRegistration(state, policy); e != nil {
		t.Fatal(e)
	}
	for _, bad := range []string{`{"node_id":"another","agent_id":"ag_1"}`, `{"node_id":"test","agent_id":"ag_2"}`, `{"node_id":"test","agent_id":"ag_1","managed_egress_node":"other"}`, `{"node_id":"test","agent_id":"ag_1","exec":"ls"}`} {
		set(bad)
		if _, _, e := parseNativeRegistration(state, policy); e == nil {
			t.Fatal(bad)
		}
	}
	set(`{"node_id":"test","agent_id":"ag_1"}`)
	if e := os.Chmod(state, 0644); e != nil {
		t.Fatal(e)
	}
	if _, _, e := parseNativeRegistration(state, policy); e == nil {
		t.Fatal("world-readable credential accepted")
	}
	if e := os.Symlink(policy, policy+".link"); e != nil {
		t.Fatal(e)
	}
	if _, e := privateNativeFile(policy + ".link"); e == nil {
		t.Fatal("policy symlink accepted")
	}
}

func TestNativeHeartbeatRetriesTransientResponse(t *testing.T) {
	attempts := 0
	err := awaitNativeHeartbeat(t.Context(), func(context.Context) error {
		attempts++
		if attempts == 1 {
			return nativeHeartbeatHTTPError(503)
		}
		return nil
	}, time.Millisecond)
	if err != nil || attempts != 2 {
		t.Fatal(attempts, err)
	}
	attempts = 0
	err = awaitNativeHeartbeat(t.Context(), func(context.Context) error { attempts++; return nativeHeartbeatHTTPError(403) }, time.Millisecond)
	if err == nil || attempts != 1 {
		t.Fatal(attempts, err)
	}
}
