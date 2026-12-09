package networkstatus

import (
	"context"
	"slices"
	"testing"
)

func TestNativeListenerFamilyAndProtocol(t *testing.T) {
	raw := []byte(`{"targets":[{"port":2053,"protocol":"tcp"},{"port":2053,"protocol":"udp"},{"port":443,"protocol":"tcp"}]}`)
	v6 := OK
	calls := 0
	run := func(_ context.Context, bin string, args ...string) ([]byte, Status) {
		calls++
		if bin != "ss" || !slices.Equal(args[7:], []string{"sport", "=", ":2053", "or", "sport", "=", ":443"}) {
			t.Fatal(bin, args)
		}
		if args[6] == "-6" {
			return []byte("tcp LISTEN 0 128 [::1]:2053 [::]:* users:((\"rw-core\",pid=41,fd=5))\n"), v6
		}
		return []byte("udp UNCONN 0 0 127.0.0.1:2053 0.0.0.0:* users:((\"dns\",pid=30,fd=3))\n"), OK
	}
	r, e := inspectNativeListeners(t.Context(), raw, run)
	if e != nil || calls != 2 || *r.Targets[0].Free || *r.Targets[1].Free || !*r.Targets[2].Free || r.Targets[0].Owners[0].PID != 41 || r.Targets[0].Sockets[0].Local != "[::1]:2053" {
		t.Fatal(r, e)
	}
	v6 = Denied
	if _, e = inspectNativeListeners(t.Context(), raw, run); e == nil {
		t.Fatal("hidden IPv6 sockets reported as free")
	}
}
func TestNativeListenerRejectsUnsupportedSelectors(t *testing.T) {
	for _, s := range []string{`{"targets":[{"port":0,"protocol":"tcp"}]}`, `{"targets":[{"port":80,"protocol":"tcp","command":"x"}]}`, `{"targets":[{"port":443,"protocol":"http"}]}`} {
		if _, e := inspectNativeListeners(t.Context(), []byte(s), nil); e == nil {
			t.Fatal(s)
		}
	}
}

func TestOneProcessOwnsTwoDifferentIPv6Sockets(t *testing.T) {
	run := func(_ context.Context, _ string, args ...string) ([]byte, Status) {
		if args[6] != "-6" {
			return nil, OK
		}
		return []byte("tcp LISTEN 0 128 [::1]:2053 [::]:* users:((\"rw-core\",pid=41,fd=5)) ino:302 sk:1\n" +
			"tcp LISTEN 0 128 [2001:db8::1]:2053 [::]:* users:((\"rw-core\",pid=41,fd=7)) ino:708 sk:2\n"), OK
	}
	report, err := inspectNativeListeners(t.Context(), []byte(`{"targets":[{"port":2053,"protocol":"tcp"}]}`), run)
	if err != nil {
		t.Fatal(err)
	}
	target := report.Targets[0]
	if len(target.Owners) != 2 || len(target.Sockets) != 2 || *target.Free {
		t.Fatal(target)
	}
	for _, s := range target.Sockets {
		if s.Inode == "" || len(s.Owners) != 1 || s.Owners[0].SocketInode != s.Inode || s.Owners[0].PID != 41 {
			t.Fatal(s)
		}
	}
}

func TestLoopbackProxyOwnedByDaemon(t *testing.T) {
	proxy := Socket{Address: "127.0.0.1", Port: 40000, Protocol: "tcp", Owners: []Owner{{Name: "warp-svc", PID: 324}}}
	for _, tc := range []struct {
		name   string
		modify func(*Family)
		want   bool
	}{
		{"owned", func(*Family) {}, true},
		{"foreign pid", func(f *Family) { f.Sockets[0].Owners[0].PID++ }, false},
		{"wrong address", func(f *Family) { f.Sockets[0].Address = "127.0.0.2" }, false},
		{"wrong port", func(f *Family) { f.Sockets[0].Port++ }, false},
		{"unknown owners", func(f *Family) { f.Sockets[0].MoreOwners = true }, false},
		{"partial", func(f *Family) { f.Status = Partial }, false},
		{"mixed ownership", func(f *Family) {
			f.Sockets = append(f.Sockets, Socket{Address: "127.0.0.1", Port: 40000, Protocol: "tcp"})
		}, false},
		{"wildcard", func(f *Family) { f.Sockets[0].Address = "0.0.0.0" }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := Family{Status: OK, Sockets: []Socket{proxy}}
			f.Sockets[0].Owners = append([]Owner(nil), proxy.Owners...)
			tc.modify(&f)
			if got := ownsLoopbackTCP(f, 40000, 324); got != tc.want {
				t.Fatalf("ownership %v, want %v", got, tc.want)
			}
		})
	}
}
