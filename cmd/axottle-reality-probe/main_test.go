package main

import (
	"net"
	"net/netip"
	"testing"
)

func TestRecordsAcrossTCPReads(t *testing.T) {
	var r records
	// Two TLS records, with a split header and fragmented bodies.
	for _, data := range [][]byte{{22, 3}, {3, 0, 3, 1}, {2, 3, 23, 3, 3, 0}, {6, 1, 2}, {3, 4, 5, 6}} {
		r.observe(data)
	}
	if r.largest != 6 || r.have != 0 || r.left != 0 {
		t.Fatal(r.largest, r.have, r.left)
	}
}

func TestRefusesNonLoopbackTargets(t *testing.T) {
	for _, addr := range []string{"127.0.0.2:443", "example.org:443", "[2001:db8::1]:443", "[::1]:0"} {
		if r := probe(target{Address: addr, SNI: "node.example", Fingerprint: "firefox", Limit: 8192}); r.Status != "unsupported" {
			t.Fatal(addr, r)
		}
	}
}

func TestPlannedSiteMustResolveOnlyToThisMachine(t *testing.T) {
	site := netip.MustParseAddr("2001:db8::1")
	_, iface, _ := net.ParseCIDR("2001:db8::1/128")
	_, v4, _ := net.ParseCIDR("8.8.8.8/32")
	local := []net.Addr{iface, v4}
	for _, tc := range []struct {
		dns  []netip.Addr
		want bool
	}{
		{[]netip.Addr{site}, true}, {[]netip.Addr{site, netip.MustParseAddr("8.8.8.8")}, true},
		{[]netip.Addr{site, netip.MustParseAddr("1.1.1.1")}, false}, {nil, false},
		{[]netip.Addr{netip.MustParseAddr("8.8.8.8")}, false},
	} {
		if siteOwned(site, tc.dns, local) != tc.want {
			t.Error(tc)
		}
	}
}
