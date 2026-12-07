package main

import "testing"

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
		if r := probe(target{addr, "node.example", "firefox", 8192}); r.Status != "unsupported" {
			t.Fatal(addr, r)
		}
	}
}
