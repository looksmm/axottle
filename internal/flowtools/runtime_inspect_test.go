package flowtools

import "testing"

func TestRuntimeAllEntryPortsBusy(t *testing.T) {
	sample := map[int]portInspectState{}
	for _, port := range []int{443, 2053, 8443, 9443, 2083, 2087, 2096} {
		sample[port] = portInspectState{OccupiedByOther: true}
	}
	actual, why := resolveSafeEntryPort(443, nil, nodeMeta{}, sample)
	if actual != 0 || why != "no_available_entry_port" {
		t.Errorf("selected occupied port %d, reason %s", actual, why)
	}
}

func TestRuntimeStableClient(t *testing.T) {
	active := map[string][]activeTransitInbound{
		"node1": {{ClientUUID: "11111111-1111-4111-8111-111111111111"}},
		"node2": {{ClientUUID: "22222222-2222-4222-8222-222222222222"}},
	}
	counts := map[string]int{}
	for range 1000 {
		counts[pickStableTransitClientUUID(active)]++
	}
	if len(counts) != 1 || counts["11111111-1111-4111-8111-111111111111"] != 1000 {
		t.Errorf("different results for same input: %v", counts)
	}
}

func TestRuntimeNewTransitClient(t *testing.T) {
	const current = "22222222-2222-4222-8222-222222222222"
	const other = "11111111-1111-4111-8111-111111111111"
	active := map[string][]activeTransitInbound{
		"existing": {{BundleID: "foreign", ClientUUID: other}, {BundleID: "local", ClientUUID: current}},
		"client":   {{BundleID: "local", ClientUUID: other, Tag: "exit-test-client-xhttp"}},
		"new":      nil,
	}
	if id, err := flowTransitClientUUID("local", active); err != nil || id != current {
		t.Fatal("unrelated credential selected", id, err)
	}
	if matchLiveTransitInbound(active["client"], 443, "", "") != nil {
		t.Fatal("selected client-only listener")
	}
	active["another"] = []activeTransitInbound{{BundleID: "local", ClientUUID: other}}
	if _, err := flowTransitClientUUID("local", active); err == nil {
		t.Fatal("ambiguous new transit client")
	}
}
