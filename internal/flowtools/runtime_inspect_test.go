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
