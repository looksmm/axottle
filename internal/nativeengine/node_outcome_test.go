package nativeengine

import "testing"

func TestTerminalAgentTaskStatus(t *testing.T) {
	for _, status := range []string{"succeeded", "failed", "canceled"} {
		for _, message := range []string{"", "task detail"} {
			if err := agentTaskError(status, message); (err == nil) != (status == "succeeded") {
				t.Errorf("%s %q: %v", status, message, err)
			}
		}
	}
}
func TestDomainAddressMatch(t *testing.T) {
	expected := map[string]bool{"192.0.2.1": true, "2001:db8::1": true}
	for _, tc := range []struct {
		addrs []string
		want  string
		count int
	}{
		{[]string{"192.0.2.1", "2001:db8::1"}, "full", 2}, {[]string{"192.0.2.1", "2001:db8::2"}, "partial", 1}, {[]string{"192.0.2.2"}, "mismatch", 0}, {nil, "empty", 0},
	} {
		state, match, miss := matchDomainAddresses(tc.addrs, expected)
		if state != tc.want || len(match) != tc.count || len(miss)+len(match) != len(tc.addrs) {
			t.Errorf("%s %v %v", state, match, miss)
		}
	}
	if state, _, _ := matchDomainAddresses([]string{"192.0.2.1"}, nil); state != "unconfirmed" {
		t.Fatal(state)
	}
}
