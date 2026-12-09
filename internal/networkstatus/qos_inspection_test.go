package networkstatus

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestQoSStatusWireFormat(t *testing.T) {
	run := func(_ context.Context, program string, args ...string) ([]byte, Status) {
		switch program {
		case "ip":
			return []byte("default dev eth1 metric 200\ndefault dev ens3 metric 10"), OK
		case "tc":
			if args[0] == "qdisc" {
				return []byte("qdisc htb 1: root"), OK
			}
			return []byte("class htb 1:1 root\nclass htb 1:abe1 parent 1:1"), OK
		}
		return nil, Missing
	}
	r, e := inspectNativeQoS(t.Context(), run)
	if e != nil {
		t.Fatal(e)
	}
	b, _ := json.Marshal(r)
	for _, v := range []string{`"AWa0eM":"ens3"`, `"ZwXKIaiu":true`, `"PcVGMI":["abe1"]`} {
		if !strings.Contains(string(b), v) {
			t.Fatal(string(b))
		}
	}
}
