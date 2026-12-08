package bridgecompile

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestStagedOutboundIsolation(t *testing.T) {
	const id = "aaaaaaaaaaaa-pool"
	tag := "transit-member-aaaaaaaaaaaa-node"
	d := TransitDraft{Outbounds: []object{{"tag": tag, "protocol": "vless"}}}
	graph := func(selected bool) json.RawMessage {
		sel := []string{"other"}
		if selected {
			sel = append(sel, tag)
		}
		return encode(t, object{"blocks": []object{{"id": id, "type": "transit_node", "data": object{"node_group_id": "group", "pool_member_tags": sel}}}})
	}
	entry := json.RawMessage(`{"outbounds":[]}`)
	for _, tc := range []struct{ selectTag, inspect, show bool }{{false, false, false}, {false, true, true}, {true, false, true}} {
		got, used, err := ExtendTransit(graph(tc.selectTag), entry, d, []string{"group"}, tc.inspect)
		if err != nil || used != tc.selectTag || strings.Contains(string(got), tag) != tc.show {
			t.Fatalf("incorrect staged projection %v %v", tc, err)
		}
		if tc.show {
			same, _, err := ExtendTransit(graph(true), got, d, []string{"group"}, false)
			if err != nil || strings.Count(string(same), tag) != 1 {
				t.Fatal("duplicate staged member")
			}
		}
	}
	if _, _, err := ExtendTransit(graph(true), entry, d, nil, false); err == nil {
		t.Fatal("accepted drained member")
	}
	if _, _, err := ExtendTransit(graph(true), encode(t, object{"outbounds": []object{{"tag": tag, "protocol": "freedom"}}}), d, []string{"group"}, false); err == nil {
		t.Fatal("accepted another outbound with the same tag")
	}
}
