package bridgecompile

import (
	"bytes"
	"encoding/json"
	"reflect"
	"slices"
	"testing"
)

func TestEditPreparedPoolAndProbes(t *testing.T) {
	const prefix = "group0000001-"
	const a = "transit-member-" + prefix + "a"
	const b = "transit-member-" + prefix + "b"
	const other = "transit-member-elsewhere-only"
	raw := []byte(`{"outbounds":[],"routing":{"balancers":[{"tag":"bal","selector":[],"strategy":{"type":"leastPing"}}]},"burstObservatory":{"subjectSelector":[],"pingConfig":{"sampling":3}}}`)
	cfg, _ := parse(raw)
	bal := array(obj(cfg, "routing"), "balancers")[0].(object)
	bal["selector"] = toValues([]string{a, b})
	observ := obj(cfg, "burstObservatory")
	observ["subjectSelector"] = toValues([]string{other, a, b})
	for _, tag := range []string{a, b} {
		outbound := object{"protocol": "vless", "tag": tag, "settings": object{"vnext": []any{object{"address": "exit.example", "port": json.Number("2053"), "users": []any{object{"id": "private-test-id"}}}}}}
		cfg["outbounds"] = append(array(cfg, "outbounds"), outbound)
	}
	original, _ := json.Marshal(cfg["outbounds"])
	var block Block
	block.ID = "pool"
	block.Data.PoolMembers = []string{b}
	for _, inspect := range []bool{true, false} {
		branch, err := resolvePool(cfg, bal, block, prefix, inspect)
		if err != nil || len(branch.Members) != 1 || len(branch.Choices) != 2 || branch.Choices[0].Selected || !branch.Choices[0].Published {
			t.Fatalf("bad preview: %v", err)
		}
		if bytes.Contains(encode(t, branch), []byte("private-test-id")) {
			t.Fatal("pool exposed credential")
		}
		if inspect && len(array(bal, "selector")) != 2 {
			t.Fatal("inspection mutated profile")
		}
	}
	if !reflect.DeepEqual(bal["selector"], []any{b}) || !reflect.DeepEqual(observ["subjectSelector"], []any{other, b}) {
		t.Fatal("probe selection differs")
	}
	block.Data.PoolMembers = []string{a, b}
	if _, err := resolvePool(cfg, bal, block, prefix, false); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(array(observ, "subjectSelector"), any(a)) || !reflect.DeepEqual(bal["selector"], []any{a, b}) || !bytes.Equal(encode(t, cfg["outbounds"]), original) {
		t.Fatal("could not restore prepared exit")
	}
	block.Data.PoolMembers = []string{"gone"}
	br, err := resolvePool(cfg, bal, block, prefix, true)
	if err != nil || br.Missing != 1 {
		t.Fatal("stale draft could not be opened for repair")
	}
	if _, err = resolvePool(cfg, bal, block, prefix, false); err == nil {
		t.Fatal("missing member allowed")
	}
	block.Data.PoolMembers = []string{b, b}
	if _, err = resolvePool(cfg, bal, block, prefix, false); err == nil {
		t.Fatal("duplicate selection")
	}
	bal["selector"] = []any{a}
	block.Data.PoolMembers = []string{b}
	observ["subjectSelector"] = []any{other}
	if _, err = resolvePool(cfg, bal, block, prefix, false); err == nil {
		t.Fatal("would enable an unmonitored leastPing member")
	}
	bal["selector"] = []any{a}
	observ["subjectSelector"] = []any{"transit-member-"}
	if _, err = resolvePool(cfg, bal, block, prefix, false); err != nil || !reflect.DeepEqual(observ["subjectSelector"], []any{"transit-member-"}) {
		t.Fatal("overrode a custom prefix")
	}
}

func TestEditPoolsPreservesForeignSettings(t *testing.T) {
	g := []byte(`{"layout":{"number":9999999999999999999},"blocks":[{"id":"a","type":"transit_node","data":{"opaque":{"x":1}}},{"id":"z","type":"internet","data":{}}],"edges":[]}`)
	edit := map[string][]string{"a": {"tag"}}
	changed, err := EditPools(g, edit)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(changed, []byte("9999999999999999999")) || !bytes.Contains(changed, []byte(`"opaque":{"x":1}`)) {
		t.Fatal("lost unrelated graph data")
	}
	again, err := EditPools(changed, edit)
	if err != nil || !bytes.Equal(again, changed) {
		t.Fatal("unstable retry")
	}
	for _, bad := range []map[string][]string{{"a": {}}, {"z": {"x"}}, {"missing": {"x"}}} {
		if _, err = EditPools(g, bad); err == nil {
			t.Fatal("invalid block accepted")
		}
	}
}

func TestObserverRetainsSharedMember(t *testing.T) {
	raw := []byte(`{"routing":{"balancers":[{"tag":"this","selector":["p-a","p-b"]},{"tag":"other","selector":["p-a"]}]},"observatory":{"subjectSelector":["p-a","p-b","other-probe"]}}`)
	cfg, _ := parse(raw)
	syncPoolProbes(cfg, "this", "p-", []string{"p-a", "p-b"}, []string{"p-b"})
	syncPoolProbes(cfg, "this", "p-", []string{"p-b"}, []string{"p-a", "p-c"})
	if got := obj(cfg, "observatory")["subjectSelector"]; !reflect.DeepEqual(got, []any{"p-a", "other-probe", "p-c"}) {
		t.Fatalf("bad shared probes %v", got)
	}
}
