package coreapi

import (
	"context"
	"testing"
)

func TestRestoredShortIDBelongsToFlowBlock(t *testing.T) {
	s, _ := testCoreDB(t, true)
	ctx := context.Background()
	if s.flowCompiler(ctx, "flow").VerifyEmptyShortIDs != nil {
		t.Fatal("standalone database inferred a binding")
	}
	s.restoredInventory = true
	if _, e := s.db.Exec(`CREATE TABLE flow_secrets(bundle_id text,block_id text,kind text,value text);
 INSERT INTO flow_secrets VALUES('flow','entry','reality_short_id','abcd'),('foreign','entry','reality_short_id','ef01'),('flow','another','reality_short_id','ef01'),('flow','entry','unrelated','abcd')`); e != nil {
		t.Fatal(e)
	}
	verify := s.flowCompiler(ctx, "flow").VerifyEmptyShortIDs
	if e := verify("entry", []string{"ABCD"}); e != nil {
		t.Fatal(e)
	}
	for _, ids := range [][]string{nil, {""}, {"not-hex"}, {"ab"}, {"ef01"}, {"abcd", "abcd"}} {
		if verify("entry", ids) == nil {
			t.Fatal("accepted a different published identity")
		}
	}
	if _, e := s.db.Exec("INSERT INTO flow_secrets VALUES('flow','entry','reality_short_id','abcd')"); e != nil {
		t.Fatal(e)
	}
	if verify("entry", []string{"abcd"}) == nil {
		t.Fatal("ambiguous restored reference accepted")
	}
}
