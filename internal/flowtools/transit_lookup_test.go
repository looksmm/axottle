package flowtools

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestTransitLookupIgnoresCoLocatedEntry(t *testing.T) {
	const id = "22222222-2222-4222-8222-222222222222"
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != "GET" || r.URL.Path != "/api/users/by-username/axottle-cu-12345678-transit" {
			t.Errorf("unexpected lookup %s %s", r.Method, r.URL.Path)
		}
		http.Error(w, `{"errorCode":"A063","message":"User with specified params not found"}`, 404)
	}))
	defer server.Close()
	rw := &remnawaveClient{base: server.URL, http: server.Client()}
	const flow = "12345678-test"
	active := map[string][]activeTransitInbound{"node": {
		{BundleID: flow, Tag: "entry-old", Port: 12054},
		{BundleID: flow, Tag: "exit-node-2053-client-xhttp-direct", Port: 12053},
		{BundleID: flow, Tag: "exit-node-2053-direct", Port: 2053, ClientUUID: id},
	}}
	if err := resolveTransitClientUUIDs(t.Context(), rw, active); err != nil || calls.Load() != 0 {
		t.Fatalf("unexpected lookup for client listener: %v, calls=%d", err, calls.Load())
	}
	if got := matchLiveTransitInbound(active["node"], 12054, "", ""); got == nil || got.ClientUUID != id {
		t.Fatal("selected a client listener instead of the transit exit")
	}
	// A genuine missing service account must still stop Apply.
	active["node"][2].ClientUUID = "<auto>"
	if err := resolveTransitClientUUIDs(t.Context(), rw, active); err == nil || !strings.Contains(err.Error(), "A063") || calls.Load() != 1 {
		t.Fatalf("missing service account was not reported: %v, calls=%d", err, calls.Load())
	}
}

func TestLoadActiveTransitFromSharedProfile(t *testing.T) {
	db := engineFixture(t, "connection_bundles node_config_contributions")
	fixtureSQL(t, db, `INSERT INTO connection_bundles(id, name, project_id) VALUES('flow', 'Test', 'project');
	INSERT INTO node_config_contributions(id,node_id,bundle_id,version_id,profile_role,inbound_tags_json,body_fragment_json)
	VALUES('saved','node','flow','v4','transit','["exit-node-2053-direct","exit-node-2053-client-xhttp-direct"]',
	'{"inbounds":[
		{"tag":"entry-old","listen":"127.0.0.1","port":12054,"settings":{"clients":[]}},
		{"tag":"exit-node-2053-client-xhttp-direct","listen":"127.0.0.1","port":12053,"settings":{"clients":[]}},
		{"tag":"exit-node-2053-direct","listen":"::","port":2053,"settings":{"clients":[{"id":"22222222-2222-4222-8222-222222222222"}]}}
	]}'),('legacy','other','flow','v4','transit','[]',
	'{"inbounds":[{"tag":"transit-legacy","port":443,"settings":{"clients":[{"id":"33333333-3333-4333-8333-333333333333"}]}}]}')`)
	active, err := loadAllActiveTransitInbounds(t.Context(), db, "project")
	if err != nil {
		t.Fatal(err)
	}
	if got := active["node"]; len(got) != 2 || !got[0].ClientTransport || got[1].Tag != "exit-node-2053-direct" || got[1].ClientUUID == "" {
		t.Fatal("reloading a shared profile must keep both exit listeners and exclude the entry")
	}
	if got := active["other"]; len(got) != 1 || !got[0].isTransit() {
		t.Fatal("lost the legacy transit listener")
	}
}
