package flowtools

import "testing"

func TestTransitMatchingIgnoresClientListeners(t *testing.T) {
	active := []activeTransitInbound{
		{Tag: "entry-old", Port: 12054},
		{Tag: "exit-node-2053-client-xhttp-direct", Port: 12053},
		{Tag: "exit-node-2053-direct", Port: 2053},
	}
	if got := matchLiveTransitInbound(active, 12054, "", ""); got == nil || got.Tag != "exit-node-2053-direct" {
		t.Fatal("selected a client listener instead of transit")
	}
	if matchLiveTransitInbound(active[:2], 12054, "", "") != nil {
		t.Fatal("selected a client-only listener")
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
	if got := active["node"]; len(got) != 2 || !got[0].ClientTransport || got[1].Tag != "exit-node-2053-direct" || got[1].ClientFlow != "xtls-rprx-vision" {
		t.Fatal("reloading a shared profile must keep both exit listeners and exclude the entry")
	}
	if got := active["other"]; len(got) != 1 || !got[0].isTransit() {
		t.Fatal("lost the legacy transit listener")
	}
}
