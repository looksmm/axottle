package flowtools

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Use both production builders so this fixture follows changes to the draft
// compiler, the per-node merge and the actual generated routing rules.
func pairedExit(t *testing.T) (realityPlan, []byte) {
	t.Helper()
	in := balancedPoolInput()
	in.Configurator.Mode = ConfiguratorModeInjectHosts
	in.Bundle.ID, in.Bundle.ProjectID, in.Bundle.DraftVersionID = "flow", "project", "draft"
	doc, supported, err := buildDirectCompilePlan(in)
	if !supported || err != nil {
		t.Fatal("compile", err)
	}
	buf, err := json.Marshal(doc)
	var p realityPlan
	var parsed compiledPlanDoc
	if err != nil || json.Unmarshal(buf, &p) != nil || json.Unmarshal(buf, &parsed) != nil {
		t.Fatal("invalid draft")
	}
	body, _, _, _, err := buildPerExitNodeConfig("node-ne1", in.Nodes["node-ne1"], &parsed.Profiles[1], nil, nil, "11111111-2222-4333-8444-555555555555", true, extractEntryClientTransport(&parsed.Profiles[0]))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return p, raw
}

func TestMergedExitTarget(t *testing.T) {
	p, raw := pairedExit(t)
	targets := p.directLoopbacks()
	if len(targets) != 1 || targets[0].mergedPort != 2053 || targets[0].Target.Address != "[::1]:2053" {
		t.Fatalf("logical pair: %+v", targets)
	}
	var body realityListeners
	if err := json.Unmarshal(raw, &body); err != nil || len(body.Inbounds) != 4 {
		t.Fatal("expected a direct, WARP and two client listeners", err)
	}
	sni := targets[0].Target.SNI
	if got := body.mergedExitTarget(2053, sni); got != "127.0.0.1:12053" {
		t.Fatalf("merged address %q", got)
	}
	for name, mutate := range map[string]func(*realityListeners){
		"wrong SNI":  func(b *realityListeners) { b.Inbounds[0].Stream.Reality.Names = []string{"other.example"} },
		"wrong port": func(b *realityListeners) { b.Inbounds[0].Port++ },
		"orphan":     func(b *realityListeners) { b.Inbounds = b.Inbounds[1:] },
		"duplicate":  func(b *realityListeners) { b.Inbounds = append(b.Inbounds, b.Inbounds[0]) },
		"wrong role": func(b *realityListeners) { b.Routing.Rules = nil },
		"entry":      func(b *realityListeners) { b.Inbounds[0].Tag = "entry-elsewhere" },
		"cycle": func(b *realityListeners) {
			for i := range b.Inbounds {
				if b.Inbounds[i].Port == 12055 {
					b.Inbounds[i].Stream.Reality.Target = "127.0.0.1:12053"
				}
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			var b realityListeners
			if err := json.Unmarshal(raw, &b); err != nil {
				t.Fatal(err)
			}
			mutate(&b)
			if got := b.mergedExitTarget(2053, sni); got != "" {
				t.Fatalf("unrelated address: %s", got)
			}
		})
	}
	now := time.Now()
	plan := compiledPlanDoc{localPlan: &p, CheckedLocal: now}
	if len(plan.directRechecks(now)) != 1 {
		t.Fatal("merged route needs rechecking even with a fresh timestamp")
	}
	for _, in := range p.Profiles[1].Body.Inbounds {
		if in.Listen == "::1" {
			p.Profiles[1].Nodes[in.Tag] = []string{"other"}
		}
	}
	if p.directLoopbacks()[0].mergedPort != 0 || len(plan.directRechecks(now)) != 0 || len(plan.directRechecks(now.Add(4*time.Minute))) != 1 {
		t.Fatal("ordinary loopback or cross-node pair incorrectly remapped")
	}
}

func TestMergedExitAgentCheck(t *testing.T) {
	p, raw := pairedExit(t)
	db := engineFixture(t, "connection_bundles node_config_contributions")
	fixtureSQL(t, db, `INSERT INTO connection_bundles(id,name,project_id) VALUES('flow','original','project'),('peer','peer','project'),('other','other','another')`)
	fixtureSQL(t, db, `INSERT INTO node_config_contributions(id,node_id,bundle_id,version_id,profile_role,inbound_tags_json,body_fragment_json,updated_at)
	VALUES ('old','node-ne1','flow','v1','transit','[]','{}',now()-interval '1 hour'),
	('current','node-ne1','peer','v2','transit','[]',$1,now()-interval '1 minute'),
	('remote','node-ne1','other','v3','transit','[]','{}',now())`, string(raw))
	req := httptest.NewRequest("POST", "https://panel.test/api/v1/connection-units/flow/compile", nil)
	req.Header.Set("X-Axottle-Project", "project")
	req.Header.Set("Content-Type", "application/json")
	targets := p.directLoopbacks()
	for _, state := range []string{"ready", "listener_missing", "tls_failed"} {
		t.Run(state, func(t *testing.T) {
			s := LocalReality{Database: db}
			var auth testPreflight
			done := make(chan []nodeResult, 1)
			go func() { done <- s.checkDirectTargets(req.WithContext(t.Context()), auth.read, p, targets) }()
			job := answerNode(t, &s, "node-ne1", state)
			got := <-done
			if job.Address != "127.0.0.1:12053" || job.Fingerprint != "firefox" || job.SNI != targets[0].Target.SNI || job.Limit != 8192 || targets[0].Target.Address != "[::1]:2053" {
				t.Fatalf("wrong job %+v or modified draft", job)
			}
			doc := map[string]any{"status": "compiled"}
			setDirectRealityResults(doc, got)
			if (doc["status"] == "compiled") != (state == "ready") {
				t.Fatalf("state=%s result=%v", state, doc["status"])
			}
			if state != "ready" {
				issue := doc["issues"].([]map[string]any)[0]
				params := issue["params"].(map[string]any)
				if issue["block_id"] != "pool-eu" || params["target"] != job.Address || params["configured_target"] != "[::1]:2053" || params["block_ids"].([]string)[0] != "pool-eu/pool/eu-t1" || params["status"] != state {
					t.Fatalf("invalid issue %+v", issue)
				}
			}
		})
	}
	fixtureSQL(t, db, `DELETE FROM node_config_contributions WHERE bundle_id='peer'`)
	s := LocalReality{Database: db}
	if err := s.resolveExitTargets(t.Context(), p.Project, targets); err != nil || targets[0].Target.Address != "[::1]:2053" {
		t.Fatal("missing snapshot must keep the original check", err)
	}
}

func TestDirectCanvasIssues(t *testing.T) {
	raw := `{"compiler":"direct-go","issues":[{"block_id":"parent/pool/member","code":"flow.node_reality_check_failed","params":{"block_ids":["parent/pool/member"]}},{"block_id":"plain"}]}`
	out := string(directCanvasIssues([]byte(raw)))
	if out != strings.Replace(raw, `"block_id":"parent/pool/member"`, `"block_id":"parent"`, 1) {
		t.Fatal(out)
	}
}
