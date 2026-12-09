package flowtools

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"
)

// /compile-plan runs live checks on the nodes, even on GET. While applying
// one reviewed plan, check the graph/pool edit stamps between UFW writes.
type graphScope struct {
	graph, updated string
	pools          map[string]string
}

func readGraphScope(r *http.Request, read Reader, flow, draft string) (graphScope, error) {
	var g struct {
		ID      string
		Updated string `json:"updated_at"`
		Flow    string `json:"bundle_id"`
		Draft   string `json:"version_id"`
		Blocks  []struct {
			Data struct {
				Group string `json:"node_group_id"`
			}
		}
	}
	if read(r, "/api/v1/connection-units/"+flow+"/graph", &g) != 200 || !identifier.MatchString(g.ID) || g.Flow != flow || g.Draft != draft || g.Updated == "" {
		return graphScope{}, fmt.Errorf("Не удалось подтвердить версию холста этого черновика.")
	}
	out := graphScope{g.ID, g.Updated, map[string]string{}}
	var ids []string
	for _, block := range g.Blocks {
		id := block.Data.Group
		if id == "" {
			continue
		}
		if !identifier.MatchString(id) {
			return graphScope{}, fmt.Errorf("Не удалось подтвердить версию пула %s.", id)
		}
		if _, seen := out.pools[id]; !seen {
			out.pools[id] = ""
			ids = append(ids, id)
		}
	}
	revisions := make([]string, len(ids))
	parallelNodeReads(len(ids), func(i int) {
		id := ids[i]
		var group struct{ ID, Revision string }
		if read(r, "/api/v1/node-groups/"+id, &group) == 200 && group.ID == id {
			revisions[i] = group.Revision
		}
	})
	for i, id := range ids {
		if revisions[i] == "" {
			return graphScope{}, fmt.Errorf("Не удалось подтвердить версию пула %s.", id)
		}
		out.pools[id] = revisions[i]
	}
	return out, nil
}
func (a graphScope) check(r *http.Request, read Reader, k planKey) error {
	b, err := readGraphScope(r, read, k.flow, k.draft)
	if err != nil {
		return err
	}
	if a.graph != b.graph || a.updated != b.updated {
		return fmt.Errorf("После просмотра изменился холст. Откройте новый план.")
	}
	if !maps.Equal(a.pools, b.pools) {
		return fmt.Errorf("После просмотра изменился пул. Откройте новый план.")
	}
	return nil
}
func (p realityPlan) key() planKey { return planKey{p.Project, p.Flow, p.ID, p.Revision, p.Draft} }
func (p realityPlan) firewallTimedOut() bool {
	if p.Firewall.Status != "blocked" {
		return false
	}
	timeout := false
	for _, issue := range p.Issues {
		if !issue.singleEntryNotice() && issue.Code != "flow.reality_target_preflight_failed" && issue.Code != "flow.firewall_preflight_failed" {
			return false
		}
	}
	for _, r := range p.Firewall.Rules {
		switch r.Status {
		case "ready", "will_open":
			continue
		case "check_failed":
			if strings.Contains(r.Message, "context deadline exceeded") {
				timeout = true
				continue
			}
		}
		return false
	}
	return timeout
}
func (p realityPlan) readinessError(code int) string {
	for _, r := range p.Firewall.Rules {
		if r.Status != "ready" && r.Status != "will_open" {
			return fmt.Sprintf("%s · %s/%d: %s", r.Name, strings.ToUpper(r.Protocol), r.Port, r.Message)
		}
	}
	for _, issue := range p.Issues {
		if issue.Severity == "error" && issue.Code != "flow.reality_target_preflight_failed" {
			return "Engine остановил проверку: " + issue.Code + "."
		}
	}
	return fmt.Sprintf("Не удалось подтвердить готовность Flow и его нод (HTTP %d).", code)
}

// Each step is pinned to the same draft, active version and agent identities.
// A slow firewall task can outlive a TLS measurement; renew only the evidence,
// without recompiling the Flow or repeating firewall changes.
func (s *LocalReality) applyReviewed(w http.ResponseWriter, r *http.Request, read Reader, apply http.Handler, input localApplyInput, key planKey, run *preflightRun) {
	fail := func(code int, msg string) { response(w, code, map[string]string{"message": msg}) }
	p, targets, code := s.localPlan(r, read, key.flow, false)
	if code == 422 && p.key() == key && p.firewallTimedOut() {
		p, targets, code = s.localPlan(r, read, key.flow, false)
	}
	if code != 200 {
		if code == 422 && p.Firewall.Status == "blocked" {
			response(w, code, map[string]string{"code": "flow.firewall_preflight_failed", "message": p.readinessError(code)})
			return
		}
		fail(code, p.readinessError(code))
		return
	}
	if p.key() != key {
		fail(409, "У текущего плана другая версия. Откройте актуальный черновик.")
		return
	}
	if !targets[0].Changed {
		fail(409, "Эта конфигурация уже активна.")
		return
	}
	grants := run.grants
	if !p.acceptsGrants(grants) {
		fail(409, "Изменился набор предложенных правил UFW. Сверьте новый план.")
		return
	}
	previous := map[string]localSelection{}
	var ids []string
	for _, v := range run.results {
		if !v.passed() {
			fail(409, v.target.Target.SNI+" · "+nodeReasons[v.state])
			return
		}
		previous[v.target.Block] = v.target
		ids = append(ids, v.job)
	}
	if len(previous) != len(targets) {
		fail(409, "Изменился состав проверяемых нод.")
		return
	}
	for _, t := range targets {
		old, found := previous[t.Block]
		if !found || old.Agent != t.Agent || old.Node != t.Node || old.Block != t.Block || old.Target != t.Target || old.SiteIP != t.SiteIP || old.Version != t.Version || old.Changed != t.Changed {
			fail(409, t.Target.SNI+" · изменилась нода, её агент, активная версия или цель REALITY.")
			return
		}
	}
	next := r.Clone(r.Context())
	next.Header.Set("X-Axottle-Action", "flow-tools")
	fresh := func() error {
		s.mu.Lock()
		s.expire(time.Now())
		joined := strings.Join(ids, ",")
		_, valid := s.nodeProofs(joined, p, targets)
		for _, j := range s.jobs {
			if j.project == p.Project && j.flow == p.Flow && j.plan == p.ID && j.State == "submitted" {
				s.mu.Unlock()
				return fmt.Errorf("Этот план уже отправлен в Engine.")
			}
		}
		s.mu.Unlock()
		if !valid {
			ctx, cancel := context.WithTimeout(next.Context(), 40*time.Second)
			defer cancel()
			measured := s.probePlan(next.WithContext(ctx), read, p, slices.Clone(targets))
			ids = nil
			for _, v := range measured {
				if !v.passed() || v.job == "" {
					return fmt.Errorf("%s · %s", v.target.Target.SNI, nodeReasons[v.state])
				}
				ids = append(ids, v.job)
			}
			joined = strings.Join(ids, ",")
			s.mu.Lock()
			s.expire(time.Now())
			_, valid = s.nodeProofs(joined, p, targets)
			s.mu.Unlock()
			if !valid {
				return fmt.Errorf("После замера изменилась привязка агента или версия Flow.")
			}
		}
		next.Header.Set(LocalProofHeader, joined)
		return nil
	}
	guard := func() error {
		if err := run.scope.check(next, read, key); err != nil {
			return err
		}
		check := slices.Clone(targets)
		if bindRealityVersion(next, read, &p, check) != 200 || !check[0].Changed || check[0].Version != targets[0].Version {
			return fmt.Errorf("Изменилась активная версия Flow или уже идёт применение.")
		}
		codes := s.bindRealityAgents(next, read, check, nil)
		for i := range check {
			if codes[i] != 200 || check[i].Agent != targets[i].Agent {
				return fmt.Errorf("%s · не удалось подтвердить привязку агента.", targets[i].Target.SNI)
			}
		}
		return nil
	}
	if len(grants) > 0 {
		// localPlan just verified the active version and agent bindings above.
		// Keep the full guard immediately before each write and final dispatch.
		if err := run.scope.check(next, read, key); err != nil {
			fail(409, err.Error())
			return
		}
	}
	if err := fresh(); err != nil {
		fail(409, err.Error())
		return
	}
	if len(grants) > 0 {
		beforeWrite := func() error {
			if err := fresh(); err != nil {
				return err
			}
			return guard()
		}
		if err := s.prepareGrants(next, read, grants, beforeWrite); err != nil {
			response(w, 409, map[string]string{"code": "flow.firewall_prepare_failed", "message": err.Error()})
			return
		}
		if err := beforeWrite(); err != nil {
			fail(409, err.Error())
			return
		}
	}
	s.dispatchChecked(w, next, apply, input, p, targets)
}
