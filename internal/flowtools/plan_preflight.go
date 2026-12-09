// The native Engine checks targets from the panel's network namespace. A
// generated node-local listener has to be checked as part of the compile
// request by the agent in the namespace that owns that listener.
package flowtools

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

type planKey struct{ project, flow, id, revision, draft string }
type nodeResult struct {
	target     localSelection
	job, state string
	largest    int
}
type preflightRun struct {
	grants           []cascadeGrant
	preparing        bool
	done             chan struct{}
	results          []nodeResult // immutable after done closes
	created, refresh time.Time
}

func CompileResource(r *http.Request) string {
	path, ok := strings.CutPrefix(r.URL.EscapedPath(), "/api/v1/connection-units/")
	flow, action, found := strings.Cut(path, "/")
	if !ok || !found || !identifier.MatchString(flow) {
		return ""
	}
	if r.Method == "POST" && action == "compile" || r.Method == "GET" && action == "compile-plan" {
		return flow
	}
	return ""
}

func (s *LocalReality) CompileResponse(r *http.Request, resp *http.Response, read Reader) error {
	flow := CompileResource(r)
	if flow == "" || (resp.StatusCode < 200 || resp.StatusCode >= 300) || resp.Body == nil || resp.Header.Get("Content-Encoding") != "" && resp.Header.Get("Content-Encoding") != "identity" {
		return nil
	}
	const limit = 8 << 20
	if resp.ContentLength > limit {
		return nil
	}
	body := resp.Body
	raw, err := io.ReadAll(io.LimitReader(body, limit+1))
	resp.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(raw), body), body}
	if err != nil {
		return err
	}
	if len(raw) > limit || !bytes.Contains(raw, []byte(`"flow.reality_target_preflight_failed"`)) {
		return nil
	}
	var p realityPlan
	if json.Unmarshal(raw, &p) != nil || p.Flow != flow || p.Project != r.Header.Get("X-Axottle-Project") || !identifier.MatchString(p.Project) || !identifier.MatchString(p.ID) || !identifier.MatchString(p.Revision) || !identifier.MatchString(p.Draft) {
		return nil
	}
	targets := p.diagnosticSelections()
	if len(targets) == 0 {
		return nil
	}
	// The native response was already authorized. Only an explicit compile
	// with permission to operate nodes may enqueue diagnostic work.
	start := r.Method == "POST"
	if start && (!nativeWrite(r) || authorize(r, read, "nodes.operate") != 200) {
		return nil
	}
	ctx, cancel := context.WithTimeout(r.Context(), 43*time.Second)
	defer cancel()
	results := s.planResults(r.WithContext(ctx), read, p, targets, start)
	out, err := renderNodeResults(raw, p, targets, results)
	if err != nil {
		return err
	}
	_ = body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(out))
	resp.ContentLength = int64(len(out))
	resp.Header.Set("Content-Length", strconv.Itoa(len(out)))
	resp.Header.Set("Cache-Control", "private, no-store")
	for _, k := range []string{"ETag", "Last-Modified", "Content-MD5", "Digest"} {
		resp.Header.Del(k)
	}
	return nil
}

func (s *LocalReality) planResults(r *http.Request, read Reader, p realityPlan, targets []localSelection, start bool) []nodeResult {
	key := planKey{p.Project, p.Flow, p.ID, p.Revision, p.Draft}
	now := time.Now()
	s.mu.Lock()
	run := s.previews[key]
	if run == nil || start && !run.preparing && !run.refresh.IsZero() && now.After(run.refresh) {
		if !start {
			s.mu.Unlock()
			return resultStates(targets, "node_check_required")
		}
		// GET displays the terminal compile decision even after its proof has
		// expired. Only an explicit operation may renew it. Retain at most
		// 256 small summaries; never evict an in-flight compile.
		if run == nil && len(s.previews) >= 256 {
			var oldest planKey
			for k, prev := range s.previews {
				if prev.refresh.IsZero() || prev.preparing {
					continue
				}
				if oldest.id == "" || prev.created.Before(s.previews[oldest].created) {
					oldest = k
				}
			}
			if oldest.id == "" {
				s.mu.Unlock()
				return resultStates(targets, "queue_busy")
			}
			delete(s.previews, oldest)
		}
		grants, _ := p.firewallGrants()
		run = &preflightRun{done: make(chan struct{}), created: now, grants: grants}
		if s.previews == nil {
			s.previews = make(map[planKey]*preflightRun)
		}
		s.previews[key] = run
		// A tab closing must not cancel measurements shared with another client.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 40*time.Second)
		owned := slices.Clone(targets)
		go func(run *preflightRun) {
			defer cancel()
			results := s.probePlan(r.Clone(ctx), read, p, owned)
			s.mu.Lock()
			defer s.mu.Unlock()
			run.results = results
			run.refresh = time.Now().Add(45 * time.Second)
			for _, v := range results {
				if !v.passed() {
					run.refresh = time.Now().Add(5 * time.Second)
					break
				}
			}
			close(run.done)
		}(run)
	}
	s.mu.Unlock()
	select {
	case <-run.done:
		return run.results
	case <-r.Context().Done():
		return resultStates(targets, "node_timeout")
	}
}

func resultStates(targets []localSelection, state string) []nodeResult {
	results := make([]nodeResult, len(targets))
	for i, t := range targets {
		results[i] = nodeResult{target: t, state: state}
	}
	return results
}
func (v nodeResult) passed() bool { return v.state == "ready" || v.state == "planned_ready" }

// All assignments are resolved under the operator's project. Queue each
// available agent before waiting, so one offline node cannot serialize the others.
func (s *LocalReality) probePlan(r *http.Request, read Reader, p realityPlan, targets []localSelection) []nodeResult {
	if c := bindRealityVersion(r, read, &p, targets); c != 200 {
		return resultStates(targets, "plan_unavailable")
	}
	results := resultStates(targets, "agent_unavailable")
	type pending struct {
		index int
		id    string
		done  <-chan struct{}
	}
	var wait []pending
	for i := range targets {
		t := &targets[i]
		if bindRealityAgent(r, read, t) != 200 {
			continue
		}
		s.mu.Lock()
		now := time.Now()
		s.expire(now)
		jobs, code := s.queueChecks(p, []localSelection{*t}, now)
		if code == 202 {
			j := jobs[0]
			wait = append(wait, pending{i, j.ID, j.done})
			results[i] = nodeResult{target: *t, job: j.ID, state: "node_timeout"}
		} else {
			results[i] = nodeResult{target: *t, state: "queue_busy"}
		}
		s.mu.Unlock()
	}
	for _, w := range wait {
		select {
		case <-w.done:
		case <-r.Context().Done():
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, w := range wait {
		if j := s.jobs[w.id]; j != nil {
			if j.State == "pending" {
				j.State = "node_timeout"
				close(j.done)
			}
			results[w.index].state = j.State
			results[w.index].largest = j.Largest
		}
	}
	return results
}

var nodeReasons = map[string]string{
	"node_timeout":        "Агент не ответил в отведённое время. Проверьте подключение агента и повторите компиляцию.",
	"agent_unavailable":   "У ноды нет доступного агента для проверки.",
	"node_check_required": "Для этой версии нужна свежая проверка с ноды. Пересоберите план.",
	"queue_busy":          "Агент занят проверкой другого плана. Повторите компиляцию.",
	"plan_unavailable":    "Не удалось подтвердить текущую версию черновика.",
	"worker_missing":      "На ноде отсутствует компонент проверки REALITY.",
	"listener_missing":    "Локальный вход отсутствует.",
	"port_occupied":       "Порт на ноде занят другим процессом.",
	"site_address":        "Адрес сайта не совпадает с адресом ноды.",
	"tcp_failed":          "Агент не установил TCP-соединение с целью.",
	"certificate":         "Сертификат цели не прошёл проверку.",
	"tls_failed":          "Агент не согласовал TLS с целью.",
	"tls_version":         "Цель не согласовала TLS 1.3.",
	"h2_unsupported":      "Цель не согласовала HTTP/2.",
	"record_size":         "Размер записи TLS превышает допустимый.",
}

func renderNodeResults(raw []byte, p realityPlan, targets []localSelection, results []nodeResult) ([]byte, error) {
	var doc map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		return nil, err
	}
	pre, ok := doc["reality_preflight"].(map[string]any)
	if !ok {
		return raw, nil
	}
	entries, ok := pre["targets"].([]any)
	if !ok {
		return raw, nil
	}
	original, ok := doc["issues"].([]any)
	if !ok {
		return raw, nil
	}
	byBlock := make(map[string]nodeResult, len(results))
	for _, r := range results {
		byBlock[r.target.Block] = r
	}
	resolved := make(map[string]nodeResult, len(targets))
	for _, entry := range entries {
		rec, ok := entry.(map[string]any)
		if !ok {
			return raw, nil
		}
		blocks, _ := rec["block_ids"].([]any)
		if len(blocks) != 1 {
			continue
		}
		block, _ := blocks[0].(string)
		v, ok := byBlock[block]
		if !ok {
			continue
		}
		t := v.target
		if !slices.ContainsFunc(targets, func(w localSelection) bool {
			return w.Block == block && w.Node == t.Node && w.SiteIP == t.SiteIP && w.Target == t.Target
		}) {
			continue
		}
		if rec["target"] != t.Target.Address || rec["server_name"] != t.Target.SNI || rec["fingerprint"] != t.Target.Fingerprint || rec["status"] != "tcp_failed" {
			continue
		}
		rec["probe_source"] = "node"
		rec["status"] = v.state
		rec["message"] = nodeReasons[v.state]
		if v.passed() {
			rec["status"] = "ready"
			rec["tls_version"] = "TLS 1.3"
			rec["alpn"] = "h2"
			rec["largest_server_record_bytes"] = v.largest
			rec["server_record_limit_bytes"] = t.Target.Limit
			rec["message"] = "Локальная цель проверена с ноды."
			if v.state == "planned_ready" {
				rec["probe_source"] = "node_draft"
				rec["message"] = "Порт свободен, HTTPS конечного сайта проверен с ноды. Вход будет создан при применении."
			}
		}
		resolved[block] = v
	}
	var issues []any
	for _, entry := range original {
		i, ok := entry.(map[string]any)
		if !ok {
			return raw, nil
		}
		block, _ := i["block_id"].(string)
		v, ok := resolved[block]
		params, _ := i["params"].(map[string]any)
		if !ok || i["code"] != "flow.reality_target_preflight_failed" || i["severity"] != "error" || i["field"] != "reality.dest" || params["probe_source"] != "panel" || params["target"] != v.target.Target.Address || params["status"] != "tcp_failed" {
			issues = append(issues, i)
			continue
		}
		if v.passed() {
			continue
		}
		reason := nodeReasons[v.state]
		if reason == "" {
			reason = "Агент не подтвердил готовность цели."
		}
		i["code"] = "flow.node_reality_check_failed"
		i["message"] = v.target.Target.SNI + " · " + reason
		params["probe_source"] = "node"
		params["status"] = v.state
		issues = append(issues, i)
	}
	for _, entry := range entries {
		rec, ok := entry.(map[string]any)
		if !ok {
			return raw, nil
		}
		if rec["status"] != "ready" {
			doc["issues"] = issues
			return json.Marshal(doc)
		}
	}
	pre["status"] = "ready"
	grants, eligible := p.firewallGrants()
	if p.Firewall.Status == "changes_required" {
		if eligible {
			summaries := make([]string, 0, len(grants))
			for _, g := range grants {
				summaries = append(summaries, g.summary())
			}
			doc["cascade_firewall_review"] = map[string]any{"rules": summaries, "token": cascadeReviewToken(p.Project, p.Flow, p.ID, p.Revision, grants)}
		} else {
			var pending []string
			for _, r := range p.Firewall.Rules {
				if r.Status != "ready" {
					pending = append(pending, r.SourceName+" → "+r.Name+" TCP/"+strconv.Itoa(r.Port)+" ("+r.Status+")")
				}
			}
			message := "Engine не указал проверяемое адресное правило. Сверьте правила во вкладке UFW ноды и пересоберите план."
			if len(pending) > 0 {
				message = "Требуется ручная проверка UFW: " + strings.Join(pending, ", ") + ". Сверьте исходящий адрес каскада и порт назначения."
			}
			issues = append(issues, map[string]any{"code": "flow.firewall_preflight_failed", "severity": "error", "field": "firewall_preflight", "message": message})
		}
	}
	if _, strict := p.selections(); strict && len(issues) == 0 && eligible {
		doc["status"] = "compiled"
	}
	if issues == nil {
		issues = []any{}
	}
	doc["issues"] = issues
	return json.Marshal(doc)
}

// Normal native Apply consumes the evidence from the server-side compile.
// Re-check the current raw Engine plan and assignment before dispatch. Old
// clients can still submit an explicit proof via the existing endpoint.
func (s *LocalReality) ApplyPreview(w http.ResponseWriter, r *http.Request, read Reader, apply http.Handler) bool {
	flow := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/connection-units/"), "/apply")
	project := r.Header.Get("X-Axottle-Project")
	s.mu.Lock()
	tracked := false
	for k := range s.previews {
		if k.flow == flow && k.project == project {
			tracked = true
			break
		}
	}
	s.mu.Unlock()
	if !tracked || r.Body == nil {
		return false
	}
	original := r.Body
	buf, err := io.ReadAll(io.LimitReader(original, 2049))
	r.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(buf), original), original}
	if err != nil || len(buf) > 2048 {
		return false
	}
	var in struct {
		ID       string `json:"expected_compile_plan_id"`
		Revision string `json:"expected_compile_revision"`
		Force    bool   `json:"force_apply"`
	}
	if json.Unmarshal(buf, &in) != nil || in.Force || !identifier.MatchString(in.ID) || !identifier.MatchString(in.Revision) {
		return false
	}
	s.mu.Lock()
	var run *preflightRun
	var key planKey
	var results []nodeResult
	for k, existing := range s.previews {
		if k.flow == flow && k.project == project && k.id == in.ID && k.revision == in.Revision {
			key, run = k, existing
			if time.Now().Before(run.refresh) {
				results = run.results
			}
			break
		}
	}
	s.mu.Unlock()
	if run == nil {
		return false
	}
	if !nativeWrite(r) {
		w.WriteHeader(403)
		return true
	}
	if c := authorize(r, read, "nodes.operate"); c != 200 {
		w.WriteHeader(c)
		return true
	}
	if results == nil {
		// An explicit Apply may renew expired measurements once. The existing
		// dispatch path re-reads Engine state after the wait in either case.
		if c := authorize(r, read, "connection_units.apply"); c != 200 {
			w.WriteHeader(c)
			return true
		}
		p, targets, code := localPlan(r, read, flow, false)
		grants, eligible := p.firewallGrants()
		if code != 200 || p.ID != in.ID || p.Revision != in.Revision || !eligible || !slices.Equal(grants, run.grants) {
			if code == 200 || code == 422 {
				code = 409
			}
			response(w, code, map[string]string{"message": "План изменился или содержит другие условия применения. Откройте текущий план."})
			return true
		}
		results = s.planResults(r, read, p, targets, true)
	}
	var ids []string
	for _, v := range results {
		if !v.passed() || v.job == "" {
			response(w, 409, map[string]string{"message": v.target.Target.SNI + " · " + nodeReasons[v.state]})
			return true
		}
		ids = append(ids, v.job)
	}
	next := r.Clone(r.Context())
	next.Header.Set("X-Axottle-Action", "flow-tools")
	next.Header.Set(LocalProofHeader, strings.Join(ids, ","))
	if len(run.grants) == 0 {
		s.Apply(w, next, read, apply)
		return true
	}
	if r.Header.Get(cascadeReviewHeader) != cascadeReviewToken(project, flow, in.ID, in.Revision, run.grants) {
		response(w, 409, map[string]string{"message": "Откройте актуальный план и подтвердите показанные правила UFW."})
		return true
	}
	var verified localApplyInput
	validate := r.Clone(r.Context())
	validate.Body = io.NopCloser(bytes.NewReader(buf))
	if !readOnlyJSON(validate, w, &verified) {
		w.WriteHeader(400)
		return true
	}
	if c := authorize(r, read, "connection_units.apply"); c != 200 {
		w.WriteHeader(c)
		return true
	}
	s.mu.Lock()
	run = s.previews[key]
	if run == nil || next.Header.Get(cascadeReviewHeader) != cascadeReviewToken(project, flow, in.ID, in.Revision, run.grants) {
		s.mu.Unlock()
		response(w, 409, map[string]string{"message": "Предварительный просмотр изменился. Откройте свежий план."})
		return true
	}
	if run.preparing {
		s.mu.Unlock()
		response(w, 409, map[string]string{"message": "Проверка правил этого плана уже выполняется."})
		return true
	}
	run.preparing = true
	s.mu.Unlock()
	defer func() { s.mu.Lock(); run.preparing = false; s.mu.Unlock() }()
	current := func() bool {
		p, ts, c := localPlan(next, read, flow, false)
		if c != 200 || p.ID != in.ID || p.Revision != in.Revision || !p.samePendingGrants(run.grants) {
			return false
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		s.expire(time.Now())
		_, ok := s.nodeProofs(next.Header.Get(LocalProofHeader), p, ts)
		return ok
	}
	if !current() {
		response(w, 409, map[string]string{"message": "План, привязка ноды или результаты проверки изменились. Пересоберите план."})
		return true
	}
	if err := s.prepareGrants(next, read, run.grants, current); err != nil {
		response(w, 409, map[string]string{"code": "flow.firewall_prepare_failed", "message": err.Error()})
		return true
	}
	s.applyPrepared(w, next, read, apply, run.grants)
	return true
}
