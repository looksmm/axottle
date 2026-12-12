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
	"sync"
	"time"
)

type planKey struct{ project, flow, id, revision, draft string }
type nodeResult struct {
	target     localSelection
	job, state string
	largest    int
}
type preflightRun struct {
	plan                realityPlan
	targets             []localSelection
	grants              []cascadeGrant
	eligible, preparing bool
	scope               graphScope
	done                chan struct{}
	results             []nodeResult // immutable after done closes
	created, refresh    time.Time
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
	if len(raw) > limit {
		return nil
	}
	project := r.Header.Get("X-Axottle-Project")
	if identifier.MatchString(project) && !bytes.Contains(raw, []byte(`"flow.reality_target_preflight_failed"`)) && (bytes.Contains(raw, []byte(`"will_open"`)) || bytes.Contains(raw, []byte(`"changes_required"`)) || bytes.Contains(raw, []byte(`"flow.firewall_preflight_failed"`))) {
		if out, ok, rErr := s.SharedTransitCompileRewrite(r.Context(), raw, project, flow); rErr == nil && ok {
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
	}
	if !bytes.Contains(raw, []byte(`"flow.reality_target_preflight_failed"`)) {
		return nil
	}
	var p realityPlan
	if json.Unmarshal(raw, &p) != nil || p.Flow != flow || p.Project != project || !identifier.MatchString(p.Project) || !identifier.MatchString(p.ID) || !identifier.MatchString(p.Revision) || !identifier.MatchString(p.Draft) {
		return nil
	}
	s.attachPeerInbounds(r.Context(), &p)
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
	if start && p.firewallTimedOut() {
		var retry json.RawMessage
		var fresh realityPlan
		if read(r, "/api/v1/connection-units/"+flow+"/compile-plan", &retry) == 200 && json.Unmarshal(retry, &fresh) == nil && fresh.key() == p.key() {
			p, raw = fresh, retry
			s.attachPeerInbounds(r.Context(), &p)
			targets = p.diagnosticSelections()
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 43*time.Second)
	defer cancel()
	results := s.planResults(r.WithContext(ctx), read, p, targets, start)
	var ufwOpen func(nodeID string, port int, srcIP string) bool
	if s.Database != nil {
		ufwOpen = func(nodeID string, port int, srcIP string) bool {
			return isPortOpenInUFW(ctx, s.Database, nodeID, port, []string{srcIP})
		}
	}
	out, err := renderNodeResultsWithUFW(raw, p, targets, results, ufwOpen)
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
	grants, eligible := p.firewallGrants()
	_, strict := p.selections()
	eligible = eligible && strict
	if run == nil || start && !run.preparing && !run.refresh.IsZero() && (now.After(run.refresh) || run.eligible != eligible || !slices.Equal(grants, run.grants)) {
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
		cachedPlan := p
		cachedPlan.document = nil
		run = &preflightRun{plan: cachedPlan, targets: slices.Clone(targets), eligible: eligible, done: make(chan struct{}), created: now, grants: grants}
		if s.previews == nil {
			s.previews = make(map[planKey]*preflightRun)
		}
		s.previews[key] = run
		// A tab closing must not cancel measurements shared with another client.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 40*time.Second)
		owned := slices.Clone(targets)
		go func(run *preflightRun) {
			defer cancel()
			var scope graphScope
			var scopeErr error
			var scopeWG sync.WaitGroup
			scopeWG.Add(1)
			go func() {
				defer scopeWG.Done()
				scope, scopeErr = readGraphScope(r.Clone(ctx), read, p.Flow, p.Draft)
			}()
			results := s.probePlan(r.Clone(ctx), read, p, owned)
			scopeWG.Wait()
			if scopeErr != nil && len(grants) > 0 {
				results = resultStates(owned, "graph_unavailable")
			}
			s.mu.Lock()
			defer s.mu.Unlock()
			run.scope = scope
			run.results = results
			run.refresh = time.Now().Add(3 * time.Minute)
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
	if c, reason := bindRealityVersionDetail(r, read, &p, targets); c != 200 {
		if reason == "" {
			reason = "plan_unavailable"
		}
		return resultStates(targets, reason)
	}
	results := resultStates(targets, "agent_unavailable")
	type pending struct {
		id   string
		done <-chan struct{}
	}
	wait := make([]pending, len(targets))
	s.bindRealityAgents(r, read, targets, func(i int) {
		if r.Context().Err() != nil {
			results[i].state = "node_timeout"
			return
		}
		t := targets[i]
		s.mu.Lock()
		defer s.mu.Unlock()
		now := time.Now()
		s.expire(now)
		jobs, code := s.queueChecks(p, []localSelection{t}, now)
		if code == 202 {
			j := jobs[0]
			wait[i] = pending{j.ID, j.done}
			results[i] = nodeResult{target: t, job: j.ID, state: "node_timeout"}
		} else {
			results[i] = nodeResult{target: t, state: "queue_busy"}
		}
	})
	for _, w := range wait {
		if w.done != nil {
			select {
			case <-w.done:
			case <-r.Context().Done():
			}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, w := range wait {
		if j := s.jobs[w.id]; j != nil {
			if j.State == "pending" {
				j.State = "node_timeout"
				close(j.done)
			}
			results[i].state = j.State
			results[i].largest = j.Largest
		}
	}
	return results
}

var nodeReasons = map[string]string{
	"node_timeout":        "Агент не ответил в отведённое время. Проверьте подключение агента и повторите компиляцию.",
	"agent_unavailable":   "У ноды нет доступного агента для проверки.",
	"node_check_required": "Для этой версии нужна свежая проверка с ноды. Пересоберите план.",
	"queue_busy":          "Агент занят проверкой другого плана. Повторите компиляцию.",
	"graph_unavailable":   "Не удалось прочитать версию холста или пула.",
	"plan_unavailable":    "Не удалось подтвердить текущую версию черновика.",
	"profile_unavailable": "Не удалось прочитать действующий профиль выхода. Пересоберите план.",
	"apply_in_progress":   "Сейчас выполняется применение или откат Flow. Дождитесь завершения во вкладке «Версии».",
	"draft_changed":       "Черновик изменился во время проверки. Пересоберите план.",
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
	"unsupported":         "Агент не поддерживает параметры проверки REALITY.",
}

func nodeRealityMessage(sni, state string) string {
	reason := nodeReasons[state]
	if reason == "" {
		reason = "Агент не подтвердил готовность цели."
	}
	if sni == "" {
		return reason
	}
	return sni + " · " + reason
}

func renderNodeResults(raw []byte, p realityPlan, targets []localSelection, results []nodeResult) ([]byte, error) {
	return renderNodeResultsWithUFW(raw, p, targets, results, nil)
}

func renderNodeResultsWithUFW(raw []byte, p realityPlan, targets []localSelection, results []nodeResult, ufwOpen func(nodeID string, port int, srcIP string) bool) ([]byte, error) {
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
	if !ok || len(original) != len(p.Issues) {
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
	unresolved := false
	for n, entry := range original {
		i, ok := entry.(map[string]any)
		if !ok {
			return raw, nil
		}
		block, _ := i["block_id"].(string)
		v, ok := resolved[block]
		params, _ := i["params"].(map[string]any)
		if !ok || i["code"] != "flow.reality_target_preflight_failed" || i["severity"] != "error" || i["field"] != "reality.dest" || params["probe_source"] != "panel" || params["target"] != v.target.Target.Address || params["status"] != "tcp_failed" {
			issues = append(issues, i)
			unresolved = unresolved || !p.Issues[n].singleEntryNotice()
			continue
		}
		if v.passed() {
			continue
		}
		unresolved = true
		i["code"] = "flow.node_reality_check_failed"
		i["message"] = nodeRealityMessage(v.target.Target.SNI, v.state)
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
					if ufwOpen != nil && r.Status == "will_open" && ufwOpen(r.Node, r.Port, r.NativeSource) {
						continue
					}
					pending = append(pending, r.SourceName+" → "+r.Name+" TCP/"+strconv.Itoa(r.Port)+" ("+r.Status+")")
				}
			}
			if len(pending) == 0 && ufwOpen != nil {
				eligible = true
				if fw, ok := doc["firewall_preflight"].(map[string]any); ok {
					fw["status"] = "ready"
					if fwRules, ok := fw["rules"].([]any); ok {
						for _, fr := range fwRules {
							if rm, ok := fr.(map[string]any); ok && stringVal(rm["status"]) == "will_open" {
								rm["status"] = "ready"
								rm["message"] = "Порт уже открыт в UFW."
							}
						}
					}
				}
			} else {
				message := "Engine не указал проверяемое адресное правило. Сверьте правила во вкладке UFW ноды и пересоберите план."
				if len(pending) > 0 {
					message = "Требуется ручная проверка UFW: " + strings.Join(pending, ", ") + ". Сверьте исходящий адрес каскада и порт назначения."
				}
				issues = append(issues, map[string]any{"code": "flow.firewall_preflight_failed", "severity": "error", "field": "firewall_preflight", "message": message})
			}
		}
	}
	if _, strict := p.selections(); strict && !unresolved && eligible {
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
	for k, existing := range s.previews {
		if k.flow == flow && k.project == project && k.id == in.ID && k.revision == in.Revision {
			key, run = k, existing
			break
		}
	}
	if run == nil {
		s.mu.Unlock()
		return false
	}
	select {
	case <-run.done:
	default:
		s.mu.Unlock()
		response(w, 409, map[string]string{"message": "Проверка с нод ещё выполняется."})
		return true
	}
	if !run.eligible {
		s.mu.Unlock()
		response(w, 409, map[string]string{"message": "Предварительный просмотр содержит незавершённые проверки. Откройте их результаты."})
		return true
	}
	if run.preparing {
		s.mu.Unlock()
		response(w, 409, map[string]string{"message": "Этот план уже применяется."})
		return true
	}
	run.preparing = true
	s.mu.Unlock()
	defer func() { s.mu.Lock(); run.preparing = false; s.mu.Unlock() }()
	if !nativeWrite(r) {
		w.WriteHeader(403)
		return true
	}
	var input localApplyInput
	validate := r.Clone(r.Context())
	validate.Body = io.NopCloser(bytes.NewReader(buf))
	if !readOnlyJSON(validate, w, &input) {
		w.WriteHeader(400)
		return true
	}
	for _, perm := range []string{"nodes.operate", "connection_units.apply"} {
		if code := authorize(r, read, perm); code != 200 {
			w.WriteHeader(code)
			return true
		}
	}
	if len(run.grants) > 0 && r.Header.Get(cascadeReviewHeader) != cascadeReviewToken(project, flow, in.ID, in.Revision, run.grants) {
		response(w, 409, map[string]string{"message": "Откройте актуальный план и подтвердите показанные правила UFW."})
		return true
	}
	s.applyReviewed(w, r, read, apply, input, key, run)
	return true
}
