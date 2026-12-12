package flowtools

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/looksmm/axottle/internal/auth"
	"github.com/looksmm/axottle/internal/flowconfig"
	"log"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// DirectCompile handles POST /api/v1/connection-units/<flow>/compile and
// GET /api/v1/connection-units/<flow>/compile-plan directly in Go from Postgres
// without calling the closed Axottle Engine. For exotic/unsupported block types
// (e.g. haproxy, cdn, external_proxy) or when no DB is attached, it returns
// false so the caller cleanly falls back to the upstream Engine proxy.
func (s *LocalReality) DirectCompile(w http.ResponseWriter, r *http.Request, read Reader) bool {
	if s == nil || s.Database == nil {
		return false
	}
	flow := CompileResource(r)
	project := r.Header.Get("X-Axottle-Project")
	if flow == "" || !identifier.MatchString(project) {
		return false
	}
	// Verify operator authorization before reading or compiling a Flow.
	var actor struct {
		Username    string   `json:"username"`
		IsAdmin     bool     `json:"is_admin"`
		IsSuper     bool     `json:"is_bootstrap_superuser"`
		Permissions []string `json:"permissions"`
	}
	if code := read(r, "/api/v1/auth/me", &actor); code != http.StatusOK {
		return false
	}
	if code := flowAccess(r, read, flow, project); code != http.StatusOK {
		w.WriteHeader(code)
		return true
	}
	if r.Method == http.MethodPost {
		if !actor.IsSuper && !actor.IsAdmin && !(&auth.Admin{Permissions: actor.Permissions}).Can(auth.PermUnitsApply) {
			return false
		}
		raw, handled, err := s.compileFlowFromDB(r, read, project, flow)
		if !handled {
			return false
		}
		if err != nil {
			log.Printf("direct-compile failed for flow=%s: %v", flow, err)
			response(w, http.StatusServiceUnavailable, map[string]string{"error": "Не удалось собрать план Flow. Проверьте настройки конфигуратора."})
			return true
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "private, no-store")
		w.Header().Set("X-Axottle-Compiler", "direct-go")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(raw)
		return true
	}

	// GET /compile-plan: return the latest compiled plan for the current draft
	// version directly from Postgres without triggering live node checks.
	raw, ok := loadLatestCompilePlanJSON(r.Context(), s.Database, project, flow)
	if !ok {
		// If no plan has been persisted yet, compile on demand if supported.
		compiled, handled, err := s.compileFlowFromDB(r, read, project, flow)
		if !handled {
			return false
		}
		if err != nil {
			log.Printf("direct-compile failed for flow=%s: %v", flow, err)
			response(w, http.StatusServiceUnavailable, map[string]string{"error": "Не удалось собрать план Flow. Проверьте настройки конфигуратора."})
			return true
		}
		raw = compiled
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Axottle-Compiler", "direct-go")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(directCanvasIssues(raw))
	return true
}

// Cached plans from earlier versions used the synthetic member ID for
// navigation. The canvas only contains the pool. Keep the precise member in
// params.block_ids and in the agent job for correlation.
func directCanvasIssues(raw []byte) []byte {
	if !bytes.Contains(raw, []byte(`"flow.node_reality_check_failed"`)) || !bytes.Contains(raw, []byte("/pool/")) {
		return raw
	}
	var doc map[string]any
	if json.Unmarshal(raw, &doc) != nil || doc["compiler"] != "direct-go" {
		return raw
	}
	changed := false
	for _, v := range sliceAny(doc["issues"]) {
		issue, _ := v.(map[string]any)
		if issue["code"] != "flow.node_reality_check_failed" {
			continue
		}
		id := stringVal(issue["block_id"])
		if parent, _, pooled := strings.Cut(id, "/pool/"); pooled && validDirectBlockID(id) {
			issue["block_id"] = parent
			changed = true
		}
	}
	if changed {
		if updated, err := json.Marshal(doc); err == nil {
			return updated
		}
	}
	return raw
}

func loadLatestCompilePlanJSON(ctx context.Context, db *sql.DB, project, flow string) ([]byte, bool) {
	var raw string
	err := db.QueryRowContext(ctx, `SELECT p.summary_json::text FROM connection_bundles b
 JOIN flow_compile_plans p ON p.bundle_id=b.id
 WHERE b.id=$1 AND b.project_id=$2 AND (coalesce(b.draft_version_id,'')='' OR p.version_id=b.draft_version_id)
 ORDER BY p.created_at DESC LIMIT 1`, flow, project).Scan(&raw)
	if err != nil || strings.TrimSpace(raw) == "" {
		return nil, false
	}
	var cached struct {
		Compiler     string              `json:"compiler"`
		Configurator flowconfig.Settings `json:"configurator"`
	}
	if json.Unmarshal([]byte(raw), &cached) != nil {
		return nil, false
	}
	if cached.Compiler == "direct-go" {
		current, _, err := flowconfig.Load(ctx, db, flow)
		if err != nil || cached.Configurator != current {
			return nil, false
		}
	}
	// Older direct plans have no node measurements. Never display their empty
	// preflight as a successful loopback check.
	var old realityPlan
	if json.Unmarshal([]byte(raw), &old) == nil && len(old.Reality.Targets) == 0 {
		if targets := old.directLoopbacks(); len(targets) > 0 {
			var doc map[string]any
			if json.Unmarshal([]byte(raw), &doc) == nil {
				setDirectRealityResults(doc, resultStates(targets, "node_check_required"))
				updated, err := json.Marshal(doc)
				return updated, err == nil
			}
		}
	}
	// Ensure legacy plans with stale panel-side loopback/UFW errors don't leak through on GET.
	var plan compiledPlanDoc
	if json.Unmarshal([]byte(raw), &plan) == nil {
		if strings.Contains(raw, `"flow.reality_target_preflight_failed"`) || strings.Contains(raw, `"will_open"`) || strings.Contains(raw, `"flow.firewall_preflight_failed"`) {
			ufwOpen := func(nodeID string, port int, srcIP string) bool {
				return isPortOpenInUFW(ctx, db, nodeID, port, []string{srcIP})
			}
			if rewritten, changed, rErr := rewriteSharedTransitPlanJSON([]byte(raw), plan, ufwOpen); rErr == nil && changed {
				return rewritten, true
			}
		}
	}
	return []byte(raw), true
}

type dcBundle struct {
	ID               string
	Name             string
	DisplayName      string
	Mode             string
	Status           string
	ProjectID        string
	DraftVersionID   string
	InternalSquadID  string
	BalancerSettings map[string]any
}

type dcBlock struct {
	ID        string         `json:"id"`
	BundleID  string         `json:"bundle_id,omitempty"`
	GraphID   string         `json:"graph_id,omitempty"`
	Type      string         `json:"type"`
	PositionX float64        `json:"position_x"`
	PositionY float64        `json:"position_y"`
	Status    string         `json:"status"`
	Data      map[string]any `json:"data"`
}

type dcEdge struct {
	ID            string         `json:"id"`
	BundleID      string         `json:"bundle_id,omitempty"`
	GraphID       string         `json:"graph_id,omitempty"`
	SourceBlockID string         `json:"source_block_id"`
	TargetBlockID string         `json:"target_block_id"`
	EdgeType      string         `json:"edge_type"`
	Priority      int            `json:"priority"`
	Condition     map[string]any `json:"condition"`
}

type dcPool struct {
	ID      string
	Name    string
	Policy  map[string]any
	Blocks  []dcBlock
	Edges   []dcEdge
	Members map[string]dcPoolMember
}

type dcPoolMember struct {
	NodeID   string
	Enabled  bool
	Drained  bool
	Priority int
	Weight   int
}

type dcCompileInput struct {
	Configurator flowconfig.Settings
	Bundle       dcBundle
	GraphID      string
	Blocks       []dcBlock
	Edges        []dcEdge
	Pools        map[string]dcPool
	Nodes        map[string]nodeMeta
}

func (s *LocalReality) compileFlowFromDB(r *http.Request, read Reader, project, flow string) ([]byte, bool, error) {
	ctx, db := r.Context(), s.Database
	in, ok, err := loadDirectCompileInput(ctx, db, project, flow)
	if err != nil || !ok {
		return nil, ok, err
	}
	doc, supported, err := buildDirectCompilePlan(in)
	if !supported || err != nil {
		return nil, supported, err
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return nil, true, err
	}
	var p realityPlan
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, true, err
	}
	if targets := p.directLoopbacks(); len(targets) > 0 {
		results := resultStates(targets, "node_check_required")
		if r.Method == http.MethodPost {
			results = s.checkDirectTargets(r, read, p, targets)
		}
		setDirectRealityResults(doc, results)
		raw, err = json.Marshal(doc)
		if err != nil {
			return nil, true, err
		}
	}
	planID := stringVal(doc["id"])
	status := stringVal(doc["status"])
	issues, _ := doc["issues"].([]map[string]any)
	errs := make([]map[string]any, 0)
	warns := make([]map[string]any, 0)
	for _, iss := range issues {
		switch stringVal(iss["severity"]) {
		case "error":
			errs = append(errs, iss)
		case "warning":
			warns = append(warns, iss)
		}
	}
	errsJSON, _ := json.Marshal(errs)
	warnsJSON, _ := json.Marshal(warns)

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, true, fmt.Errorf("begin compile tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO flow_compile_plans (id, bundle_id, version_id, status, summary_json, diff_json, warnings_json, errors_json, created_at)
		VALUES ($1, $2, $3, $4, $5::jsonb, '{}'::jsonb, $6::jsonb, $7::jsonb, now())`,
		planID, in.Bundle.ID, in.Bundle.DraftVersionID, status, string(raw), string(warnsJSON), string(errsJSON),
	); err != nil {
		return nil, true, fmt.Errorf("insert flow_compile_plans: %w", err)
	}
	if status == "compiled" {
		_, _ = tx.ExecContext(ctx, `
			UPDATE connection_bundles
			SET status = CASE WHEN status = 'draft' THEN 'ready_to_apply' ELSE status END,
			    updated_at = now()
			WHERE id = $1 AND project_id = $2`,
			in.Bundle.ID, project,
		)
	}
	if err := tx.Commit(); err != nil {
		return nil, true, fmt.Errorf("commit compile plan: %w", err)
	}
	return raw, true, nil
}

// A loopback address belongs to the node assigned to this inbound.
func (p realityPlan) directLoopbacks() []localSelection {
	var out []localSelection
	for _, pr := range p.Profiles {
		for _, in := range pr.Body.Inbounds {
			if in.Stream.Security != "reality" {
				continue
			}
			host, portText, err := net.SplitHostPort(in.Stream.Reality.Target)
			if err != nil {
				continue
			}
			ip, ipErr := netip.ParseAddr(host)
			if strings.EqualFold(strings.TrimSuffix(host, "."), "localhost") {
				ip = netip.AddrFrom4([4]byte{127, 0, 0, 1})
			} else if ipErr != nil || !ip.Unmap().IsLoopback() {
				continue
			}
			port, err := strconv.ParseUint(portText, 10, 16)
			target := localTarget{Address: in.Stream.Reality.Target, SNI: firstNonEmpty(in.Stream.Reality.Names...), Fingerprint: pr.Fingerprints[in.Tag], Limit: 8192}
			if err == nil && port > 0 {
				target.Address = netip.AddrPortFrom(ip.Unmap(), uint16(port)).String()
			}
			if target.Fingerprint == "" {
				target.Fingerprint = "chrome"
			}
			nodes := pr.Nodes[in.Tag]
			if len(nodes) == 0 {
				nodes = []string{""}
			}
			for _, node := range nodes {
				t := localSelection{Node: node, Block: pr.Block[in.Tag], Target: target}
				if p.Compiler == "direct-go" && pr.Role == "transit" && p.Configurator.Mode == ConfiguratorModeInjectHosts &&
					pr.Body.exitPair(in, t, pr.Nodes, pr.Block) {
					t.mergedPort = in.Port
				}
				out = append(out, t)
			}
		}
	}
	return out
}

// A pool member is identified by its canvas block and its own pool block.
// The composite key is local to the compiler, never a node ID or a URL path.
func validDirectBlockID(id string) bool {
	parent, member, pooled := strings.Cut(id, "/pool/")
	return identifier.MatchString(parent) && (!pooled || identifier.MatchString(member))
}

func (s *LocalReality) checkDirectTargets(r *http.Request, read Reader, p realityPlan, targets []localSelection) []nodeResult {
	if len(targets) > 32 || !nativeWrite(r) || authorize(r, read, "nodes.operate") != http.StatusOK {
		return resultStates(targets, "node_check_required")
	}
	for _, t := range targets {
		_, local := parseLoopbackAddrPort(t.Target.Address)
		if !local || !identifier.MatchString(t.Node) || !validDirectBlockID(t.Block) || !localName.MatchString(t.Target.SNI) || len(t.Target.SNI) > 253 || !slices.Contains([]string{"chrome", "firefox", "safari", "ios", "edge", "android"}, t.Target.Fingerprint) {
			return resultStates(targets, "node_check_required")
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 40*time.Second)
	defer cancel()
	targets = slices.Clone(targets)
	if err := s.resolveExitTargets(ctx, p.Project, targets); err != nil {
		log.Printf("direct-compile read exit profile flow=%s: %v", p.Flow, err)
		return resultStates(targets, "profile_unavailable")
	}
	return s.probePlan(r.WithContext(ctx), read, p, targets)
}

func setDirectRealityResults(doc map[string]any, results []nodeResult) {
	entries := make([]map[string]any, 0, len(results))
	// The draft compiler produces typed slices. Legacy persisted documents are
	// decoded with ordinary JSON types, so preserve existing issues in both cases.
	issues, typed := doc["issues"].([]map[string]any)
	if !typed {
		for _, item := range sliceAny(doc["issues"]) {
			if issue, ok := item.(map[string]any); ok {
				issues = append(issues, issue)
			}
		}
	}
	status := "ready"
	for _, result := range results {
		t := result.target
		state := result.state
		if state == "planned_ready" {
			state = "listener_missing"
		}
		entry := map[string]any{"target": t.Target.Address, "server_name": t.Target.SNI, "fingerprint": t.Target.Fingerprint, "block_ids": []string{t.Block}, "node_id": t.Node, "status": state, "message": nodeReasons[state]}
		if t.Name != "" {
			entry["node_name"] = t.Name
		}
		if t.configuredTarget != "" {
			entry["configured_target"] = t.configuredTarget
		}
		if result.job != "" {
			entry["probe_source"] = "node"
		}
		if state == "ready" {
			entry["largest_server_record_bytes"] = result.largest
			entry["server_record_limit_bytes"] = t.Target.Limit
		} else {
			status = "blocked"
			doc["status"] = "failed"
			// The panel-side issue text claims a TLS handshake was attempted
			// from Core, even for an unmeasured, node-local target.
			canvasID, _, _ := strings.Cut(t.Block, "/pool/")
			issues = append(issues, map[string]any{"code": "flow.node_reality_check_failed", "message": nodeRealityMessage(t.Target.SNI, state), "severity": "error", "field": "reality.dest", "block_id": canvasID, "params": entry})
		}
		entries = append(entries, entry)
	}
	doc["issues"] = issues
	doc["reality_preflight"] = map[string]any{"status": status, "targets": entries}
	if status == "ready" {
		doc["local_reality_checked_at"] = time.Now().UTC()
	} else {
		delete(doc, "local_reality_checked_at")
	}
}

func loadDirectCompileInput(ctx context.Context, db *sql.DB, project, flow string) (dcCompileInput, bool, error) {
	var in dcCompileInput
	var balRaw string
	err := db.QueryRowContext(ctx, `
		SELECT id, name, coalesce(display_name,''), coalesce(mode,'standalone'), coalesce(status,'draft'),
		       project_id, coalesce(draft_version_id,''), coalesce(internal_squad_id,''),
		       coalesce(balancer_settings_json::text, '{}')
		FROM connection_bundles
		WHERE id=$1 AND project_id=$2`,
		flow, project,
	).Scan(
		&in.Bundle.ID, &in.Bundle.Name, &in.Bundle.DisplayName, &in.Bundle.Mode, &in.Bundle.Status,
		&in.Bundle.ProjectID, &in.Bundle.DraftVersionID, &in.Bundle.InternalSquadID, &balRaw,
	)
	if err != nil {
		return in, false, nil
	}
	if in.Bundle.DraftVersionID == "" {
		return in, false, nil
	}
	in.Configurator, _, err = flowconfig.Load(ctx, db, flow)
	if err != nil {
		return in, true, fmt.Errorf("read flow configurator: %w", err)
	}
	in.Bundle.BalancerSettings = map[string]any{}
	if balRaw != "" && balRaw != "{}" {
		_ = json.Unmarshal([]byte(balRaw), &in.Bundle.BalancerSettings)
	}

	// Load draft graph ID.
	err = db.QueryRowContext(ctx,
		`SELECT id FROM flow_graphs WHERE bundle_id=$1 AND version_id=$2 ORDER BY updated_at DESC LIMIT 1`,
		flow, in.Bundle.DraftVersionID,
	).Scan(&in.GraphID)
	if err != nil {
		err = db.QueryRowContext(ctx,
			`SELECT id FROM flow_graphs WHERE bundle_id=$1 ORDER BY updated_at DESC LIMIT 1`,
			flow,
		).Scan(&in.GraphID)
		if err != nil {
			return in, false, nil
		}
	}

	// Load blocks.
	bRows, err := db.QueryContext(ctx, `
		SELECT id, type, position_x, position_y, coalesce(status,'ok'), coalesce(data_json::text,'{}')
		FROM flow_blocks WHERE graph_id=$1 ORDER BY id ASC`, in.GraphID)
	if err != nil {
		return in, false, err
	}
	defer bRows.Close()
	poolIDs := map[string]bool{}
	for bRows.Next() {
		var blk dcBlock
		var dataRaw string
		if err := bRows.Scan(&blk.ID, &blk.Type, &blk.PositionX, &blk.PositionY, &blk.Status, &dataRaw); err != nil {
			return in, false, err
		}
		blk.BundleID = flow
		blk.GraphID = in.GraphID
		blk.Data = map[string]any{}
		_ = json.Unmarshal([]byte(dataRaw), &blk.Data)
		in.Blocks = append(in.Blocks, blk)
		if gid := strings.TrimSpace(stringVal(blk.Data["node_group_id"])); gid != "" {
			poolIDs[gid] = true
		}
	}
	if len(in.Blocks) == 0 {
		return in, false, nil
	}

	// Load edges.
	eRows, err := db.QueryContext(ctx, `
		SELECT id, source_block_id, target_block_id, coalesce(edge_type,'flow'),
		       coalesce((condition_json->>'priority')::int, 100), coalesce(condition_json::text,'{}')
		FROM flow_edges WHERE graph_id=$1 ORDER BY id ASC`, in.GraphID)
	if err != nil {
		return in, false, err
	}
	defer eRows.Close()
	for eRows.Next() {
		var edge dcEdge
		var condRaw string
		if err := eRows.Scan(&edge.ID, &edge.SourceBlockID, &edge.TargetBlockID, &edge.EdgeType, &edge.Priority, &condRaw); err != nil {
			return in, false, err
		}
		edge.BundleID = flow
		edge.GraphID = in.GraphID
		edge.Condition = map[string]any{}
		_ = json.Unmarshal([]byte(condRaw), &edge.Condition)
		in.Edges = append(in.Edges, edge)
	}

	// Load referenced transit pools.
	in.Pools = map[string]dcPool{}
	for gid := range poolIDs {
		var p dcPool
		var polRaw, gRaw string
		if err := db.QueryRowContext(ctx, `
			SELECT id, name, coalesce(policy_json::text,'{}'), coalesce(graph_json::text,'{}')
			FROM node_groups WHERE id=$1`, gid,
		).Scan(&p.ID, &p.Name, &polRaw, &gRaw); err != nil {
			return in, false, nil
		}
		p.Policy = map[string]any{}
		_ = json.Unmarshal([]byte(polRaw), &p.Policy)
		var graphDoc struct {
			Blocks []dcBlock `json:"blocks"`
			Edges  []dcEdge  `json:"edges"`
		}
		if gRaw != "" && gRaw != "{}" {
			_ = json.Unmarshal([]byte(gRaw), &graphDoc)
		}
		p.Blocks = graphDoc.Blocks
		p.Edges = graphDoc.Edges
		p.Members = map[string]dcPoolMember{}
		mRows, err := db.QueryContext(ctx, `
			SELECT node_id, enabled, drained, priority, weight
			FROM node_group_members WHERE group_id=$1`, gid)
		if err == nil {
			for mRows.Next() {
				var m dcPoolMember
				if mRows.Scan(&m.NodeID, &m.Enabled, &m.Drained, &m.Priority, &m.Weight) == nil {
					p.Members[m.NodeID] = m
				}
			}
			_ = mRows.Close()
		}
		in.Pools[gid] = p
	}

	nodes, err := loadProjectNodes(ctx, db, project)
	if err != nil {
		return in, false, err
	}
	in.Nodes = nodes
	return in, true, nil
}

func dcShortHash(parts ...string) string {
	h := sha256.New()
	for i, p := range parts {
		if i > 0 {
			h.Write([]byte{0})
		}
		h.Write([]byte(p))
	}
	return hex.EncodeToString(h.Sum(nil))[:8]
}

func dcPrefix12(s string) string {
	if len(s) <= 12 {
		return s
	}
	return s[:12]
}

func dcRandomHex16() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func buildDirectCompilePlan(in dcCompileInput) (map[string]any, bool, error) {
	// Verify all top-level and pool block types are supported.
	blocksByID := map[string]dcBlock{}
	var entryBlocks []dcBlock
	var internetBlockID string
	for _, b := range in.Blocks {
		switch b.Type {
		case "gateway_root", "entry_node", "transit_node", "internet", "warp":
		default:
			return nil, false, nil
		}
		blocksByID[b.ID] = b
		if b.Type == "entry_node" {
			entryBlocks = append(entryBlocks, b)
		}
		if b.Type == "internet" && internetBlockID == "" {
			internetBlockID = b.ID
		}
	}
	if len(entryBlocks) == 0 {
		return nil, false, nil
	}
	for _, pool := range in.Pools {
		for _, pb := range pool.Blocks {
			switch pb.Type {
			case "gateway_root", "pool_output", "transit_node", "warp", "internet":
			default:
				return nil, false, nil
			}
		}
	}

	issues := make([]map[string]any, 0)
	if in.Bundle.Mode == "balanced" && len(entryBlocks) == 1 {
		issues = append(issues, map[string]any{
			"code":     "balanced.single_entry",
			"severity": "info",
			"params":   map[string]any{"entry_count": 1},
			"message":  "Balanced gateway has only one entry node — the topology will still create 1 Balancer Host + 1 Target Host + 1 Xray JSON balancer config. Add more entry nodes later for real balancing.",
		})
	}

	bundleShort := in.Bundle.ID
	if len(bundleShort) > 8 {
		bundleShort = bundleShort[:8]
	}

	// Build entry inbounds and track entry nodes.
	entryInbounds := make([]map[string]any, 0, len(entryBlocks))
	entryNodeSet := map[string]bool{}
	entryNodeIDs := make([]string, 0)
	entryInboundNodeIDs := map[string][]string{}
	entryInboundBlockIDs := map[string]string{}
	entryFingerprints := map[string]string{}
	entryBlockTag := map[string]string{}
	entryDomainStrategy := "IPIfNonMatch"

	for _, eb := range entryBlocks {
		nids := sliceStrings(eb.Data["assigned_node_ids"])
		activeNids := make([]string, 0, len(nids))
		for _, nid := range nids {
			if _, exists := in.Nodes[nid]; exists {
				activeNids = append(activeNids, nid)
				if !entryNodeSet[nid] {
					entryNodeSet[nid] = true
					entryNodeIDs = append(entryNodeIDs, nid)
				}
			}
		}
		if len(activeNids) == 0 {
			issues = append(issues, map[string]any{
				"code":     "flow.entry_no_nodes",
				"severity": "error",
				"block_id": eb.ID,
				"message":  "На входном блоке не назначена ни одна активная нода.",
			})
			continue
		}
		if rt, _ := eb.Data["routing"].(map[string]any); rt != nil {
			if ds := strings.TrimSpace(stringVal(rt["domainStrategy"])); ds != "" {
				entryDomainStrategy = ds
			}
		}
		tag := fmt.Sprintf("entry-%s-%s", dcPrefix12(eb.ID), dcShortHash(in.Bundle.ID, eb.ID))
		entryBlockTag[eb.ID] = tag
		entryInboundNodeIDs[tag] = activeNids
		entryInboundBlockIDs[tag] = eb.ID

		inb, fp := buildEntryInbound(tag, eb.Data, in.Nodes[activeNids[0]], in.Configurator.Fingerprint)
		entryInbounds = append(entryInbounds, inb)
		if fp != "" {
			entryFingerprints[tag] = fp
		}
	}

	// Expand all transit_node blocks (pool-backed or direct) into entry outbounds,
	// entry balancers, and transit profile inbounds/outbounds/rules.
	entryOutbounds := []map[string]any{
		{
			"tag":      "DIRECT",
			"protocol": "freedom",
			"settings": map[string]any{"domainStrategy": "ForceIPv4"},
		},
	}
	entryOutboundNodeIDs := map[string][]string{}
	entryOutboundBlockIDs := map[string]string{}
	if internetBlockID != "" {
		entryOutboundBlockIDs["DIRECT"] = internetBlockID
	}
	entryBalancers := make([]map[string]any, 0)
	entryObsSelectors := make([]string, 0)
	needFailClosed := false

	transitNodeSet := map[string]bool{}
	transitNodeIDs := make([]string, 0)
	transitInbounds := make([]map[string]any, 0)
	transitInboundNodeIDs := map[string][]string{}
	transitInboundBlockIDs := map[string]string{}
	transitFingerprints := map[string]string{}
	transitOutbounds := []map[string]any{
		{
			"tag":      "DIRECT",
			"protocol": "freedom",
			"settings": map[string]any{"domainStrategy": "ForceIPv4"},
		},
	}
	transitOutboundBlockIDs := map[string]string{}
	if internetBlockID != "" {
		transitOutboundBlockIDs["DIRECT"] = internetBlockID
	}
	transitDispatchRules := make([]map[string]any, 0)
	transitForwardRules := make([]map[string]any, 0)
	warpRequiredOnNodes := make([]map[string]any, 0)

	// Map top-level transit block ID -> balancer tag (or direct outbound tag) on entry.
	blockToBalancerTag := map[string]string{}
	blockToDirectOutbound := map[string]string{}
	var firstPoolPolicy map[string]any

	for _, blk := range in.Blocks {
		if blk.Type != "transit_node" {
			continue
		}
		assignMode := strings.TrimSpace(stringVal(blk.Data["assignment_mode"]))
		groupID := strings.TrimSpace(stringVal(blk.Data["node_group_id"]))

		type expandedTransit struct {
			compositeID string
			nodeID      string
			data        map[string]any
			warpBlock   *dcBlock
			warpCompID  string
		}
		var expanded []expandedTransit
		var poolPolicy map[string]any

		if assignMode == "node_group" && groupID != "" {
			pool, ok := in.Pools[groupID]
			if !ok {
				issues = append(issues, map[string]any{
					"code":     "flow.pool_not_found",
					"severity": "error",
					"block_id": blk.ID,
					"message":  "Выбранный транзитный пул не найден.",
				})
				continue
			}
			poolPolicy = pool.Policy
			if firstPoolPolicy == nil {
				firstPoolPolicy = poolPolicy
			}
			poolBlocksByID := map[string]dcBlock{}
			for _, pb := range pool.Blocks {
				poolBlocksByID[pb.ID] = pb
			}
			// Sort pool blocks deterministically by ID.
			sortedPoolBlocks := append([]dcBlock(nil), pool.Blocks...)
			sort.Slice(sortedPoolBlocks, func(i, j int) bool { return sortedPoolBlocks[i].ID < sortedPoolBlocks[j].ID })
			for _, pb := range sortedPoolBlocks {
				if pb.Type != "transit_node" {
					continue
				}
				// Find downstream warp block in pool graph (if any).
				var warpBlk *dcBlock
				for _, pe := range pool.Edges {
					if pe.SourceBlockID == pb.ID {
						if tgt, ok := poolBlocksByID[pe.TargetBlockID]; ok && tgt.Type == "warp" {
							copyBlk := tgt
							warpBlk = &copyBlk
							break
						}
					}
				}
				for _, nid := range sliceStrings(pb.Data["assigned_node_ids"]) {
					if _, exists := in.Nodes[nid]; !exists {
						continue
					}
					if len(pool.Members) > 0 {
						if mem, has := pool.Members[nid]; has && (!mem.Enabled || mem.Drained) {
							continue
						}
					}
					compID := blk.ID + "/pool/" + pb.ID
					warpCompID := ""
					if warpBlk != nil {
						warpCompID = blk.ID + "/pool/" + warpBlk.ID
					}
					expanded = append(expanded, expandedTransit{
						compositeID: compID,
						nodeID:      nid,
						data:        pb.Data,
						warpBlock:   warpBlk,
						warpCompID:  warpCompID,
					})
				}
			}
		} else {
			// Direct transit_node placed on the Flow canvas without a pool.
			var warpBlk *dcBlock
			for _, e := range in.Edges {
				if e.SourceBlockID == blk.ID {
					if tgt, ok := blocksByID[e.TargetBlockID]; ok && tgt.Type == "warp" {
						copyBlk := tgt
						warpBlk = &copyBlk
						break
					}
				}
			}
			for _, nid := range sliceStrings(blk.Data["assigned_node_ids"]) {
				if _, exists := in.Nodes[nid]; !exists {
					continue
				}
				warpCompID := ""
				if warpBlk != nil {
					warpCompID = warpBlk.ID
				}
				expanded = append(expanded, expandedTransit{
					compositeID: blk.ID,
					nodeID:      nid,
					data:        blk.Data,
					warpBlock:   warpBlk,
					warpCompID:  warpCompID,
				})
			}
		}

		if len(expanded) == 0 {
			issues = append(issues, map[string]any{
				"code":     "flow.transit_no_nodes",
				"severity": "error",
				"block_id": blk.ID,
				"message":  "В транзитном блоке/пуле нет ни одной активной ноды.",
			})
			continue
		}

		selectorTags := make([]string, 0, len(expanded))
		warpAdded := map[string]bool{}

		for _, ex := range expanded {
			node := in.Nodes[ex.nodeID]
			if !transitNodeSet[ex.nodeID] {
				transitNodeSet[ex.nodeID] = true
				transitNodeIDs = append(transitNodeIDs, ex.nodeID)
			}
			memberOutTag := fmt.Sprintf("transit-member-%s-%s", dcPrefix12(blk.ID), dcShortHash(in.Bundle.ID, "member", ex.compositeID, ex.nodeID))
			transitInTag := fmt.Sprintf("transit-%s-%s", dcPrefix12(blk.ID), dcShortHash(in.Bundle.ID, "inbound", ex.compositeID, ex.nodeID))

			outObj, inbObj, fp := buildTransitPair(memberOutTag, transitInTag, ex.data, node, in.Configurator.Fingerprint)
			entryOutbounds = append(entryOutbounds, outObj)
			entryOutboundNodeIDs[memberOutTag] = []string{ex.nodeID}
			entryOutboundBlockIDs[memberOutTag] = ex.compositeID
			selectorTags = append(selectorTags, memberOutTag)
			entryObsSelectors = append(entryObsSelectors, memberOutTag)

			transitInbounds = append(transitInbounds, inbObj)
			transitInboundNodeIDs[transitInTag] = []string{ex.nodeID}
			transitInboundBlockIDs[transitInTag] = ex.compositeID
			if fp != "" {
				transitFingerprints[transitInTag] = fp
			}

			if ex.warpBlock != nil {
				warpBase := fmt.Sprintf("warp-%s-%s", dcPrefix12(blk.ID), dcShortHash(in.Bundle.ID, "warp", ex.warpCompID))
				if !warpAdded[warpBase] {
					warpAdded[warpBase] = true
					wOuts, wRules, wReq := buildWarpArtifacts(warpBase, ex.warpCompID, ex.nodeID, ex.warpBlock.Data)
					transitOutbounds = append(transitOutbounds, wOuts...)
					transitDispatchRules = append(transitDispatchRules, wRules...)
					for _, wo := range wOuts {
						if t := stringVal(wo["tag"]); t != "" {
							transitOutboundBlockIDs[t] = ex.warpCompID
							entryOutboundBlockIDs[t] = ex.warpCompID
						}
					}
					warpRequiredOnNodes = append(warpRequiredOnNodes, wReq)
				}
				transitForwardRules = append(transitForwardRules, map[string]any{
					"type":        "field",
					"network":     "tcp,udp",
					"inboundTag":  []string{transitInTag},
					"outboundTag": warpBase,
				})
			} else {
				transitForwardRules = append(transitForwardRules, map[string]any{
					"type":        "field",
					"inboundTag":  []string{transitInTag},
					"outboundTag": "DIRECT",
				})
			}
		}

		if assignMode == "node_group" || len(selectorTags) > 1 {
			balTag := fmt.Sprintf("pool-selector-%s-%s", dcPrefix12(blk.ID), dcShortHash(in.Bundle.ID, "pool", blk.ID))
			blockToBalancerTag[blk.ID] = balTag
			strategyType := strings.TrimSpace(stringVal(poolPolicy["strategy"]))
			if strategyType == "" {
				strategyType = "leastPing"
			}
			failureMode := strings.TrimSpace(stringVal(poolPolicy["failure_mode"]))
			// Guard 1-member leastLoad deadlocks (matching flow-78 safety fix).
			if len(selectorTags) <= 1 && strategyType == "leastLoad" {
				strategyType = "leastPing"
			}
			stratObj := map[string]any{"type": strategyType}
			if strategyType == "leastLoad" {
				stratObj["settings"] = map[string]any{
					"maxRTT":    "1s",
					"expected":  1,
					"baselines": []string{"1s"},
					"tolerance": 0.01,
				}
			}
			bal := map[string]any{
				"tag":      balTag,
				"selector": selectorTags,
				"strategy": stratObj,
			}
			if failureMode == "fail_closed" && len(selectorTags) > 1 {
				bal["fallbackTag"] = "AXOTTLE_FAIL_CLOSED"
				needFailClosed = true
			}
			entryBalancers = append(entryBalancers, bal)
		} else {
			blockToDirectOutbound[blk.ID] = selectorTags[0]
		}
	}

	if needFailClosed {
		entryOutbounds = append(entryOutbounds, map[string]any{
			"tag":      "AXOTTLE_FAIL_CLOSED",
			"protocol": "blackhole",
		})
	}

	// Build entry routing rules from edges leaving entry blocks, sorted by priority DESC.
	entryEdges := make([]dcEdge, 0)
	for _, e := range in.Edges {
		if _, isEntry := entryBlockTag[e.SourceBlockID]; isEntry {
			entryEdges = append(entryEdges, e)
		}
	}
	sort.SliceStable(entryEdges, func(i, j int) bool {
		if entryEdges[i].Priority != entryEdges[j].Priority {
			return entryEdges[i].Priority > entryEdges[j].Priority
		}
		mi := stringVal(entryEdges[i].Condition["route_mode"])
		mj := stringVal(entryEdges[j].Condition["route_mode"])
		if (mi == "conditions") != (mj == "conditions") {
			return mi == "conditions"
		}
		return entryEdges[i].ID < entryEdges[j].ID
	})

	entryRules := make([]map[string]any, 0, len(entryEdges))
	for _, e := range entryEdges {
		inTag := entryBlockTag[e.SourceBlockID]
		rule := map[string]any{
			"type":       "field",
			"inboundTag": []string{inTag},
		}
		if balTag, ok := blockToBalancerTag[e.TargetBlockID]; ok {
			rule["balancerTag"] = balTag
		} else if outTag, ok := blockToDirectOutbound[e.TargetBlockID]; ok {
			rule["outboundTag"] = outTag
		} else if tgt, ok := blocksByID[e.TargetBlockID]; ok && tgt.Type == "internet" {
			rule["outboundTag"] = "DIRECT"
		} else {
			continue
		}

		mode := strings.TrimSpace(stringVal(e.Condition["route_mode"]))
		appliedConds := applyEdgeConditions(rule, e.Condition)
		if mode != "conditions" || !appliedConds {
			rule["network"] = "tcp,udp"
		}
		entryRules = append(entryRules, rule)
	}

	// Build burstObservatory for entry profile, honoring bundle.BalancerSettings.
	pingCfg := buildEntryPingConfig(in.Bundle.BalancerSettings, firstPoolPolicy)

	entryBody := map[string]any{
		"log":       map[string]any{"loglevel": "info"},
		"inbounds":  entryInbounds,
		"outbounds": entryOutbounds,
		"routing": map[string]any{
			"domainStrategy": entryDomainStrategy,
			"rules":          entryRules,
			"balancers":      entryBalancers,
		},
	}
	if len(entryObsSelectors) > 0 {
		entryBody["burstObservatory"] = map[string]any{
			"subjectSelector": entryObsSelectors,
			"pingConfig":      pingCfg,
		}
	}

	profiles := []map[string]any{
		{
			"name":                        fmt.Sprintf("axottle-cu-%s-entry", bundleShort),
			"role":                        "entry",
			"node_ids":                    entryNodeIDs,
			"inbound_node_ids":            entryInboundNodeIDs,
			"inbound_block_ids":           entryInboundBlockIDs,
			"outbound_node_ids":           entryOutboundNodeIDs,
			"outbound_block_ids":          entryOutboundBlockIDs,
			"inbound_client_fingerprints": entryFingerprints,
			"body":                        entryBody,
		},
	}

	if len(transitInbounds) > 0 {
		transitRules := make([]map[string]any, 0, len(transitDispatchRules)+len(transitForwardRules))
		transitRules = append(transitRules, transitDispatchRules...)
		transitRules = append(transitRules, transitForwardRules...)

		transitBody := map[string]any{
			"log":       map[string]any{"loglevel": "info"},
			"inbounds":  transitInbounds,
			"outbounds": transitOutbounds,
			"routing": map[string]any{
				"domainStrategy": "IPIfNonMatch",
				"rules":          transitRules,
			},
		}
		profiles = append(profiles, map[string]any{
			"name":                        fmt.Sprintf("axottle-cu-%s-transit", bundleShort),
			"role":                        "transit",
			"node_ids":                    transitNodeIDs,
			"inbound_node_ids":            transitInboundNodeIDs,
			"inbound_block_ids":           transitInboundBlockIDs,
			"outbound_node_ids":           nil,
			"outbound_block_ids":          transitOutboundBlockIDs,
			"inbound_client_fingerprints": transitFingerprints,
			"body":                        transitBody,
		})
	}

	// Build node_members summary.
	nodeMembers := make([]map[string]any, 0, len(entryNodeIDs)+len(transitNodeIDs))
	for _, nid := range entryNodeIDs {
		nodeMembers = append(nodeMembers, map[string]any{
			"node_id":                 nid,
			"flow_role":               "entry",
			"generated_profile_role":  "entry",
			"priority":                0,
			"weight":                  100,
			"visible_in_subscription": true,
		})
	}
	for _, nid := range transitNodeIDs {
		nodeMembers = append(nodeMembers, map[string]any{
			"node_id":                 nid,
			"flow_role":               "transit",
			"generated_profile_role":  "transit",
			"priority":                0,
			"weight":                  100,
			"visible_in_subscription": true,
		})
	}

	// Compute deterministic revision hash over compiled profiles + bundle metadata.
	revBytes, _ := json.Marshal(map[string]any{
		"configurator":      in.Configurator,
		"bundle_id":         in.Bundle.ID,
		"version_id":        in.Bundle.DraftVersionID,
		"mode":              in.Bundle.Mode,
		"balancer_settings": in.Bundle.BalancerSettings,
		"profiles":          profiles,
	})
	revSum := sha256.Sum256(revBytes)
	revision := hex.EncodeToString(revSum[:])

	status := "compiled"
	for _, iss := range issues {
		if stringVal(iss["severity"]) == "error" {
			status = "failed"
			break
		}
	}

	displayName := in.Bundle.DisplayName
	if displayName == "" {
		displayName = in.Bundle.Name
	}

	doc := map[string]any{
		"id":                     dcRandomHex16(),
		"compiler":               "direct-go",
		"configurator":           in.Configurator,
		"revision":               revision,
		"bundle_id":              in.Bundle.ID,
		"version_id":             in.Bundle.DraftVersionID,
		"project_id":             in.Bundle.ProjectID,
		"mode":                   in.Bundle.Mode,
		"status":                 status,
		"created_at":             time.Now().UTC().Format(time.RFC3339Nano),
		"issues":                 issues,
		"profiles":               profiles,
		"node_members":           nodeMembers,
		"warp_required_on_nodes": warpRequiredOnNodes,
		"bundle_snapshot": map[string]any{
			"name":              in.Bundle.Name,
			"display_name":      displayName,
			"internal_squad_id": in.Bundle.InternalSquadID,
			"balancer_settings": in.Bundle.BalancerSettings,
		},
		"graph_snapshot": map[string]any{
			"blocks": in.Blocks,
			"edges":  in.Edges,
			"layout": map[string]any{},
		},
		"dns_preflight": map[string]any{
			"status": "ready",
		},
		"reality_preflight": map[string]any{
			"status":  "ready",
			"targets": []any{},
		},
		"firewall_preflight": map[string]any{
			"status": "ready",
			"rules":  []any{},
		},
	}

	if in.Bundle.Mode == "balanced" {
		doc["balancer_template"] = buildBalancerTemplateSummary(in.Bundle, bundleShort)
	}

	return doc, true, nil
}

func buildEntryInbound(tag string, data map[string]any, node nodeMeta, override string) (map[string]any, string) {
	protocol := strings.ToLower(strings.TrimSpace(stringVal(data["protocol"])))
	if protocol == "" {
		protocol = "vless"
	}
	port := 443
	listen := "0.0.0.0"
	if adv, _ := data["advanced"].(map[string]any); adv != nil {
		if p := intVal(adv["port"]); p > 0 {
			port = p
		}
		if l := strings.TrimSpace(stringVal(adv["listen"])); l != "" {
			listen = l
		}
	}
	flow := strings.TrimSpace(stringVal(data["flow"]))
	network := normalizeCompileNetwork(stringVal(data["transport"]))
	if network != "raw" {
		flow = ""
	}
	client := map[string]any{
		"id":    "<auto>",
		"email": "<entry>@axottle",
	}
	if flow != "" {
		client["flow"] = flow
	}

	sniffing := map[string]any{
		"enabled":      true,
		"routeOnly":    false,
		"destOverride": []string{"http", "tls", "quic"},
		"metadataOnly": false,
	}
	if sn, _ := data["sniffing"].(map[string]any); sn != nil {
		if v, ok := sn["enabled"].(bool); ok {
			sniffing["enabled"] = v
		}
		if v, ok := sn["routeOnly"].(bool); ok {
			sniffing["routeOnly"] = v
		}
		if v, ok := sn["metadataOnly"].(bool); ok {
			sniffing["metadataOnly"] = v
		}
		if ov := sliceStrings(sn["destOverride"]); len(ov) > 0 {
			sniffing["destOverride"] = ov
		}
	}

	security := strings.ToLower(strings.TrimSpace(stringVal(data["security"])))
	if security == "" {
		security = "reality"
	}
	stream := buildStreamSettings(network, data["transport_settings"])
	stream["security"] = security
	fp := "chrome"
	if network == "xhttp" {
		fp = "firefox"
	}
	if security == "reality" {
		realityMap, _ := data["reality"].(map[string]any)
		sni := firstNonEmpty(
			firstSliceString(realityMap["serverNames"]),
			strings.TrimSpace(stringVal(data["node_domain"])),
			strings.TrimSpace(stringVal(data["serverName"])),
			strings.TrimSpace(stringVal(data["sni"])),
			strings.TrimSpace(node.Domain),
		)
		serverNames := sliceStrings(realityMap["serverNames"])
		if len(serverNames) == 0 && sni != "" {
			serverNames = []string{sni}
		}
		target := strings.TrimSpace(stringVal(realityMap["dest"]))
		if target == "" && sni != "" {
			target = sni + ":443"
		}
		shortIDs := sliceStrings(realityMap["shortIds"])
		if shortIDs == nil {
			shortIDs = []string{}
		}
		if v := strings.TrimSpace(stringVal(realityMap["fingerprint"])); v != "" {
			fp = v
		}
		stream["realitySettings"] = map[string]any{
			"target":      target,
			"serverNames": serverNames,
			"shortIds":    shortIDs,
			"privateKey":  "<secret:>",
		}
	}

	return map[string]any{
		"tag":      tag,
		"port":     port,
		"listen":   listen,
		"protocol": protocol,
		"settings": map[string]any{
			"clients":    []map[string]any{client},
			"decryption": "none",
		},
		"sniffing":       sniffing,
		"streamSettings": stream,
	}, firstNonEmpty(override, fp)
}

func buildTransitPair(memberOutTag, transitInTag string, data map[string]any, node nodeMeta, override string) (map[string]any, map[string]any, string) {
	port := 2053
	listen := ""
	sendThrough := ""
	v6only := false

	if adv, _ := data["advanced"].(map[string]any); adv != nil {
		if p := intVal(adv["port"]); p > 0 {
			port = p
		}
		if l := strings.TrimSpace(stringVal(adv["listen"])); l != "" {
			listen = l
		}
		if st := strings.TrimSpace(stringVal(adv["sendThrough"])); st != "" {
			sendThrough = st
		}
	}
	if tv1, _ := data["axottle_transit_v1"].(map[string]any); tv1 != nil {
		if p := intVal(tv1["port"]); p > 0 {
			port = p
		}
		if l := strings.TrimSpace(stringVal(tv1["listen"])); l != "" {
			listen = l
		}
		if v, ok := tv1["v6only"].(bool); ok && v {
			v6only = true
		}
	}
	if so, _ := data["sockopt"].(map[string]any); so != nil {
		if v, ok := so["v6only"].(bool); ok && v {
			v6only = true
		}
	}
	if listen == "" {
		if addr := strings.TrimSpace(stringVal(data["address"])); addr != "" {
			listen = addr
		} else if v6only && node.IPv6 != "" {
			listen = node.IPv6
		} else if node.IP != "" {
			listen = node.IP
		} else {
			listen = "0.0.0.0"
		}
	}
	if strings.Contains(listen, ":") && listen != "::" {
		v6only = true
	}

	network := normalizeCompileNetwork(stringVal(data["transport"]))
	flow := strings.TrimSpace(stringVal(data["flow"]))
	if flow == "" && network == "raw" {
		flow = "xtls-rprx-vision"
	}
	if network != "raw" {
		flow = ""
	}

	realityMap, _ := data["reality"].(map[string]any)
	sni := firstNonEmpty(
		firstSliceString(realityMap["serverNames"]),
		strings.TrimSpace(stringVal(data["node_domain"])),
		strings.TrimSpace(node.Domain),
	)
	serverNames := sliceStrings(realityMap["serverNames"])
	if len(serverNames) == 0 && sni != "" {
		serverNames = []string{sni}
	}
	target := strings.TrimSpace(stringVal(realityMap["dest"]))
	if target == "" && sni != "" {
		target = sni + ":443"
	}
	shortIDs := sliceStrings(realityMap["shortIds"])
	if shortIDs == nil {
		shortIDs = []string{}
	}
	shortID := "<auto>"
	if len(shortIDs) > 0 && shortIDs[0] != "" {
		shortID = shortIDs[0]
	}
	fp := firstNonEmpty(override, strings.TrimSpace(stringVal(realityMap["fingerprint"])), "firefox")

	// Transit inbound (on exit node).
	inStream := buildStreamSettings(network, data["transport_settings"])
	inStream["security"] = "reality"
	if v6only {
		inStream["sockopt"] = map[string]any{"V6Only": true}
	}
	inStream["realitySettings"] = map[string]any{
		"target":      target,
		"serverNames": serverNames,
		"shortIds":    shortIDs,
		"privateKey":  "<secret:>",
	}
	inClient := map[string]any{
		"id":    "<auto>",
		"email": "<entry>@axottle",
	}
	if flow != "" {
		inClient["flow"] = flow
	}
	transitInb := map[string]any{
		"tag":      transitInTag,
		"port":     port,
		"listen":   listen,
		"protocol": "vless",
		"settings": map[string]any{
			"clients":    []map[string]any{inClient},
			"decryption": "none",
		},
		"sniffing": map[string]any{
			"enabled":      true,
			"routeOnly":    false,
			"destOverride": []string{"http", "tls"},
			"metadataOnly": false,
		},
		"streamSettings": inStream,
	}

	// Entry outbound (pointing to exit node).
	outStream := buildStreamSettings(network, data["transport_settings"])
	outStream["security"] = "reality"
	outStream["realitySettings"] = map[string]any{
		"serverName":  sni,
		"shortId":     shortID,
		"spiderX":     "/",
		"fingerprint": fp,
		"publicKey":   "<secret:reality_public_key>",
		"password":    "<secret:reality_public_key>",
	}
	outUser := map[string]any{
		"id":         "<auto>",
		"encryption": "none",
	}
	if flow != "" {
		outUser["flow"] = flow
	}
	entryOut := map[string]any{
		"tag":      memberOutTag,
		"protocol": "vless",
		"settings": map[string]any{
			"vnext": []map[string]any{
				{
					"address": "<auto>",
					"port":    port,
					"users":   []map[string]any{outUser},
				},
			},
		},
		"streamSettings": outStream,
	}
	if sendThrough != "" {
		entryOut["sendThrough"] = sendThrough
	}

	return entryOut, transitInb, fp
}

func buildWarpArtifacts(warpBase, warpBlockID, nodeID string, data map[string]any) ([]map[string]any, []map[string]any, map[string]any) {
	iface := strings.TrimSpace(stringVal(data["interface"]))
	if iface == "" {
		iface = "warp"
	}
	backend := strings.TrimSpace(stringVal(data["backend"]))
	if backend == "" {
		backend = "native_wireguard"
	}
	withPsiphon, _ := data["with_psiphon"].(bool)
	psiphonHost := strings.TrimSpace(stringVal(data["psiphon_host"]))
	if psiphonHost == "" {
		psiphonHost = "127.0.0.1"
	}
	psiphonPort := intVal(data["psiphon_port"])
	if psiphonPort <= 0 {
		psiphonPort = 1080
	}

	req := map[string]any{
		"backend":      backend,
		"node_id":      nodeID,
		"block_id":     warpBlockID,
		"interface":    iface,
		"psiphon_host": psiphonHost,
		"psiphon_port": psiphonPort,
		"with_psiphon": withPsiphon,
	}

	if !withPsiphon {
		out := []map[string]any{
			{
				"tag":      warpBase,
				"protocol": "freedom",
				"settings": map[string]any{"domainStrategy": "UseIPv4"},
				"streamSettings": map[string]any{
					"sockopt": map[string]any{
						"interface":   iface,
						"tcpFastOpen": true,
					},
				},
			},
		}
		return out, nil, req
	}

	dispatchTag := warpBase + "_dispatch"
	cfTag := warpBase + "_cf"
	psiphonTag := warpBase + "_psiphon"
	udpBlockTag := warpBase + "_udp_block"

	outs := []map[string]any{
		{
			"tag":      warpBase,
			"protocol": "loopback",
			"settings": map[string]any{
				"inboundTag": dispatchTag,
				"sniffing": map[string]any{
					"enabled":      true,
					"routeOnly":    false,
					"destOverride": []string{"http", "tls", "quic"},
				},
			},
		},
		{
			"tag":      cfTag,
			"protocol": "freedom",
			"settings": map[string]any{"domainStrategy": "UseIPv4"},
			"streamSettings": map[string]any{
				"sockopt": map[string]any{
					"interface":   iface,
					"tcpFastOpen": true,
				},
			},
		},
		{
			"tag":      psiphonTag,
			"protocol": "socks",
			"settings": map[string]any{
				"servers": []map[string]any{
					{
						"address": psiphonHost,
						"port":    psiphonPort,
					},
				},
			},
		},
		{
			"tag":      udpBlockTag,
			"protocol": "blackhole",
		},
	}

	googleDomains := expandGoogleGeminiDomains(nil)
	rules := []map[string]any{
		{
			"type":        "field",
			"inboundTag":  []string{dispatchTag},
			"network":     "udp",
			"domain":      googleDomains,
			"outboundTag": udpBlockTag,
		},
		{
			"type":        "field",
			"inboundTag":  []string{dispatchTag},
			"network":     "tcp",
			"domain":      googleDomains,
			"outboundTag": psiphonTag,
		},
		{
			"type":        "field",
			"inboundTag":  []string{dispatchTag},
			"outboundTag": cfTag,
		},
	}
	return outs, rules, req
}

func normalizeCompileNetwork(raw string) string {
	n := strings.ToLower(strings.TrimSpace(raw))
	switch n {
	case "", "tcp", "raw":
		return "raw"
	case "xhttp", "splithttp":
		return "xhttp"
	case "grpc", "ws", "httpupgrade":
		return n
	default:
		return "raw"
	}
}

func buildStreamSettings(network string, rawSettings any) map[string]any {
	ts, _ := rawSettings.(map[string]any)
	stream := map[string]any{"network": network}
	switch network {
	case "xhttp":
		mode := strings.TrimSpace(stringVal(ts["mode"]))
		if mode == "" {
			mode = "auto"
		}
		path := strings.TrimSpace(stringVal(ts["path"]))
		if path == "" {
			path = "/"
		}
		stream["xhttpSettings"] = map[string]any{
			"host": strings.TrimSpace(stringVal(ts["host"])),
			"mode": mode,
			"path": path,
		}
	case "grpc":
		svc := strings.TrimSpace(stringVal(ts["serviceName"]))
		if svc == "" {
			svc = "grpc"
		}
		multi := true
		if v, ok := ts["multiMode"].(bool); ok {
			multi = v
		}
		stream["grpcSettings"] = map[string]any{
			"authority":   strings.TrimSpace(stringVal(ts["authority"])),
			"serviceName": svc,
			"multiMode":   multi,
		}
	case "ws":
		path := strings.TrimSpace(stringVal(ts["path"]))
		if path == "" {
			path = "/"
		}
		ws := map[string]any{"path": path}
		if host := strings.TrimSpace(stringVal(ts["host"])); host != "" {
			ws["host"] = host
		}
		stream["wsSettings"] = ws
	case "httpupgrade":
		path := strings.TrimSpace(stringVal(ts["path"]))
		if path == "" {
			path = "/"
		}
		hu := map[string]any{"path": path}
		if host := strings.TrimSpace(stringVal(ts["host"])); host != "" {
			hu["host"] = host
		}
		stream["httpupgradeSettings"] = hu
	default:
		stream["rawSettings"] = map[string]any{
			"header": map[string]any{"type": "none"},
		}
	}
	return stream
}

func applyEdgeConditions(rule map[string]any, cond map[string]any) bool {
	if cond == nil {
		return false
	}
	var domains []string
	var ips []string
	var protos []string
	var ports []string

	addDomain := func(v string, prefix string) {
		v = strings.TrimSpace(v)
		if v == "" {
			return
		}
		if prefix != "" && !strings.Contains(v, ":") {
			v = prefix + v
		}
		if !slices.Contains(domains, v) {
			domains = append(domains, v)
		}
	}
	addIP := func(v string, prefix string) {
		v = strings.TrimSpace(v)
		if v == "" {
			return
		}
		if prefix != "" && !strings.Contains(v, ":") {
			v = prefix + v
		}
		if !slices.Contains(ips, v) {
			ips = append(ips, v)
		}
	}

	for _, item := range sliceAny(cond["conditions"]) {
		c, _ := item.(map[string]any)
		if c == nil {
			continue
		}
		typ := strings.ToLower(strings.TrimSpace(stringVal(c["type"])))
		vals := sliceStrings(c["values"])
		switch typ {
		case "domain":
			for _, v := range vals {
				addDomain(v, "domain:")
			}
		case "geosite":
			for _, v := range vals {
				addDomain(v, "geosite:")
			}
		case "ip":
			for _, v := range vals {
				addIP(v, "")
			}
		case "geoip":
			for _, v := range vals {
				addIP(v, "geoip:")
			}
		case "protocol":
			for _, v := range vals {
				if v = strings.TrimSpace(v); v != "" && !slices.Contains(protos, v) {
					protos = append(protos, v)
				}
			}
		case "port":
			for _, v := range vals {
				if v = strings.TrimSpace(v); v != "" && !slices.Contains(ports, v) {
					ports = append(ports, v)
				}
			}
		}
	}
	for _, gs := range sliceStrings(cond["geo_sets"]) {
		gs = strings.TrimSpace(gs)
		if gs == "" {
			continue
		}
		if strings.HasPrefix(gs, "geoip:") {
			addIP(gs, "")
		} else {
			addDomain(gs, "geosite:")
		}
	}

	applied := false
	if len(domains) > 0 {
		rule["domain"] = domains
		applied = true
	}
	if len(ips) > 0 {
		rule["ip"] = ips
		applied = true
	}
	if len(protos) > 0 {
		rule["protocol"] = protos
		applied = true
	}
	if len(ports) > 0 {
		rule["port"] = strings.Join(ports, ",")
		applied = true
	}
	return applied
}

func buildEntryPingConfig(bundleBal map[string]any, poolPolicy map[string]any) map[string]any {
	dest := "http://www.gstatic.com/generate_204"
	interval := "60s"
	sampling := 3
	if poolPolicy != nil {
		if u := strings.TrimSpace(stringVal(poolPolicy["probe_url"])); u != "" {
			dest = u
		}
		if sec := intVal(poolPolicy["probe_interval_seconds"]); sec > 0 {
			interval = fmt.Sprintf("%ds", sec)
		}
	}
	cfg := map[string]any{
		"destination":  dest,
		"interval":     interval,
		"sampling":     sampling,
		"connectivity": "",
	}
	if pc, _ := bundleBal["pingConfig"].(map[string]any); pc != nil {
		if d := strings.TrimSpace(stringVal(pc["destination"])); d != "" {
			cfg["destination"] = d
		}
		if iv := strings.TrimSpace(stringVal(pc["interval"])); iv != "" {
			cfg["interval"] = iv
		}
		if sm := intVal(pc["sampling"]); sm > 0 {
			cfg["sampling"] = sm
		}
		if to := strings.TrimSpace(stringVal(pc["timeout"])); to != "" {
			cfg["timeout"] = to
		}
		if hm := strings.TrimSpace(stringVal(pc["httpMethod"])); hm != "" {
			cfg["httpMethod"] = hm
		}
	}
	return cfg
}

func buildBalancerTemplateSummary(bundle dcBundle, bundleShort string) map[string]any {
	stratType := "leastPing"
	if st, _ := bundle.BalancerSettings["strategy"].(map[string]any); st != nil {
		if t := strings.TrimSpace(stringVal(st["type"])); t != "" {
			stratType = t
		}
	}
	tag := sanitizeBalancerTag(bundle.Name) + "_Balancer"
	pc := buildEntryPingConfig(bundle.BalancerSettings, nil)
	return map[string]any{
		"name":     fmt.Sprintf("axottle-cu-%s-balancer", bundleShort),
		"tag":      tag,
		"strategy": stratType,
		"body": map[string]any{
			"log": map[string]any{"loglevel": "warning"},
			"dns": map[string]any{
				"queryStrategy": "UseIP",
				"servers":       []string{"1.1.1.1", "1.0.0.1"},
			},
			"inbounds": []map[string]any{
				{
					"tag":      "socks",
					"port":     10808,
					"listen":   "127.0.0.1",
					"protocol": "socks",
					"settings": map[string]any{"auth": "noauth", "udp": true},
					"sniffing": map[string]any{"enabled": true, "routeOnly": false, "destOverride": []string{"http", "tls", "quic"}},
				},
				{
					"tag":      "http",
					"port":     10809,
					"listen":   "127.0.0.1",
					"protocol": "http",
					"settings": map[string]any{"allowTransparent": false},
					"sniffing": map[string]any{"enabled": true, "routeOnly": false, "destOverride": []string{"http", "tls", "quic"}},
				},
			},
			"outbounds": []map[string]any{
				{"tag": "DIRECT", "protocol": "freedom"},
				{"tag": "block", "protocol": "blackhole"},
			},
			"remnawave": map[string]any{
				"injectHosts": []map[string]any{
					{
						"selectFrom": "HIDDEN",
						"tagPrefix":  "proxy",
						"selector":   map[string]any{"type": "uuids", "values": []string{}},
					},
				},
			},
			"burstObservatory": map[string]any{
				"subjectSelector": []string{"proxy"},
				"pingConfig":      pc,
			},
			"routing": map[string]any{
				"domainMatcher":  "hybrid",
				"domainStrategy": "IPIfNonMatch",
				"balancers": []map[string]any{
					{
						"tag":         tag,
						"selector":    []string{"proxy"},
						"strategy":    map[string]any{"type": stratType},
						"fallbackTag": "DIRECT",
					},
				},
				"rules": []map[string]any{
					{"type": "field", "protocol": []string{"bittorrent"}, "outboundTag": "DIRECT"},
					{"type": "field", "network": "tcp,udp", "balancerTag": tag},
				},
			},
		},
	}
}

func sanitizeBalancerTag(name string) string {
	var b strings.Builder
	prevUnderscore := false
	for _, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prevUnderscore = false
		} else if !prevUnderscore && b.Len() > 0 {
			b.WriteByte('_')
			prevUnderscore = true
		}
	}
	res := strings.Trim(b.String(), "_")
	if res == "" {
		return "Flow"
	}
	return res
}

func firstSliceString(v any) string {
	list := sliceStrings(v)
	if len(list) > 0 {
		return strings.TrimSpace(list[0])
	}
	return ""
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}
