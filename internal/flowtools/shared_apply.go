package flowtools

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/looksmm/axottle/internal/auth"
	"github.com/looksmm/axottle/internal/flowconfig"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"
)

// SharedTransitApply detects when a Flow's compiled transit nodes reuse active
// listeners already deployed by another Flow (the standard Remnawave model
// where N entry servers share one existing transit inbound per node/role) and
// applies the entry side directly to Remnawave without duplicating transit
// inbounds or tripping closed Engine's NODE_LISTENER_CONFLICT check.
func (s *LocalReality) SharedTransitApply(w http.ResponseWriter, r *http.Request, read Reader, next http.Handler) {
	if s == nil || s.Database == nil {
		next.ServeHTTP(w, r)
		return
	}
	flow, ok := strings.CutPrefix(r.URL.EscapedPath(), "/api/v1/connection-units/")
	flow, ok2 := strings.CutSuffix(flow, "/apply")
	project := r.Header.Get("X-Axottle-Project")
	if r.Method != http.MethodPost || !ok || !ok2 || !identifier.MatchString(flow) || !identifier.MatchString(project) {
		next.ServeHTTP(w, r)
		return
	}
	bodyBytes, err := io.ReadAll(io.LimitReader(r.Body, 32<<10))
	if err != nil {
		next.ServeHTTP(w, r)
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(bodyBytes))

	var reqInput struct {
		Plan     string `json:"expected_compile_plan_id"`
		Revision string `json:"expected_compile_revision"`
	}
	if json.Unmarshal(bodyBytes, &reqInput) != nil || !identifier.MatchString(reqInput.Plan) || !identifier.MatchString(reqInput.Revision) {
		next.ServeHTTP(w, r)
		return
	}
	// Verify operator authorization via Engine before touching Remnawave or DB.
	var actor struct {
		Username    string   `json:"username"`
		IsAdmin     bool     `json:"is_admin"`
		IsSuper     bool     `json:"is_bootstrap_superuser"`
		Permissions []string `json:"permissions"`
	}
	if code := read(r, "/api/v1/auth/me", &actor); code != http.StatusOK {
		next.ServeHTTP(w, r)
		return
	}
	if !actor.IsSuper && !actor.IsAdmin && !(&auth.Admin{Permissions: actor.Permissions}).Can(auth.PermUnitsApply) {
		next.ServeHTTP(w, r)
		return
	}
	if code := flowAccess(r, read, flow, project); code != http.StatusOK {
		w.WriteHeader(code)
		return
	}
	if actor.Username == "" {
		actor.Username = "admin"
	}

	handled, err := s.trySharedTransitApply(r, read, w, project, flow, reqInput.Plan, reqInput.Revision, actor.Username, r.Header.Get("X-Request-ID"))
	if !handled {
		r.Body = io.NopCloser(bytes.NewReader(bodyBytes))
		next.ServeHTTP(w, r)
		return
	}
	if err != nil {
		log.Printf("shared-transit apply failed: flow=%s plan=%s err=%v", flow, reqInput.Plan, err)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "private, no-store")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"code":    "flow.apply_failed",
			"message": err.Error(),
		})
	}
}

func flowAccess(r *http.Request, read Reader, flow, project string) int {
	var doc struct {
		ID      string
		Project string `json:"project_id"`
	}
	if code := read(r, "/api/v1/connection-units/"+flow, &doc); code != http.StatusOK {
		return code
	}
	if doc.ID != flow || doc.Project != project {
		return http.StatusForbidden
	}
	return http.StatusOK
}

type compiledPlanDoc struct {
	Configurator flowconfig.Settings `json:"configurator"`
	Compiler     string              `json:"compiler"`
	Status       string              `json:"status"`
	CheckedLocal time.Time           `json:"local_reality_checked_at"`
	localPlan    *realityPlan
	ID           string            `json:"id"`
	Revision     string            `json:"revision"`
	BundleID     string            `json:"bundle_id"`
	Version      string            `json:"version_id"`
	Project      string            `json:"project_id"`
	Profiles     []compiledProfile `json:"profiles"`
}

type compiledProfile struct {
	Fingerprints     map[string]string   `json:"inbound_client_fingerprints"`
	Name             string              `json:"name"`
	Role             string              `json:"role"`
	NodeIDs          []string            `json:"node_ids"`
	InboundNodeIDs   map[string][]string `json:"inbound_node_ids"`
	InboundBlockIDs  map[string]string   `json:"inbound_block_ids"`
	OutboundNodeIDs  map[string][]string `json:"outbound_node_ids"`
	OutboundBlockIDs map[string]string   `json:"outbound_block_ids"`
	Body             map[string]any      `json:"body"`
}

type activeTransitInbound struct {
	BundleID        string
	NodeID          string
	ProfileUUID     string
	InboundUUID     string
	Tag             string
	Listen          string
	Port            int
	Network         string
	ClientTransport bool
	ServerName      string
	ShortID         string
	PrivateKey      string
	PublicKey       string
	ClientUUID      string
	ClientFlow      string
	IsWarp          bool
}

type clientTransportSpec struct {
	Network       string
	SettingsKey   string
	SettingsValue map[string]any
	Path          string
	Fingerprint   string
}

func extractEntryClientTransport(entryProfile *compiledProfile) clientTransportSpec {
	spec := clientTransportSpec{Network: "raw", Fingerprint: "chrome"}
	if entryProfile == nil {
		return spec
	}
	for _, item := range sliceAny(entryProfile.Body["inbounds"]) {
		m, _ := item.(map[string]any)
		if m == nil {
			continue
		}
		ss, _ := m["streamSettings"].(map[string]any)
		if ss == nil {
			continue
		}
		netw := strings.ToLower(strings.TrimSpace(stringVal(ss["network"])))
		if netw == "" {
			netw = "raw"
		}
		if netw == "tcp" {
			netw = "raw"
		}
		spec.Network = netw
		for _, k := range []string{"xhttpSettings", "splithttpSettings", "grpcSettings", "wsSettings", "httpupgradeSettings"} {
			if sv, ok := ss[k].(map[string]any); ok && len(sv) > 0 {
				spec.SettingsKey = k
				spec.SettingsValue = cloneMap(sv)
				if p := stringVal(sv["path"]); p != "" {
					spec.Path = p
				}
				break
			}
		}
		if netw == "xhttp" && spec.Path == "" {
			spec.Path = "/"
		}
		if rs, ok := ss["realitySettings"].(map[string]any); ok {
			if fp := stringVal(rs["fingerprint"]); fp != "" {
				spec.Fingerprint = fp
			}
		}
		if fp := entryProfile.Fingerprints[stringVal(m["tag"])]; fp != "" {
			spec.Fingerprint = fp
		} else if netw == "xhttp" && spec.Fingerprint == "chrome" {
			spec.Fingerprint = "firefox"
		}
		break
	}
	return spec
}

type nodeMeta struct {
	ID              string
	Name            string
	IP              string
	IPv6            string
	Domain          string
	RemnawaveNodeID string
}

type bundleBalancerSettings struct {
	Strategy   map[string]any `json:"strategy,omitempty"`
	PingConfig map[string]any `json:"pingConfig,omitempty"`
}

type bundleMeta struct {
	ID                string
	Name              string
	DisplayName       string
	ServerDescription string
	InternalSquadID   string
	DraftVersionID    string
	ActiveVersionID   string
	BalancerSettings  bundleBalancerSettings
}

// SharedTransitCompileRewrite reconciles firewall rules with observed UFW state.
func (s *LocalReality) SharedTransitCompileRewrite(ctx context.Context, raw []byte, project, flow string) ([]byte, bool, error) {
	if s == nil || s.Database == nil || project == "" || flow == "" {
		return nil, false, nil
	}
	var plan compiledPlanDoc
	if err := json.Unmarshal(raw, &plan); err != nil || plan.BundleID != flow || plan.Project != project {
		return nil, false, nil
	}
	hasEntry := false
	for _, p := range plan.Profiles {
		if p.Role == "entry" && len(p.NodeIDs) > 0 {
			hasEntry = true
			break
		}
	}
	if !hasEntry {
		return nil, false, nil
	}
	ufwOpen := func(nodeID string, port int, srcIP string) bool {
		return isPortOpenInUFW(ctx, s.Database, nodeID, port, []string{srcIP})
	}
	out, changed, err := rewriteSharedTransitPlanJSON(raw, plan, ufwOpen)
	if err != nil || !changed {
		return nil, false, err
	}
	return out, true, nil
}

func rewriteSharedTransitPlanJSON(raw []byte, plan compiledPlanDoc, ufwOpen func(nodeID string, port int, srcIP string) bool) ([]byte, bool, error) {
	var doc map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		return nil, false, err
	}

	// Build set of transit blocks and transit nodes covered by the Direct Remnawave Configurator.
	sharedTransitNodes := map[string]bool{}
	for _, p := range plan.Profiles {
		if p.Role != "transit" {
			continue
		}
		for _, nids := range p.InboundNodeIDs {
			for _, nid := range nids {
				sharedTransitNodes[nid] = true
			}
		}
	}
	changed := false
	clearFirewallIssue := false
	if fw, ok := doc["firewall_preflight"].(map[string]any); ok {
		if rules, ok := fw["rules"].([]any); ok {
			allReady := true
			anyHardError := false
			for _, item := range rules {
				rm, ok := item.(map[string]any)
				if !ok {
					continue
				}
				st := stringVal(rm["status"])
				if st == "ready" {
					continue
				}
				nodeID := stringVal(rm["node_id"])
				port := intVal(rm["port"])
				srcIP := stringVal(rm["source_address"])
				if st == "will_open" && (sharedTransitNodes[nodeID] || (ufwOpen != nil && ufwOpen(nodeID, port, srcIP))) {
					if ufwOpen != nil && ufwOpen(nodeID, port, srcIP) {
						rm["status"] = "ready"
						rm["message"] = "Порт уже открыт в UFW."
						changed = true
					} else {
						rm["message"] = "Порт будет автоматически открыт при применении."
						allReady = false
						changed = true
					}
					continue
				}
				allReady = false
				if st != "will_open" {
					anyHardError = true
				}
			}
			if !anyHardError {
				clearFirewallIssue = true
			}
			if allReady && stringVal(fw["status"]) != "ready" {
				fw["status"] = "ready"
				changed = true
			}
		}
	}

	// 3. Strip resolved issues and recompute overall plan status.
	hasBlockingError := false
	if origIssues, ok := doc["issues"].([]any); ok {
		kept := make([]any, 0, len(origIssues))
		for _, item := range origIssues {
			im, ok := item.(map[string]any)
			if !ok {
				kept = append(kept, item)
				continue
			}
			code := stringVal(im["code"])
			sev := stringVal(im["severity"])
			// Preserve the blocker in previously saved direct plans, but do
			// not describe a missing node result as a panel TLS failure.
			if plan.Compiler == "direct-go" && code == "flow.reality_target_preflight_failed" {
				params, _ := im["params"].(map[string]any)
				if state := stringVal(params["status"]); state == "node_check_required" || params["probe_source"] == "node" {
					im["code"] = "flow.node_reality_check_failed"
					im["message"] = nodeRealityMessage(stringVal(params["server_name"]), state)
					changed = true
				}
			}
			if code == "flow.firewall_preflight_failed" && clearFirewallIssue {
				changed = true
				continue
			}
			if sev == "error" {
				hasBlockingError = true
			}
			kept = append(kept, im)
		}
		doc["issues"] = kept
	}

	dnsReady := true
	if dns, ok := doc["dns_preflight"].(map[string]any); ok {
		if st := stringVal(dns["status"]); st != "" && st != "ready" {
			dnsReady = false
		}
	}
	realityReady := true
	if pre, ok := doc["reality_preflight"].(map[string]any); ok {
		if st := stringVal(pre["status"]); st != "" && st != "ready" {
			realityReady = false
		}
	}
	if !hasBlockingError && dnsReady && realityReady && stringVal(doc["status"]) != "compiled" {
		doc["status"] = "compiled"
		changed = true
	}

	if !changed {
		return nil, false, nil
	}
	out, err := json.Marshal(doc)
	return out, true, err
}

func (s *LocalReality) trySharedTransitApply(r *http.Request, read Reader, w http.ResponseWriter, project, flow, planID, revision, actor, requestID string) (bool, error) {
	ctx := r.Context()
	started := time.Now()
	plan, err := loadCompiledPlan(ctx, s.Database, project, flow, planID, revision)
	if err != nil {
		return false, nil
	}
	if plan.Status != "compiled" && plan.Compiler != "direct-go" {
		// The Engine review path can apply a blocked upstream plan only after
		// checking its node proofs and the current graph.
		return false, nil
	}
	var entryProfile *compiledProfile
	var transitProfile *compiledProfile
	for i := range plan.Profiles {
		switch plan.Profiles[i].Role {
		case "entry":
			entryProfile = &plan.Profiles[i]
		case "transit":
			transitProfile = &plan.Profiles[i]
		}
	}
	if entryProfile == nil || len(entryProfile.NodeIDs) == 0 {
		return false, nil
	}

	// Per-project profiles can be shared by multiple Flows. Hold the advisory
	// lock on a dedicated transaction while the durable journal uses autocommit.
	// Keep the advisory lock through the durable operation, even if the UI
	// disconnects after Remnawave has accepted a change. Preflight queries
	// and recording the intent still honor the original request context.
	applyCtx, cancelApply := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Minute)
	defer cancelApply()
	lock, err := s.Database.BeginTx(applyCtx, nil)
	if err != nil {
		return true, err
	}
	defer lock.Rollback()
	var held bool
	if err := lock.QueryRowContext(ctx, `SELECT pg_try_advisory_xact_lock(hashtextextended($1, 84))`, project).Scan(&held); err != nil {
		return true, err
	}
	if !held {
		response(w, 409, map[string]string{"error": "another Flow apply is running"})
		return true, nil
	}
	var previousVersion string
	var previousNumber int
	err = lock.QueryRowContext(ctx, `SELECT o.version_id,o.version_number FROM core_flow_apply_operations o JOIN connection_bundles b ON b.id=o.flow_id AND b.project_id=o.project_id AND b.active_version_id=o.version_id WHERE o.project_id=$1 AND o.flow_id=$2 AND o.plan_id=$3 AND o.revision=$4 AND o.status='applied'`, project, flow, planID, plan.Revision).Scan(&previousVersion, &previousNumber)
	if err == nil {
		w.Header().Set("X-Axottle-Apply-Receipt", "verified")
		response(w, 200, map[string]any{"status": "applied", "apply_version_id": previousVersion, "version_number": previousNumber, "compile_plan_id": planID})
		return true, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return true, err
	}
	// Execute Direct Remnawave Configurator: one clean profile per exit/country node
	// (axottle-exit-<NODE>) and one clean combined profile per entry node (axottle-entry-<NODE>).
	bundle, err := loadBundleMeta(ctx, s.Database, project, flow)
	if err != nil {
		return true, fmt.Errorf("load bundle: %w", err)
	}
	var recovering bool
	if err := lock.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM core_flow_apply_operations WHERE project_id=$1 AND flow_id=$2 AND plan_id=$3 AND revision=$4 AND status='reconciliation_required')`, project, flow, planID, plan.Revision).Scan(&recovering); err != nil {
		return true, err
	}
	if plan.Status != "compiled" || (!recovering && plan.Version != bundle.DraftVersionID) {
		response(w, http.StatusConflict, map[string]string{"message": "План содержит ошибки или относится к другой версии черновика. Пересоберите план."})
		return true, nil
	}
	cfg, _, err := flowconfig.Load(ctx, s.Database, flow)
	if err != nil {
		return true, fmt.Errorf("read flow configurator: %w", err)
	}
	if recovering && plan.Configurator.Mode != "" {
		// A retry must reproduce the plan that initiated the remote changes.
		cfg = plan.Configurator
	}
	if !recovering && plan.Compiler == "direct-go" {
		current, found, err := loadDirectCompileInput(ctx, s.Database, project, flow)
		if err != nil {
			return true, err
		}
		fresh, supported, err := buildDirectCompilePlan(current)
		if err != nil {
			return true, err
		}
		if !found || !supported || current.Configurator != cfg || stringVal(fresh["revision"]) != plan.Revision {
			response(w, http.StatusConflict, map[string]string{"message": "После компиляции изменились граф, пул или настройки конфигуратора. Пересоберите план."})
			return true, nil
		}
	}
	if targets := plan.directRechecks(time.Now()); len(targets) > 0 {
		checks := s.checkDirectTargets(r, read, *plan.localPlan, targets)
		for _, check := range checks {
			if check.state != "ready" {
				response(w, http.StatusConflict, map[string]string{"code": check.state, "message": nodeReasons[check.state]})
				return true, nil
			}
		}
	}
	draftGraphRaw, err := loadDraftGraph(ctx, s.Database, bundle.DraftVersionID)
	if err != nil {
		return true, fmt.Errorf("load draft graph: %w", err)
	}
	nodesByID, err := loadProjectNodes(ctx, s.Database, project)
	if err != nil {
		return true, fmt.Errorf("load nodes: %w", err)
	}
	connID, apiURL, apiToken, err := s.loadRemnawaveConnection(ctx, s.Database, project)
	if err != nil {
		return true, fmt.Errorf("load remnawave connection: %w", err)
	}
	rw := &remnawaveClient{
		base:  strings.TrimRight(apiURL, "/"),
		token: apiToken,
		http:  &http.Client{Timeout: 20 * time.Second},
	}

	// Validate the assigned squad before changing any remote resources.
	squadRefs, err := rw.listSquadRefs(ctx)
	if err != nil {
		return true, fmt.Errorf("remnawave list squads: %w", err)
	}
	squadFound := bundle.InternalSquadID == ""
	transitSquadUUID := ""
	for _, sq := range squadRefs {
		if sq.UUID == bundle.InternalSquadID {
			squadFound = true
		}
		if sq.Name == "axottle-transit" || (transitSquadUUID == "" && strings.HasPrefix(sq.Name, "axottle-cu-") && strings.HasSuffix(sq.Name, "-transit")) {
			transitSquadUUID = sq.UUID
		}
	}
	if !squadFound {
		return true, errors.New("Remnawave не нашёл внутренний сквад, выбранный для этого Flow. Проверьте назначение сквада")
	}

	// Load all currently active transit inbounds in this project so we preserve existing keys/UUIDs.
	activeTransit, err := loadAllActiveTransitInbounds(ctx, s.Database, project)
	if err != nil {
		return true, fmt.Errorf("load active transit inbounds: %w", err)
	}
	// Only resolve credentials on nodes referenced by this plan. A missing
	// legacy user on an unrelated exit must not prevent applying this Flow.
	targets := make(map[string][]activeTransitInbound)
	if transitProfile != nil {
		for _, node := range transitProfile.NodeIDs {
			targets[node] = activeTransit[node]
		}
	}
	for _, nodes := range entryProfile.OutboundNodeIDs {
		for _, node := range nodes {
			targets[node] = activeTransit[node]
		}
	}
	if err := resolveTransitClientUUIDs(ctx, rw, targets); err != nil {
		return true, fmt.Errorf("resolve transit clients: %w", err)
	}
	transitClientUUID, err := flowTransitClientUUID(flow, targets)
	if err != nil {
		return true, err
	}

	// Load selected configurator mode for this Flow (default: inject_hosts)
	// and inspect the entry block's client-facing transport (e.g. xhttp, grpc, raw)
	// so direct EU exits in inject_hosts mode use the exact protocol chosen by the user.
	configMode := cfg.Mode
	directClientAccess := configMode == ConfiguratorModeInjectHosts
	clientTransport := extractEntryClientTransport(entryProfile)
	if cfg.Fingerprint != "" {
		clientTransport.Fingerprint = cfg.Fingerprint
		// Plans supplied by the paired compiler also pass through this path.
		// Only change this Flow's TLS clients, never the shared inbound listener.
		for _, raw := range sliceAny(entryProfile.Body["outbounds"]) {
			out, _ := raw.(map[string]any)
			if len(entryProfile.OutboundNodeIDs[stringVal(out["tag"])]) == 0 {
				continue
			}
			ss, _ := out["streamSettings"].(map[string]any)
			for _, key := range []string{"realitySettings", "tlsSettings"} {
				if opts, _ := ss[key].(map[string]any); opts != nil {
					opts["fingerprint"] = cfg.Fingerprint
				}
			}
		}
	}

	prevHostByNode, err := loadPreviousFlowHosts(ctx, s.Database, flow, connID)
	if err != nil {
		return true, fmt.Errorf("load previous Flow hosts: %w", err)
	}
	// Capture the operator's current ordering before any profile or host changes.
	hostsBefore, err := rw.listHosts(ctx)
	if err != nil {
		return true, fmt.Errorf("remnawave list hosts: %w", err)
	}
	// Inspect all entries before modifying exit profiles or recording an apply.
	draftPorts := draftGraphPorts(draftGraphRaw)
	inspectedByNode := make(map[string]map[int]portInspectState)
	for _, node := range entryProfile.NodeIDs {
		if nodesByID[node].RemnawaveNodeID == "" {
			return true, fmt.Errorf("входная нода %s не привязана к Remnawave", node)
		}
		inbound, block, err := pickEntryInbound(entryProfile, node)
		if err != nil {
			return true, err
		}
		port := intendedEntryPort(inbound, draftPorts[block])
		candidates := append([]int{port}, alternateEntryPorts[:]...)
		inspected := s.inspectNodePorts(r, read, node, candidates)
		inspectedByNode[node] = inspected
		if inspected[port].OccupiedByOther {
			if chosen, _ := resolveSafeEntryPort(port, nil, nodesByID[node], inspected); chosen == 0 {
				response(w, http.StatusConflict, map[string]any{"code": "no_available_entry_port", "node_id": node, "ports": candidates, "message": "Входные порты заняты или недоступны"})
				return true, nil
			}
		}
	}
	if err := applyCtx.Err(); err != nil {
		return true, err
	}
	frozenDraft, frozenGraph, err := recordApplyIntent(ctx, s.Database, project, flow, planID, plan.Revision, bundle.DraftVersionID, draftGraphRaw)
	if err != nil {
		return true, fmt.Errorf("cannot start apply; finish the pending plan first: %w", err)
	}
	// The committed intent now owns the work until success or reconciliation.
	ctx = applyCtx
	r = r.WithContext(ctx)
	bundle.DraftVersionID = frozenDraft
	draftGraphRaw = frozenGraph
	draftPorts = draftGraphPorts(frozenGraph)
	// 0. Ensure each exit/transit node has its own clean per-node Remnawave profile (axottle-exit-<NAME>)
	//    with real external listeners (dual-stack "::" in inject_hosts mode so IPv4 & IPv6 clients
	//    connect directly), preserved live credentials, matching client-transport chained inbounds
	//    (e.g. xhttp+reality on 127.0.0.1:12053 behind ::2053), and exit inbound UUIDs attached to
	//    the transit service squad (plus the Flow's user squad when directClientAccess is enabled).
	var pushedExits []pushedExitRow
	if transitProfile != nil && len(transitProfile.NodeIDs) > 0 {
		extraSquads := []string{}
		if directClientAccess && bundle.InternalSquadID != "" {
			extraSquads = append(extraSquads, bundle.InternalSquadID)
		}
		liveExits, exitRows, err := ensureExitNodeProfiles(ctx, rw, transitProfile, nodesByID, activeTransit, transitClientUUID, transitSquadUUID, extraSquads, directClientAccess, clientTransport)
		if err != nil {
			return true, fmt.Errorf("configure exit nodes: %w", err)
		}
		for nid, list := range liveExits {
			activeTransit[nid] = list
		}
		pushedExits = exitRows
	}

	// 1. Rebind all transit outbounds in entry profile to the live exit node inbounds
	//    and apply bundle-level balancer strategy settings if configured.
	entryOutbounds, entryRules, entryBalancers, entryObsSelectors, err := rebindTransitOutbounds(entryProfile, transitProfile, activeTransit, nodesByID)
	if err != nil {
		return true, err
	}
	entryBalancers = applyBundleBalancerStrategy(entryBalancers, bundle.BalancerSettings)
	desiredPingConfig, hasExplicitPingConfig := resolveBundlePingConfig(entryProfile, bundle.BalancerSettings)

	// 1b. Ensure UFW on every referenced transit node allows traffic from every entry node
	//     (and Anywhere when directClientAccess / inject_hosts mode is enabled).
	if err := s.ensureSharedTransitUFW(r, read, entryProfile, entryOutbounds, nodesByID, directClientAccess); err != nil {
		return true, err
	}

	// Load any previously deployed entry privateKey/shortId/host for idempotent re-apply.
	prevEntryKeys := loadPreviousFlowEntryKeys(ctx, s.Database, flow)

	// 2. Push entry profile(s) to Remnawave for each entry node.
	var pushed []pushedEntry

	// Compute deterministic vlessRouteId (61000..64999) for this Flow so unlimited Flows
	// share ONE clean 0.0.0.0:<port> entry inbound per port on each entry node (exact RU-5 model),
	// PLUS deterministic per-exit vlessRouteIds (50000..59998) so client injectHosts cascades
	// through RU relays can address every EU & AI exit explicitly (just like manual RU cascades).
	routeID := flowVlessRouteID(flow)
	routeIDStr := fmt.Sprintf("%d", routeID)
	exitRouteByTag := buildExitRouteMap(flow, entryOutbounds)

	for _, entryNodeID := range entryProfile.NodeIDs {
		nm, ok := nodesByID[entryNodeID]
		if !ok || nm.RemnawaveNodeID == "" {
			return true, fmt.Errorf("входная нода %s не привязана к Remnawave", entryNodeID)
		}
		rawInbound, blockID, err := pickEntryInbound(entryProfile, entryNodeID)
		if err != nil {
			return true, err
		}
		tag, _ := rawInbound["tag"].(string)
		// Inspect current node binding in Remnawave FIRST so we know whether this node
		// already has an Axottle-managed profile (entry OR exit!) and which Xray ports
		// it already owns before finalizing entryPort and REALITY targets.
		rwNode, err := rw.getNode(ctx, nm.RemnawaveNodeID)
		if err != nil {
			return true, fmt.Errorf("remnawave get node %s: %w", nm.Name, err)
		}

		var profileUUID, profileName, inboundUUID string
		reuseExistingEntry := false
		var liveProf remnaConfigProfile
		if rwNode.ConfigProfile.ActiveConfigProfileUUID != "" {
			if p, gErr := rw.getConfigProfile(ctx, rwNode.ConfigProfile.ActiveConfigProfileUUID); gErr == nil {
				if isAxottleManagedProfileName(p.Name) {
					reuseExistingEntry = true
					liveProf = p
				}
			}
		}
		if !reuseExistingEntry && len(activeTransit[entryNodeID]) > 0 {
			exitProfName := "axottle-exit-" + sanitizeProfileSuffix(nm.Name, entryNodeID)
			if exUUID, _ := rw.findConfigProfileByName(ctx, exitProfName); exUUID != "" {
				if p, gErr := rw.getConfigProfile(ctx, exUUID); gErr == nil {
					reuseExistingEntry = true
					liveProf = p
				}
			}
		}

		var existingProfCfg map[string]any
		if reuseExistingEntry {
			existingProfCfg = liveProf.Config
		} else {
			profileName = "axottle-entry-" + sanitizeProfileSuffix(nm.Name, entryNodeID)
			if existingUUID, _ := rw.findConfigProfileByName(ctx, profileName); existingUUID != "" {
				if existingProf, gErr := rw.getConfigProfile(ctx, existingUUID); gErr == nil {
					liveProf = existingProf
					existingProfCfg = existingProf.Config
				}
			}
		}

		// Restore user's intended port from draft (e.g. 443) if Engine bumped it (e.g. 1443),
		// then verify via config signals + live agent listener.inspect that entryPort is not
		// already occupied by a non-Xray process (e.g. nginx SelfSteal on exit nodes like PO-1).
		entryPort := intendedEntryPort(rawInbound, draftPorts[blockID])
		rawInbound["port"] = entryPort
		inspectedPorts := inspectedByNode[entryNodeID]
		if safePort, reason := resolveSafeEntryPort(entryPort, existingProfCfg, nm, inspectedPorts); safePort == 0 {
			return true, fmt.Errorf("нода %s: нет доступного входного порта", nm.Name)
		} else if safePort != entryPort {
			log.Printf("shared-transit entry port adjusted on %s: %d -> %d (%s)", nm.Name, entryPort, safePort, reason)
			entryPort = safePort
			rawInbound["port"] = entryPort
		}
		if entryPort == 443 {
			fixSelfLoopTarget(rawInbound, nm.Domain)
		} else if nm.Domain != "" && strings.EqualFold(realityTargetOf(rawInbound), nm.Domain+":8443") {
			setRealityTarget(rawInbound, nm.Domain+":443")
		}
		ensureEntryInboundCredentials(rawInbound, prevEntryKeys[entryNodeID])

		// Avoid Remnawave HTTP 409 A113 if another (e.g. orphaned) Config Profile already
		// holds this inbound tag while we are merging into a different profile UUID.
		if !profileContainsInboundTag(existingProfCfg, tag) {
			if otherTags, tErr := rw.listAllProfileInboundTags(ctx, liveProf.UUID); tErr == nil && otherTags[tag] {
				newTag := uniqueInboundTag(tag, otherTags)
				rawInbound["tag"] = newTag
				tag = newTag
			}
		}

		// Filter rules/balancers/outbounds for this entry inbound, add per-exit 1-to-1
		// vlessRoute rules (50000..59998) for RU-cascade injectHosts, and stamp Flow vlessRoute.
		origTag, _ := pickEntryInboundTag(entryProfile, entryNodeID)
		nodeRules := filterRulesForInbound(entryRules, origTag)
		if origTag != tag {
			for _, item := range nodeRules {
				if rm, ok := item.(map[string]any); ok {
					rm["inboundTag"] = []any{tag}
				}
			}
		}
		nodeRules = appendPerExitVlessRouteRules(nodeRules, tag, entryOutbounds, exitRouteByTag)
		nodeFragment := map[string]any{
			"log": map[string]any{"loglevel": "warning", "dnsLog": false},
			"dns": map[string]any{
				"servers":       []any{"1.1.1.1", "9.9.9.9"},
				"queryStrategy": "UseIP",
			},
			"inbounds":  []any{rawInbound},
			"outbounds": entryOutbounds,
			"routing": map[string]any{
				"domainStrategy": "IPIfNonMatch",
				"rules":          nodeRules,
				"balancers":      entryBalancers,
			},
		}
		if len(desiredPingConfig) > 0 {
			nodeFragment["burstObservatory"] = map[string]any{
				"pingConfig": desiredPingConfig,
			}
			if hasExplicitPingConfig {
				nodeFragment["_explicitPingConfig"] = true
			}
		}

		activeTag := tag
		if reuseExistingEntry {
			profileUUID = liveProf.UUID
			profileName = liveProf.Name
			merged, sharedTag, err := mergeSharedEntryConfig(liveProf.Config, nodeFragment, nm.Domain, tag, entryPort, routeIDStr)
			if err != nil {
				return true, fmt.Errorf("merge shared entry config on %s: %w", nm.Name, err)
			}
			activeTag = sharedTag
			if err := validateNoPlaceholders(merged); err != nil {
				return true, fmt.Errorf("конфиг для %s содержит незаполненный плейсхолдер: %w", nm.Name, err)
			}
			updatedProf, err := rw.patchConfigProfile(ctx, profileUUID, merged)
			if err != nil {
				return true, fmt.Errorf("remnawave patch profile %s: %w", profileName, err)
			}
			inboundUUID = findInboundUUID(updatedProf.Inbounds, activeTag)
			if inboundUUID == "" {
				if reread, rErr := rw.getConfigProfile(ctx, profileUUID); rErr == nil {
					inboundUUID = findInboundUUID(reread.Inbounds, activeTag)
					updatedProf = reread
				}
			}
			if inboundUUID == "" {
				return true, fmt.Errorf("Remnawave не вернул UUID для входа %s", activeTag)
			}
			// Keep all active inbounds from the merged profile on this node.
			activeIDs := make([]string, 0, len(updatedProf.Inbounds)+1)
			for _, in := range updatedProf.Inbounds {
				if in.UUID != "" && !slices.Contains(activeIDs, in.UUID) {
					activeIDs = append(activeIDs, in.UUID)
				}
			}
			if !slices.Contains(activeIDs, inboundUUID) {
				activeIDs = append(activeIDs, inboundUUID)
			}
			if err := rw.patchNodeProfile(ctx, nm.RemnawaveNodeID, profileUUID, activeIDs); err != nil {
				return true, fmt.Errorf("remnawave bind node %s: %w", nm.Name, err)
			}
		} else {
			// Fresh Axottle entry node profile: axottle-entry-<NODE_NAME>.
			profileName = "axottle-entry-" + sanitizeProfileSuffix(nm.Name, entryNodeID)
			existingUUID := liveProf.UUID
			baseCfg := existingProfCfg
			merged, sharedTag, err := mergeSharedEntryConfig(baseCfg, nodeFragment, nm.Domain, tag, entryPort, routeIDStr)
			if err != nil {
				return true, fmt.Errorf("build entry config on %s: %w", nm.Name, err)
			}
			activeTag = sharedTag
			if err := validateNoPlaceholders(merged); err != nil {
				return true, fmt.Errorf("конфиг для %s содержит незаполненный плейсхолдер: %w", nm.Name, err)
			}
			var profResp remnaConfigProfile
			if existingUUID != "" {
				profResp, err = rw.patchConfigProfile(ctx, existingUUID, merged)
			} else {
				profResp, err = rw.createConfigProfile(ctx, profileName, merged)
			}
			if err != nil {
				return true, fmt.Errorf("remnawave save entry profile %s: %w", profileName, err)
			}
			profileUUID = profResp.UUID
			inboundUUID = findInboundUUID(profResp.Inbounds, activeTag)
			if inboundUUID == "" {
				if reread, rErr := rw.getConfigProfile(ctx, profileUUID); rErr == nil {
					inboundUUID = findInboundUUID(reread.Inbounds, activeTag)
					profResp = reread
				}
			}
			if inboundUUID == "" {
				return true, fmt.Errorf("Remnawave не вернул UUID для входа %s", activeTag)
			}
			activeIDs := make([]string, 0, len(profResp.Inbounds)+1)
			for _, in := range profResp.Inbounds {
				if in.UUID != "" && !slices.Contains(activeIDs, in.UUID) {
					activeIDs = append(activeIDs, in.UUID)
				}
			}
			if !slices.Contains(activeIDs, inboundUUID) {
				activeIDs = append(activeIDs, inboundUUID)
			}
			if err := rw.patchNodeProfile(ctx, nm.RemnawaveNodeID, profileUUID, activeIDs); err != nil {
				return true, fmt.Errorf("remnawave bind node %s: %w", nm.Name, err)
			}
		}

		// Ensure UFW on the entry node allows external clients on entryPort/tcp.
		s.ensureEntryPortUFW(r, read, entryNodeID, nm, entryPort)

		// Attach inboundUUID to the Flow's Internal Squad.
		if bundle.InternalSquadID != "" {
			if err := rw.addInboundToSquad(ctx, bundle.InternalSquadID, inboundUUID); err != nil {
				return true, fmt.Errorf("remnawave update squad: %w", err)
			}
		}

		remark := strings.TrimSpace(bundle.DisplayName)
		if remark == "" {
			remark = bundle.Name
		}
		hostAddr := nm.Domain
		if hostAddr == "" {
			hostAddr = nm.IP
		}
		xhttpPath := extractXHTTPPath(rawInbound)

		delete(nodeFragment, "_explicitPingConfig")
		fragBytes, _ := json.Marshal(nodeFragment)
		outTags := make([]string, 0, len(entryOutbounds))
		for _, o := range entryOutbounds {
			if m, ok := o.(map[string]any); ok {
				if ot, _ := m["tag"].(string); ot != "" {
					outTags = append(outTags, ot)
				}
			}
		}
		pushed = append(pushed, pushedEntry{
			NodeID:       entryNodeID,
			NodeName:     nm.Name,
			RemnaNodeID:  nm.RemnawaveNodeID,
			ProfileUUID:  profileUUID,
			ProfileName:  profileName,
			InboundUUID:  inboundUUID,
			InboundTag:   activeTag,
			HostRemark:   remark,
			HostAddress:  hostAddr,
			HostPort:     entryPort,
			XHTTPPath:    xhttpPath,
			FragmentJSON: fragBytes,
			InboundTags:  []string{activeTag},
			OutboundTags: outTags,
		})
	}
	_ = entryObsSelectors

	// 2b. Reconcile hidden injectHosts targets & XRAY_JSON Subscription Template
	//     according to the Flow's selected configurator mode, then upsert the
	//     public visible Host(s) bound to that template.
	relays := make([]injectRelayTarget, 0, len(pushed))
	for _, pe := range pushed {
		relays = append(relays, injectRelayTarget{
			NodeID:       pe.NodeID,
			NodeName:     pe.NodeName,
			Address:      pe.HostAddress,
			Port:         pe.HostPort,
			SNI:          pe.HostAddress,
			Path:         pe.XHTTPPath,
			ProfileUUID:  pe.ProfileUUID,
			InboundUUID:  pe.InboundUUID,
			VlessRouteID: routeID,
		})
	}
	topo := extractInjectTopology(entryProfile, entryOutbounds, entryRules, entryBalancers, activeTransit, nodesByID, relays, clientTransport, exitRouteByTag)
	templateUUID, hiddenCount, err := reconcileConfiguratorClientDelivery(ctx, rw, s.Database, flow, configMode, bundle, hostsBefore, topo, clientTransport)
	if err != nil {
		return true, fmt.Errorf("configure client delivery (%s): %w", configMode, err)
	}
	for i := range pushed {
		// In injectHosts modes, publish ONE clean public carrier Host for the Flow
		// (all entry relays & direct exits are injected dynamically via hidden hosts).
		if (configMode == ConfiguratorModeInjectHosts || configMode == ConfiguratorModeInjectHostsRelays) && i > 0 {
			continue
		}
		pe := &pushed[i]
		pubFP := strings.TrimSpace(clientTransport.Fingerprint)
		if pubFP == "" {
			pubFP = "firefox"
		}
		params := hostUpsertParams{
			Remark:               pe.HostRemark,
			Address:              pe.HostAddress,
			Port:                 pe.HostPort,
			SNI:                  pe.HostAddress,
			Path:                 pe.XHTTPPath,
			Fingerprint:          pubFP,
			ServerDescription:    bundle.ServerDescription,
			ProfileUUID:          pe.ProfileUUID,
			InboundUUID:          pe.InboundUUID,
			VlessRouteID:         routeID,
			IncludeSquadID:       bundle.InternalSquadID,
			IsHidden:             false,
			XrayJSONTemplateUUID: templateUUID,
		}
		var hostUUID string
		if configMode == ConfiguratorModeServerBalancer {
			hostUUID, err = rw.upsertHost(ctx, prevHostByNode[pe.NodeID], params)
		} else {
			hostUUID, err = rw.publishInjectHost(ctx, prevHostByNode, params)
		}
		if err != nil {
			return true, fmt.Errorf("remnawave upsert host: %w", err)
		}
		pe.HostUUID = hostUUID
	}
	if err := rw.restorePublicHostOrder(ctx, hostsBefore, pushed, prevHostByNode, routeID, configMode != ConfiguratorModeServerBalancer); err != nil {
		return true, fmt.Errorf("remnawave restore host order: %w", err)
	}

	// 3. Commit applied state in PostgreSQL so Axottle UI shows "applied" and
	//    Xray JSON (pointjson) sees the published host points immediately.
	newVersionID, newVersionNum, err := commitSharedTransitApply(ctx, s.Database, commitParams{
		Project:      project,
		Flow:         flow,
		PlanID:       planID,
		Revision:     revision,
		DraftID:      bundle.DraftVersionID,
		DraftGraph:   draftGraphRaw,
		Actor:        actor,
		RequestID:    requestID,
		ConnectionID: connID,
		PushedNodes:  pushed,
		PushedExits:  pushedExits,
		TransitCount: len(activeTransit),
	})
	if err != nil {
		return true, fmt.Errorf("commit apply state: %w", err)
	}

	log.Printf("shared-transit apply succeeded: flow=%s mode=%s version=%d (%s) entries=%d hidden=%d tpl=%s elapsed=%s",
		flow, configMode, newVersionNum, newVersionID, len(pushed), hiddenCount, templateUUID, time.Since(started).Round(time.Millisecond))

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Axottle-Apply-Receipt", "verified")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status":            "applied",
		"apply_version_id":  newVersionID,
		"version_number":    newVersionNum,
		"compile_plan_id":   planID,
		"health":            "healthy",
		"shared_transit":    true,
		"configurator_mode": configMode,
		"template_uuid":     templateUUID,
		"hidden_hosts":      hiddenCount,
	})
	return true, nil
}

// ---------- Pure helpers (covered by unit tests) ----------

func hasSharedTransitCollision(plan compiledPlanDoc, active map[string][]activeTransitInbound) bool {
	for _, p := range plan.Profiles {
		if p.Role != "transit" {
			continue
		}
		inbounds, _ := p.Body["inbounds"].([]any)
		for _, item := range inbounds {
			in, _ := item.(map[string]any)
			tag, _ := in["tag"].(string)
			listen, _ := in["listen"].(string)
			port := intVal(in["port"])
			if tag == "" || port <= 0 {
				continue
			}
			for _, nid := range p.InboundNodeIDs[tag] {
				for _, live := range active[nid] {
					if live.Port == port && listenersOverlap(listen, live.Listen) {
						return true
					}
				}
			}
		}
	}
	return false
}

func listenersOverlap(a, b string) bool {
	na := normalizeListen(a)
	nb := normalizeListen(b)
	if na == nb {
		return true
	}
	if na == "0.0.0.0" || nb == "0.0.0.0" {
		// 0.0.0.0 overlaps any IPv4 address.
		other := nb
		if nb == "0.0.0.0" {
			other = na
		}
		if ip, err := netip.ParseAddr(other); err == nil && ip.Is4() {
			return true
		}
	}
	return false
}

func normalizeListen(l string) string {
	l = strings.TrimSpace(l)
	if l == "" || l == "*" {
		return "0.0.0.0"
	}
	if ip, err := netip.ParseAddr(l); err == nil {
		return ip.Unmap().String()
	}
	return l
}

func deriveX25519PublicKey(privB64 string) (string, error) {
	raw, err := decodeB64Flexible(privB64)
	if err != nil {
		return "", err
	}
	key, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()), nil
}

func decodeB64Flexible(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.StdEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("invalid base64 key")
}

func generateRealityCredentials() (privateKey, shortID string, err error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	var sid [8]byte
	if _, err := rand.Read(sid[:]); err != nil {
		return "", "", err
	}
	return base64.RawURLEncoding.EncodeToString(k.Bytes()), hex.EncodeToString(sid[:]), nil
}

func rebindTransitOutbounds(entryProfile, transitProfile *compiledProfile, active map[string][]activeTransitInbound, nodes map[string]nodeMeta) (outbounds []any, rules []any, balancers []any, obsSelectors []string, err error) {
	rawOutbounds, _ := entryProfile.Body["outbounds"].([]any)
	// Bind by the compiler's block identity before using credentials. A shared
	// port and SNI do not distinguish a direct exit from its WARP peer.
	roles := make(map[[2]string]bool)
	if transitProfile != nil {
		routing, _ := transitProfile.Body["routing"].(map[string]any)
		var routes []map[string]any
		for _, raw := range sliceAny(routing["rules"]) {
			if rule, ok := raw.(map[string]any); ok {
				routes = append(routes, rule)
			}
		}
		for inTag, block := range transitProfile.InboundBlockIDs {
			if block == "" {
				continue
			}
			for _, node := range transitProfile.InboundNodeIDs[inTag] {
				roles[[2]string{block, node}] = inboundUsesWarp(inTag, routes)
			}
		}
	}
	for _, item := range rawOutbounds {
		o := cloneMap(item)
		if o == nil {
			continue
		}
		tag, _ := o["tag"].(string)
		if strings.HasPrefix(tag, "warp-") {
			// WARP runs on transit nodes, not on entry node.
			continue
		}
		nodeIDs := entryProfile.OutboundNodeIDs[tag]
		if len(nodeIDs) == 0 {
			outbounds = append(outbounds, o)
			continue
		}
		targetNodeID := nodeIDs[0]
		liveList := active[targetNodeID]
		if len(liveList) == 0 {
			return nil, nil, nil, nil, fmt.Errorf("на транзитной ноде %s нет активного inbound для переиспользования", targetNodeID)
		}
		stream, _ := o["streamSettings"].(map[string]any)
		rs, _ := stream["realitySettings"].(map[string]any)
		wantSNI, _ := rs["serverName"].(string)
		wantShortID, _ := rs["shortId"].(string)
		if wantShortID == "<auto>" {
			wantShortID = ""
		}
		settings, _ := o["settings"].(map[string]any)
		vnextList, _ := settings["vnext"].([]any)
		if len(vnextList) == 0 {
			outbounds = append(outbounds, o)
			continue
		}
		vnext, _ := vnextList[0].(map[string]any)
		wantPort := intVal(vnext["port"])

		if warp, known := roles[[2]string{entryProfile.OutboundBlockIDs[tag], targetNodeID}]; known {
			var matched []activeTransitInbound
			for _, candidate := range liveList {
				if candidate.isTransit() && candidate.Port == wantPort && candidate.IsWarp == warp {
					matched = append(matched, candidate)
				}
			}
			liveList = matched
		}
		chosen := matchLiveTransitInbound(liveList, wantPort, wantSNI, wantShortID)
		if chosen == nil {
			return nil, nil, nil, nil, fmt.Errorf("не найден активный транзитный inbound на ноде %s (порт %d, SNI %s)", targetNodeID, wantPort, wantSNI)
		}
		if chosen.ClientUUID == "" {
			return nil, nil, nil, nil, fmt.Errorf("не найден сервисный VLESS UUID для транзитного inbound %s", chosen.Tag)
		}
		if chosen.PublicKey == "" {
			pub, pErr := deriveX25519PublicKey(chosen.PrivateKey)
			if pErr != nil {
				return nil, nil, nil, nil, fmt.Errorf("некорректный REALITY ключ на %s: %w", chosen.Tag, pErr)
			}
			chosen.PublicKey = pub
		}

		nm := nodes[targetNodeID]
		// Preserve IPv6 cascade dialing when sendThrough is an IPv6 address (or when the
		// compiled outbound explicitly dials an IPv6 literal) so Xray connects over IPv6
		// while keeping realitySettings.serverName as the node's TLS SNI domain.
		sendThrough := stringVal(o["sendThrough"])
		wantIPv6 := false
		if sendThrough != "" {
			if stIP, pErr := netip.ParseAddr(strings.TrimSpace(sendThrough)); pErr == nil && stIP.Is6() {
				wantIPv6 = true
			}
		}
		if curAddr := stringVal(vnext["address"]); curAddr != "" {
			if curIP, pErr := netip.ParseAddr(strings.TrimSpace(curAddr)); pErr == nil && curIP.Is6() {
				wantIPv6 = true
			}
		}
		addr := ""
		if wantIPv6 && nm.IPv6 != "" {
			addr = nm.IPv6
		}
		if addr == "" {
			addr = nm.Domain
		}
		if addr == "" {
			addr = nm.IP
		}
		if addr == "" {
			addr, _ = vnext["address"].(string)
		}
		vnext["address"] = addr
		vnext["port"] = chosen.Port
		users, _ := vnext["users"].([]any)
		if len(users) == 0 {
			users = []any{map[string]any{}}
			vnext["users"] = users
		}
		u0, _ := users[0].(map[string]any)
		if u0 == nil {
			u0 = map[string]any{}
			users[0] = u0
		}
		u0["id"] = chosen.ClientUUID
		if chosen.ClientFlow != "" {
			u0["flow"] = chosen.ClientFlow
		}
		if u0["encryption"] == nil {
			u0["encryption"] = "none"
		}
		if rs == nil {
			rs = map[string]any{}
			if stream == nil {
				stream = map[string]any{}
				o["streamSettings"] = stream
			}
			stream["realitySettings"] = rs
		}
		rs["publicKey"] = chosen.PublicKey
		rs["password"] = chosen.PublicKey
		if chosen.ShortID != "" {
			rs["shortId"] = chosen.ShortID
		} else if curSID, _ := rs["shortId"].(string); strings.HasPrefix(curSID, "<") {
			rs["shortId"] = ""
		}
		if chosen.ServerName != "" {
			rs["serverName"] = chosen.ServerName
		}
		outbounds = append(outbounds, o)
	}

	if routing, ok := entryProfile.Body["routing"].(map[string]any); ok {
		if rList, ok := routing["rules"].([]any); ok {
			for _, r := range rList {
				rm := cloneMap(r)
				if rm == nil {
					continue
				}
				rules = append(rules, rm)
			}
		}
		if bList, ok := routing["balancers"].([]any); ok {
			for _, b := range bList {
				if bm := cloneMap(b); bm != nil {
					balancers = append(balancers, bm)
				}
			}
		}
	}
	if obs, ok := entryProfile.Body["burstObservatory"].(map[string]any); ok {
		if sels, ok := obs["subjectSelector"].([]any); ok {
			for _, s := range sels {
				if str, ok := s.(string); ok && str != "" {
					obsSelectors = append(obsSelectors, str)
				}
			}
		}
	}
	_ = transitProfile
	return outbounds, rules, balancers, obsSelectors, nil
}

func (a activeTransitInbound) isTransit() bool {
	return !a.ClientTransport && !strings.Contains(a.Tag, "-client-") &&
		(a.Tag == "" || isExitManagedInboundTag(a.Tag))
}

func matchLiveTransitInbound(list []activeTransitInbound, port int, sni, shortID string) *activeTransitInbound {
	// 1. Exact port + shortId match (preserves DIRECT vs WARP role binding!).
	if shortID != "" {
		for i := range list {
			if list[i].isTransit() && list[i].Port == port && list[i].ShortID == shortID {
				return &list[i]
			}
		}
	}
	// 2. Port + SNI match.
	if sni != "" {
		for i := range list {
			if list[i].isTransit() && list[i].Port == port && strings.EqualFold(list[i].ServerName, sni) {
				return &list[i]
			}
		}
	}
	// 3. Port match.
	for i := range list {
		if list[i].isTransit() && list[i].Port == port {
			return &list[i]
		}
	}
	for i := range list {
		if list[i].isTransit() {
			return &list[i]
		}
	}
	return nil
}

func flowVlessRouteID(flowID string) int {
	h := sha256.Sum256([]byte("axottle-vless-route:" + flowID))
	n := (int(h[0])<<8 | int(h[1])) % 4000
	return 61000 + n
}

func buildExitRouteMap(flowID string, outbounds []any) map[string]int {
	tags := make([]string, 0, len(outbounds))
	for _, item := range outbounds {
		om, _ := item.(map[string]any)
		if om == nil || stringVal(om["protocol"]) != "vless" {
			continue
		}
		if t := stringVal(om["tag"]); t != "" {
			tags = append(tags, t)
		}
	}
	slices.Sort(tags)
	used := map[int]bool{}
	out := make(map[string]int, len(tags))
	for _, t := range tags {
		h := sha256.Sum256([]byte("axottle-exit-vless-route:" + flowID + ":" + t))
		cand := 50000 + ((int(h[0])<<8 | int(h[1])) % 9999)
		for used[cand] {
			cand++
			if cand >= 59999 {
				cand = 50000
			}
		}
		used[cand] = true
		out[t] = cand
	}
	return out
}

func appendPerExitVlessRouteRules(rules []any, inboundTag string, outbounds []any, exitRoutes map[string]int) []any {
	if len(exitRoutes) == 0 {
		return rules
	}
	tags := make([]string, 0, len(exitRoutes))
	for _, item := range outbounds {
		om, _ := item.(map[string]any)
		if om == nil || stringVal(om["protocol"]) != "vless" {
			continue
		}
		t := stringVal(om["tag"])
		if exitRoutes[t] > 0 {
			tags = append(tags, t)
		}
	}
	slices.Sort(tags)
	out := make([]any, 0, len(rules)+len(tags))
	for _, t := range tags {
		out = append(out, map[string]any{
			"type":        "field",
			"inboundTag":  []any{inboundTag},
			"vlessRoute":  fmt.Sprintf("%d", exitRoutes[t]),
			"network":     "tcp,udp",
			"outboundTag": t,
		})
	}
	out = append(out, rules...)
	return out
}

// mergeSharedEntryConfig builds or updates a RU-5-style combined entry profile
// on a physical entry node. Multiple Flows sharing the same port (e.g. 443)
// share ONE single clean 0.0.0.0:<port> inbound and are separated natively via
// Remnawave/Xray vlessRoute (zero loopback chaining, zero key rotation), with
// RU-5-style burstObservatory covering 100% of VLESS exit outbounds.
func mergeSharedEntryConfig(existingRaw map[string]any, fragment map[string]any, nodeDomain, newEntryTag string, newPort int, vlessRoute string) (map[string]any, string, error) {
	var merged map[string]any
	if existingRaw != nil {
		merged = cloneMap(existingRaw)
	}
	if merged == nil {
		merged = map[string]any{}
	}
	merged["log"] = map[string]any{"loglevel": "warning", "dnsLog": false}
	merged["dns"] = map[string]any{
		"servers":       []any{"1.1.1.1", "9.9.9.9"},
		"queryStrategy": "UseIP",
	}

	newOutTags := map[string]bool{}
	newOutbounds, _ := fragment["outbounds"].([]any)
	for _, item := range newOutbounds {
		if m, ok := item.(map[string]any); ok {
			if t, _ := m["tag"].(string); t != "" {
				newOutTags[t] = true
			}
		}
	}
	fragRouting, _ := fragment["routing"].(map[string]any)
	fragBalancers, _ := fragRouting["balancers"].([]any)
	newBalTags := map[string]bool{}
	for _, item := range fragBalancers {
		if m, ok := item.(map[string]any); ok {
			if t, _ := m["tag"].(string); t != "" {
				newBalTags[t] = true
			}
		}
	}

	// 1. Inbounds:
	//    - Always preserve existing exit-*/transit-* inbounds untouched so a node
	//      playing BOTH exit (e.g. Auto pool) and entry (e.g. standalone country Flow)
	//      never loses its transit listeners or keys.
	//    - If newPort is already owned by an exit-*/transit-* inbound (e.g. ::2053),
	//      reuse an already-chained entry-* inbound on newPort or chain the new entry-*
	//      inbound cleanly behind the tail of newPort's REALITY chain (127.0.0.1:10000+port+k).
	//    - Otherwise (standard entry-only port like RU-5:443), reuse ONE clean 0.0.0.0:<newPort>
	//      entry inbound (preserving live privateKey/shortIds) and strip legacy loopback duplicates.
	oldInbounds, _ := merged["inbounds"].([]any)
	var oldInboundMaps []map[string]any
	for _, item := range oldInbounds {
		if m := cloneMap(item); m != nil {
			oldInboundMaps = append(oldInboundMaps, m)
		}
	}
	extPortByTag := resolveExternalPortByChain(oldInboundMaps)

	hasExitInbounds := false
	hasExitOnNewPort := false
	for _, m := range oldInboundMaps {
		t := stringVal(m["tag"])
		if isExitManagedInboundTag(t) {
			hasExitInbounds = true
			if extPortByTag[t] == newPort || intVal(m["port"]) == newPort {
				hasExitOnNewPort = true
			}
		}
	}

	var finalInbounds []map[string]any
	var sharedInbound map[string]any
	removedLoopbackTags := map[string]bool{}
	for _, m := range oldInboundMaps {
		t := stringVal(m["tag"])
		if isExitManagedInboundTag(t) {
			finalInbounds = append(finalInbounds, m)
			continue
		}
		if hasExitOnNewPort {
			// On a port owned by an exit-* chain, reuse an existing entry-* inbound
			// chained on newPort (by chain external port or exact tag) without altering its port/listen.
			if sharedInbound == nil && (extPortByTag[t] == newPort || t == newEntryTag) {
				sharedInbound = m
			}
			finalInbounds = append(finalInbounds, m)
			continue
		}
		if intVal(m["port"]) == newPort {
			l := normalizeListen(stringVal(m["listen"]))
			ip, parseErr := netip.ParseAddr(l)
			isLoop := parseErr == nil && ip.IsLoopback()
			if sharedInbound == nil && !isLoop {
				sharedInbound = m
				// Restore clean 0.0.0.0 wildcard and non-loopback target if previously chained.
				m["listen"] = "0.0.0.0"
				if _, tgtLoop := parseLoopbackAddrPort(realityTargetOf(m)); tgtLoop && nodeDomain != "" {
					if newPort == 443 {
						setRealityTarget(m, nodeDomain+":8443")
					} else {
						setRealityTarget(m, nodeDomain+":443")
					}
				}
				finalInbounds = append(finalInbounds, m)
			} else {
				removedLoopbackTags[t] = true
			}
			continue
		}
		finalInbounds = append(finalInbounds, m)
	}

	activeTag := newEntryTag
	if sharedInbound != nil {
		activeTag = stringVal(sharedInbound["tag"])
	} else {
		for _, item := range sliceAny(fragment["inbounds"]) {
			if m := cloneMap(item); m != nil {
				if hasExitOnNewPort {
					chainEntryInboundOntoPort(&finalInbounds, m, newPort, nodeDomain)
				} else {
					m["listen"] = "0.0.0.0"
					if newPort == 443 && nodeDomain != "" {
						fixSelfLoopTarget(m, nodeDomain)
					}
					finalInbounds = append(finalInbounds, m)
				}
				activeTag = stringVal(m["tag"])
				break
			}
		}
	}
	inAny := make([]any, 0, len(finalInbounds))
	for _, m := range finalInbounds {
		inAny = append(inAny, m)
	}
	merged["inbounds"] = inAny

	// 2. Outbounds: keep existing (preserving warp-* when this node also hosts exit-*
	//    inbounds, replacing our own entry outbounds), and guarantee DIRECT + BLOCK exist.
	oldOutbounds, _ := merged["outbounds"].([]any)
	seenOut := map[string]bool{}
	var finalOutbounds []any
	addOut := func(m map[string]any) {
		if m == nil {
			return
		}
		t := stringVal(m["tag"])
		if t == "" || seenOut[t] {
			return
		}
		if !hasExitInbounds && strings.HasPrefix(t, "warp-") {
			return
		}
		seenOut[t] = true
		finalOutbounds = append(finalOutbounds, m)
	}
	for _, item := range oldOutbounds {
		m := cloneMap(item)
		if m == nil {
			continue
		}
		t := stringVal(m["tag"])
		if newOutTags[t] && t != "DIRECT" && t != "BLOCK" && t != "AXOTTLE_FAIL_CLOSED" {
			continue
		}
		addOut(m)
	}
	for _, item := range newOutbounds {
		addOut(cloneMap(item))
	}
	if !seenOut["DIRECT"] {
		addOut(map[string]any{"tag": "DIRECT", "protocol": "freedom"})
	}
	if !seenOut["BLOCK"] {
		addOut(map[string]any{"tag": "BLOCK", "protocol": "blackhole"})
	}
	merged["outbounds"] = finalOutbounds

	// 3. Routing rules:
	//    - If exit-* WARP _dispatch rules exist on this node, preserve them first.
	//    - Standard RU-5 safety blocks (private, bittorrent, SMTP) near top.
	//    - Existing exit-* rules and other Flows' rules preserved intact.
	//    - Each Flow's entry rules matched by inboundTag=[activeTag] + vlessRoute=<routeID>.
	//    - One optional legacy fallback rule at bottom (no vlessRoute) for the primary
	//      Flow owning activeTag so un-refreshed / direct clients keep working seamlessly.
	routing, _ := merged["routing"].(map[string]any)
	if routing == nil {
		routing = map[string]any{"domainStrategy": "IPIfNonMatch"}
		merged["routing"] = routing
	}
	if stringVal(routing["domainStrategy"]) == "" {
		routing["domainStrategy"] = "IPIfNonMatch"
	}

	ownRouteSet := map[string]bool{}
	if vlessRoute != "" {
		ownRouteSet[vlessRoute] = true
	}
	for _, r := range sliceAny(fragRouting["rules"]) {
		if rm, ok := r.(map[string]any); ok {
			if vr := stringVal(rm["vlessRoute"]); vr != "" {
				ownRouteSet[vr] = true
			}
		}
	}

	oldRules, _ := routing["rules"].([]any)
	var keptWarpDispatchRules []map[string]any
	var keptOtherRules []map[string]any
	var legacyFallback map[string]any
	for _, r := range oldRules {
		rm := cloneMap(r)
		if rm == nil {
			continue
		}
		inTags := sliceStrings(rm["inboundTag"])
		if len(inTags) > 0 && strings.HasPrefix(inTags[0], "warp-") {
			if hasExitInbounds {
				keptWarpDispatchRules = append(keptWarpDispatchRules, rm)
			}
			continue
		}
		if isSafetyBlockRule(rm) {
			continue
		}
		// Never touch or drop exit-*/transit-* inbound routing rules.
		isExitRule := false
		for _, t := range inTags {
			if isExitManagedInboundTag(t) {
				isExitRule = true
				break
			}
		}
		if isExitRule {
			keptOtherRules = append(keptOtherRules, rm)
			continue
		}
		// Drop previous rules of THIS Flow (by vlessRoute OR by balancerTag OR by per-exit outboundTag OR by newEntryTag).
		if vr := stringVal(rm["vlessRoute"]); vr != "" && ownRouteSet[vr] {
			continue
		}
		if newBalTags[stringVal(rm["balancerTag"])] {
			continue
		}
		if ot := stringVal(rm["outboundTag"]); ot != "" && newOutTags[ot] && ot != "DIRECT" && ot != "BLOCK" && ot != "AXOTTLE_FAIL_CLOSED" {
			continue
		}
		if len(inTags) > 0 && slices.Contains(inTags, newEntryTag) && (activeTag != newEntryTag || stringVal(rm["vlessRoute"]) == "") {
			continue
		}
		// Rewrite any removed loopback tag to activeTag.
		for i, t := range inTags {
			if removedLoopbackTags[t] {
				inTags[i] = activeTag
			}
		}
		if len(inTags) > 0 {
			anyTags := make([]any, len(inTags))
			for i, t := range inTags {
				anyTags[i] = t
			}
			rm["inboundTag"] = anyTags
		}
		if slices.Contains(inTags, activeTag) && stringVal(rm["vlessRoute"]) == "" && stringVal(rm["network"]) == "tcp,udp" && len(sliceStrings(rm["domain"])) == 0 && len(sliceStrings(rm["ip"])) == 0 {
			legacyFallback = rm
			continue
		}
		keptOtherRules = append(keptOtherRules, rm)
	}

	var newFlowRules []map[string]any
	var ownDefaultBalancer string
	var ownDefaultOutbound string
	for _, r := range sliceAny(fragRouting["rules"]) {
		rm := cloneMap(r)
		if rm == nil {
			continue
		}
		rm["inboundTag"] = []any{activeTag}
		if doms := sliceStrings(rm["domain"]); len(doms) > 0 && hasGoogleOrGeminiDomain(doms) {
			rm["domain"] = expandGoogleGeminiDomains(doms)
		}
		if stringVal(rm["vlessRoute"]) == "" && vlessRoute != "" {
			rm["vlessRoute"] = vlessRoute
		}
		newFlowRules = append(newFlowRules, rm)
		if stringVal(rm["vlessRoute"]) == vlessRoute && stringVal(rm["network"]) == "tcp,udp" && len(sliceStrings(rm["domain"])) == 0 && len(sliceStrings(rm["ip"])) == 0 {
			if bt := stringVal(rm["balancerTag"]); bt != "" {
				ownDefaultBalancer = bt
			} else if ot := stringVal(rm["outboundTag"]); ot != "" {
				ownDefaultOutbound = ot
			}
		}
	}
	if activeTag == newEntryTag {
		if ownDefaultBalancer != "" {
			legacyFallback = map[string]any{
				"type":        "field",
				"inboundTag":  []any{activeTag},
				"network":     "tcp,udp",
				"balancerTag": ownDefaultBalancer,
			}
		} else if ownDefaultOutbound != "" {
			legacyFallback = map[string]any{
				"type":        "field",
				"inboundTag":  []any{activeTag},
				"network":     "tcp,udp",
				"outboundTag": ownDefaultOutbound,
			}
		}
	}

	finalRules := make([]any, 0, len(keptWarpDispatchRules)+4+len(keptOtherRules)+len(newFlowRules)+1)
	for _, r := range keptWarpDispatchRules {
		finalRules = append(finalRules, r)
	}
	for _, sr := range ru5SafetyBlockRules() {
		finalRules = append(finalRules, sr)
	}
	for _, r := range keptOtherRules {
		finalRules = append(finalRules, r)
	}
	for _, r := range newFlowRules {
		finalRules = append(finalRules, r)
	}
	if legacyFallback != nil {
		finalRules = append(finalRules, legacyFallback)
	}
	routing["rules"] = finalRules

	// 4. Balancers: replace ours cleanly, keep other Flows' balancers intact.
	oldBalancers, _ := routing["balancers"].([]any)
	var finalBalancers []any
	for _, b := range oldBalancers {
		bm := cloneMap(b)
		if bm == nil {
			continue
		}
		if newBalTags[stringVal(bm["tag"])] {
			continue
		}
		finalBalancers = append(finalBalancers, bm)
	}
	for _, b := range fragBalancers {
		if bm := cloneMap(b); bm != nil {
			finalBalancers = append(finalBalancers, bm)
		}
	}
	if len(finalBalancers) > 0 {
		routing["balancers"] = finalBalancers
	}

	// 5. RU-5-style burstObservatory: ALWAYS monitor 100% of VLESS exit outbounds
	//    so no leastPing / leastLoad balancer can ever be blind, and honor the
	//    Flow's configured pingConfig (sampling, interval, timeout, httpMethod,
	//    destination, connectivity) instead of hardcoding values.
	selSet := map[string]bool{}
	var allVlessTags []any
	for _, item := range finalOutbounds {
		if m, ok := item.(map[string]any); ok {
			if stringVal(m["protocol"]) == "vless" {
				t := stringVal(m["tag"])
				if t != "" && !selSet[t] {
					selSet[t] = true
					allVlessTags = append(allVlessTags, t)
				}
			}
		}
	}
	if len(allVlessTags) > 0 {
		var existingPing map[string]any
		if exObs, ok := merged["burstObservatory"].(map[string]any); ok {
			if pc, ok := exObs["pingConfig"].(map[string]any); ok {
				existingPing = cloneMap(pc)
			}
		}
		var fragPing map[string]any
		if fObs, ok := fragment["burstObservatory"].(map[string]any); ok {
			if pc, ok := fObs["pingConfig"].(map[string]any); ok {
				fragPing = cloneMap(pc)
			}
		}
		explicitFrag, _ := fragment["_explicitPingConfig"].(bool)
		pingCfg := map[string]any{
			"destination": "https://connectivitycheck.gstatic.com/generate_204",
			"interval":    "30s",
			"timeout":     "5s",
			"sampling":    3,
			"httpMethod":  "GET",
		}
		if explicitFrag && len(fragPing) > 0 {
			for k, v := range fragPing {
				pingCfg[k] = v
			}
		} else if len(existingPing) > 0 {
			// Preserve an existing custom pingConfig on shared entry nodes when another Flow
			// with default {} balancer_settings_json is applied.
			for k, v := range existingPing {
				pingCfg[k] = v
			}
		} else if len(fragPing) > 0 {
			for k, v := range fragPing {
				pingCfg[k] = v
			}
		}
		merged["burstObservatory"] = map[string]any{
			"pingConfig":      pingCfg,
			"subjectSelector": allVlessTags,
		}
	}

	return merged, activeTag, nil
}

// A one-member group has no load to distribute. Keep the listener usable
// across transient RTT spikes even before the first measurement.
func poolStrategy(strategy map[string]any, members int) map[string]any {
	if members == 1 && stringVal(strategy["type"]) == "leastLoad" {
		return map[string]any{"type": "leastPing"}
	}
	return cloneMap(strategy)
}

func applyBundleBalancerStrategy(balancers []any, cfg bundleBalancerSettings) []any {
	out := make([]any, 0, len(balancers))
	for _, b := range balancers {
		bm := cloneMap(b)
		if bm == nil {
			continue
		}
		sels := sliceStrings(bm["selector"])
		strategy, _ := bm["strategy"].(map[string]any)
		if stringVal(cfg.Strategy["type"]) != "" {
			strategy = cfg.Strategy
		}
		bm["strategy"] = poolStrategy(strategy, len(sels))
		if len(sels) == 1 && (stringVal(bm["fallbackTag"]) == "" || stringVal(bm["fallbackTag"]) == "AXOTTLE_FAIL_CLOSED") {
			bm["fallbackTag"] = sels[0]
		}
		out = append(out, bm)
	}
	return out
}

func resolveBundlePingConfig(entryProfile *compiledProfile, cfg bundleBalancerSettings) (map[string]any, bool) {
	out := map[string]any{}
	if entryProfile != nil {
		if obs, ok := entryProfile.Body["burstObservatory"].(map[string]any); ok {
			if pc, ok := obs["pingConfig"].(map[string]any); ok {
				for k, v := range pc {
					if s, isStr := v.(string); isStr && strings.TrimSpace(s) == "" {
						continue
					}
					out[k] = v
				}
			}
		}
	}
	explicit := false
	if len(cfg.PingConfig) > 0 {
		for k, v := range cfg.PingConfig {
			if s, isStr := v.(string); isStr && strings.TrimSpace(s) == "" {
				continue
			}
			out[k] = v
			explicit = true
		}
	}
	return out, explicit
}

func ru5SafetyBlockRules() []map[string]any {
	return []map[string]any{
		{"type": "field", "ip": []any{"geoip:private"}, "outboundTag": "BLOCK"},
		{"type": "field", "domain": []any{"geosite:private"}, "outboundTag": "BLOCK"},
		{"type": "field", "protocol": []any{"bittorrent"}, "outboundTag": "BLOCK"},
		{"type": "field", "port": "25,465,587,2525", "network": "tcp", "outboundTag": "BLOCK"},
	}
}

func isSafetyBlockRule(r map[string]any) bool {
	if stringVal(r["outboundTag"]) != "BLOCK" {
		return false
	}
	if slices.Equal(sliceStrings(r["ip"]), []string{"geoip:private"}) ||
		slices.Equal(sliceStrings(r["domain"]), []string{"geosite:private"}) ||
		slices.Equal(sliceStrings(r["protocol"]), []string{"bittorrent"}) ||
		stringVal(r["port"]) == "25,465,587,2525" {
		return true
	}
	return false
}

func realityTargetOf(in map[string]any) string {
	ss, _ := in["streamSettings"].(map[string]any)
	rs, _ := ss["realitySettings"].(map[string]any)
	if t, _ := rs["target"].(string); t != "" {
		return t
	}
	d, _ := rs["dest"].(string)
	return d
}

func setRealityTarget(in map[string]any, target string) {
	ss, _ := in["streamSettings"].(map[string]any)
	if ss == nil {
		ss = map[string]any{}
		in["streamSettings"] = ss
	}
	rs, _ := ss["realitySettings"].(map[string]any)
	if rs == nil {
		rs = map[string]any{}
		ss["realitySettings"] = rs
	}
	rs["target"] = target
	delete(rs, "dest")
}

func fixSelfLoopTarget(in map[string]any, domain string) {
	tgt := realityTargetOf(in)
	if domain != "" && strings.EqualFold(tgt, domain+":443") {
		setRealityTarget(in, domain+":8443")
	}
}

func ensureEntryInboundCredentials(in map[string]any, prev *[2]string) {
	if settings, ok := in["settings"].(map[string]any); ok {
		settings["clients"] = []any{}
		if settings["decryption"] == nil {
			settings["decryption"] = "none"
		}
	}
	ss, _ := in["streamSettings"].(map[string]any)
	if ss == nil {
		return
	}
	rs, _ := ss["realitySettings"].(map[string]any)
	if rs == nil {
		return
	}
	priv, _ := rs["privateKey"].(string)
	rawShortIDs := sliceStrings(rs["shortIds"])
	var shortIDs []string
	for _, sid := range rawShortIDs {
		if sid != "" && !strings.HasPrefix(sid, "<") {
			shortIDs = append(shortIDs, sid)
		}
	}
	if prev != nil && prev[0] != "" && (priv == "" || strings.HasPrefix(priv, "<")) {
		priv = prev[0]
	}
	if prev != nil && prev[1] != "" && len(shortIDs) == 0 {
		shortIDs = []string{prev[1]}
	}
	if priv == "" || strings.HasPrefix(priv, "<") || len(shortIDs) == 0 {
		genPriv, genSID, err := generateRealityCredentials()
		if err == nil {
			if priv == "" || strings.HasPrefix(priv, "<") {
				priv = genPriv
			}
			if len(shortIDs) == 0 {
				shortIDs = []string{genSID}
			}
		}
	}
	rs["privateKey"] = priv
	if pw, _ := rs["password"].(string); strings.HasPrefix(pw, "<") {
		delete(rs, "password")
	}
	sidsAny := make([]any, len(shortIDs))
	for i, s := range shortIDs {
		sidsAny[i] = s
	}
	rs["shortIds"] = sidsAny
}

func validateNoPlaceholders(v any) error {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			if err := validateNoPlaceholders(val); err != nil {
				return fmt.Errorf("%s.%w", k, err)
			}
		}
	case []any:
		for i, val := range x {
			if err := validateNoPlaceholders(val); err != nil {
				return fmt.Errorf("[%d].%w", i, err)
			}
		}
	case string:
		s := strings.TrimSpace(x)
		if (strings.HasPrefix(s, "<secret:") || s == "<auto>") && strings.HasSuffix(s, ">") {
			return fmt.Errorf("placeholder %q", s)
		}
	}
	return nil
}

func pickEntryInbound(entryProfile *compiledProfile, nodeID string) (map[string]any, string, error) {
	rawInbounds, _ := entryProfile.Body["inbounds"].([]any)
	for _, item := range rawInbounds {
		m := cloneMap(item)
		if m == nil {
			continue
		}
		tag, _ := m["tag"].(string)
		if slices.Contains(entryProfile.InboundNodeIDs[tag], nodeID) {
			return m, entryProfile.InboundBlockIDs[tag], nil
		}
	}
	return nil, "", fmt.Errorf("не найден entry inbound для ноды %s", nodeID)
}

func filterRulesForInbound(rules []any, inboundTag string) []any {
	var out []any
	for _, r := range rules {
		rm := cloneMap(r)
		if rm == nil {
			continue
		}
		tags := sliceStrings(rm["inboundTag"])
		if len(tags) > 0 && slices.Contains(tags, inboundTag) {
			out = append(out, rm)
		}
	}
	return out
}

func extractXHTTPPath(in map[string]any) string {
	ss, _ := in["streamSettings"].(map[string]any)
	xs, _ := ss["xhttpSettings"].(map[string]any)
	if p, _ := xs["path"].(string); p != "" {
		return p
	}
	return "/"
}

func shortIDPrefix(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}

func cloneMap(v any) map[string]any {
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	var out map[string]any
	if json.Unmarshal(b, &out) != nil {
		return nil
	}
	return out
}

func intVal(v any) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	case json.Number:
		i, _ := n.Int64()
		return int(i)
	}
	return 0
}

func stringVal(v any) string {
	s, _ := v.(string)
	return s
}

func sliceAny(v any) []any {
	s, _ := v.([]any)
	return s
}

func sliceStrings(v any) []string {
	raw, _ := v.([]any)
	out := make([]string, 0, len(raw))
	for _, x := range raw {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// ---------- PostgreSQL loaders & commit ----------

func loadCompiledPlan(ctx context.Context, db *sql.DB, project, flow, planID, revision string) (compiledPlanDoc, error) {
	var raw string
	err := db.QueryRowContext(ctx,
		`SELECT summary_json::text FROM flow_compile_plans WHERE id=$1 AND bundle_id=$2`,
		planID, flow,
	).Scan(&raw)
	if err != nil {
		return compiledPlanDoc{}, err
	}
	var doc compiledPlanDoc
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		return compiledPlanDoc{}, err
	}
	if doc.ID != planID || doc.BundleID != flow || doc.Project != project || (revision != "" && doc.Revision != revision) {
		return compiledPlanDoc{}, errors.New("plan mismatch")
	}
	var p realityPlan
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		return compiledPlanDoc{}, err
	}
	if len(p.directLoopbacks()) > 0 {
		doc.localPlan = &p
	}
	return doc, nil
}

func resolveTransitClientUUIDs(ctx context.Context, rw *remnawaveClient, active map[string][]activeTransitInbound) error {
	cache := map[string]string{}
	for nid, list := range active {
		for i := range list {
			if !list[i].isTransit() || (list[i].ClientUUID != "" && !strings.HasPrefix(list[i].ClientUUID, "<")) {
				continue
			}
			uname := "axottle-cu-" + shortIDPrefix(list[i].BundleID) + "-transit"
			uid, ok := cache[uname]
			if !ok {
				fetched, err := rw.getUserVlessUUID(ctx, uname)
				if err != nil {
					return fmt.Errorf("lookup %s: %w", uname, err)
				}
				if fetched == "" || strings.HasPrefix(fetched, "<") {
					return fmt.Errorf("missing transit UUID for %s", uname)
				}
				cache[uname] = fetched
				uid = fetched
			}
			list[i].ClientUUID = uid
		}
		active[nid] = list
	}
	return nil
}

func loadBundleMeta(ctx context.Context, db *sql.DB, project, flow string) (bundleMeta, error) {
	var b bundleMeta
	var balRaw string
	err := db.QueryRowContext(ctx, `
		SELECT id, name, coalesce(display_name,''), coalesce(server_description,''),
		       coalesce(internal_squad_id,''), coalesce(draft_version_id,''), coalesce(active_version_id,''),
		       coalesce(balancer_settings_json::text, '{}')
		FROM connection_bundles WHERE id=$1 AND project_id=$2`,
		flow, project,
	).Scan(&b.ID, &b.Name, &b.DisplayName, &b.ServerDescription, &b.InternalSquadID, &b.DraftVersionID, &b.ActiveVersionID, &balRaw)
	if err == nil && balRaw != "" && balRaw != "{}" {
		_ = json.Unmarshal([]byte(balRaw), &b.BalancerSettings)
	}
	return b, err
}

func loadDraftGraph(ctx context.Context, db *sql.DB, draftVersionID string) (string, error) {
	var raw string
	err := db.QueryRowContext(ctx, `SELECT graph_snapshot_json::text FROM connection_bundle_versions WHERE id=$1`, draftVersionID).Scan(&raw)
	return raw, err
}

func draftGraphPorts(raw string) map[string]int {
	var g struct {
		Blocks []struct {
			ID   string `json:"id"`
			Data struct {
				Advanced struct {
					Port int `json:"port"`
				} `json:"advanced"`
			} `json:"data"`
		} `json:"blocks"`
	}
	ports := map[string]int{}
	if json.Unmarshal([]byte(raw), &g) == nil {
		for _, b := range g.Blocks {
			if b.Data.Advanced.Port > 0 {
				ports[b.ID] = b.Data.Advanced.Port
			}
		}
	}
	return ports
}

func loadProjectNodes(ctx context.Context, db *sql.DB, project string) (map[string]nodeMeta, error) {
	rows, err := db.QueryContext(ctx, `
		SELECT n.id, coalesce(n.name,''), coalesce(n.ip,''), coalesce(n.domain,''), coalesce(n.remnawave_node_id,''),
		       coalesce((
		         SELECT i.ip FROM node_ips i
		         WHERE i.node_id = n.id AND i.family = 'v6' AND i.present = true AND coalesce(i.standby, false) = false
		           AND (i.ip LIKE '2%' OR i.ip LIKE '3%')
		         ORDER BY i.is_primary DESC, i.last_seen_at DESC LIMIT 1
		       ), '')
		FROM nodes n WHERE n.project_id=$1 AND n.status <> 'removed'`, project)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]nodeMeta{}
	for rows.Next() {
		var n nodeMeta
		if rows.Scan(&n.ID, &n.Name, &n.IP, &n.Domain, &n.RemnawaveNodeID, &n.IPv6) == nil {
			out[n.ID] = n
		}
	}
	return out, nil
}

func (s *LocalReality) loadRemnawaveConnection(ctx context.Context, db *sql.DB, project string) (connID, apiURL, token string, err error) {
	err = db.QueryRowContext(ctx, `SELECT id, api_url, api_token_encrypted FROM remnawave_connections WHERE project_id=$1 LIMIT 1`, project).Scan(&connID, &apiURL, &token)
	if err == nil {
		token, err = s.Secrets.RemnawaveToken(ctx, connID, token)
	}
	return strings.TrimSpace(connID), apiURL, strings.TrimSpace(token), err
}

func loadPreviousFlowEntryKeys(ctx context.Context, db *sql.DB, flow string) map[string]*[2]string {
	out := map[string]*[2]string{}
	rows, err := db.QueryContext(ctx, `
		SELECT node_id, body_fragment_json::text
		FROM node_config_contributions
		WHERE bundle_id=$1 AND profile_role='entry'
		ORDER BY updated_at DESC`, flow)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var nid, raw string
		if rows.Scan(&nid, &raw) != nil || out[nid] != nil {
			continue
		}
		var frag struct {
			Inbounds []struct {
				Stream struct {
					Reality struct {
						PrivateKey string   `json:"privateKey"`
						ShortIDs   []string `json:"shortIds"`
					} `json:"realitySettings"`
				} `json:"streamSettings"`
			} `json:"inbounds"`
		}
		if json.Unmarshal([]byte(raw), &frag) == nil && len(frag.Inbounds) > 0 {
			rs := frag.Inbounds[0].Stream.Reality
			if rs.PrivateKey != "" {
				sid := ""
				if len(rs.ShortIDs) > 0 {
					sid = rs.ShortIDs[0]
				}
				out[nid] = &[2]string{rs.PrivateKey, sid}
			}
		}
	}
	return out
}

func loadPreviousFlowHosts(ctx context.Context, db *sql.DB, flow, connection string) (map[string]string, error) {
	out := map[string]string{}
	rows, err := db.QueryContext(ctx, `
		SELECT resource_id, coalesce(metadata_json->>'node_id', metadata_json->>'local_ref', '')
		FROM flow_generated_resources
		WHERE bundle_id=$1 AND resource_type='remnawave_host' AND ownership='managed_by_flow_builder'
		AND metadata_json->>'connection_id'=$2 AND coalesce(metadata_json->>'role','standard')='standard'
		ORDER BY created_at DESC,id`, flow, connection)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	seen := map[string]bool{}
	for rows.Next() {
		var hid, nid string
		if err := rows.Scan(&hid, &nid); err != nil {
			return nil, err
		}
		// A carrier can migrate to another node. Keep only its newest binding.
		if hid != "" && nid != "" && !seen[hid] {
			seen[hid] = true
			if out[nid] == "" {
				out[nid] = hid
			}
		}
	}
	return out, rows.Err()
}

type pushedEntry struct {
	NodeID       string
	NodeName     string
	RemnaNodeID  string
	ProfileUUID  string
	ProfileName  string
	InboundUUID  string
	InboundTag   string
	HostUUID     string
	HostRemark   string
	HostAddress  string
	HostPort     int
	XHTTPPath    string
	FragmentJSON []byte
	InboundTags  []string
	OutboundTags []string
}

func recordApplyIntent(ctx context.Context, db *sql.DB, project, flow, plan, revision, draft, graph string) (string, string, error) {
	err := db.QueryRowContext(ctx, `INSERT INTO core_flow_apply_operations(project_id,flow_id,plan_id,revision,status,draft_id,source_graph)
		VALUES($1,$2,$3,$4,'reconciliation_required',$5,$6::jsonb) ON CONFLICT(project_id,flow_id,plan_id)
		DO UPDATE SET status='reconciliation_required',updated_at=now() WHERE core_flow_apply_operations.revision=EXCLUDED.revision
		RETURNING draft_id,source_graph::text`, project, flow, plan, revision, draft, graph).Scan(&draft, &graph)
	return draft, graph, err
}

type commitParams struct {
	Project      string
	Flow         string
	PlanID       string
	Revision     string
	DraftID      string
	DraftGraph   string
	Actor        string
	RequestID    string
	ConnectionID string
	PushedNodes  []pushedEntry
	PushedExits  []pushedExitRow
	TransitCount int
}

func commitSharedTransitApply(ctx context.Context, db *sql.DB, p commitParams) (string, int, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return "", 0, err
	}
	defer tx.Rollback()

	var maxVer int
	if err := tx.QueryRowContext(ctx, `SELECT coalesce(max(version_number),0) FROM connection_bundle_versions WHERE bundle_id=$1`, p.Flow).Scan(&maxVer); err != nil {
		return "", 0, err
	}
	nextVer := maxVer + 1
	var rnd [16]byte
	_, _ = rand.Read(rnd[:])
	versionID := hex.EncodeToString(rnd[:])

	normJSON, _ := json.Marshal(map[string]any{
		"applied_via":             "flow-studio",
		"compile_plan_id":         p.PlanID,
		"compile_revision":        p.Revision,
		"source_draft_version_id": p.DraftID,
		"shared_transit_apply":    true,
	})
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO connection_bundle_versions
			(id, bundle_id, version_number, version_type, status, graph_snapshot_json, normalized_model_json, compile_plan_id, applied_at, created_by, message)
		VALUES ($1,$2,$3,'applied','applied',$4::jsonb,$5::jsonb,$6,now(),$7,'applied via remnawave configurator')`,
		versionID, p.Flow, nextVer, p.DraftGraph, string(normJSON), p.PlanID, p.Actor,
	); err != nil {
		return "", 0, err
	}

	var savedID string
	if err := tx.QueryRowContext(ctx, `UPDATE connection_bundles b SET
	    status=CASE WHEN b.draft_version_id=$4 AND d.graph_snapshot_json=$5::jsonb THEN 'applied' ELSE 'ready_to_apply' END,
	    work_state=CASE WHEN b.draft_version_id=$4 AND d.graph_snapshot_json=$5::jsonb THEN 'applied' ELSE 'dirty' END,
	    active_version_id=$1, updated_at=now()
	    FROM connection_bundle_versions d WHERE b.id=$2 AND b.project_id=$3 AND d.id=b.draft_version_id AND d.bundle_id=b.id RETURNING b.id`,
		versionID, p.Flow, p.Project, p.DraftID, p.DraftGraph).Scan(&savedID); err != nil {
		return "", 0, err
	}

	// Mark any previous contributions of this Flow superseded first; upserts below
	// reactivate/update every current (node_id, bundle_id, profile_role) without
	// violating uq_node_config_contribution.
	if _, err := tx.ExecContext(ctx, `UPDATE node_config_contributions SET status='superseded', updated_at=now() WHERE bundle_id=$1 AND status='active'`, p.Flow); err != nil {
		return "", 0, err
	}

	for _, r := range p.PushedNodes {
		var cid [16]byte
		_, _ = rand.Read(cid[:])
		contribID := hex.EncodeToString(cid[:])
		h := sha256.Sum256(r.FragmentJSON)
		inTagsJSON, _ := json.Marshal(r.InboundTags)
		outTagsJSON, _ := json.Marshal(r.OutboundTags)
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO node_config_contributions
				(id, node_id, bundle_id, version_id, profile_role, body_fragment_json, inbound_tags_json, outbound_tags_json, content_hash, status, applied_at)
			VALUES ($1,$2,$3,$4,'entry',$5::jsonb,$6::jsonb,$7::jsonb,$8,'active',now())
			ON CONFLICT (node_id, bundle_id, profile_role) DO UPDATE SET
				version_id = EXCLUDED.version_id,
				body_fragment_json = EXCLUDED.body_fragment_json,
				inbound_tags_json = EXCLUDED.inbound_tags_json,
				outbound_tags_json = EXCLUDED.outbound_tags_json,
				content_hash = EXCLUDED.content_hash,
				status = 'active',
				applied_at = now(),
				updated_at = now()`,
			contribID, r.NodeID, p.Flow, versionID, string(r.FragmentJSON), string(inTagsJSON), string(outTagsJSON), hex.EncodeToString(h[:8]),
		); err != nil {
			return "", 0, err
		}

		// Record generated Remnawave resources with full pointjson metadata
		// (connection_id, local_ref, inbound_tag, profile_uuid, ownership) so the
		// Xray JSON editor in Flow Settings discovers every published point immediately.
		for _, res := range []struct {
			typ  string
			id   string
			meta map[string]any
		}{
			{"remnawave_config_profile", r.ProfileUUID, map[string]any{"name": r.ProfileName, "node_id": r.NodeID, "role": "entry", "connection_id": p.ConnectionID}},
			{"remnawave_host", r.HostUUID, map[string]any{"name": r.HostRemark, "address": r.HostAddress, "port": r.HostPort, "role": "standard", "node_id": r.NodeID, "local_ref": r.NodeID, "inbound_tag": r.InboundTag, "inbound_uuid": r.InboundUUID, "profile_uuid": r.ProfileUUID, "connection_id": p.ConnectionID}},
			{"remnawave_node", r.RemnaNodeID, map[string]any{"node_id": r.NodeID, "role": "entry", "configured": true, "connection_id": p.ConnectionID}},
		} {
			if res.id == "" {
				continue
			}
			var rid [16]byte
			_, _ = rand.Read(rid[:])
			mBytes, _ := json.Marshal(res.meta)
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO flow_generated_resources (id, bundle_id, version_id, resource_type, resource_id, ownership, last_synced_at, metadata_json)
				VALUES ($1,$2,$3,$4,$5,'managed_by_flow_builder',now(),$6::jsonb)`,
				hex.EncodeToString(rid[:]), p.Flow, versionID, res.typ, res.id, string(mBytes),
			); err != nil {
				return "", 0, fmt.Errorf("record %s: %w", res.typ, err)
			}
		}
	}

	for _, ex := range p.PushedExits {
		var cid [16]byte
		_, _ = rand.Read(cid[:])
		contribID := hex.EncodeToString(cid[:])
		h := sha256.Sum256(ex.FragmentJSON)
		inTagsJSON, _ := json.Marshal(ex.InboundTags)
		outTagsJSON, _ := json.Marshal(ex.OutboundTags)
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO node_config_contributions
				(id, node_id, bundle_id, version_id, profile_role, body_fragment_json, inbound_tags_json, outbound_tags_json, content_hash, status, applied_at)
			VALUES ($1,$2,$3,$4,'transit',$5::jsonb,$6::jsonb,$7::jsonb,$8,'active',now())
			ON CONFLICT (node_id, bundle_id, profile_role) DO UPDATE SET
				version_id = EXCLUDED.version_id,
				body_fragment_json = EXCLUDED.body_fragment_json,
				inbound_tags_json = EXCLUDED.inbound_tags_json,
				outbound_tags_json = EXCLUDED.outbound_tags_json,
				content_hash = EXCLUDED.content_hash,
				status = 'active',
				applied_at = now(),
				updated_at = now()`,
			contribID, ex.NodeID, p.Flow, versionID, string(ex.FragmentJSON), string(inTagsJSON), string(outTagsJSON), hex.EncodeToString(h[:8]),
		); err != nil {
			return "", 0, err
		}
		for _, res := range []struct {
			typ  string
			id   string
			meta map[string]any
		}{
			{"remnawave_config_profile", ex.ProfileUUID, map[string]any{"name": ex.ProfileName, "node_id": ex.NodeID, "role": "transit"}},
			{"remnawave_node", ex.RemnaNodeID, map[string]any{"node_id": ex.NodeID, "role": "transit", "configured": true}},
		} {
			if res.id == "" {
				continue
			}
			var rid [16]byte
			_, _ = rand.Read(rid[:])
			mBytes, _ := json.Marshal(res.meta)
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO flow_generated_resources (id, bundle_id, version_id, resource_type, resource_id, last_synced_at, metadata_json)
				VALUES ($1,$2,$3,$4,$5,now(),$6::jsonb)`,
				hex.EncodeToString(rid[:]), p.Flow, versionID, res.typ, res.id, string(mBytes),
			); err != nil {
				return "", 0, fmt.Errorf("record %s: %w", res.typ, err)
			}
		}
	}

	reqID := p.RequestID
	if reqID == "" {
		reqID = "axo-shared-" + versionID[:12]
	}
	auditMeta, _ := json.Marshal(map[string]any{
		"correlation_id":   reqID,
		"operation_kind":   "apply",
		"bundle_id":        p.Flow,
		"project_id":       p.Project,
		"apply_version_id": versionID,
		"compile_plan_id":  p.PlanID,
		"status":           "applied",
		"errors":           []string{},
		"post_checks":      map[string]any{"status": "healthy", "checks": []any{}},
	})
	_, _ = tx.ExecContext(ctx, `
		INSERT INTO audit_log (actor_type, actor_id, action, resource_type, resource_id, metadata_json, category, summary, status, method, path, request_id)
		VALUES ('user',$1,'connection_unit.apply_post_checks','connection_unit',$2,$3::jsonb,'flow','Flow применён в режиме общих транзитных нод','ok','POST',$4,$5)`,
		p.Actor, p.Flow, string(auditMeta), "/api/v1/connection-units/"+p.Flow+"/apply", reqID,
	)

	var journalID string
	if err := tx.QueryRowContext(ctx, `UPDATE core_flow_apply_operations SET status='applied',version_id=$4,version_number=$5,updated_at=now() WHERE project_id=$1 AND flow_id=$2 AND plan_id=$3 AND status='reconciliation_required' RETURNING plan_id`, p.Project, p.Flow, p.PlanID, versionID, nextVer).Scan(&journalID); err != nil {
		return "", 0, err
	}
	if err := tx.Commit(); err != nil {
		return "", 0, err
	}
	return versionID, nextVer, nil
}

// ---------- Remnawave API client ----------

type remnawaveClient struct {
	base  string
	token string
	http  *http.Client
}

type remnaInboundRef struct {
	UUID string `json:"uuid"`
	Tag  string `json:"tag"`
}

type remnaConfigProfile struct {
	UUID     string            `json:"uuid"`
	Name     string            `json:"name"`
	Config   map[string]any    `json:"config"`
	Inbounds []remnaInboundRef `json:"inbounds"`
}

type remnaNode struct {
	UUID          string `json:"uuid"`
	ConfigProfile struct {
		ActiveConfigProfileUUID string            `json:"activeConfigProfileUuid"`
		ActiveInbounds          []remnaInboundRef `json:"activeInbounds"`
	} `json:"configProfile"`
}

func (c *remnawaveClient) call(ctx context.Context, method, path string, payload, out any) error {
	base := strings.TrimSuffix(strings.TrimRight(c.base, "/"), "/api")
	fullURL := base + "/api" + path
	var body io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, fullURL, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("User-Agent", "Axottle/2.0")
	req.Header.Set("Accept", "application/json")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(rawResp))
		if len(msg) > 240 {
			msg = msg[:240]
		}
		return fmt.Errorf("HTTP %d %s %s: %s", resp.StatusCode, method, path, msg)
	}
	if out == nil {
		return nil
	}
	var env struct {
		Response json.RawMessage `json:"response"`
	}
	if err := json.Unmarshal(rawResp, &env); err != nil {
		return err
	}
	if len(env.Response) > 0 {
		return json.Unmarshal(env.Response, out)
	}
	return json.Unmarshal(rawResp, out)
}

func (c *remnawaveClient) getNode(ctx context.Context, uuid string) (remnaNode, error) {
	var n remnaNode
	err := c.call(ctx, http.MethodGet, "/nodes/"+url.PathEscape(uuid), nil, &n)
	return n, err
}

func (c *remnawaveClient) getConfigProfile(ctx context.Context, uuid string) (remnaConfigProfile, error) {
	var p remnaConfigProfile
	err := c.call(ctx, http.MethodGet, "/config-profiles/"+url.PathEscape(uuid), nil, &p)
	return p, err
}

func (c *remnawaveClient) findConfigProfileByName(ctx context.Context, name string) (string, error) {
	var res struct {
		ConfigProfiles []struct {
			UUID string `json:"uuid"`
			Name string `json:"name"`
		} `json:"configProfiles"`
	}
	if err := c.call(ctx, http.MethodGet, "/config-profiles", nil, &res); err != nil {
		return "", err
	}
	for _, p := range res.ConfigProfiles {
		if p.Name == name {
			return p.UUID, nil
		}
	}
	return "", nil
}

func (c *remnawaveClient) createConfigProfile(ctx context.Context, name string, config map[string]any) (remnaConfigProfile, error) {
	var p remnaConfigProfile
	err := c.call(ctx, http.MethodPost, "/config-profiles", map[string]any{"name": name, "config": config}, &p)
	return p, err
}

func (c *remnawaveClient) patchConfigProfile(ctx context.Context, uuid string, config map[string]any) (remnaConfigProfile, error) {
	var p remnaConfigProfile
	err := c.call(ctx, http.MethodPatch, "/config-profiles", map[string]any{"uuid": uuid, "config": config}, &p)
	return p, err
}

func (c *remnawaveClient) patchNodeProfile(ctx context.Context, nodeUUID, profileUUID string, activeInbounds []string) error {
	return c.call(ctx, http.MethodPatch, "/nodes", map[string]any{
		"uuid": nodeUUID,
		"configProfile": map[string]any{
			"activeConfigProfileUuid": profileUUID,
			"activeInbounds":          activeInbounds,
		},
	}, nil)
}

type remnaSquadRef struct {
	UUID string `json:"uuid"`
	Name string `json:"name"`
}

func (c *remnawaveClient) listSquadRefs(ctx context.Context) ([]remnaSquadRef, error) {
	var res struct {
		InternalSquads []remnaSquadRef `json:"internalSquads"`
	}
	if err := c.call(ctx, http.MethodGet, "/internal-squads", nil, &res); err != nil {
		return nil, err
	}
	out := make([]remnaSquadRef, 0, len(res.InternalSquads))
	for _, s := range res.InternalSquads {
		if s.UUID != "" {
			out = append(out, s)
		}
	}
	return out, nil
}

func (c *remnawaveClient) addInboundToSquad(ctx context.Context, squadUUID, inboundUUID string) error {
	return c.addInboundsToSquad(ctx, squadUUID, []string{inboundUUID})
}

func (c *remnawaveClient) addInboundsToSquad(ctx context.Context, squadUUID string, addIDs []string) error {
	if squadUUID == "" || len(addIDs) == 0 {
		return nil
	}
	var sq struct {
		UUID     string            `json:"uuid"`
		Inbounds []remnaInboundRef `json:"inbounds"`
	}
	if err := c.call(ctx, http.MethodGet, "/internal-squads/"+url.PathEscape(squadUUID), nil, &sq); err != nil {
		return err
	}
	ids := make([]string, 0, len(sq.Inbounds)+len(addIDs))
	for _, in := range sq.Inbounds {
		if in.UUID != "" && !slices.Contains(ids, in.UUID) {
			ids = append(ids, in.UUID)
		}
	}
	changed := false
	for _, aid := range addIDs {
		if aid != "" && !slices.Contains(ids, aid) {
			ids = append(ids, aid)
			changed = true
		}
	}
	if !changed {
		return nil
	}
	return c.call(ctx, http.MethodPatch, "/internal-squads", map[string]any{"uuid": squadUUID, "inbounds": ids}, nil)
}

func (c *remnawaveClient) getUserVlessUUID(ctx context.Context, username string) (string, error) {
	var u struct {
		VlessUUID string `json:"vlessUuid"`
	}
	if err := c.call(ctx, http.MethodGet, "/users/by-username/"+url.PathEscape(username), nil, &u); err != nil {
		return "", err
	}
	return u.VlessUUID, nil
}

type hostUpsertParams struct {
	Remark               string
	Address              string
	Port                 int
	SNI                  string
	Path                 string
	Fingerprint          string
	ServerDescription    string
	ProfileUUID          string
	InboundUUID          string
	VlessRouteID         int
	IncludeSquadID       string
	IsHidden             bool
	XrayJSONTemplateUUID string
}

func (c *remnawaveClient) upsertHost(ctx context.Context, existingHostUUID string, p hostUpsertParams) (string, error) {
	if existingHostUUID == "" {
		hosts, err := c.listHosts(ctx)
		if err != nil {
			return "", err
		}
		for _, h := range hosts {
			if h.IsHidden != p.IsHidden {
				continue
			}
			if p.IsHidden {
				if h.Remark != p.Remark {
					continue
				}
			} else {
				if h.Inbound.InboundUUID != p.InboundUUID || h.TemplateUUID != p.XrayJSONTemplateUUID {
					continue
				}
				if p.VlessRouteID > 0 {
					if h.VlessRouteID == nil || *h.VlessRouteID != p.VlessRouteID {
						continue
					}
				} else if h.VlessRouteID != nil || h.Remark != p.Remark {
					continue
				}
			}
			existingHostUUID = h.UUID
			break
		}
	}
	return c.writeHost(ctx, existingHostUUID, p)
}

func (c *remnawaveClient) patchHost(ctx context.Context, id string, payload map[string]any) error {
	payload["uuid"] = id
	var result struct {
		UUID string `json:"uuid"`
	}
	if err := c.call(ctx, http.MethodPatch, "/hosts", payload, &result); err != nil {
		return err
	}
	if result.UUID != id {
		return errors.New("Remnawave did not confirm the requested host UUID")
	}
	return nil
}

func (c *remnawaveClient) writeHost(ctx context.Context, existingHostUUID string, p hostUpsertParams) (string, error) {
	payload := map[string]any{
		"remark":        p.Remark,
		"address":       p.Address,
		"port":          p.Port,
		"sni":           p.SNI,
		"fingerprint":   p.Fingerprint,
		"securityLayer": "DEFAULT",
		"isDisabled":    false,
		"isHidden":      p.IsHidden,
		"inbound": map[string]any{
			"configProfileUuid":        p.ProfileUUID,
			"configProfileInboundUuid": p.InboundUUID,
		},
	}
	if p.Path != "" {
		payload["path"] = p.Path
	}
	if p.VlessRouteID > 0 {
		payload["vlessRouteId"] = p.VlessRouteID
	} else {
		payload["vlessRouteId"] = nil
	}
	if p.XrayJSONTemplateUUID != "" {
		payload["xrayJsonTemplateUuid"] = p.XrayJSONTemplateUUID
	} else if !p.IsHidden {
		payload["xrayJsonTemplateUuid"] = nil
	}
	if p.ServerDescription != "" {
		payload["serverDescription"] = p.ServerDescription
	}
	if p.IncludeSquadID != "" {
		payload["internalSquads"] = map[string]any{"mode": "ALLOW_ONLY", "squads": []string{p.IncludeSquadID}}
	}
	if existingHostUUID != "" {
		// A failed update might already have reached Remnawave. Never
		// follow it with a POST that could publish a second host.
		if err := c.patchHost(ctx, existingHostUUID, payload); err != nil {
			return "", err
		}
		return existingHostUUID, nil
	}
	var created struct {
		UUID string `json:"uuid"`
	}
	if err := c.call(ctx, http.MethodPost, "/hosts", payload, &created); err != nil {
		return "", err
	}
	if created.UUID == "" {
		return "", errors.New("Remnawave did not return a host UUID")
	}
	return created.UUID, nil
}

func findInboundUUID(inbounds []remnaInboundRef, tag string) string {
	for _, in := range inbounds {
		if in.Tag == tag {
			return in.UUID
		}
	}
	return ""
}

// ---------- UFW status inspection & auto-open ----------

type ufwRuleRow struct {
	To     string `json:"to"`
	From   string `json:"from"`
	Action string `json:"action"`
}

func isPortOpenInUFW(ctx context.Context, db *sql.DB, nodeID string, port int, sourceIPs []string) bool {
	if db == nil || nodeID == "" || port <= 0 {
		return false
	}
	qctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var raw string
	err := db.QueryRowContext(qctx, `
		SELECT result_json::text
		FROM agent_tasks
		WHERE node_id=$1 AND kind='ufw.status' AND status='succeeded' AND result_json IS NOT NULL
		ORDER BY created_at DESC LIMIT 1`, nodeID,
	).Scan(&raw)
	if err != nil || raw == "" {
		return false
	}
	var status struct {
		Enabled *bool        `json:"enabled"`
		Active  *bool        `json:"active"`
		Rules   []ufwRuleRow `json:"rules"`
	}
	if json.Unmarshal([]byte(raw), &status) != nil {
		return false
	}
	if (status.Enabled != nil && !*status.Enabled) || (status.Active != nil && !*status.Active) {
		return true
	}
	return ufwRulesAllowPort(status.Rules, port, sourceIPs)
}

func ufwRulesAllowPort(rules []ufwRuleRow, port int, sourceIPs []string) bool {
	wantPort := fmt.Sprintf("%d/tcp", port)
	var sources []netip.Addr
	for _, s := range sourceIPs {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if ip, err := netip.ParseAddr(s); err == nil {
			sources = append(sources, ip.Unmap())
		}
	}
	allowAnyV4 := false
	allowAnyV6 := false
	allowedIPs := map[netip.Addr]bool{}
	for _, r := range rules {
		if !strings.EqualFold(strings.TrimSpace(r.Action), "ALLOW IN") {
			continue
		}
		toRaw := strings.TrimSpace(r.To)
		fromRaw := strings.TrimSpace(r.From)
		isV6 := strings.HasSuffix(toRaw, "(v6)") || strings.HasSuffix(fromRaw, "(v6)")
		toClean := strings.TrimSpace(strings.TrimSuffix(toRaw, "(v6)"))
		fromClean := strings.TrimSpace(strings.TrimSuffix(fromRaw, "(v6)"))
		fields := strings.Fields(toClean)
		if len(fields) == 0 {
			continue
		}
		portField := fields[len(fields)-1]
		if portField != wantPort && portField != fmt.Sprintf("%d", port) {
			continue
		}
		if strings.EqualFold(fromClean, "Anywhere") {
			if isV6 {
				allowAnyV6 = true
			} else {
				allowAnyV4 = true
			}
			continue
		}
		if ip := ufwHost(fromClean); ip.IsValid() {
			allowedIPs[ip.Unmap()] = true
		}
	}
	if len(sources) == 0 {
		return allowAnyV4 || allowAnyV6 || len(allowedIPs) > 0
	}
	for _, src := range sources {
		if allowedIPs[src] {
			return true
		}
		if src.Is4() && allowAnyV4 {
			return true
		}
		if src.Is6() && allowAnyV6 {
			return true
		}
	}
	return false
}

func isPortOpenAnywhereInUFW(ctx context.Context, db *sql.DB, nodeID string, port int) bool {
	if db == nil || nodeID == "" || port <= 0 {
		return false
	}
	qctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var raw string
	err := db.QueryRowContext(qctx, `
		SELECT result_json::text
		FROM agent_tasks
		WHERE node_id=$1 AND kind='ufw.status' AND status='succeeded' AND result_json IS NOT NULL
		ORDER BY created_at DESC LIMIT 1`, nodeID,
	).Scan(&raw)
	if err != nil || raw == "" {
		return false
	}
	var status struct {
		Enabled *bool        `json:"enabled"`
		Active  *bool        `json:"active"`
		Rules   []ufwRuleRow `json:"rules"`
	}
	if json.Unmarshal([]byte(raw), &status) != nil {
		return false
	}
	if (status.Enabled != nil && !*status.Enabled) || (status.Active != nil && !*status.Active) {
		return true
	}
	wantPort := fmt.Sprintf("%d/tcp", port)
	for _, r := range status.Rules {
		if !strings.EqualFold(strings.TrimSpace(r.Action), "ALLOW IN") {
			continue
		}
		toRaw := strings.TrimSpace(r.To)
		fromRaw := strings.TrimSpace(r.From)
		if strings.HasSuffix(toRaw, "(v6)") || strings.HasSuffix(fromRaw, "(v6)") {
			continue
		}
		fields := strings.Fields(toRaw)
		if len(fields) == 0 {
			continue
		}
		portField := fields[len(fields)-1]
		if (portField == wantPort || portField == fmt.Sprintf("%d", port)) && strings.EqualFold(fromRaw, "Anywhere") {
			return true
		}
	}
	return false
}

func (s *LocalReality) ensureSharedTransitUFW(r *http.Request, read Reader, entryProfile *compiledProfile, entryOutbounds []any, nodes map[string]nodeMeta, openAnywhere bool) error {
	if s == nil || s.Database == nil || entryProfile == nil {
		return nil
	}
	ctx := r.Context()
	// Collect candidate source IPs from entry nodes (public IPv4 + any outbound sendThrough IPv6).
	var entryIPs []string
	for _, enID := range entryProfile.NodeIDs {
		if nm, ok := nodes[enID]; ok && nm.IP != "" && !slices.Contains(entryIPs, nm.IP) {
			entryIPs = append(entryIPs, nm.IP)
		}
	}
	type targetPair struct {
		nodeID string
		port   int
	}
	need := map[targetPair][]string{}
	for _, item := range entryOutbounds {
		o, ok := item.(map[string]any)
		if !ok {
			continue
		}
		tag, _ := o["tag"].(string)
		nids := entryProfile.OutboundNodeIDs[tag]
		if len(nids) == 0 {
			continue
		}
		settings, _ := o["settings"].(map[string]any)
		vnextList, _ := settings["vnext"].([]any)
		if len(vnextList) == 0 {
			continue
		}
		vnext, _ := vnextList[0].(map[string]any)
		port := intVal(vnext["port"])
		if port <= 0 {
			continue
		}
		st, _ := o["sendThrough"].(string)
		for _, tid := range nids {
			key := targetPair{nodeID: tid, port: port}
			srcs := append([]string(nil), entryIPs...)
			if st != "" && !slices.Contains(srcs, st) {
				srcs = append(srcs, st)
			}
			for _, ip := range srcs {
				if !slices.Contains(need[key], ip) {
					need[key] = append(need[key], ip)
				}
			}
		}
	}

	for pair, srcs := range need {
		nm := nodes[pair.nodeID]
		if openAnywhere {
			if isPortOpenAnywhereInUFW(ctx, s.Database, pair.nodeID, pair.port) {
				continue
			}
			if s.PostTask == nil {
				continue
			}
			g := cascadeGrant{Node: pair.nodeID, Name: nm.Name, Port: pair.port}
			payload := map[string]any{
				"action":             "allow_port",
				"direction":          "in",
				"protocol":           "tcp",
				"port":               pair.port,
				"source":             "any",
				"destination":        "any",
				"protected_ports":    []int{22},
				"confirmed":          true,
				"enhanced_confirmed": false,
			}
			if err := s.ufwTask(r, read, g, "apply_rule", payload, nil); err != nil {
				log.Printf("shared-transit ufw auto-open-any warning on %s (%d/tcp): %v", nm.Name, pair.port, err)
			}
			continue
		}
		if isPortOpenInUFW(ctx, s.Database, pair.nodeID, pair.port, srcs) {
			continue
		}
		if s.PostTask == nil || len(srcs) == 0 {
			continue
		}
		// Open port on transit node for each source IP via agent ufw.apply_rule.
		for _, src := range srcs {
			ip, err := netip.ParseAddr(strings.TrimSpace(src))
			if err != nil || !ip.IsGlobalUnicast() || ip.IsPrivate() {
				continue
			}
			g := cascadeGrant{
				Node: pair.nodeID,
				Name: nm.Name,
				Port: pair.port,
			}
			payload := map[string]any{
				"action":             "allow_port",
				"direction":          "in",
				"protocol":           "tcp",
				"port":               pair.port,
				"source":             ip.String(),
				"protected_ports":    []int{22},
				"confirmed":          true,
				"enhanced_confirmed": false,
			}
			if err := s.ufwTask(r, read, g, "apply_rule", payload, nil); err != nil {
				log.Printf("shared-transit ufw auto-open warning on %s (%s -> %d/tcp): %v", nm.Name, ip, pair.port, err)
			}
		}
	}
	return nil
}

// ---------- Per-Exit-Node Remnawave Configurator ----------

type pushedExitRow struct {
	NodeID       string
	RemnaNodeID  string
	ProfileUUID  string
	ProfileName  string
	FragmentJSON json.RawMessage
	InboundTags  []string
	OutboundTags []string
}

func pickEntryInboundTag(entryProfile *compiledProfile, nodeID string) (string, bool) {
	if entryProfile == nil {
		return "", false
	}
	rawInbounds, _ := entryProfile.Body["inbounds"].([]any)
	for _, item := range rawInbounds {
		if m, ok := item.(map[string]any); ok {
			tag, _ := m["tag"].(string)
			if slices.Contains(entryProfile.InboundNodeIDs[tag], nodeID) {
				return tag, true
			}
		}
	}
	return "", false
}

func (c *remnawaveClient) listAllProfileInboundTags(ctx context.Context, excludeProfileUUID string) (map[string]bool, error) {
	var res struct {
		ConfigProfiles []struct {
			UUID     string            `json:"uuid"`
			Name     string            `json:"name"`
			Inbounds []remnaInboundRef `json:"inbounds"`
		} `json:"configProfiles"`
	}
	if err := c.call(ctx, http.MethodGet, "/config-profiles", nil, &res); err != nil {
		return nil, err
	}
	tags := map[string]bool{}
	for _, p := range res.ConfigProfiles {
		if excludeProfileUUID != "" && p.UUID == excludeProfileUUID {
			continue
		}
		for _, in := range p.Inbounds {
			if in.Tag != "" {
				tags[in.Tag] = true
			}
		}
	}
	return tags, nil
}

func profileContainsInboundTag(cfg map[string]any, tag string) bool {
	if cfg == nil || tag == "" {
		return false
	}
	for _, item := range sliceAny(cfg["inbounds"]) {
		if m, ok := item.(map[string]any); ok && stringVal(m["tag"]) == tag {
			return true
		}
	}
	return false
}

func uniqueInboundTag(base string, used map[string]bool) string {
	if !used[base] {
		return base
	}
	for i := 2; i < 1000; i++ {
		cand := fmt.Sprintf("%s-%d", base, i)
		if !used[cand] {
			return cand
		}
	}
	return base + "-x"
}

func isAxottleExitProfileName(name string) bool {
	return strings.HasPrefix(name, "axottle-exit-") ||
		(strings.HasPrefix(name, "axottle-cu-") && strings.HasSuffix(name, "-transit"))
}

func isAxottleManagedProfileName(name string) bool {
	return isAxottleEntryProfileName(name) || isAxottleExitProfileName(name)
}

func isExitManagedInboundTag(tag string) bool {
	return strings.HasPrefix(tag, "exit-") || strings.HasPrefix(tag, "transit-")
}

func isLoopbackListen(listen string) bool {
	l := normalizeListen(listen)
	ip, err := netip.ParseAddr(l)
	return err == nil && ip.IsLoopback()
}

// resolveExternalPortByChain maps every inbound tag in a profile to its
// externally reachable TCP port by walking REALITY loopback target chains
// (e.g. ::2053 -> 127.0.0.1:12053 -> 127.0.0.1:12054 all map to 2053).
func resolveExternalPortByChain(inbounds []map[string]any) map[string]int {
	out := make(map[string]int, len(inbounds))
	loopByPort := map[int]map[string]any{}
	var outer []map[string]any
	for _, in := range inbounds {
		if in == nil {
			continue
		}
		tag := stringVal(in["tag"])
		p := intVal(in["port"])
		if isLoopbackListen(stringVal(in["listen"])) {
			if p > 0 {
				loopByPort[p] = in
			}
		} else {
			if tag != "" && p > 0 {
				out[tag] = p
			}
			outer = append(outer, in)
		}
	}
	for _, root := range outer {
		extPort := intVal(root["port"])
		if extPort <= 0 {
			continue
		}
		cur := root
		visited := map[string]bool{stringVal(root["tag"]): true}
		for steps := 0; steps < 32; steps++ {
			ap, isLoop := parseLoopbackAddrPort(realityTargetOf(cur))
			if !isLoop {
				break
			}
			next, ok := loopByPort[int(ap.Port())]
			if !ok {
				break
			}
			nt := stringVal(next["tag"])
			if visited[nt] {
				break
			}
			visited[nt] = true
			if nt != "" {
				out[nt] = extPort
			}
			cur = next
		}
	}
	for _, in := range inbounds {
		tag := stringVal(in["tag"])
		if tag != "" && out[tag] == 0 {
			out[tag] = externalPortOfExitInbound(in)
		}
	}
	return out
}

// chainEntryInboundOntoPort appends a new entry-* inbound to the tail of an
// existing external port's REALITY chain (e.g. PO-1 ::2053 -> 127.0.0.1:12053 ->
// 127.0.0.1:12054 -> po1.surverssss.pro:443) without modifying any exit-* keys
// or colliding with nginx on :443.
func chainEntryInboundOntoPort(finalInbounds *[]map[string]any, entryIn map[string]any, extPort int, nodeDomain string) {
	inbounds := *finalInbounds
	usedLoopPorts := map[int]bool{}
	loopByPort := map[int]map[string]any{}
	var root map[string]any
	for _, in := range inbounds {
		p := intVal(in["port"])
		if isLoopbackListen(stringVal(in["listen"])) {
			if p > 0 {
				usedLoopPorts[p] = true
				loopByPort[p] = in
			}
		} else if p == extPort && root == nil {
			root = in
		}
	}
	if root == nil {
		entryIn["listen"] = "0.0.0.0"
		entryIn["port"] = extPort
		*finalInbounds = append(*finalInbounds, entryIn)
		return
	}
	// Walk from root to the tail of extPort's REALITY chain.
	tail := root
	visited := map[string]bool{stringVal(root["tag"]): true}
	for steps := 0; steps < 32; steps++ {
		ap, isLoop := parseLoopbackAddrPort(realityTargetOf(tail))
		if !isLoop {
			break
		}
		next, ok := loopByPort[int(ap.Port())]
		if !ok {
			break
		}
		nt := stringVal(next["tag"])
		if visited[nt] {
			break
		}
		visited[nt] = true
		tail = next
	}
	chainPort := 10000 + extPort
	for usedLoopPorts[chainPort] {
		chainPort++
	}
	fallbackTarget := realityTargetOf(tail)
	if fallbackTarget == "" {
		if nodeDomain != "" {
			fallbackTarget = nodeDomain + ":443"
		} else {
			fallbackTarget = realityTargetOf(entryIn)
		}
	}
	setRealityTarget(tail, fmt.Sprintf("127.0.0.1:%d", chainPort))
	entryIn["listen"] = "127.0.0.1"
	entryIn["port"] = chainPort
	clearV6Only(entryIn)
	if fallbackTarget != "" {
		setRealityTarget(entryIn, fallbackTarget)
	}
	*finalInbounds = append(*finalInbounds, entryIn)
}

func pickExistingXrayExternalPort(cfg map[string]any) int {
	if cfg == nil {
		return 0
	}
	firstAny := 0
	for _, item := range sliceAny(cfg["inbounds"]) {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		p := intVal(m["port"])
		if p <= 0 || isLoopbackListen(stringVal(m["listen"])) {
			continue
		}
		if isExitManagedInboundTag(stringVal(m["tag"])) {
			return p
		}
		if firstAny == 0 {
			firstAny = p
		}
	}
	return firstAny
}

func portIsSelfStealTargetInConfig(cfg map[string]any, nm nodeMeta, port int) bool {
	if cfg == nil || port <= 0 {
		return false
	}
	portSuffix := fmt.Sprintf(":%d", port)
	hasListenerOnPort := false
	hasTargetOnPort := false
	for _, item := range sliceAny(cfg["inbounds"]) {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if intVal(m["port"]) == port && !isLoopbackListen(stringVal(m["listen"])) {
			hasListenerOnPort = true
		}
		tgt := strings.TrimSpace(realityTargetOf(m))
		if tgt == "" || !strings.HasSuffix(tgt, portSuffix) {
			continue
		}
		host, _, err := net.SplitHostPort(tgt)
		if err != nil {
			continue
		}
		host = strings.TrimSpace(host)
		if strings.EqualFold(host, "localhost") || host == "127.0.0.1" || host == "::1" ||
			(nm.Domain != "" && strings.EqualFold(host, nm.Domain)) ||
			(nm.IP != "" && host == nm.IP) {
			hasTargetOnPort = true
		}
	}
	return hasTargetOnPort && !hasListenerOnPort
}

type portInspectState struct {
	Free            bool
	OwnedByXray     bool
	OccupiedByOther bool
}

func (s *LocalReality) inspectNodePorts(r *http.Request, read Reader, nodeID string, ports []int) map[int]portInspectState {
	out := map[int]portInspectState{}
	if s == nil || s.PostTask == nil || !identifier.MatchString(nodeID) || len(ports) == 0 {
		return out
	}
	seen := map[int]bool{}
	targets := make([]map[string]any, 0, len(ports))
	for _, p := range ports {
		if p > 0 && !seen[p] {
			seen[p] = true
			targets = append(targets, map[string]any{"port": p, "protocol": "tcp"})
		}
	}
	if len(targets) == 0 {
		return out
	}
	ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
	defer cancel()
	req := r.WithContext(ctx)
	path := "/api/v1/nodes/" + nodeID + "/agent/tasks"
	var t firewallTask
	code := s.PostTask(req, path, map[string]any{"kind": "listener.inspect", "payload": map[string]any{"targets": targets}}, &t)
	if code < 200 || code >= 300 || !identifier.MatchString(t.ID) {
		return out
	}
	id := t.ID
	delay := 150 * time.Millisecond
	for {
		if t.Status == "succeeded" && len(t.Result) > 0 {
			var res struct {
				Targets []struct {
					Port   int  `json:"port"`
					Free   bool `json:"free"`
					Owners []struct {
						Process string `json:"process"`
						Exe     string `json:"exe"`
					} `json:"owners"`
				} `json:"targets"`
			}
			if json.Unmarshal(t.Result, &res) == nil {
				for _, item := range res.Targets {
					if item.Port <= 0 {
						continue
					}
					st := portInspectState{Free: item.Free}
					if !item.Free {
						for _, own := range item.Owners {
							pLow := strings.ToLower(own.Process)
							eLow := strings.ToLower(own.Exe)
							if strings.Contains(pLow, "xray") || strings.Contains(pLow, "rw-core") || strings.Contains(eLow, "xray") {
								st.OwnedByXray = true
								break
							}
						}
						if !st.OwnedByXray {
							st.OccupiedByOther = true
						}
					}
					out[item.Port] = st
				}
			}
			return out
		}
		switch t.Status {
		case "queued", "leased", "running", "pending", "sent", "dispatched", "in_progress", "assigned", "processing", "claimed":
		default:
			return out
		}
		select {
		case <-ctx.Done():
			return out
		case <-time.After(delay):
		}
		if delay < 600*time.Millisecond {
			delay *= 2
		}
		var latest firewallTask
		if c := read(req, path+"/"+id, &latest); c != http.StatusOK || latest.ID != id {
			return out
		}
		t = latest
	}
}

var alternateEntryPorts = [...]int{2053, 8443, 9443, 2083, 2087, 2096}

func intendedEntryPort(inbound map[string]any, draft int) int {
	if draft > 0 {
		return draft
	}
	if port := intVal(inbound["port"]); port > 0 {
		return port
	}
	return 443
}

func resolveSafeEntryPort(desiredPort int, liveCfg map[string]any, nm nodeMeta, inspected map[int]portInspectState) (int, string) {
	occupiedByNonXray := portIsSelfStealTargetInConfig(liveCfg, nm, desiredPort)
	if st, ok := inspected[desiredPort]; ok {
		if st.OccupiedByOther {
			occupiedByNonXray = true
		} else if st.OwnedByXray || st.Free {
			occupiedByNonXray = false
		}
	}
	if !occupiedByNonXray {
		return desiredPort, ""
	}
	// Priority 1: reuse an existing external Xray port on this node (e.g. 2053 from axottle-exit-<NODE>).
	if existingXrayPort := pickExistingXrayExternalPort(liveCfg); existingXrayPort > 0 && existingXrayPort != desiredPort {
		if st, ok := inspected[existingXrayPort]; !ok || !st.OccupiedByOther {
			return existingXrayPort, "reused_existing_xray_port"
		}
	}
	// Priority 2: pick the first free (or Xray-owned) candidate port reported by listener.inspect.
	for _, cand := range alternateEntryPorts {
		if cand == desiredPort {
			continue
		}
		if st, ok := inspected[cand]; ok && (st.Free || st.OwnedByXray) {
			return cand, "avoided_occupied_port"
		}
	}
	return 0, "no_available_entry_port"
}

func (s *LocalReality) ensureEntryPortUFW(r *http.Request, read Reader, nodeID string, nm nodeMeta, port int) {
	if s == nil || s.Database == nil || s.PostTask == nil || port <= 0 {
		return
	}
	if isPortOpenAnywhereInUFW(r.Context(), s.Database, nodeID, port) {
		return
	}
	g := cascadeGrant{Node: nodeID, Name: nm.Name, Port: port}
	payload := map[string]any{
		"action":             "allow_port",
		"direction":          "in",
		"protocol":           "tcp",
		"port":               port,
		"source":             "any",
		"destination":        "any",
		"protected_ports":    []int{22},
		"confirmed":          true,
		"enhanced_confirmed": false,
	}
	if err := s.ufwTask(r, read, g, "apply_rule", payload, nil); err != nil {
		log.Printf("shared-transit entry ufw auto-open warning on %s (%d/tcp): %v", nm.Name, port, err)
	}
}

func isAxottleEntryProfileName(name string) bool {
	return strings.HasPrefix(name, "axottle-entry-") ||
		(strings.HasPrefix(name, "axottle-cu-") && strings.HasSuffix(name, "-entry"))
}

func sanitizeProfileSuffix(name, fallbackID string) string {
	s := strings.TrimSpace(name)
	if s == "" {
		return shortIDPrefix(fallbackID)
	}
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else if r == ' ' || r == '.' {
			b.WriteRune('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return shortIDPrefix(fallbackID)
	}
	if len(out) > 32 {
		out = out[:32]
	}
	return out
}

// An existing exit retains its own credentials. Only a new exit needs to
// inherit an identity, and only from this Flow's server-to-server inbounds.
func flowTransitClientUUID(flow string, targets map[string][]activeTransitInbound) (string, error) {
	local := make(map[string][]activeTransitInbound)
	needsClient := false
	for node, list := range targets {
		live := false
		for _, in := range list {
			if !in.isTransit() {
				continue
			}
			live = true
			if in.BundleID == flow {
				local[node] = append(local[node], in)
			}
		}
		if !live {
			needsClient = true
		}
	}
	selected := pickStableTransitClientUUID(local)
	if selected == "" {
		return generateUUIDv4(), nil
	}
	if needsClient {
		for _, list := range local {
			for _, in := range list {
				if in.ClientUUID != "" && !strings.HasPrefix(in.ClientUUID, "<") && in.ClientUUID != selected {
					return "", errors.New("у Flow несколько транзитных UUID. Выберите единый профиль перед добавлением новой ноды")
				}
			}
		}
	}
	return selected, nil
}

func pickStableTransitClientUUID(active map[string][]activeTransitInbound) string {
	// Go does not guarantee map iteration order. Preserve the same client
	// across repeated compiles of an unchanged set of active inbounds.
	selected := ""
	for _, list := range active {
		for _, item := range list {
			id := item.ClientUUID
			if id != "" && !strings.HasPrefix(id, "<") && (selected == "" || id < selected) {
				selected = id
			}
		}
	}
	return selected
}

func generateUUIDv4() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func loadAllActiveTransitInbounds(ctx context.Context, db *sql.DB, project string) (map[string][]activeTransitInbound, error) {
	rows, err := db.QueryContext(ctx, `
		SELECT c.bundle_id, c.node_id, c.body_fragment_json::text
		FROM node_config_contributions c
		JOIN connection_bundles b ON b.id = c.bundle_id
		WHERE c.status='active' AND c.profile_role='transit' AND b.project_id=$1
		ORDER BY c.updated_at DESC, c.id`,
		project,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string][]activeTransitInbound)
	seen := map[string]bool{}
	for rows.Next() {
		var bundleID, nodeID, raw string
		if err := rows.Scan(&bundleID, &nodeID, &raw); err != nil {
			return nil, err
		}
		var frag struct {
			Inbounds []struct {
				Tag, Listen string
				Port        int
				Settings    struct {
					Clients []struct {
						ID   string `json:"id"`
						Flow string `json:"flow"`
					} `json:"clients"`
				} `json:"settings"`
				Stream struct {
					Reality struct {
						PrivateKey string   `json:"privateKey"`
						ShortIDs   []string `json:"shortIds"`
						Names      []string `json:"serverNames"`
					} `json:"realitySettings"`
				} `json:"streamSettings"`
			} `json:"inbounds"`
		}
		if err := json.Unmarshal([]byte(raw), &frag); err != nil {
			return nil, err
		}
		for _, in := range frag.Inbounds {
			// A transit contribution stores the full merged node profile. Mirror
			// buildPerExitNodeConfig: preserved entry listeners belong to other
			// roles and must not shadow exits or trigger service-user lookups.
			if !isExitManagedInboundTag(in.Tag) {
				continue
			}
			sid := ""
			if len(in.Stream.Reality.ShortIDs) > 0 {
				sid = in.Stream.Reality.ShortIDs[0]
			}
			key := fmt.Sprintf("%s|%d|%s|%s", nodeID, in.Port, sid, in.Listen)
			if seen[key] {
				continue
			}
			seen[key] = true
			item := activeTransitInbound{
				BundleID:        bundleID,
				NodeID:          nodeID,
				Tag:             in.Tag,
				ClientTransport: strings.Contains(in.Tag, "-client-"),
				Listen:          in.Listen,
				Port:            in.Port,
				PrivateKey:      in.Stream.Reality.PrivateKey,
				ShortID:         sid,
			}
			if len(in.Stream.Reality.Names) > 0 {
				item.ServerName = in.Stream.Reality.Names[0]
			}
			if len(in.Settings.Clients) > 0 {
				item.ClientUUID = in.Settings.Clients[0].ID
				item.ClientFlow = in.Settings.Clients[0].Flow
			}
			if item.ClientFlow == "" {
				item.ClientFlow = "xtls-rprx-vision"
			}
			if item.PrivateKey != "" && !strings.HasPrefix(item.PrivateKey, "<") {
				if pub, err := deriveX25519PublicKey(item.PrivateKey); err == nil {
					item.PublicKey = pub
				}
			}
			out[nodeID] = append(out[nodeID], item)
		}
	}
	return out, rows.Err()
}

func ensureExitNodeProfiles(ctx context.Context, rw *remnawaveClient, transitProfile *compiledProfile, nodes map[string]nodeMeta, existingActive map[string][]activeTransitInbound, transitClientUUID, transitSquadUUID string, extraSquadUUIDs []string, directClientAccess bool, clientTransport clientTransportSpec) (map[string][]activeTransitInbound, []pushedExitRow, error) {
	liveByNode := map[string][]activeTransitInbound{}
	var rows []pushedExitRow
	var transitExitInboundUUIDs []string
	var clientExitInboundUUIDs []string

	for _, nodeID := range transitProfile.NodeIDs {
		nm, ok := nodes[nodeID]
		if !ok || nm.RemnawaveNodeID == "" {
			return nil, nil, fmt.Errorf("транзитная нода %s не привязана к Remnawave", nodeID)
		}
		profileName := "axottle-exit-" + sanitizeProfileSuffix(nm.Name, nodeID)
		var existingCfg map[string]any
		existingUUID := ""
		// Reuse the node's active Axottle-managed profile if one is already attached
		// (e.g. axottle-entry-<NODE> or axottle-exit-<NODE>) so applying a transit Flow
		// never detaches standalone entry-* Flows hosted on the same physical node!
		if rwNode, nErr := rw.getNode(ctx, nm.RemnawaveNodeID); nErr == nil && rwNode.ConfigProfile.ActiveConfigProfileUUID != "" {
			if activeProf, gErr := rw.getConfigProfile(ctx, rwNode.ConfigProfile.ActiveConfigProfileUUID); gErr == nil && isAxottleManagedProfileName(activeProf.Name) {
				existingUUID = activeProf.UUID
				profileName = activeProf.Name
				existingCfg = activeProf.Config
			}
		}
		if existingUUID == "" {
			existingUUID, _ = rw.findConfigProfileByName(ctx, profileName)
			if existingUUID != "" {
				if prof, gErr := rw.getConfigProfile(ctx, existingUUID); gErr == nil {
					existingCfg = prof.Config
				}
			}
		}

		exitCfg, activeList, inTags, outTags, err := buildPerExitNodeConfig(nodeID, nm, transitProfile, existingCfg, existingActive[nodeID], transitClientUUID, directClientAccess, clientTransport)
		if err != nil {
			return nil, nil, fmt.Errorf("build exit config for %s: %w", nm.Name, err)
		}
		if err := validateNoPlaceholders(exitCfg); err != nil {
			return nil, nil, fmt.Errorf("конфиг выхода %s содержит плейсхолдер: %w", nm.Name, err)
		}

		var profResp remnaConfigProfile
		if existingUUID != "" {
			profResp, err = rw.patchConfigProfile(ctx, existingUUID, exitCfg)
		} else {
			profResp, err = rw.createConfigProfile(ctx, profileName, exitCfg)
		}
		if err != nil {
			return nil, nil, fmt.Errorf("remnawave save exit profile %s: %w", profileName, err)
		}
		if len(profResp.Inbounds) == 0 {
			if reread, rErr := rw.getConfigProfile(ctx, profResp.UUID); rErr == nil {
				profResp = reread
			}
		}
		activeIDs := make([]string, 0, len(profResp.Inbounds))
		for _, in := range profResp.Inbounds {
			if in.UUID != "" && !slices.Contains(activeIDs, in.UUID) {
				activeIDs = append(activeIDs, in.UUID)
			}
		}
		if len(activeIDs) == 0 {
			return nil, nil, fmt.Errorf("Remnawave не вернул inbounds для выхода %s", profileName)
		}
		if err := rw.patchNodeProfile(ctx, nm.RemnawaveNodeID, profResp.UUID, activeIDs); err != nil {
			return nil, nil, fmt.Errorf("remnawave bind exit node %s: %w", nm.Name, err)
		}
		for i := range activeList {
			activeList[i].ProfileUUID = profResp.UUID
			inUUID := findInboundUUID(profResp.Inbounds, activeList[i].Tag)
			activeList[i].InboundUUID = inUUID
			if inUUID == "" {
				continue
			}
			if activeList[i].ClientTransport {
				if !slices.Contains(clientExitInboundUUIDs, inUUID) {
					clientExitInboundUUIDs = append(clientExitInboundUUIDs, inUUID)
				}
			} else {
				if !slices.Contains(transitExitInboundUUIDs, inUUID) {
					transitExitInboundUUIDs = append(transitExitInboundUUIDs, inUUID)
				}
			}
		}

		liveByNode[nodeID] = activeList
		fragBytes, _ := json.Marshal(exitCfg)
		rows = append(rows, pushedExitRow{
			NodeID:       nodeID,
			RemnaNodeID:  nm.RemnawaveNodeID,
			ProfileUUID:  profResp.UUID,
			ProfileName:  profileName,
			FragmentJSON: fragBytes,
			InboundTags:  inTags,
			OutboundTags: outTags,
		})
	}
	// Attach server-to-server transit inbounds to the transit service squad,
	// and attach client-facing exit inbounds (or transit inbounds when raw/tcp)
	// to the Flow's user squad so direct clients connect seamlessly with the
	// exact protocol chosen on the Flow canvas!
	if transitSquadUUID != "" && len(transitExitInboundUUIDs) > 0 {
		if err := rw.addInboundsToSquad(ctx, transitSquadUUID, transitExitInboundUUIDs); err != nil {
			return nil, nil, fmt.Errorf("remnawave attach exit inbounds to transit squad %s: %w", transitSquadUUID, err)
		}
	}
	userAttachIDs := clientExitInboundUUIDs
	if len(userAttachIDs) == 0 {
		userAttachIDs = transitExitInboundUUIDs
	}
	for _, sq := range extraSquadUUIDs {
		if sq != "" && len(userAttachIDs) > 0 {
			if err := rw.addInboundsToSquad(ctx, sq, userAttachIDs); err != nil {
				return nil, nil, fmt.Errorf("remnawave attach exit inbounds to squad %s: %w", sq, err)
			}
		}
	}
	return liveByNode, rows, nil
}

func externalPortOfExitInbound(in map[string]any) int {
	p := intVal(in["port"])
	l := normalizeListen(stringVal(in["listen"]))
	// Recognize internal chained loopback port (10000 + externalPort) on multi-role exit nodes.
	if ip, err := netip.ParseAddr(l); err == nil && ip.IsLoopback() && p > 10000 && p < 30000 {
		tag := stringVal(in["tag"])
		for _, part := range strings.Split(tag, "-") {
			var parsed int
			if _, sErr := fmt.Sscanf(part, "%d", &parsed); sErr == nil && parsed > 0 && parsed < 10000 && p >= 10000+parsed && p < 10000+parsed+10 {
				return parsed
			}
		}
		return p - 10000
	}
	return p
}

// Classify whether an inbound tag routes to a WARP outbound in a rule list.
func inboundUsesWarp(tag string, rules []map[string]any) bool {
	for _, r := range rules {
		if slices.Contains(sliceStrings(r["inboundTag"]), tag) {
			if strings.HasPrefix(stringVal(r["outboundTag"]), "warp-") {
				return true
			}
		}
	}
	return false
}

// The first local hop follows the public listener at index zero.
func exitChainPort(external, hop int) int {
	return 10000 + external + hop - 1
}

// buildPerExitNodeConfig constructs a clean standalone Xray config for one exit
// node (axottle-exit-<NAME>), merging with any existing live config on that
// exit profile, preserving existing REALITY credentials, ensuring every port has
// a real external listener (dual-stack "::" when directClientAccess is enabled),
// and keeping only routing rules and outbounds actually used by this node's inbounds.
func buildPerExitNodeConfig(nodeID string, nm nodeMeta, transitProfile *compiledProfile, existingCfg map[string]any, liveList []activeTransitInbound, transitClientUUID string, directClientAccess bool, clientTransport clientTransportSpec) (cfg map[string]any, activeOut []activeTransitInbound, inboundTags []string, outboundTags []string, err error) {
	// Start from existing inbounds/rules/outbounds if this profile already exists.
	// Partition out any co-located entry-* inbounds & rules so applying a transit
	// Flow (e.g. Auto pool) onto a multi-role node (like PO-1 also serving a direct
	// Poland Flow) NEVER corrupts or strips the entry-* Flow's inbounds, balancers,
	// DNS, or burstObservatory!
	var allExistingInbounds []map[string]any
	var finalInbounds []map[string]any
	var preservedEntryInbounds []map[string]any
	preservedEntryTagSet := map[string]bool{}
	existingByPortShort := map[string]map[string]any{}
	existingByPortWarp := map[string]map[string]any{}

	var existingRules []map[string]any
	var preservedEntryRules []map[string]any
	var preservedBalancers []any
	var preservedDNS map[string]any
	var preservedBurstObs map[string]any
	var existingOutbounds []map[string]any
	if existingCfg != nil {
		for _, item := range sliceAny(existingCfg["inbounds"]) {
			if m := cloneMap(item); m != nil {
				allExistingInbounds = append(allExistingInbounds, m)
				t := stringVal(m["tag"])
				if t != "" && !isExitManagedInboundTag(t) {
					preservedEntryInbounds = append(preservedEntryInbounds, m)
					preservedEntryTagSet[t] = true
				} else {
					finalInbounds = append(finalInbounds, m)
				}
			}
		}
		if r, ok := existingCfg["routing"].(map[string]any); ok {
			for _, item := range sliceAny(r["rules"]) {
				rm := cloneMap(item)
				if rm == nil {
					continue
				}
				inTags := sliceStrings(rm["inboundTag"])
				isEntryRule := isSafetyBlockRule(rm) || stringVal(rm["vlessRoute"]) != "" || stringVal(rm["balancerTag"]) != ""
				if !isEntryRule {
					for _, t := range inTags {
						if preservedEntryTagSet[t] {
							isEntryRule = true
							break
						}
					}
				}
				if isEntryRule {
					preservedEntryRules = append(preservedEntryRules, rm)
				} else {
					existingRules = append(existingRules, rm)
				}
			}
			for _, b := range sliceAny(r["balancers"]) {
				if bm := cloneMap(b); bm != nil {
					preservedBalancers = append(preservedBalancers, bm)
				}
			}
		}
		if d, ok := existingCfg["dns"].(map[string]any); ok && len(d) > 0 {
			preservedDNS = cloneMap(d)
		}
		if bo, ok := existingCfg["burstObservatory"].(map[string]any); ok && len(bo) > 0 {
			preservedBurstObs = cloneMap(bo)
		}
		for _, item := range sliceAny(existingCfg["outbounds"]) {
			if om := cloneMap(item); om != nil {
				existingOutbounds = append(existingOutbounds, om)
			}
		}
	}
	origExtPortByTag := resolveExternalPortByChain(allExistingInbounds)

	for _, ex := range finalInbounds {
		if strings.Contains(stringVal(ex["tag"]), "-client-") {
			continue
		}
		port := externalPortOfExitInbound(ex)
		sids := inboundShortIDs(ex)
		if len(sids) > 0 {
			existingByPortShort[fmt.Sprintf("%d|%s", port, sids[0])] = ex
		}
		roleKey := fmt.Sprintf("%d|%v", port, inboundUsesWarp(stringVal(ex["tag"]), existingRules))
		existingByPortWarp[roleKey] = ex
	}

	// Parse compiled transit rules & outbounds for this plan.
	var planRules []map[string]any
	if r, ok := transitProfile.Body["routing"].(map[string]any); ok {
		for _, item := range sliceAny(r["rules"]) {
			if rm := cloneMap(item); rm != nil {
				planRules = append(planRules, rm)
			}
		}
	}
	planOutByTag := map[string]map[string]any{}
	for _, item := range sliceAny(transitProfile.Body["outbounds"]) {
		if om := cloneMap(item); om != nil {
			planOutByTag[stringVal(om["tag"])] = om
		}
	}

	// Collect inbounds for this node from the compiled transit profile.
	// Assign each new exit inbound a globally unique, readable tag
	// (exit-<NODE>-<PORT>-<role>) so Remnawave never rejects it with HTTP 409 A113
	// when a legacy axottle-cu-*-transit profile still exists in Remnawave.
	addedTagMap := map[string]string{} // old plan tag -> new exit tag
	usedExitTags := map[string]bool{}
	for _, ex := range finalInbounds {
		if t := stringVal(ex["tag"]); t != "" {
			usedExitTags[t] = true
		}
	}
	nodeSlug := sanitizeProfileSuffix(nm.Name, nodeID)
	for _, item := range sliceAny(transitProfile.Body["inbounds"]) {
		m := cloneMap(item)
		if m == nil {
			continue
		}
		oldTag := stringVal(m["tag"])
		if !slices.Contains(transitProfile.InboundNodeIDs[oldTag], nodeID) {
			continue
		}
		port := intVal(m["port"])
		if port <= 0 {
			port = 2053
			m["port"] = 2053
		}
		wantWarp := inboundUsesWarp(oldTag, planRules)
		sids := inboundShortIDs(m)
		if len(sids) > 0 {
			if _, ok := existingByPortShort[fmt.Sprintf("%d|%s", port, sids[0])]; ok {
				continue
			}
		}
		if _, ok := existingByPortWarp[fmt.Sprintf("%d|%v", port, wantWarp)]; ok {
			continue
		}

		roleSlug := "direct"
		if wantWarp {
			roleSlug = "warp"
		}
		newTag := fmt.Sprintf("exit-%s-%d-%s", nodeSlug, port, roleSlug)
		for idx := 2; usedExitTags[newTag]; idx++ {
			newTag = fmt.Sprintf("exit-%s-%d-%s-%d", nodeSlug, port, roleSlug, idx)
		}
		usedExitTags[newTag] = true
		m["tag"] = newTag

		// Preserve existing live credentials (from legacy axottle-cu-*-transit) if matching.
		wantSID := ""
		if len(sids) > 0 {
			wantSID = sids[0]
		}
		matchedLive := matchLiveTransitInbound(liveList, port, nm.Domain, wantSID)
		ensureTransitInboundCredentials(m, matchedLive, transitClientUUID, nm.Domain)

		finalInbounds = append(finalInbounds, m)
		addedTagMap[oldTag] = newTag
		if len(inboundShortIDs(m)) > 0 {
			existingByPortShort[fmt.Sprintf("%d|%s", port, inboundShortIDs(m)[0])] = m
		}
		existingByPortWarp[fmt.Sprintf("%d|%v", port, wantWarp)] = m
	}

	if len(finalInbounds) == 0 {
		return nil, nil, nil, nil, fmt.Errorf("нет транзитных inbound для ноды %s", nm.Name)
	}

	// Ensure every inbound has valid non-placeholder credentials and valid clients.
	for _, in := range finalInbounds {
		if strings.Contains(stringVal(in["tag"]), "-client-") {
			ensureEntryInboundCredentials(in, nil)
		} else {
			ensureTransitInboundCredentials(in, nil, transitClientUUID, nm.Domain)
		}
	}

	// Collect routing rules & outbounds needed by all finalInbounds first so we know
	// which transit inbounds route to WARP vs DIRECT. Keep existing *_dispatch rules
	// separately so applying another Flow that reuses an existing WARP inbound NEVER
	// wipes out the previous Flow's *_dispatch rules, while still re-emitting them in
	// strict priority order (UDP block -> Psiphon -> catch-all Cloudflare WARP).
	var finalRules []map[string]any
	var existingDispatchRules []map[string]any
	neededWarpPrefixes := map[string]bool{}
	for _, r := range existingRules {
		isDispatch := false
		for _, it := range sliceStrings(r["inboundTag"]) {
			if strings.HasSuffix(it, "_dispatch") {
				isDispatch = true
				break
			}
		}
		if isDispatch {
			existingDispatchRules = append(existingDispatchRules, r)
			continue
		}
		finalRules = append(finalRules, r)
		if ot := stringVal(r["outboundTag"]); strings.HasPrefix(ot, "warp-") {
			neededWarpPrefixes[warpPrefix(ot)] = true
		}
	}
	for _, r := range planRules {
		var rewrittenTags []any
		matched := false
		for _, it := range sliceStrings(r["inboundTag"]) {
			if newTag, ok := addedTagMap[it]; ok {
				rewrittenTags = append(rewrittenTags, newTag)
				matched = true
			}
		}
		if matched {
			rc := cloneMap(r)
			rc["inboundTag"] = rewrittenTags
			finalRules = append(finalRules, rc)
			if ot := stringVal(rc["outboundTag"]); strings.HasPrefix(ot, "warp-") {
				neededWarpPrefixes[warpPrefix(ot)] = true
			}
		}
	}

	// When directClientAccess (inject_hosts) is enabled and the Flow's entry block
	// uses a non-raw transport (e.g. xhttp, grpc, ws), add a matching client-facing
	// REALITY inbound per (port, role) chained behind the outer ::<port> listener
	// so direct EU client outbounds use the EXACT protocol chosen by the user
	// instead of raw TCP+Vision!
	wantClientNet := strings.ToLower(strings.TrimSpace(clientTransport.Network))
	if wantClientNet == "tcp" {
		wantClientNet = "raw"
	}
	if directClientAccess && wantClientNet != "" && wantClientNet != "raw" {
		clientExisting := map[string]map[string]any{}
		for _, in := range finalInbounds {
			t := stringVal(in["tag"])
			if strings.Contains(t, "-client-") {
				clientExisting[t] = in
			}
		}
		// Snapshot transit inbounds to mirror for client transport.
		baseTransit := append([]map[string]any(nil), finalInbounds...)
		for _, base := range baseTransit {
			baseTag := stringVal(base["tag"])
			if strings.Contains(baseTag, "-client-") {
				continue
			}
			extPort := externalPortOfExitInbound(base)
			isWarp := inboundUsesWarp(baseTag, finalRules) || strings.Contains(baseTag, "-warp")
			roleSlug := "direct"
			if isWarp {
				roleSlug = "warp"
			}
			cTag := fmt.Sprintf("exit-%s-%d-client-%s-%s", nodeSlug, extPort, wantClientNet, roleSlug)
			if existing, ok := clientExisting[cTag]; ok {
				// Update transport settings in place while preserving live privateKey & shortIds.
				if ss, ok := existing["streamSettings"].(map[string]any); ok {
					ss["network"] = wantClientNet
					if clientTransport.SettingsKey != "" && len(clientTransport.SettingsValue) > 0 {
						ss[clientTransport.SettingsKey] = cloneMap(clientTransport.SettingsValue)
					}
				}
				continue
			}
			genPriv, genSID, gErr := generateRealityCredentials()
			if gErr != nil {
				return nil, nil, nil, nil, fmt.Errorf("generate client reality credentials on %s: %w", nm.Name, gErr)
			}
			sni := nm.Domain
			if baseSS, ok := base["streamSettings"].(map[string]any); ok {
				if baseRS, ok := baseSS["realitySettings"].(map[string]any); ok {
					if names := sliceStrings(baseRS["serverNames"]); len(names) > 0 {
						sni = names[0]
					}
				}
			}
			ss := map[string]any{
				"network":  wantClientNet,
				"security": "reality",
				"realitySettings": map[string]any{
					"show":        false,
					"target":      sni + ":443",
					"serverNames": []any{sni},
					"privateKey":  genPriv,
					"shortIds":    []any{genSID},
				},
			}
			if clientTransport.SettingsKey != "" && len(clientTransport.SettingsValue) > 0 {
				ss[clientTransport.SettingsKey] = cloneMap(clientTransport.SettingsValue)
			}
			cIn := map[string]any{
				"tag":      cTag,
				"listen":   "127.0.0.1",
				"port":     10000 + extPort,
				"protocol": "vless",
				"settings": map[string]any{
					"clients":    []any{},
					"decryption": "none",
				},
				"sniffing": map[string]any{
					"enabled":      true,
					"routeOnly":    false,
					"destOverride": []any{"http", "tls", "quic"},
				},
				"streamSettings": ss,
			}
			finalInbounds = append(finalInbounds, cIn)
			clientExisting[cTag] = cIn

			// Mirror the transit inbound's outbound routing rule (DIRECT or warp-*) onto cTag.
			outTag := "DIRECT"
			for _, r := range finalRules {
				if slices.Contains(sliceStrings(r["inboundTag"]), baseTag) {
					if ot := stringVal(r["outboundTag"]); ot != "" {
						outTag = ot
						break
					}
				}
			}
			newRule := map[string]any{
				"type":        "field",
				"inboundTag":  []any{cTag},
				"outboundTag": outTag,
			}
			if isWarp {
				newRule["network"] = "tcp,udp"
			}
			if !containsRuleJSON(finalRules, newRule) {
				finalRules = append(finalRules, newRule)
			}
		}
	}

	// Ensure every exit port accepts BOTH IPv4 and IPv6 seamlessly when
	// directClientAccess (inject_hosts) is enabled, and never leaves a port
	// orphaned on loopback ::1 alone in any mode.
	byPort := map[int][]map[string]any{}
	for _, in := range finalInbounds {
		p := externalPortOfExitInbound(in)
		byPort[p] = append(byPort[p], in)
	}
	for extPort, group := range byPort {
		if len(group) == 1 {
			in := group[0]
			l := normalizeListen(stringVal(in["listen"]))
			ip, parseErr := netip.ParseAddr(l)
			if directClientAccess || (parseErr == nil && ip.IsLoopback()) {
				in["listen"] = "::"
				in["port"] = extPort
				clearV6Only(in)
				if _, tgtLoop := parseLoopbackAddrPort(realityTargetOf(in)); tgtLoop && nm.Domain != "" {
					setRealityTarget(in, nm.Domain+":443")
				}
			}
		} else if len(group) > 1 {
			hasClientInbound := false
			for _, in := range group {
				if strings.Contains(stringVal(in["tag"]), "-client-") {
					hasClientInbound = true
					break
				}
			}
			if directClientAccess || hasClientInbound {
				// Deterministic chain order:
				// 0: transit direct (:: extPort) -> 1: transit warp (127.0.0.1:10000+port) ->
				// 2: client-transport direct -> 3: client-transport warp -> nm.Domain:443 self-steal!
				rank := func(m map[string]any) int {
					t := stringVal(m["tag"])
					isClient := strings.Contains(t, "-client-")
					isWarp := inboundUsesWarp(t, finalRules) || strings.Contains(t, "-warp")
					r := 0
					if isClient {
						r += 2
					}
					if isWarp {
						r += 1
					}
					return r
				}
				slices.SortStableFunc(group, func(a, b map[string]any) int {
					ra, rb := rank(a), rank(b)
					if ra != rb {
						return ra - rb
					}
					return strings.Compare(stringVal(a["tag"]), stringVal(b["tag"]))
				})
				for i, in := range group {
					clearV6Only(in)
					if i == 0 {
						in["listen"] = "::"
						in["port"] = extPort
					} else {
						in["listen"] = "127.0.0.1"
						in["port"] = exitChainPort(extPort, i)
					}
					if i+1 < len(group) {
						nextPort := exitChainPort(extPort, i+1)
						setRealityTarget(in, fmt.Sprintf("127.0.0.1:%d", nextPort))
					} else if nm.Domain != "" {
						setRealityTarget(in, nm.Domain+":443")
					}
				}
			} else {
				// Ensure at least one inbound on this port has a non-loopback public listener.
				hasPublic := false
				for _, in := range group {
					l := normalizeListen(stringVal(in["listen"]))
					if ip, pErr := netip.ParseAddr(l); pErr != nil || !ip.IsLoopback() {
						hasPublic = true
						break
					}
				}
				if !hasPublic && nm.IP != "" {
					group[0]["listen"] = nm.IP
					clearV6Only(group[0])
					innerListen := normalizeListen(stringVal(group[1]["listen"]))
					innerPort := intVal(group[1]["port"])
					if innerPort <= 0 {
						innerPort = extPort
					}
					setRealityTarget(group[0], net.JoinHostPort(innerListen, fmt.Sprintf("%d", innerPort)))
				}
			}
		}
	}

	// Re-attach any co-located entry-* inbounds that were chained behind an exit port
	// (e.g. PO-1 ::2053 -> exit-direct -> exit-client-xhttp -> entry-poland -> po1:443)
	// so re-applying an Auto/transit Flow never orphans or detaches entry-* Flows!
	if len(preservedEntryInbounds) > 0 {
		for _, entryIn := range preservedEntryInbounds {
			eTag := stringVal(entryIn["tag"])
			extP := origExtPortByTag[eTag]
			if extP > 0 && len(byPort[extP]) > 0 {
				chainEntryInboundOntoPort(&finalInbounds, entryIn, extP, nm.Domain)
			} else {
				finalInbounds = append(finalInbounds, entryIn)
			}
		}
	}

	// Build minimal clean outbounds first so dispatch rule self-healing can inspect
	// all available warp-*_psiphon / warp-*_udp_block / warp-*_cf outbounds.
	outByTag := map[string]map[string]any{}
	var finalOutbounds []map[string]any
	addOut := func(om map[string]any) {
		if om == nil {
			return
		}
		t := stringVal(om["tag"])
		if t == "" || outByTag[t] != nil {
			return
		}
		outByTag[t] = om
		finalOutbounds = append(finalOutbounds, om)
	}
	for _, om := range existingOutbounds {
		addOut(om)
	}
	if outByTag["DIRECT"] == nil {
		if d := planOutByTag["DIRECT"]; d != nil {
			addOut(d)
		} else {
			addOut(map[string]any{
				"tag":      "DIRECT",
				"protocol": "freedom",
				"settings": map[string]any{"domainStrategy": "ForceIPv4"},
			})
		}
	}
	for tag, om := range planOutByTag {
		if strings.HasPrefix(tag, "warp-") && neededWarpPrefixes[warpPrefix(tag)] {
			addOut(om)
		}
	}

	// Include WARP dispatch rules for EVERY referenced warp prefix in STRICT priority order:
	// 1) domain-scoped UDP block (disables QUIC so Google/Gemini uses TCP -> Psiphon),
	// 2) domain-scoped TCP -> Psiphon (expanded with full Gemini/AI domain set),
	// 3) catch-all _dispatch -> Cloudflare WARP (_cf) LAST!
	// Merge from planRules first, then preserve existingDispatchRules for prefixes reused
	// from another Flow, and finally self-heal any missing prefix directly from outByTag.
	var dispatchRules []map[string]any
	coveredDispatchPrefix := map[string]bool{}
	collectDispatch := func(source []map[string]any, onlyUncovered bool) {
		for _, r := range source {
			for _, it := range sliceStrings(r["inboundTag"]) {
				if !strings.HasSuffix(it, "_dispatch") {
					continue
				}
				pref := strings.TrimSuffix(it, "_dispatch")
				if !neededWarpPrefixes[pref] {
					continue
				}
				if onlyUncovered && coveredDispatchPrefix[pref] {
					break
				}
				rc := cloneMap(r)
				if doms := sliceStrings(rc["domain"]); len(doms) > 0 {
					rc["domain"] = expandGoogleGeminiDomains(doms)
				}
				if !containsRuleJSON(dispatchRules, rc) {
					dispatchRules = append(dispatchRules, rc)
				}
				break
			}
		}
		for _, r := range dispatchRules {
			for _, it := range sliceStrings(r["inboundTag"]) {
				if strings.HasSuffix(it, "_dispatch") {
					coveredDispatchPrefix[strings.TrimSuffix(it, "_dispatch")] = true
				}
			}
		}
	}
	collectDispatch(planRules, false)
	collectDispatch(existingDispatchRules, true)

	// Self-heal any needed warp prefix that still has zero _dispatch rules (e.g. if an
	// earlier apply stripped them when a second Flow reused this exit node's WARP inbound).
	neededList := make([]string, 0, len(neededWarpPrefixes))
	for pref := range neededWarpPrefixes {
		neededList = append(neededList, pref)
	}
	slices.Sort(neededList)
	for _, pref := range neededList {
		if coveredDispatchPrefix[pref] {
			continue
		}
		dispTag := pref + "_dispatch"
		if outByTag[pref+"_psiphon"] != nil {
			expanded := expandGoogleGeminiDomains(nil)
			if outByTag[pref+"_udp_block"] != nil {
				dispatchRules = append(dispatchRules, map[string]any{
					"type":        "field",
					"inboundTag":  []any{dispTag},
					"domain":      expanded,
					"network":     "udp",
					"outboundTag": pref + "_udp_block",
				})
			}
			dispatchRules = append(dispatchRules, map[string]any{
				"type":        "field",
				"inboundTag":  []any{dispTag},
				"domain":      expanded,
				"network":     "tcp",
				"outboundTag": pref + "_psiphon",
			})
		}
		if outByTag[pref+"_cf"] != nil {
			dispatchRules = append(dispatchRules, map[string]any{
				"type":        "field",
				"inboundTag":  []any{dispTag},
				"outboundTag": pref + "_cf",
			})
		}
	}
	dispatchRank := func(r map[string]any) int {
		hasFilter := len(sliceStrings(r["domain"])) > 0 || len(sliceStrings(r["ip"])) > 0
		if !hasFilter {
			return 2 // Catch-all (_cf) MUST be last among _dispatch rules!
		}
		if stringVal(r["network"]) == "udp" {
			return 0 // UDP block before TCP psiphon
		}
		return 1
	}
	slices.SortStableFunc(dispatchRules, func(a, b map[string]any) int {
		return dispatchRank(a) - dispatchRank(b)
	})
	if len(dispatchRules) > 0 {
		finalRules = append(dispatchRules, finalRules...)
	}

	// Convert slices and extract live activeTransitInbound list (exit-* only;
	// preserved co-located entry-* inbounds stay in cfg["inbounds"] untouched).
	inAny := make([]any, 0, len(finalInbounds))
	for _, in := range finalInbounds {
		inAny = append(inAny, in)
		tag := stringVal(in["tag"])
		if preservedEntryTagSet[tag] {
			continue
		}
		inboundTags = append(inboundTags, tag)
		ss, _ := in["streamSettings"].(map[string]any)
		rs, _ := ss["realitySettings"].(map[string]any)
		priv := stringVal(rs["privateKey"])
		pub, pErr := deriveX25519PublicKey(priv)
		if pErr != nil {
			return nil, nil, nil, nil, fmt.Errorf("invalid reality key on %s: %w", tag, pErr)
		}
		sids := inboundShortIDs(in)
		sid := ""
		if len(sids) > 0 {
			sid = sids[0]
		}
		names := sliceStrings(rs["serverNames"])
		sni := nm.Domain
		if len(names) > 0 {
			sni = names[0]
		}
		cid := transitClientUUID
		cflow := "xtls-rprx-vision"
		if st, ok := in["settings"].(map[string]any); ok {
			if cls, ok := st["clients"].([]any); ok && len(cls) > 0 {
				if c0, ok := cls[0].(map[string]any); ok {
					if id := stringVal(c0["id"]); id != "" {
						cid = id
					}
					if fl := stringVal(c0["flow"]); fl != "" {
						cflow = fl
					}
				}
			}
		}
		inNet := strings.ToLower(strings.TrimSpace(stringVal(ss["network"])))
		if inNet == "" || inNet == "tcp" {
			inNet = "raw"
		}
		isClient := strings.Contains(tag, "-client-")
		activeOut = append(activeOut, activeTransitInbound{
			NodeID:          nodeID,
			Tag:             tag,
			Listen:          stringVal(in["listen"]),
			Port:            externalPortOfExitInbound(in),
			Network:         inNet,
			ClientTransport: isClient,
			ServerName:      sni,
			ShortID:         sid,
			PrivateKey:      priv,
			PublicKey:       pub,
			ClientUUID:      cid,
			ClientFlow:      cflow,
			IsWarp:          inboundUsesWarp(tag, finalRules),
		})
	}
	outAny := make([]any, 0, len(finalOutbounds))
	for _, om := range finalOutbounds {
		outAny = append(outAny, om)
		outboundTags = append(outboundTags, stringVal(om["tag"]))
	}
	// Order rules cleanly: warp *_dispatch rules first, then any preserved
	// co-located entry-* rules (including safety blocks), then exit-* rules.
	allFinalRules := make([]map[string]any, 0, len(dispatchRules)+len(preservedEntryRules)+len(finalRules))
	if len(dispatchRules) > 0 {
		allFinalRules = append(allFinalRules, dispatchRules...)
	}
	if len(preservedEntryRules) > 0 {
		allFinalRules = append(allFinalRules, preservedEntryRules...)
	}
	// finalRules already had dispatchRules prepended above if len(dispatchRules) > 0;
	// append only the non-dispatch exit rules here to avoid duplicates.
	exitOnlyStart := len(dispatchRules)
	allFinalRules = append(allFinalRules, finalRules[exitOnlyStart:]...)
	rulesAny := make([]any, 0, len(allFinalRules))
	for _, rm := range allFinalRules {
		rulesAny = append(rulesAny, rm)
	}

	routingObj := map[string]any{
		"domainStrategy": "IPIfNonMatch",
		"rules":          rulesAny,
	}
	if len(preservedBalancers) > 0 {
		routingObj["balancers"] = preservedBalancers
	}
	cfg = map[string]any{
		"log":       map[string]any{"loglevel": "info"},
		"inbounds":  inAny,
		"outbounds": outAny,
		"routing":   routingObj,
	}
	if len(preservedDNS) > 0 {
		cfg["dns"] = preservedDNS
	}
	if len(preservedBurstObs) > 0 {
		cfg["burstObservatory"] = preservedBurstObs
	}
	return cfg, activeOut, inboundTags, outboundTags, nil
}

func inboundShortIDs(in map[string]any) []string {
	ss, _ := in["streamSettings"].(map[string]any)
	rs, _ := ss["realitySettings"].(map[string]any)
	var out []string
	for _, s := range sliceStrings(rs["shortIds"]) {
		if s != "" && !strings.HasPrefix(s, "<") {
			out = append(out, s)
		}
	}
	return out
}

func ensureTransitInboundCredentials(in map[string]any, live *activeTransitInbound, clientUUID, domain string) {
	settings, _ := in["settings"].(map[string]any)
	if settings == nil {
		settings = map[string]any{"decryption": "none"}
		in["settings"] = settings
	}
	if settings["decryption"] == nil {
		settings["decryption"] = "none"
	}
	useUUID := clientUUID
	useFlow := "xtls-rprx-vision"
	if live != nil && live.ClientUUID != "" && !strings.HasPrefix(live.ClientUUID, "<") {
		useUUID = live.ClientUUID
		if live.ClientFlow != "" {
			useFlow = live.ClientFlow
		}
	}
	// Preserve existing real client UUID if already populated on inbound.
	if cls, ok := settings["clients"].([]any); ok && len(cls) > 0 {
		if c0, ok := cls[0].(map[string]any); ok {
			if id := stringVal(c0["id"]); id != "" && !strings.HasPrefix(id, "<") {
				useUUID = id
			}
			if fl := stringVal(c0["flow"]); fl != "" {
				useFlow = fl
			}
		}
	}
	settings["clients"] = []any{
		map[string]any{
			"id":    useUUID,
			"flow":  useFlow,
			"email": "axottle-transit@axottle",
		},
	}

	ss, _ := in["streamSettings"].(map[string]any)
	if ss == nil {
		return
	}
	rs, _ := ss["realitySettings"].(map[string]any)
	if rs == nil {
		return
	}
	priv := stringVal(rs["privateKey"])
	if (priv == "" || strings.HasPrefix(priv, "<")) && live != nil && live.PrivateKey != "" && !strings.HasPrefix(live.PrivateKey, "<") {
		priv = live.PrivateKey
	}
	sids := inboundShortIDs(in)
	if len(sids) == 0 && live != nil && live.ShortID != "" && !strings.HasPrefix(live.ShortID, "<") {
		sids = []string{live.ShortID}
	}
	if priv == "" || strings.HasPrefix(priv, "<") || len(sids) == 0 {
		genPriv, genSID, err := generateRealityCredentials()
		if err == nil {
			if priv == "" || strings.HasPrefix(priv, "<") {
				priv = genPriv
			}
			if len(sids) == 0 {
				sids = []string{genSID}
			}
		}
	}
	rs["privateKey"] = priv
	if pw := stringVal(rs["password"]); strings.HasPrefix(pw, "<") {
		delete(rs, "password")
	}
	sidsAny := make([]any, len(sids))
	for i, s := range sids {
		sidsAny[i] = s
	}
	rs["shortIds"] = sidsAny
	if len(sliceStrings(rs["serverNames"])) == 0 && domain != "" {
		rs["serverNames"] = []any{domain}
	}
}

func clearV6Only(in map[string]any) {
	ss, _ := in["streamSettings"].(map[string]any)
	if ss == nil {
		return
	}
	if so, ok := ss["sockopt"].(map[string]any); ok {
		delete(so, "V6Only")
		if len(so) == 0 {
			delete(ss, "sockopt")
		}
	}
}

func warpPrefix(tag string) string {
	for _, suf := range []string{"_dispatch", "_cf", "_psiphon", "_udp_block"} {
		if strings.HasSuffix(tag, suf) {
			return strings.TrimSuffix(tag, suf)
		}
	}
	return tag
}

func hasGoogleOrGeminiDomain(domains []string) bool {
	for _, d := range domains {
		low := strings.ToLower(d)
		if strings.Contains(low, "gemini") || strings.Contains(low, "google") {
			return true
		}
	}
	return false
}

func expandGoogleGeminiDomains(existing []string) []any {
	extra := []string{
		"geosite:google-gemini",
		"domain:google.com",
		"domain:gstatic.com",
		"domain:googleapis.com",
		"domain:googleusercontent.com",
		"domain:ggpht.com",
		"domain:ai.google.dev",
		"domain:deepmind.google",
		"domain:labs.google",
		"domain:gemini.google.com",
		"domain:aistudio.google.com",
		"domain:notebooklm.google.com",
		"domain:gemini.gstatic.com",
		"domain:generativelanguage.googleapis.com",
		"full:geminiweb-pa.clients.google.com",
		"full:geminiweb-pa.clients6.google.com",
		"full:appsgenaiserver-pa.clients.google.com",
		"full:appsgenaiserver-pa.clients6.google.com",
		"full:appsgenaiserver-pa.googleapis.com",
		"full:alkalimakersuite-pa.clients6.google.com",
		"full:proactivebackend-pa.googleapis.com",
		"full:waa-pa.clients6.google.com",
		"domain:elevenlabs.io",
	}
	seen := map[string]bool{}
	out := make([]any, 0, len(existing)+len(extra))
	for _, d := range existing {
		if d != "" && !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	for _, d := range extra {
		if !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	return out
}

func containsRuleJSON(list []map[string]any, target map[string]any) bool {
	tb, err := json.Marshal(target)
	if err != nil {
		return false
	}
	for _, item := range list {
		if ib, err := json.Marshal(item); err == nil && bytes.Equal(ib, tb) {
			return true
		}
	}
	return false
}
