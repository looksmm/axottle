package flowtools

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/looksmm/axottle/internal/version"
	"github.com/looksmm/axottle/packaging/agentupdates"
)

// Each policy belongs to one enrollment. Node-side readers can obtain only the
// opt-in flag and its stable starting version, never panel or node credentials.
type nodePolicy struct {
	SourceAttempt string     `json:"source_attempt,omitempty"`
	SourceTarget  string     `json:"source_target,omitempty"`
	Project       string     `json:"project"`
	Node          string     `json:"node"`
	Enabled       bool       `json:"enabled"`
	RegionCheck   bool       `json:"region_check,omitempty"`
	WarpHook      bool       `json:"warp_hook,omitempty"`
	Installed     string     `json:"installed_manager,omitempty"`
	Reported      *time.Time `json:"reported_at,omitempty"`
	Requested     string     `json:"manager_target,omitempty"`
	RequestedTag  string     `json:"manager_tag,omitempty"`
	RequestedAt   *time.Time `json:"requested_at,omitempty"`
	Delivery      string     `json:"update_state,omitempty"`
	DeliveryAt    *time.Time `json:"update_reported_at,omitempty"`
	Baseline      string     `json:"baseline"`
	Proof         string     `json:"poll_proof"`
	Changed       time.Time  `json:"changed_at"`
}
type AgentPolicies struct {
	// Rollout is consulted only after validating the existing enrollment proof.
	Rollout func(ctx context.Context, project, key, state string) (string, error)
	Dir     string
	mu      sync.Mutex
	seen    map[string]nodePoll
}

type nodePoll struct {
	Proof   string
	At      time.Time
	State   string
	Manager string
}

var stableAgent = regexp.MustCompile(`^v?(0|[1-9][0-9]{0,7})\.(0|[1-9][0-9]{0,7})\.(0|[1-9][0-9]{0,7})$`)
var sourceAgentVersion = regexp.MustCompile(`^looksmm-[0-9a-f]{12}$`)

func availableSourceAgent() string {
	rev := version.CurrentCommit()
	if len(rev) == 40 && sourceAgentVersion.MatchString("looksmm-"+rev[:12]) && validSourceTag.MatchString("flow-"+Build) {
		return "looksmm-" + rev[:12]
	}
	return ""
}

var validSourceTag = regexp.MustCompile(`^flow-[1-9][0-9]{0,5}$`)
var policyHandle = regexp.MustCompile(`^[a-f0-9]{64}$`)

func enrollmentHandle(id, node, prefix string) string {
	h := sha256.Sum256([]byte("axottle-agent-policy-v1/" + id + "/" + node + "/" + prefix))
	return hex.EncodeToString(h[:])
}
func pollProof(id, node, prefix string) string {
	h := sha256.Sum256([]byte("axottle-agent-poll-v1/" + id + "/" + node + "/" + prefix))
	return hex.EncodeToString(h[:])
}
func (s *AgentPolicies) Release() (string, string) { return availableSourceAgent(), "flow-" + Build }

// RegisterRollout binds an existing registration to its schedule without
// enabling automatic updates. The database, not this file, holds the order.
func (s *AgentPolicies) RegisterRollout(project, node, id, prefix string) (string, error) {
	if !identifier.MatchString(id) || !identifier.MatchString(node) || len(prefix) != 12 {
		return "", errors.New("invalid agent registration")
	}
	key := enrollmentHandle(id, node, prefix)
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.load(key)
	if err != nil {
		return "", err
	}
	if p.Node != "" && (p.Node != node || p.Project != project) {
		return "", errors.New("agent registration changed")
	}
	if p.Enabled || p.SourceTarget != "" {
		return "", errors.New("agent already has an independent update policy")
	}
	p.Node, p.Project, p.Proof = node, project, pollProof(id, node, prefix)
	return key, s.store(key, p)
}

func (s *AgentPolicies) load(key string) (nodePolicy, error) {
	var p nodePolicy
	data, err := os.ReadFile(filepath.Join(s.Dir, key+".json"))
	if os.IsNotExist(err) {
		return p, nil
	}
	if err == nil {
		err = json.Unmarshal(data, &p)
	}
	return p, err
}
func (s *AgentPolicies) store(key string, p nodePolicy) error {
	if err := os.MkdirAll(s.Dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(s.Dir, ".node-policy-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = json.NewEncoder(f).Encode(p); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), filepath.Join(s.Dir, key+".json"))
}

func (p *nodePolicy) bindLegacyOrder() bool {
	if p.Requested == "" || p.RequestedTag != "" {
		return false
	}
	switch p.Requested {
	case "2026.12.12":
		p.RequestedTag = "flow-30"
	case agentupdates.Release.Version:
		p.RequestedTag = agentupdates.Release.Tag
	default:
		return false
	}
	if p.RequestedAt == nil && !p.Changed.IsZero() {
		original := p.Changed
		p.RequestedAt = &original
	}
	return true
}

// Keep the receipt with the enrollment. A staged manager is still the old
// interpreter; only a poll carrying the requested version confirms activation.
func (p *nodePolicy) recordUpdate(now time.Time, manager, state string) bool {
	if p.Requested == "" || manager == "" {
		return false
	}
	if manager == p.Requested {
		p.Requested, p.RequestedTag = "", ""
		p.Delivery = "confirmed"
		p.DeliveryAt = &now
		return true
	}
	if p.RequestedTag == "" && p.Requested != agentupdates.Release.Version {
		return false
	}
	switch state {
	case "manager_staged", "network_error", "integrity", "disk_space", "failed", "busy", "previous_failure", "unverified_local", "restored":
	case "checking":
		if p.Delivery == "manager_staged" {
			return false
		}
	default:
		return false
	}
	if p.Delivery == state {
		return false
	}
	p.Delivery = state
	p.DeliveryAt = &now
	return true
}

func (s *AgentPolicies) Serve(w http.ResponseWriter, r *http.Request, read Reader) {
	if key, ok := strings.CutPrefix(r.URL.Path, "/agent-policy/v1/"); ok {
		if r.Method != "GET" || !policyHandle.MatchString(key) {
			http.NotFound(w, r)
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		p, err := s.load(key)
		if err != nil {
			w.WriteHeader(503)
			return
		}
		// Signed releases before flow-34 did not store their tag with an order.
		legacy := p.bindLegacyOrder()
		previous, watched := s.seen[key]
		proof := p.Proof
		if proof == "" {
			proof = previous.Proof
		}
		if proof == "" || subtle.ConstantTimeCompare([]byte(proof), []byte(r.Header.Get("X-Axottle-Update-Proof"))) != 1 {
			response(w, 200, map[string]any{"enabled": false})
			return
		}
		manager := r.Header.Get("X-Axottle-Manager-Version")
		if !stableAgent.MatchString(manager) {
			manager = ""
		}
		if p.Node != "" || watched {
			if s.seen == nil {
				s.seen = map[string]nodePoll{}
			}
			state := r.Header.Get("X-Axottle-Update-State")
			switch state {
			case "manager_staged", "current", "disabled", "checking", "updated", "restored", "busy", "failed", "disk_space", "integrity", "previous_failure", "unverified_local", "network_error":
			default:
				state = "checking"
			}
			now := time.Now().UTC()
			hook := manager != "" && r.Header.Get("X-Axottle-Warp-Hook") == "1"
			region := manager != "" && r.Header.Get("X-Axottle-Region-Check") == "1"
			receipt := p.recordUpdate(now, manager, state)
			if p.Node != "" && (legacy || receipt || region != p.RegionCheck || hook != p.WarpHook || manager != p.Installed || p.Reported == nil || now.Sub(*p.Reported) >= 10*time.Minute) {
				p.RegionCheck = region
				p.WarpHook = hook
				p.Installed = manager
				p.Reported = &now
				if err := s.store(key, p); err != nil {
					w.WriteHeader(503)
					return
				}
			}
			s.seen[key] = nodePoll{At: now, State: state, Proof: proof, Manager: manager}
		}
		// Legacy timers followed upstream/latest. New timers use a runtime pinned by the fork.
		policy := map[string]any{"enabled": p.Enabled && manager != "", "baseline": p.Baseline}
		if available := availableSourceAgent(); manager != "" && available != "" && (p.Enabled || p.SourceTarget == available) {
			policy["source_version"], policy["source_tag"] = available, "flow-"+Build
			if p.SourceTarget == available && p.SourceAttempt != "" {
				policy["source_attempt"] = p.SourceAttempt
			}
		}
		if s.Rollout != nil && manager != "" && p.Node != "" && !p.Enabled && p.SourceTarget == "" && availableSourceAgent() != "" {
			ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
			attempt, err := s.Rollout(ctx, p.Project, key, s.seen[key].State)
			cancel()
			if err != nil {
				w.WriteHeader(503)
				return
			}
			if attempt != "" {
				policy["source_version"], policy["source_tag"], policy["source_attempt"] = availableSourceAgent(), "flow-"+Build, attempt
			}
		}
		if manager != "" && p.Requested != "" && p.RequestedTag != "" {
			policy["manager_target"], policy["manager_tag"] = p.Requested, p.RequestedTag
		} else if manager != "" && p.Enabled {
			policy["manager_target"] = agentupdates.Release.Version
			policy["manager_tag"] = agentupdates.Release.Tag
		}
		response(w, 200, policy)
		return
	}
	node, ok := strings.CutPrefix(r.URL.Path, "/api/v1/flow-tools/agent-policy/")
	project := r.Header.Get("X-Axottle-Project")
	if !ok || !identifier.MatchString(node) || !identifier.MatchString(project) {
		http.NotFound(w, r)
		return
	}
	if r.Method != "GET" && r.Method != "PUT" {
		w.Header().Set("Allow", "GET, PUT")
		w.WriteHeader(405)
		return
	}
	if r.Method == "PUT" {
		if !sameSite(r) {
			w.WriteHeader(403)
			return
		}
		if c := authorize(r, read, "nodes.operate"); c != 200 {
			w.WriteHeader(c)
			return
		}
	}
	var n struct {
		Agent *struct {
			ID      string
			Prefix  string `json:"auth_token_prefix"`
			Node    string `json:"node_id"`
			Version string `json:"agent_version"`
		}
	}
	if c := read(r, "/api/v1/nodes/"+node+"/agent", &n); c != 200 {
		w.WriteHeader(c)
		return
	}
	if n.Agent == nil || n.Agent.Node != node || !identifier.MatchString(n.Agent.ID) || len(n.Agent.Prefix) != 12 {
		w.WriteHeader(409)
		return
	}
	key := enrollmentHandle(n.Agent.ID, node, n.Agent.Prefix)
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.load(key)
	if err != nil {
		w.WriteHeader(503)
		return
	}
	if p.Node != "" && (p.Project != project || p.Node != node) {
		w.WriteHeader(409)
		return
	}
	legacy := p.bindLegacyOrder()
	if r.Method == "PUT" {
		var body struct {
			SourceTarget  string `json:"source_target"`
			Enabled       *bool  `json:"enabled"`
			Agent         string `json:"agent"`
			Expected      *bool  `json:"expected"`
			ManagerTarget string `json:"manager_target"`
			From          string `json:"installed_manager"`
		}
		if !readOnlyJSON(r, w, &body) || (body.Enabled == nil && body.ManagerTarget == "" && body.SourceTarget == "") || (body.Enabled != nil && (body.ManagerTarget != "" || body.SourceTarget != "")) || (body.ManagerTarget != "" && body.SourceTarget != "") {
			w.WriteHeader(400)
			return
		}
		if body.Agent != n.Agent.ID {
			w.WriteHeader(409)
			return
		}
		if body.SourceTarget != "" {
			if !sourceAgentVersion.MatchString(n.Agent.Version) || body.SourceTarget != availableSourceAgent() {
				w.WriteHeader(409)
				return
			}
			// The updater may have already switched the runtime between GET and PUT.
			if body.SourceTarget != n.Agent.Version {
				p.SourceTarget = body.SourceTarget
				p.SourceAttempt = strconv.FormatInt(time.Now().UnixNano(), 16)
			}
		} else if body.ManagerTarget != "" {
			poll := s.seen[key]
			if body.ManagerTarget != agentupdates.Release.Version || !stableAgent.MatchString(body.From) || body.From != poll.Manager || time.Since(poll.At) > 35*time.Minute {
				w.WriteHeader(409)
				return
			}
			if poll.Manager == body.ManagerTarget {
				w.WriteHeader(409)
				return
			}
			if p.Requested != body.ManagerTarget {
				now := time.Now().UTC()
				p.Requested, p.RequestedTag = body.ManagerTarget, agentupdates.Release.Tag
				p.RequestedAt = &now
				p.Delivery, p.DeliveryAt = "", nil
			}
		} else {
			if body.Expected == nil || *body.Expected != p.Enabled {
				w.WriteHeader(409)
				return
			}
			if *body.Enabled && !stableAgent.MatchString(n.Agent.Version) && !sourceAgentVersion.MatchString(n.Agent.Version) {
				w.WriteHeader(422)
				return
			}
			p.Enabled = *body.Enabled
			p.Baseline = ""
			if p.Enabled {
				p.Baseline = n.Agent.Version
			}
		}
		p.Changed = time.Now().UTC()
	}
	// Keep enrollment proof across Core restarts so already-installed nodes can report
	// their version before anyone opens the node card again.
	completed := p.SourceTarget != "" && p.SourceTarget == n.Agent.Version
	if completed {
		p.SourceTarget = ""
		p.SourceAttempt = ""
	}
	if r.Method == "PUT" || p.Node == "" || legacy || completed {
		p.Node = node
		p.Project = project
		p.Proof = pollProof(n.Agent.ID, node, n.Agent.Prefix)
		if err = s.store(key, p); err != nil {
			w.WriteHeader(503)
			return
		}
	}
	if s.seen == nil {
		s.seen = map[string]nodePoll{}
	}
	poll, watched := s.seen[key]
	if !watched {
		poll = nodePoll{Proof: pollProof(n.Agent.ID, node, n.Agent.Prefix), Manager: p.Installed}
		if p.Reported != nil {
			poll.At = *p.Reported
		}
		s.seen[key] = poll
	}
	var last *time.Time
	if !poll.At.IsZero() {
		last = &poll.At
	}
	requestedAt := p.RequestedAt
	if requestedAt == nil && p.Requested != "" {
		requestedAt = &p.Changed // Existing orders predate a dedicated timestamp.
	}
	response(w, 200, map[string]any{"source_available": availableSourceAgent(), "source_target": p.SourceTarget, "requested_at": requestedAt, "update_state": p.Delivery, "update_reported_at": p.DeliveryAt, "enabled": p.Enabled, "agent": n.Agent.ID, "changed_at": p.Changed, "last_poll": last, "helper_state": poll.State, "installed_manager": poll.Manager, "warp_hook": p.WarpHook, "region_check": p.RegionCheck, "manager_target": p.Requested, "package": agentupdates.Release, "installer_sha256": agentupdates.InstallerSHA, "runtime_version": n.Agent.Version})
}

// Retire consent when the native node or project is deleted.
func (s *AgentPolicies) Revoke(project, node string) {
	if !identifier.MatchString(project) || (node != "" && !identifier.MatchString(node)) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, _ := os.ReadDir(s.Dir)
	for _, entry := range entries {
		key := strings.TrimSuffix(entry.Name(), ".json")
		if !policyHandle.MatchString(key) {
			continue
		}
		p, err := s.load(key)
		if err == nil && p.Project == project && (node == "" || p.Node == node) {
			if os.Remove(filepath.Join(s.Dir, entry.Name())) == nil {
				delete(s.seen, key)
			}
		}
	}
}
