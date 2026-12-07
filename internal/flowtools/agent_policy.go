package flowtools

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Each policy belongs to one enrollment. Node-side readers can obtain only the
// opt-in flag and its stable starting version, never panel or node credentials.
type nodePolicy struct {
	Project  string    `json:"project"`
	Node     string    `json:"node"`
	Enabled  bool      `json:"enabled"`
	Baseline string    `json:"baseline"`
	Proof    string    `json:"poll_proof"`
	Changed  time.Time `json:"changed_at"`
}
type AgentPolicies struct {
	Dir  string
	mu   sync.Mutex
	seen map[string]nodePoll
}

type nodePoll struct {
	Proof string
	At    time.Time
	State string
}

var stableAgent = regexp.MustCompile(`^v?(0|[1-9][0-9]{0,7})\.(0|[1-9][0-9]{0,7})\.(0|[1-9][0-9]{0,7})$`)
var policyHandle = regexp.MustCompile(`^[a-f0-9]{64}$`)

func enrollmentHandle(id, node, prefix string) string {
	h := sha256.Sum256([]byte("axottle-agent-policy-v1/" + id + "/" + node + "/" + prefix))
	return hex.EncodeToString(h[:])
}
func pollProof(id, node, prefix string) string {
	h := sha256.Sum256([]byte("axottle-agent-poll-v1/" + id + "/" + node + "/" + prefix))
	return hex.EncodeToString(h[:])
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
		previous, watched := s.seen[key]
		proof := p.Proof
		if proof == "" {
			proof = previous.Proof
		}
		if proof == "" || subtle.ConstantTimeCompare([]byte(proof), []byte(r.Header.Get("X-Axottle-Update-Proof"))) != 1 {
			response(w, 200, map[string]any{"enabled": false})
			return
		}
		if p.Node != "" || watched {
			if s.seen == nil {
				s.seen = map[string]nodePoll{}
			}
			state := r.Header.Get("X-Axottle-Update-State")
			switch state {
			case "current", "disabled", "checking", "updated", "restored", "busy", "failed", "disk_space", "integrity", "previous_failure", "unverified_local", "network_error":
			default:
				state = "checking"
			}
			s.seen[key] = nodePoll{At: time.Now().UTC(), State: state, Proof: proof}
		}
		response(w, 200, map[string]any{"enabled": p.Enabled, "baseline": p.Baseline})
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
	if r.Method == "PUT" {
		var body struct {
			Enabled  *bool  `json:"enabled"`
			Agent    string `json:"agent"`
			Expected *bool  `json:"expected"`
		}
		if !readOnlyJSON(r, w, &body) || body.Enabled == nil || body.Expected == nil {
			w.WriteHeader(400)
			return
		}
		if body.Agent != n.Agent.ID || *body.Expected != p.Enabled {
			w.WriteHeader(409)
			return
		}
		if *body.Enabled && !stableAgent.MatchString(n.Agent.Version) {
			w.WriteHeader(422)
			return
		}
		p = nodePolicy{Node: node, Project: project, Enabled: *body.Enabled, Proof: pollProof(n.Agent.ID, node, n.Agent.Prefix), Changed: time.Now().UTC()}
		if p.Enabled {
			p.Baseline = n.Agent.Version
		}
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
		s.seen[key] = nodePoll{Proof: pollProof(n.Agent.ID, node, n.Agent.Prefix)}
	}
	var last *time.Time
	if !poll.At.IsZero() {
		last = &poll.At
	}
	response(w, 200, map[string]any{"enabled": p.Enabled, "agent": n.Agent.ID, "changed_at": p.Changed, "last_poll": last, "helper_state": poll.State})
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
