package flowtools

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

type RegionChecks struct {
	mu   sync.Mutex
	jobs map[string]*regionJob
}
type regionRow struct {
	Mode         string `json:"mode"`
	IP           string `json:"ip"`
	Cloudflare   string `json:"cloudflare"`
	Warp         string `json:"warp"`
	Google       string `json:"google"`
	YouTube      string `json:"youtube"`
	GoogleIssue  string `json:"google_issue,omitempty"`
	YouTubeIssue string `json:"youtube_issue,omitempty"`
	TraceIssue   string `json:"trace_issue,omitempty"`
}
type regionJob struct {
	ID            string      `json:"id"`
	State         string      `json:"state"`
	Started       time.Time   `json:"started_at"`
	Finished      *time.Time  `json:"finished_at,omitempty"`
	Rows          []regionRow `json:"rows,omitempty"`
	project, node string
}

var countryCode = regexp.MustCompile(`^[A-Z]{2}$`)
var countryName = regexp.MustCompile(`^[\pL][\pL\pM .,'’&()\-]{0,68}$`)
var regionIssue = regexp.MustCompile(`^(timeout|dns|tls|connection|too_large|consent|challenge|redirect|http_[45][0-9]{2}|unrecognized|warp_unconfirmed)$`)
var regionWorkers = make(chan struct{}, 4)

func validRegionRows(rows []regionRow) bool {
	if len(rows) != 3 {
		return false
	}
	for i, mode := range []string{"direct", "warp", "psiphon"} {
		r := rows[i]
		if r.Mode != mode || r.IP != "" && !validPublicIP(r.IP) || r.Cloudflare != "" && !countryCode.MatchString(r.Cloudflare) || r.Google != "" && !countryName.MatchString(r.Google) || r.YouTube != "" && !countryCode.MatchString(r.YouTube) {
			return false
		}
		for _, item := range [][2]string{{r.Google, r.GoogleIssue}, {r.YouTube, r.YouTubeIssue}, {r.Cloudflare, r.TraceIssue}} {
			if item[1] != "" && (item[0] != "" || !regionIssue.MatchString(item[1]) || item[1] == "warp_unconfirmed" && mode != "warp") {
				return false
			}
		}
		if r.Warp != "" && r.Warp != "off" && r.Warp != "on" && r.Warp != "plus" {
			return false
		}
		if mode == "warp" && r.Warp != "on" && r.Warp != "plus" && (r.Google != "" || r.YouTube != "") {
			return false
		}
	}
	return true
}
func validPublicIP(s string) bool {
	a, e := netip.ParseAddr(s)
	return e == nil && a.IsGlobalUnicast() && !a.IsPrivate() && a.Zone() == ""
}

func (s *RegionChecks) expire(now time.Time) {
	for id, j := range s.jobs {
		if now.Sub(j.Started) > 24*time.Hour {
			delete(s.jobs, id)
			continue
		}
		if j.State == "pending" && now.Sub(j.Started) > 95*time.Second {
			j.State = "timeout"
		}
	}
}

// A read on the native enrollment binds both the operator and the result to the selected node.
func (s *RegionChecks) Panel(w http.ResponseWriter, r *http.Request, read Reader) {
	w.Header().Set("Cache-Control", "no-store")
	node := strings.TrimPrefix(r.URL.Path, "/api/v1/flow-tools/region/")
	project := r.Header.Get("X-Axottle-Project")
	if !identifier.MatchString(node) || !identifier.MatchString(project) {
		http.NotFound(w, r)
		return
	}
	if r.Method != "GET" && r.Method != "POST" {
		w.Header().Set("Allow", "GET, POST")
		w.WriteHeader(405)
		return
	}
	if r.Method == "POST" {
		if !sameSite(r) {
			w.WriteHeader(403)
			return
		}
		if c := authorize(r, read, "nodes.operate"); c != 200 {
			w.WriteHeader(c)
			return
		}
	}
	var info struct {
		Agent *struct {
			ID   string
			Node string `json:"node_id"`
		}
	}
	if c := read(r, "/api/v1/nodes/"+node+"/agent", &info); c != 200 {
		w.WriteHeader(c)
		return
	}
	if info.Agent == nil || info.Agent.Node != node || !identifier.MatchString(info.Agent.ID) {
		response(w, 200, map[string]string{"state": "no_agent"})
		return
	}
	id := info.Agent.ID
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	s.expire(now)
	j := s.jobs[id]
	if j != nil && (j.project != project || j.node != node) {
		w.WriteHeader(409)
		return
	}
	if r.Method == "POST" && (j == nil || j.State != "pending" && now.Sub(j.Started) >= 20*time.Second) {
		var nonce [16]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			w.WriteHeader(500)
			return
		}
		j = &regionJob{ID: hex.EncodeToString(nonce[:]), State: "pending", Started: now, project: project, node: node}
		if s.jobs == nil {
			s.jobs = make(map[string]*regionJob)
		}
		s.jobs[id] = j
	}
	if j == nil {
		response(w, 200, map[string]string{"state": "idle"})
		return
	}
	response(w, 200, j)
}

type verifyRegionAgent func(context.Context, string, string, string, string) bool

func RegionVerifier(db *sql.DB) verifyRegionAgent {
	return func(ctx context.Context, agent, node, project, token string) bool {
		if db == nil {
			return false
		}
		var hash string
		err := db.QueryRowContext(ctx, `SELECT a.auth_token_hash FROM agents a JOIN nodes n ON n.id=a.node_id WHERE a.id=$1 AND n.id=$2 AND n.project_id=$3 AND a.auth_token_prefix=$4`, agent, node, project, token[:12]).Scan(&hash)
		return err == nil && bcrypt.CompareHashAndPassword([]byte(hash), []byte(token)) == nil
	}
}

// Idle polling never opens a database connection. Only an authenticated native agent
// may receive an outstanding job or complete it with the matching single-use ID.
func (s *RegionChecks) Agent(w http.ResponseWriter, r *http.Request, verify verifyRegionAgent) {
	w.Header().Set("Cache-Control", "no-store")
	id := strings.TrimPrefix(r.URL.Path, "/agent-policy/v1/region/")
	if !identifier.MatchString(id) || (r.Method != "GET" && r.Method != "POST") {
		http.NotFound(w, r)
		return
	}
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || len(token) < 12 || len(token) > 256 {
		w.WriteHeader(401)
		return
	}
	s.mu.Lock()
	j := s.jobs[id]
	if j == nil || j.State != "pending" || time.Since(j.Started) > 95*time.Second {
		s.mu.Unlock()
		w.WriteHeader(204)
		return
	}
	jobID, node, project := j.ID, j.node, j.project
	s.mu.Unlock()
	select {
	case regionWorkers <- struct{}{}:
		defer func() { <-regionWorkers }()
	default:
		w.WriteHeader(429)
		return
	}
	if !verify(r.Context(), id, node, project, token) {
		w.WriteHeader(401)
		return
	}
	if r.Method == "GET" {
		response(w, 200, map[string]any{"id": jobID, "report_issues": true})
		return
	}
	var result struct {
		ID   string
		Rows []regionRow
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	dec.DisallowUnknownFields()
	if dec.Decode(&result) != nil || !errors.Is(dec.Decode(new(any)), io.EOF) || !validRegionRows(result.Rows) {
		w.WriteHeader(400)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	j = s.jobs[id]
	if result.ID != jobID || j == nil || j.ID != jobID || j.State != "pending" || time.Since(j.Started) > 95*time.Second {
		w.WriteHeader(409)
		return
	}
	now := time.Now().UTC()
	j.Rows = result.Rows
	j.Finished = &now
	j.State = "done"
	w.WriteHeader(204)
}
