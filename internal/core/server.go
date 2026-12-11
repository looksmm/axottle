// Package core is the independently buildable open Axottle entry point.
package core

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/looksmm/axottle/internal/secretstore"
	"io"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/looksmm/axottle/internal/applyreceipt"
	"github.com/looksmm/axottle/internal/authhttp"
	"github.com/looksmm/axottle/internal/enginebridge"
	"github.com/looksmm/axottle/internal/flowtools"
	"github.com/looksmm/axottle/internal/nativeengine"
	"github.com/looksmm/axottle/internal/nodediag"
	"github.com/looksmm/axottle/internal/pointjson"
	"github.com/looksmm/axottle/internal/version"
	"github.com/looksmm/axottle/packaging/agentupdates"
	"github.com/looksmm/axottle/packaging/nativeagent"
	"github.com/looksmm/axottle/packaging/siterecovery"
)

type Config struct {
	Secrets        *secretstore.Service
	SourceEngine   bool
	Version        string
	EngineSocket   string
	DatabaseURL    string
	StaticUIDir    string
	TrustedProxies []string
	Application    http.Handler
	Readiness      func(context.Context) error
}

type Server struct {
	healthPolls       healthPolls
	config            Config
	engine            *enginebridge.Client
	proxy             http.Handler
	trustedProxies    []netip.Prefix
	probeMu           sync.Mutex
	statusMu          sync.Mutex
	statusUntil       time.Time
	statusErr         error
	statusDatabase    bool
	verifiedSocket    os.FileInfo
	verifiedUntil     time.Time
	regionChecks      flowtools.RegionChecks
	localReality      flowtools.LocalReality
	listenerWorkers   nodediag.ListenerWorkers
	agentPolicies     flowtools.AgentPolicies
	pointJSON         *pointjson.Service
	database          *sql.DB
	agentPlane        *nativeengine.AgentPlane
	apiPlane          *nativeengine.APIPlane
	staticUI          *staticUIHandler
	maintenanceCancel context.CancelFunc
}

func New(cfg Config) (*Server, error) {
	if strings.TrimSpace(cfg.Version) == "" {
		return nil, fmt.Errorf("core version is required")
	}
	if cfg.SourceEngine && cfg.EngineSocket == "" {
		return nil, fmt.Errorf("source Engine requires a private socket")
	}
	s := &Server{config: cfg}
	dataDir := os.Getenv("AXOTTLE_DATA_DIR")
	if dataDir == "" {
		dataDir = "./data"
	}
	s.agentPolicies.Dir = filepath.Join(dataDir, "fork-agent-policies")
	var err error
	s.trustedProxies, err = parseTrustedProxies(cfg.TrustedProxies)
	if err != nil {
		return nil, err
	}
	if cfg.EngineSocket != "" {
		client, err := enginebridge.NewClient(cfg.EngineSocket)
		if err != nil {
			return nil, err
		}
		s.engine, s.proxy = client, client.Proxy()
		s.localReality.PostTask = client.PostJSON
	}
	if !cfg.SourceEngine && cfg.DatabaseURL != "" {
		s.database, err = sql.Open("pgx", cfg.DatabaseURL)
		if err != nil {
			if s.engine != nil {
				s.engine.Close()
			}
			return nil, err
		}
		s.database.SetMaxOpenConns(12)
		s.database.SetMaxIdleConns(3)
		s.database.SetConnMaxIdleTime(2 * time.Minute)
		s.localReality.Database = s.database
		s.localReality.Secrets = cfg.Secrets
		s.pointJSON = pointjson.New(s.database, cfg.Secrets)
		s.agentPlane = nativeengine.NewAgentPlane(s.database, func(ctx context.Context, taskID, kind, status string) {
			if status == "succeeded" && kind == "cert.issue" {
				flowtools.SyncCertStatusForTask(ctx, s.database, taskID)
			}
		})
		mCtx, mCancel := context.WithCancel(context.Background())
		s.maintenanceCancel = mCancel
		s.agentPlane.StartMaintenance(mCtx)
		s.apiPlane = nativeengine.NewAPIPlane(s.database, s.agentPlane)
		s.apiPlane.Secrets = cfg.Secrets
		s.apiPlane.HasEngine = s.engine != nil
		s.apiPlane.RolloutPolicy = &s.agentPolicies
		s.agentPolicies.Rollout = s.apiPlane.PollRollout
		s.localReality.PostTask = s.postJSON
		if s.engine != nil {
			s.engine.ApplyReceipt = applyreceipt.Store(s.database)
			s.engine.ApplyFailure = applyreceipt.FailureStore(s.database)
			s.engine.ActiveVersion = applyreceipt.ActiveVersionStore(s.database)
		}
		go func(db *sql.DB) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			flowtools.HealRecentCertStatuses(ctx, db)
		}(s.database)
	}
	if cfg.StaticUIDir != "" {
		s.staticUI = newStaticUIHandler(cfg.StaticUIDir)
	}
	return s, nil
}

func (s *Server) Close() {
	if s.maintenanceCancel != nil {
		s.maintenanceCancel()
	}
	s.pointJSON.Close()
	if s.database != nil {
		s.database.Close()
	}
	if s.engine != nil {
		s.engine.Close()
	}
}

func (s *Server) readJSON(r *http.Request, path string, out any) int {
	if s.apiPlane != nil {
		if code, ok := s.apiPlane.TryReadJSON(r, path, out); ok {
			return code
		}
	}
	if s.engine != nil {
		return s.engine.ReadJSON(r, path, out)
	}
	return http.StatusServiceUnavailable
}

func (s *Server) postJSON(r *http.Request, path string, body, out any) int {
	if s.apiPlane != nil {
		if code, ok := s.apiPlane.TryPostJSON(r, path, body, out); ok {
			return code
		}
	}
	if s.engine != nil {
		return s.engine.PostJSON(r, path, body, out)
	}
	return http.StatusServiceUnavailable
}

// HasActiveApply reports whether any proxied Flow apply is currently in flight.
func (s *Server) HasActiveApply() bool {
	return s.engine != nil && s.engine.HasActiveApply()
}

// A successful protocol handshake applies to this Unix listener. Public
// readiness still probes the service, and a replaced listener needs a new handshake.
func (s *Server) compatible(ctx context.Context) (error, bool) {
	if s.engine == nil || s.config.Readiness != nil {
		return s.readiness(ctx)
	}
	info, err := os.Stat(s.config.EngineSocket)
	if err != nil {
		return err, false
	}
	s.statusMu.Lock()
	valid := s.verifiedSocket != nil && os.SameFile(info, s.verifiedSocket)
	if !valid {
		if s.verifiedSocket != nil {
			s.engine.Close()
		}
		s.statusUntil = time.Time{}
		s.verifiedUntil = time.Time{}
	}
	reuse := valid && time.Now().Before(s.verifiedUntil)
	s.statusMu.Unlock()
	if reuse {
		return nil, false
	}
	return s.readiness(ctx)
}

// A single in-flight probe and a short TTL bound public readiness work.
func (s *Server) readiness(ctx context.Context) (error, bool) {
	s.probeMu.Lock()
	defer s.probeMu.Unlock()
	s.statusMu.Lock()
	if time.Now().Before(s.statusUntil) {
		err, database := s.statusErr, s.statusDatabase
		s.statusMu.Unlock()
		return err, database
	}
	s.statusMu.Unlock()
	// This probe is shared by other requests for its entire TTL. A browser
	// closing its own request must not publish a canceled result for everyone.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	var err error
	database := false
	var verified os.FileInfo
	var until time.Time
	if s.engine != nil {
		before, _ := os.Stat(s.config.EngineSocket)
		var id enginebridge.Identity
		id, err = s.engine.Identity(ctx)
		if err == nil {
			err = id.Validate(s.config.Version)
		}
		after, statErr := os.Stat(s.config.EngineSocket)
		verified = after
		if err == nil {
			if before == nil || statErr != nil || !os.SameFile(before, after) {
				err = fmt.Errorf("engine listener changed during handshake")
			} else {
				until = time.Now().Add(15 * time.Second)
			}
		}
	}
	if err == nil && s.config.Readiness != nil {
		err = s.config.Readiness(ctx)
		database = err != nil
	} else if err == nil && s.engine == nil && s.database != nil {
		err = s.database.PingContext(ctx)
		database = err != nil
	}
	s.statusMu.Lock()
	defer s.statusMu.Unlock()
	s.verifiedSocket, s.verifiedUntil = verified, until
	s.statusErr, s.statusDatabase = err, database
	s.statusUntil = time.Now().Add(time.Second)
	return err, database
}

// Only idempotent reads used to open the Flow canvas may wait for a
// transient handshake failure. No application request has been sent yet.
func flowPageRead(r *http.Request) bool {
	if r.Method != http.MethodGet || r.URL.RawPath != "" {
		return false
	}
	tail, ok := strings.CutPrefix(r.URL.Path, "/api/v1/connection-units/")
	if !ok {
		return r.URL.Path == "/api/v1/connection-units"
	}
	id, resource, _ := strings.Cut(tail, "/")
	return id != "" && (resource == "" || resource == "graph" || resource == "versions")
}

func transientIdentityError(err error) bool {
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrNotExist) ||
		errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, io.EOF)
}

// Refuse ambiguous paths before a downstream router can canonicalize them.
// Decode nested escapes only for validation; the original URL is forwarded.
func publicPathAllowed(u *url.URL) bool {
	p := u.EscapedPath()
	for i := 0; i < 8; i++ {
		decoded, err := url.PathUnescape(p)
		if err != nil {
			return false
		}
		canonical := path.Clean(decoded)
		if canonical == "/_axottle" || strings.HasPrefix(canonical, "/_axottle/") || strings.Contains(decoded, "\\") || strings.Contains(decoded, "//") {
			return false
		}
		for _, segment := range strings.Split(decoded, "/") {
			if segment == "." || segment == ".." {
				return false
			}
		}
		if decoded == p {
			return true
		}
		p = decoded
	}
	return false
}

func (s *Server) serveApplication(w http.ResponseWriter, request *http.Request) {
	// Forward only the scheme and peer already validated by proxyRequest.
	for _, key := range []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Real-IP", "X-Forwarded-Proto"} {
		request.Header.Del(key)
	}
	request.Header.Set("X-Forwarded-Proto", request.URL.Scheme)
	s.config.Application.ServeHTTP(w, request)
}

func commonAPIRoute(path string) bool {
	return path == "/api/v1/setup/admin" || path == "/api/v1/setup/status" ||
		path == "/api/v1/auth/login" || path == "/api/v1/auth/totp" || strings.HasPrefix(path, "/api/v1/auth/totp/") ||
		path == "/api/v1/auth/accounts" || strings.HasPrefix(path, "/api/v1/auth/accounts/")
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Internal routes are only reachable over the engine's socket, never via
	// the public proxy, including unrecognised future internal endpoints.
	request := s.proxyRequest(r)
	authhttp.SecurityHeaders(w, request.URL.Scheme == "https")
	if !publicPathAllowed(r.URL) {
		http.NotFound(w, r)
		return
	}
	if r.URL.Path == "/health" || r.URL.Path == "/api/v1/core/status" {
		err, database := s.readiness(r.Context())
		code, status := http.StatusOK, "ok"
		if database {
			code, status = http.StatusServiceUnavailable, "database_unavailable"
		}
		if err != nil {
			if code == http.StatusOK {
				code, status = http.StatusServiceUnavailable, "engine_unavailable"
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": status, "version": s.config.Version, "component": "axottle",
			"engine_configured": s.engine != nil,
			"native_engine":     s.apiPlane != nil,
		})
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions &&
		strings.HasPrefix(r.URL.Path, "/api/v1/") && r.URL.Path != "/api/v1/client-events" {
		s.healthPolls.invalidate()
		defer s.healthPolls.invalidate()
	}
	if s.config.SourceEngine {
		s.proxy.ServeHTTP(w, request)
		return
	}
	if r.URL.Path == "/install/looksmm-agent.sh" {
		nativeagent.Serve(w, r, flowtools.Build, version.CurrentCommit())
		return
	}
	if r.Method == http.MethodGet && (r.URL.Path == "/install/axottle-agent-linux-amd64" || r.URL.Path == "/install/axottle-agent-linux-arm64") {
		arch := strings.TrimPrefix(r.URL.Path, "/install/axottle-agent-linux-")
		target := "https://github.com/looksmm/axottle/releases/latest/download/looksmm-agent-linux-" + arch
		if flowtools.Build != "" && flowtools.Build != "dev" {
			target = "https://github.com/looksmm/axottle/releases/download/flow-" + flowtools.Build + "/looksmm-agent-linux-" + arch
		}
		http.Redirect(w, r, target, http.StatusFound)
		return
	}
	if r.URL.Path == "/install/axottle-agent-schedule.sh" {
		agentupdates.Serve(w, r)
		return
	}
	if r.URL.Path == "/axottle-assets/provider-icon" {
		serveProviderIcon(w, r)
		return
	}
	if r.URL.Path == "/axottle-assets/operations.css" {
		flowtools.Styles(w, r)
		return
	}
	if r.URL.Path == "/axottle-assets/flow-tools.js" {
		flowtools.Script(w, r)
		return
	}
	if s.agentPlane != nil && strings.HasPrefix(r.URL.Path, "/agent/v1/") {
		if r.URL.Path == "/agent/v1/tasks/poll" {
			_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(45 * time.Second))
		}
		if s.agentPlane.Handle(w, request) {
			return
		}
	}
	if s.engine == nil && (r.URL.Path == "/api/v1/backup-restore/status" || strings.HasPrefix(r.URL.Path, "/api/v1/backups/")) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "backup service unavailable"})
		return
	}
	if s.config.Application != nil && commonAPIRoute(r.URL.Path) {
		s.serveApplication(w, request)
		return
	}
	hasBackend := s.engine != nil || s.database != nil
	// The Settings card and the updater share the signed fork channel.
	if hasBackend && strings.HasPrefix(r.URL.Path, "/api/v1/panel/") && flowtools.PanelRoute(w, request, s.readJSON) {
		return
	}
	if s.apiPlane != nil && strings.HasPrefix(r.URL.Path, "/api/v1/") {
		if strings.HasSuffix(r.URL.Path, "/tasks/sync") {
			_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(3 * time.Minute))
		}
		if s.apiPlane.Handle(w, request) {
			return
		}
	}
	if hasBackend && strings.HasPrefix(r.URL.Path, "/agent-policy/v1/listener-worker/") {
		s.listenerWorkers.Serve(w, request, s.listenerWorkerIdentity)
		return
	}
	if hasBackend && strings.HasPrefix(r.URL.Path, "/agent-policy/v1/local-reality/") {
		s.localReality.Agent(w, request, flowtools.RegionVerifier(s.database))
		return
	}
	if hasBackend && strings.HasPrefix(r.URL.Path, "/api/v1/flow-tools/local-reality/") {
		s.localReality.Panel(w, request, s.readJSON)
		return
	}
	if hasBackend && strings.HasPrefix(r.URL.Path, "/agent-policy/v1/region/") {
		if s.apiPlane != nil && s.apiPlane.HandleRegionAgent(w, request) {
			return
		}
		s.regionChecks.Agent(w, request, flowtools.RegionVerifier(s.database))
		return
	}
	if hasBackend && strings.HasPrefix(r.URL.Path, "/api/v1/flow-tools/region/") {
		s.regionChecks.Panel(w, request, s.readJSON)
		return
	}
	if hasBackend && (strings.HasPrefix(r.URL.Path, "/agent-policy/v1/") || strings.HasPrefix(r.URL.Path, "/api/v1/flow-tools/agent-policy/")) {
		s.agentPolicies.Serve(w, request, s.readJSON)
		return
	}
	if hasBackend && strings.HasPrefix(r.URL.Path, "/api/v1/connection-units/") {
		if rest, ok := strings.CutPrefix(r.URL.Path, "/api/v1/connection-units/"); ok {
			parts := strings.Split(rest, "/")
			if len(parts) >= 2 && len(parts) <= 3 && parts[1] == "xray-json" {
				rewritten := request.Clone(request.Context())
				u := *request.URL
				if len(parts) == 2 {
					u.Path = "/api/v1/flow-tools/xray-json/" + parts[0]
				} else {
					u.Path = "/api/v1/flow-tools/xray-json/" + parts[0] + "/" + parts[2]
				}
				rewritten.URL = &u
				flowtools.PointJSON(w, rewritten, s.readJSON, s.pointJSON)
				return
			}
		}
	}
	if hasBackend && strings.HasPrefix(r.URL.Path, "/api/v1/flow-tools/") {
		if r.URL.Path == "/api/v1/flow-tools/node-directory" {
			flowtools.NodeDirectory(w, request, s.readJSON, s.database)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/v1/flow-tools/apply-outcome/") {
			var receipt applyreceipt.Reader
			if s.engine != nil {
				receipt = s.engine.ApplyReceipt
			} else if s.database != nil {
				receipt = applyreceipt.Store(s.database)
			}
			flowtools.ApplyOutcome(w, request, s.readJSON, receipt)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/v1/flow-tools/xray-json/") {
			flowtools.PointJSON(w, request, s.readJSON, s.pointJSON)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/v1/flow-tools/configurator/") {
			flowtools.FlowConfigurator(w, request, s.readJSON, s.database)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/v1/flow-tools/links/") {
			flowtools.Link(w, request, s.readJSON)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/v1/flow-tools/transit-dns/") {
			flowtools.TransitDNS(w, request, s.readJSON)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/v1/flow-tools/site-access/") {
			flowtools.SiteAccess(w, request, s.readJSON)
			return
		}
		if r.URL.Path == "/api/v1/flow-tools/update" {
			flowtools.Update(w, request, s.readJSON)
			return
		}
		http.NotFound(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/v1/node-diagnostics/") {
		if s.engine == nil && s.database == nil {
			http.Error(w, "Diagnostics require a connected Engine", http.StatusServiceUnavailable)
			return
		}
		if s.engine != nil {
			if err, _ := s.compatible(r.Context()); err != nil {
				w.Header().Set("X-Axottle-Gateway-Stage", "engine-identity")
				http.Error(w, "Axottle engine is unavailable or incompatible", http.StatusServiceUnavailable)
				return
			}
		}
		if node, ok := strings.CutSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/node-diagnostics/nodes/"), "/site-publication"); ok {
			nodediag.PublishSite(w, request, node, s.readJSON, s.postJSON)
			return
		}
		if node, ok := strings.CutSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/node-diagnostics/nodes/"), "/site-check"); ok {
			nodediag.CheckSite(w, request, node, s.readJSON)
			return
		}
		if !nodediag.Prepare(w, request) {
			return
		}
		if s.engine != nil {
			s.engine.ProjectedProxy(nodediag.Project).ServeHTTP(w, request)
			return
		}
		http.NotFound(w, r)
		return
	}
	if s.engine == nil {
		if flowtools.CompileResource(request) != "" && s.localReality.DirectCompile(w, request, s.readJSON) {
			return
		}
		if enginebridge.IsFlowApply(request) && s.database != nil {
			_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(9 * time.Minute))
			s.localReality.SharedTransitApply(w, request, s.readJSON, http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
				http.Error(rw, "Unsupported Flow topology in standalone mode", http.StatusNotImplemented)
			}))
			return
		}
		if s.staticUI != nil && !strings.HasPrefix(r.URL.Path, "/api/") && !strings.HasPrefix(r.URL.Path, "/agent/") {
			s.staticUI.ServeHTTP(w, request)
			return
		}
		if s.config.Application != nil {
			s.serveApplication(w, request)
			return
		}
		if (s.apiPlane != nil || s.agentPlane != nil) && (strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/agent/")) {
			log.Printf("[native-engine] unhandled %s %s", r.Method, r.URL.Path)
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Header().Set("X-Axottle-Engine", "native-go")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"not found"}`))
			return
		}
		http.Error(w, "Axottle core is running; the engine is not configured", http.StatusServiceUnavailable)
		return
	}
	err, _ := s.compatible(r.Context())
	apply := enginebridge.IsFlowApply(request)
	if err != nil && (flowtools.Document(request) || flowPageRead(request)) && transientIdentityError(err) {
		// A freshly restarted Engine may not have bound its Unix socket yet.
		// Retry only the handshake. The page request has not been forwarded.
		select {
		case <-time.After(1100 * time.Millisecond):
			err, _ = s.compatible(request.Context())
		case <-request.Context().Done():
			return
		}
		if transientIdentityError(err) {
			w.Header().Set("Retry-After", "2")
		}
	}
	if apply && errors.Is(err, context.DeadlineExceeded) {
		// Only the read-only identity check is retried, before dispatch.
		select {
		case <-time.After(time.Second):
			err, _ = s.readiness(r.Context())
		case <-r.Context().Done():
			return
		}
	}
	if err != nil {
		if apply {
			w.Header().Set("X-Axottle-Apply-State", "not-forwarded")
			log.Printf("flow apply not forwarded: Engine readiness: %v", err)
		}
		w.Header().Set("X-Axottle-Gateway-Stage", "engine-identity")
		http.Error(w, "Axottle engine is unavailable or incompatible", http.StatusServiceUnavailable)
		return
	}
	if isBadgeRead(request) {
		request.Header.Del(healthPollHeader)
		s.serveHealthPoll(w, request)
		return
	}
	if s.listenerWorkers.Poll(request) {
		request.Header.Set("Accept-Encoding", "identity")
		s.engine.ProjectedProxy(func(resp *http.Response) error { return s.listenerWorkers.Forward(request, resp) }).ServeHTTP(w, request)
		return
	}
	if node := nodediag.AddressInventoryNode(request); node != "" {
		request.Header.Set("Accept-Encoding", "identity")
		for _, k := range []string{"If-Modified-Since", "If-None-Match", "Range"} {
			request.Header.Del(k)
		}
		s.engine.ProjectedProxy(func(resp *http.Response) error {
			return nodediag.ProjectAddressInventory(node, resp)
		}).ServeHTTP(w, request)
		return
	}
	if nodediag.TaskView(request) {
		request.Header.Set("Accept-Encoding", "identity")
		request.Header.Del("If-None-Match")
		request.Header.Del("If-Modified-Since")
		request.Header.Del("Range")
		s.engine.ProjectedProxy(nodediag.TaskHistory).ServeHTTP(w, request)
		return
	}
	if apply {
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(9 * time.Minute))
		fallback := http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
			if req.Header.Get(flowtools.LocalProofHeader) != "" {
				s.localReality.Apply(rw, req, s.readJSON, s.proxy)
				return
			}
			if s.localReality.ApplyPreview(rw, req, s.readJSON, s.proxy) {
				return
			}
			s.proxy.ServeHTTP(rw, req)
		})
		s.localReality.SharedTransitApply(w, request, s.readJSON, fallback)
		return
	}
	if flowtools.CompileResource(request) != "" {
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(4 * time.Minute))
		request.Header.Set("Accept-Encoding", "identity")
		for _, k := range []string{"If-None-Match", "If-Modified-Since", "Range"} {
			request.Header.Del(k)
		}
		if s.localReality.DirectCompile(w, request, s.readJSON) {
			return
		}
		s.engine.ProjectedProxy(func(resp *http.Response) error {
			return s.localReality.CompileResponse(request, resp, s.readJSON)
		}).ServeHTTP(w, request)
		return
	}
	if request.Method == http.MethodPost && request.URL.Path == "/api/v1/nodes" {
		flowtools.AdjustNewNodeInstallRequest(request)
	}
	if taskID := flowtools.AgentTaskResultID(request); taskID != "" && s.database != nil {
		s.engine.ProjectedProxy(func(resp *http.Response) error {
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				go func(db *sql.DB, id string) {
					ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					defer cancel()
					flowtools.SyncCertStatusForTask(ctx, db, id)
				}(s.database, taskID)
			}
			return nil
		}).ServeHTTP(w, request)
		return
	}
	if request.Method == "GET" && request.URL.Path == "/install/axottle-agent.sh" {
		request.Header.Set("Accept-Encoding", "identity")
		request.Header.Del("If-None-Match")
		request.Header.Del("If-Modified-Since")
		request.Header.Del("Range")
		s.engine.ProjectedProxy(siterecovery.Installer).ServeHTTP(w, request)
		return
	}
	if existing := nodediag.ExistingNode(request); existing != "" {
		s.engine.ProjectedProxy(func(resp *http.Response) error {
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				nodediag.FollowExisting(request, existing, s.engine.ReadJSON, s.engine.PostJSON)
			}
			return nil
		}).ServeHTTP(w, request)
		return
	}
	node, deployment := nodediag.InstallNode(request), nodediag.InstallDeployment(request)
	if node != "" || deployment != "" {
		request.Header.Set("Accept-Encoding", "identity")
		started := time.Now()
		s.engine.ProjectedProxy(func(resp *http.Response) error {
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				if node == "" {
					node = nodediag.DeploymentNode(request, deployment, s.engine.ReadJSON)
				}
				if node != "" {
					resp.Header.Set("X-Axottle-Site-Node", node)
					nodediag.FollowInstall(request, node, nodediag.ScheduledSiteTask(resp), started, s.engine.ReadJSON, s.engine.PostEmptyJSON, s.engine.PostJSON)
				}
			}
			return nil
		}).ServeHTTP(w, request)
		return
	}
	if request.Method == "GET" && providerChunk(request.URL.Path) {
		request.Header.Set("Accept-Encoding", "identity")
		request.Header.Del("If-None-Match")
		request.Header.Del("If-Modified-Since")
		s.engine.ProjectedProxy(projectProviderChunk).ServeHTTP(w, request)
		return
	}
	if flowtools.Document(request) {
		wantGzip := flowtools.AcceptsGzip(request)
		request.Header.Set("Accept-Encoding", "identity")
		request.Header.Del("If-None-Match")
		request.Header.Del("If-Modified-Since")
		s.engine.ProjectedProxy(flowtools.InjectEncoded(wantGzip)).ServeHTTP(w, request)
		return
	}
	if request.Method == "DELETE" {
		parts := strings.Split(strings.Trim(request.URL.Path, "/"), "/")
		if len(parts) >= 4 && parts[0] == "api" && parts[1] == "v1" && ((parts[2] == "nodes" && (len(parts) == 4 || len(parts) == 5 && parts[4] == "agent")) || (parts[2] == "projects" && len(parts) == 4)) {
			s.engine.ProjectedProxy(func(resp *http.Response) error {
				if resp.StatusCode >= 200 && resp.StatusCode < 300 {
					if parts[2] == "projects" {
						s.agentPolicies.Revoke(parts[3], "")
					} else {
						s.agentPolicies.Revoke(request.Header.Get("X-Axottle-Project"), parts[3])
					}
				}
				return nil
			}).ServeHTTP(w, request)
			return
		}
	}
	if flowtools.GraphWrite(w, request, s.engine.ReadJSON, s.proxy) {
		return
	}
	s.proxy.ServeHTTP(w, request)
}
