package enginebridge

import (
	"context"
	"errors"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"
)

// fastCommitGrace controls how long to wait before polling for an early
// version commit and how long to give Engine to finish natively after commit.
// Tunable in tests.
var (
	fastCommitInitialDelay = 6 * time.Second
	fastCommitPollInterval = 2 * time.Second
	fastCommitGracePeriod  = 3 * time.Second
)

type gatedResponseWriter struct {
	mu      sync.Mutex
	w       http.ResponseWriter
	claimed bool
	byWatch bool
	hdr     http.Header
}

func newGatedResponseWriter(w http.ResponseWriter) *gatedResponseWriter {
	return &gatedResponseWriter{w: w, hdr: make(http.Header)}
}

func (g *gatedResponseWriter) claimProxy() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.claimed {
		return !g.byWatch
	}
	g.claimed = true
	g.byWatch = false
	for k, v := range g.hdr {
		g.w.Header()[k] = append([]string(nil), v...)
	}
	return true
}

func (g *gatedResponseWriter) claimWatch() (http.ResponseWriter, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.claimed {
		return nil, false
	}
	g.claimed = true
	g.byWatch = true
	return g.w, true
}

func (g *gatedResponseWriter) Header() http.Header {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.claimed && !g.byWatch {
		return g.w.Header()
	}
	return g.hdr
}

func (g *gatedResponseWriter) WriteHeader(code int) {
	if g.claimProxy() {
		g.w.WriteHeader(code)
	}
}

func (g *gatedResponseWriter) Write(p []byte) (int, error) {
	if g.claimProxy() {
		return g.w.Write(p)
	}
	return len(p), nil
}

func (g *gatedResponseWriter) Flush() {
	g.mu.Lock()
	ok := g.claimed && !g.byWatch
	g.mu.Unlock()
	if ok {
		if f, ok := g.w.(http.Flusher); ok {
			f.Flush()
		}
	}
}

// Keep a bounded number of copy buffers between proxied requests and streams.
type copyBuffers chan []byte

func (p copyBuffers) Get() []byte {
	select {
	case b := <-p:
		return b
	default:
		return make([]byte, 32<<10)
	}
}

func (p copyBuffers) Put(b []byte) {
	select {
	case p <- b:
	default:
	}
}

var proxyBuffers = make(copyBuffers, 8)

// Proxy keeps the original Host, URL, cookies and streaming responses. Only the
// trusted core constructs forwarding headers; the engine performs all of its
// existing session, project and module permission checks.
func (c *Client) Proxy() http.Handler {
	return c.ProjectedProxy(nil)
}

func IsFlowApply(r *http.Request) bool {
	path, ok := strings.CutPrefix(r.URL.EscapedPath(), "/api/v1/connection-units/")
	id, action, split := strings.Cut(path, "/")
	return r.Method == http.MethodPost && ok && split && id != "" && !strings.Contains(id, "%") && action == "apply"
}

// ProjectedProxy applies an optional response projection after Engine authorization.
func (c *Client) ProjectedProxy(project func(*http.Response) error) http.Handler {
	target := &url.URL{Scheme: "http", Host: "engine"}
	ordinary := &httputil.ReverseProxy{
		Transport:  c.transport,
		BufferPool: proxyBuffers,
		ModifyResponse: func(resp *http.Response) error {
			if resp.StatusCode == 502 || resp.StatusCode == 503 || resp.StatusCode == 504 {
				resp.Header.Set("X-Axottle-Gateway-Stage", "engine-response")
			}
			if project != nil {
				return project(resp)
			}
			return nil
		},
		FlushInterval: -1,
		Rewrite: func(p *httputil.ProxyRequest) {
			p.SetURL(target)
			p.Out.Host = p.In.Host
			p.Out.Header.Del("X-Real-IP")
			p.Out.Header.Del("Forwarded")
			p.SetXForwarded()
			if scheme := p.In.URL.Scheme; scheme == "http" || scheme == "https" {
				p.Out.Header.Set("X-Forwarded-Proto", scheme)
			}
			p.Out.Header.Set(PeerHeader, p.In.RemoteAddr)
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			w.Header().Set("X-Axottle-Gateway-Stage", "engine-transport")
			http.Error(w, "Axottle engine is unavailable", http.StatusServiceUnavailable)
		},
	}
	// Applying a Flow waits on several remote agents before Engine commits its
	// active revision. Canceling the request between those steps leaves drift.
	apply := *ordinary
	apply.Transport = c.applyTransport
	apply.ModifyResponse = func(resp *http.Response) error {
		c.projectApplyResult(resp)
		if resp.StatusCode == http.StatusServiceUnavailable {
			log.Printf("flow apply: Engine returned HTTP 503 (%s)", resp.Request.URL.Path)
		}
		return ordinary.ModifyResponse(resp)
	}
	apply.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		if gw, ok := w.(*gatedResponseWriter); ok {
			gw.mu.Lock()
			alreadyHandled := gw.claimed && gw.byWatch
			gw.mu.Unlock()
			if alreadyHandled {
				return
			}
		}
		if !errors.Is(err, context.Canceled) {
			if c.recoverApply(w, r) {
				return
			}
			log.Printf("flow apply: Engine response unavailable: path=%s err=%v", r.URL.Path, err)
		}
		w.Header().Set("X-Axottle-Apply-State", "unconfirmed")
		ordinary.ErrorHandler(w, r, err)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if IsFlowApply(r) {
			started := time.Now()
			// Register before the preflight read so overlaps during that read
			// count as well. Native API clients also count for the lifetime of the request.
			slot := &applyAttempt{flow: strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/connection-units/"), "/apply")}
			finish := c.trackApply(slot.flow)
			r = c.prepareApply(r, slot)
			_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(c.applyTransport.ResponseHeaderTimeout + 30*time.Second))
			if slot.revision == "" || c.ApplyReceipt == nil || slot.mode == "" || slot.mode == "legacy" {
				defer finish()
				apply.ServeHTTP(w, r)
				log.Printf("flow apply finished: flow=%s elapsed=%s", slot.flow, time.Since(started).Round(time.Millisecond))
				return
			}
			gw := newGatedResponseWriter(w)
			proxyDone := make(chan struct{})
			watchDone := make(chan struct{})
			// Keep Engine's apply running to completion even if fast-commit
			// replies to the browser early once the active version is committed.
			bgCtx, bgCancel := context.WithTimeout(context.WithoutCancel(r.Context()), c.applyTransport.ResponseHeaderTimeout)
			engineReq := r.Clone(bgCtx)
			go func() {
				defer func() {
					bgCancel()
					finish()
					close(proxyDone)
				}()
				apply.ServeHTTP(gw, engineReq)
			}()
			initialDelay, pollInterval, gracePeriod := fastCommitInitialDelay, fastCommitPollInterval, fastCommitGracePeriod
			go func() {
				defer close(watchDone)
				timer := time.NewTimer(initialDelay)
				defer timer.Stop()
				for {
					select {
					case <-proxyDone:
						return
					case <-r.Context().Done():
						return
					case <-timer.C:
					}
					probeCtx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
					var (
						u       flowState
						changed bool
					)
					if c.ActiveVersion != nil && slot.before.Project != "" {
						active, ok := c.ActiveVersion(probeCtx, slot.before.Project, slot.flow)
						changed = ok && active != "" && active != slot.before.Active
					} else {
						probeReq := readerRequest(r, probeCtx)
						var ok bool
						u, ok = slot.readFlow(c, probeReq)
						changed = ok && u.Active != "" && u.Active != slot.before.Active
					}
					if changed {
						// Give Engine a brief grace period to return its native reply.
						cancel()
						grace := time.NewTimer(gracePeriod)
						select {
						case <-proxyDone:
							grace.Stop()
							return
						case <-r.Context().Done():
							grace.Stop()
							return
						case <-grace.C:
						}
						verifyCtx, vCancel := context.WithTimeout(r.Context(), 5*time.Second)
						verifyReq := readerRequest(r, verifyCtx)
						if fresh, freshOK := slot.readFlow(c, verifyReq); freshOK {
							u = fresh
						}
						out := slot.committedResult(c, verifyReq, u)
						vCancel()
						if out != nil {
							if realW, claimed := gw.claimWatch(); claimed {
								code, body := slot.reply(out)
								realW.Header().Set(receiptHeader, "verified")
								realW.Header().Set("Cache-Control", "private, no-store")
								realW.Header().Set("Content-Type", "application/json")
								realW.WriteHeader(code)
								_, _ = realW.Write(body)
								log.Printf("flow apply fast-commit: flow=%s version=%d status=%s elapsed=%s", slot.flow, out.Number, out.Status, time.Since(started).Round(time.Millisecond))
							}
							return
						}
					} else {
						cancel()
					}
					timer.Reset(pollInterval)
				}
			}()
			select {
			case <-proxyDone:
				<-watchDone
				log.Printf("flow apply finished: flow=%s elapsed=%s", slot.flow, time.Since(started).Round(time.Millisecond))
			case <-watchDone:
				// If watcher exited without claiming (e.g. client canceled), wait for proxy or return.
				gw.mu.Lock()
				claimedByWatch := gw.claimed && gw.byWatch
				gw.mu.Unlock()
				if !claimedByWatch {
					select {
					case <-proxyDone:
					case <-r.Context().Done():
					}
				}
			}
			return
		}
		ordinary.ServeHTTP(w, r)
	})
}
