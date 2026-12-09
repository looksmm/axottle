package enginebridge

import (
	"context"
	"errors"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"
)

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
			log.Print("flow apply: Engine returned HTTP 503")
		}
		return ordinary.ModifyResponse(resp)
	}
	apply.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		if !errors.Is(err, context.Canceled) {
			if c.recoverApply(w, r) {
				return
			}
			log.Printf("flow apply: Engine response unavailable: %v", err)
		}
		w.Header().Set("X-Axottle-Apply-State", "unconfirmed")
		ordinary.ErrorHandler(w, r, err)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if IsFlowApply(r) {
			// Register before the preflight read so overlaps during that read
			// count as well. Native API clients also count for the lifetime of the request.
			slot := &applyAttempt{flow: strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/connection-units/"), "/apply")}
			finish := c.trackApply(slot.flow)
			defer finish()
			r = c.prepareApply(r, slot)
			_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(c.applyTransport.ResponseHeaderTimeout + 30*time.Second))
			apply.ServeHTTP(w, r)
			return
		}
		ordinary.ServeHTTP(w, r)
	})
}
