package enginebridge

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/looksmm/axottle/internal/applyreceipt"
)

const receiptHeader = "X-Axottle-Apply-Receipt"

type applyContextKey struct{}
type verifiedLocalApplyKey struct{}

// WithVerifiedLocalApply marks an apply request whose force_apply flag was set
// internally by Core after verifying node-local REALITY targets, allowing
// version-based receipt recovery if Engine closes the socket on write timeout.
func WithVerifiedLocalApply(ctx context.Context) context.Context {
	return context.WithValue(ctx, verifiedLocalApplyKey{}, true)
}

func isVerifiedLocalApply(ctx context.Context) bool {
	v, _ := ctx.Value(verifiedLocalApplyKey{}).(bool)
	return v
}

type flowState struct {
	ID      string
	Project string `json:"project_id"`
	Active  string `json:"active_version_id"`
	Draft   string `json:"draft_version_id"`
	State   struct {
		Applied struct {
			Transition string `json:"transition"`
		} `json:"applied"`
	} `json:"state"`
}

type applyAttempt struct {
	mode, id, flow, revision string
	before                   flowState
	start                    time.Time
}

// A tab loaded before the fork's receipt support sends an ordinary same-origin
// session request. Enrol it at dispatch, even if the editor never ran our JS.
func editorMode(r *http.Request) string {
	switch r.Header.Get(receiptHeader) {
	case "1", "2":
		return r.Header.Get(receiptHeader)
	}
	if r.Header.Get("Cookie") == "" {
		return ""
	}
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" {
		return ""
	}
	scheme := r.URL.Scheme
	if scheme == "" {
		scheme = "http"
		if r.TLS != nil {
			scheme = "https"
		}
	}
	origin := r.Header.Get("Origin")
	if origin == scheme+"://"+r.Host || (origin == "" && r.Header.Get("Sec-Fetch-Site") == "same-origin") {
		return "legacy"
	}
	return ""
}

// Older Engines may assign an internal request ID. For ordinary saves retain
// the submitted revision, without changing, truncating or logging the body.
func ordinaryRevision(r *http.Request) string {
	const limit = 16 << 10
	if r.Body == nil || r.ContentLength == 0 || r.ContentLength > limit {
		return ""
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	r.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(body), r.Body), r.Body}
	if err != nil || len(body) > limit || (r.ContentLength >= 0 && int64(len(body)) != r.ContentLength) {
		return ""
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(body, &fields) != nil {
		return ""
	}
	var plan, revision string
	for k, value := range fields {
		switch k {
		case "expected_compile_plan_id":
			if json.Unmarshal(value, &plan) != nil {
				return ""
			}
		case "expected_compile_revision":
			if json.Unmarshal(value, &revision) != nil {
				return ""
			}
		case "enable_remnawave_serve_json_at_base_subscription", "force_recreate_remnawave_resources", "confirm_unresolved_dns":
			if string(value) != "false" {
				return ""
			}
		case "force_apply":
			if string(value) != "false" && !(string(value) == "true" && isVerifiedLocalApply(r.Context())) {
				return ""
			}
		default:
			return ""
		}
	}
	if plan == "" {
		return ""
	}
	return revision
}

func (c *Client) prepareApply(r *http.Request, a *applyAttempt) *http.Request {
	mode := editorMode(r)
	if mode == "" || c.ApplyReceipt == nil {
		return r
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return r
	}
	r = r.Clone(r.Context())
	a.mode, a.id, a.start = mode, "axo-apply-"+hex.EncodeToString(id[:]), time.Now()
	r.Header.Set("X-Request-ID", a.id)
	a.revision = ordinaryRevision(r)
	if a.revision != "" {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		c.ReadJSON(r.WithContext(ctx), "/api/v1/connection-units/"+a.flow, &a.before)
		cancel()
	}
	return r.WithContext(context.WithValue(r.Context(), applyContextKey{}, a))
}

// A version match describes one ordinary save. A second apply crossing
// this proxy invalidates version-only inference for both requests. Exact
// request-ID receipts are still safe to use in that case.
type applyGroup struct {
	inFlight int
	overlap  bool
}

func (c *Client) trackApply(flow string) func() {
	c.applyMu.Lock()
	if c.activeApplies == nil {
		c.activeApplies = make(map[string]*applyGroup)
	}
	group := c.activeApplies[flow]
	if group == nil {
		group = &applyGroup{}
		c.activeApplies[flow] = group
	}
	group.inFlight++
	if group.inFlight > 1 {
		group.overlap = true
	}
	c.applyMu.Unlock()
	return func() {
		c.applyMu.Lock()
		defer c.applyMu.Unlock()
		group.inFlight--
		if group.inFlight == 0 {
			delete(c.activeApplies, flow)
		}
	}
}

func (c *Client) overlapped(a *applyAttempt) bool {
	c.applyMu.Lock()
	defer c.applyMu.Unlock()
	group := c.activeApplies[a.flow]
	return group == nil || group.overlap
}

// HasActiveApply reports whether any Flow apply request is currently in flight.
func (c *Client) HasActiveApply() bool {
	c.applyMu.Lock()
	defer c.applyMu.Unlock()
	return len(c.activeApplies) > 0
}

func (a *applyAttempt) reply(out *applyreceipt.Result) (int, []byte) {
	// flow-15 renders its warning from a structured 409. Older tabs and the
	// current editor consume the same successful status as the native Engine
	// for a committed version. The body retains the partial outcome.
	if a.mode == "1" && out.Status == "partial" {
		body, _ := json.Marshal(map[string]any{"code": "flow.apply_partial", "message": "Версия записана. Часть проверок Flow не прошла.", "result": out})
		return http.StatusConflict, body
	}
	body, _ := json.Marshal(out)
	return http.StatusOK, body
}

func (a *applyAttempt) lookupCommittedVersion(c *Client, r *http.Request, u flowState) (id string, number int, plan string, ok bool) {
	if c.overlapped(a) || a.revision == "" || a.before.ID != u.ID || a.before.Project != u.Project || a.before.Draft == "" ||
		u.Active == "" || a.before.Active == u.Active {
		return "", 0, "", false
	}
	var version struct {
		ID      string
		Number  int    `json:"version_number"`
		Bundle  string `json:"bundle_id"`
		Plan    string `json:"compile_plan_id"`
		Status  string
		Actor   string    `json:"created_by"`
		Applied time.Time `json:"applied_at"`
		Model   struct {
			Revision string `json:"compile_revision"`
			Source   string `json:"source_draft_version_id"`
		} `json:"normalized_model"`
	}
	if c.ReadJSON(r, "/api/v1/connection-units/"+a.flow+"/versions/"+u.Active, &version) != 200 ||
		version.ID != u.Active || version.Bundle != a.flow || version.Status != "applied" || version.Actor == "" ||
		version.Plan == "" || version.Applied.Before(a.start) || version.Model.Source != a.before.Draft || version.Model.Revision != a.revision {
		return "", 0, "", false
	}
	var user struct{ Username string }
	if c.ReadJSON(r, "/api/v1/auth/me", &user) != 200 || user.Username != version.Actor {
		return "", 0, "", false
	}
	if c.overlapped(a) {
		return "", 0, "", false
	}
	return u.Active, version.Number, version.Plan, true
}

func (a *applyAttempt) matchedVersion(c *Client, r *http.Request, u flowState) *applyreceipt.Result {
	versionID, _, planID, ok := a.lookupCommittedVersion(c, r, u)
	if !ok {
		return nil
	}
	out, err := c.ApplyReceipt(r.Context(), u.Project, a.flow, "", versionID)
	if err != nil || out == nil || out.Version != versionID || out.Plan != planID || c.overlapped(a) {
		return nil
	}
	return out
}

// committedResult returns the audit receipt if already recorded, or a verified
// applied summary once Engine has committed the new active version and is only
// spending extra time in background post-apply checks.
func (a *applyAttempt) committedResult(c *Client, r *http.Request, u flowState) *applyreceipt.Result {
	versionID, number, planID, ok := a.lookupCommittedVersion(c, r, u)
	if !ok {
		return nil
	}
	if out, err := c.ApplyReceipt(r.Context(), u.Project, a.flow, "", versionID); err == nil && out != nil && out.Version == versionID && out.Plan == planID {
		return out
	}
	return &applyreceipt.Result{
		Status:  "applied",
		Version: versionID,
		Number:  number,
		Plan:    planID,
		Health:  "checking",
	}
}

func (a *applyAttempt) readFlow(c *Client, r *http.Request) (flowState, bool) {
	var u flowState
	code := c.ReadJSON(r, "/api/v1/connection-units/"+a.flow, &u)
	wanted := r.Header.Get("X-Axottle-Project")
	return u, code == 200 && u.ID == a.flow && u.Project != "" && (wanted == "" || wanted == u.Project)
}

func (c *Client) projectApplyResult(resp *http.Response) {
	r := resp.Request
	if r == nil || resp.StatusCode != 200 {
		return
	}
	a, _ := r.Context().Value(applyContextKey{}).(*applyAttempt)
	if a == nil || a.mode == "legacy" {
		return
	} // retain the original successful native reply
	ctx, cancel := context.WithTimeout(r.Context(), time.Second)
	defer cancel()
	project := r.Header.Get("X-Axottle-Project")
	if project == "" {
		project = a.before.Project
	}
	out, err := c.ApplyReceipt(ctx, project, a.flow, a.id, "")
	if err == nil && out == nil && a.revision != "" {
		read := readerRequest(r, ctx)
		if u, ok := a.readFlow(c, read); ok {
			out = a.matchedVersion(c, read, u)
		}
	}
	if err != nil || out == nil || out.Status != "partial" {
		return
	}
	if a.mode == "2" {
		// Native callers may use fields in the original successful response.
		// Attach the bounded warning separately when that response survived.
		warning, _ := json.Marshal(out)
		if len(warning) <= 3072 {
			resp.Header.Set(receiptHeader, "verified")
			resp.Header.Set("X-Axottle-Apply-Warning", string(warning))
			resp.Header.Set("Cache-Control", "private, no-store")
			return
		}
	}
	code, body := a.reply(out)
	resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.StatusCode = code
	resp.Status = strconv.Itoa(code) + " " + http.StatusText(code)
	resp.ContentLength = int64(len(body))
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
	resp.Header.Del("Content-Encoding")
	resp.Header.Set("Content-Type", "application/json")
	resp.Header.Set("Cache-Control", "private, no-store")
	resp.Header.Set(receiptHeader, "verified")
}

// ReverseProxy's error and response callbacks receive the outward Unix
// request. Restore the verified public scheme for same-session readback.
func readerRequest(r *http.Request, ctx context.Context) *http.Request {
	r = r.Clone(ctx)
	if r.Header.Get("X-Forwarded-Proto") == "https" {
		r.URL.Scheme = "https"
	}
	return r
}

func (c *Client) recoverApply(w http.ResponseWriter, r *http.Request) bool {
	a, _ := r.Context().Value(applyContextKey{}).(*applyAttempt)
	if a == nil {
		return false
	}
	// If Engine closed the Unix socket at its internal WriteTimeout (~120s)
	// while still finishing the apply in the background, wait up to 45s while
	// state.applied.transition reports "applying" (or return immediately once
	// the new active version is committed).
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	r = readerRequest(r, ctx)
	u, ok := a.readFlow(c, r)
	if !ok {
		log.Printf("flow apply receipt unavailable: flow=%s editor=%s stage=flow-access elapsed=%s", a.flow, a.mode, time.Since(a.start).Round(time.Millisecond))
		return false
	}
	idleChecks := 0
	for {
		out, err := c.ApplyReceipt(ctx, u.Project, a.flow, a.id, "")
		if err != nil {
			log.Printf("flow apply receipt unavailable: flow=%s editor=%s stage=audit-read elapsed=%s", a.flow, a.mode, time.Since(a.start).Round(time.Millisecond))
			return false
		}
		match := "request"
		stillApplying := u.State.Applied.Transition == "applying"
		if out == nil && stillApplying && u.Active != "" && u.Active != a.before.Active {
			out = a.committedResult(c, r, u)
			match = "committed"
		}
		if out == nil && !stillApplying && idleChecks == 2 {
			out = a.matchedVersion(c, r, u)
			match = "version"
		}
		if out != nil {
			code, body := a.reply(out)
			w.Header().Set(receiptHeader, "verified")
			w.Header().Set("Cache-Control", "private, no-store")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(code)
			_, _ = w.Write(body)
			log.Printf("flow apply receipt: flow=%s editor=%s match=%s version=%d outcome=%s elapsed=%s", a.flow, a.mode, match, out.Number, out.Status, time.Since(a.start).Round(time.Millisecond))
			return true
		}
		if !stillApplying {
			if c.ApplyFailure != nil && a.id != "" {
				if fail, fErr := c.ApplyFailure(ctx, u.Project, a.flow, a.id); fErr == nil && fail != nil {
					body, _ := json.Marshal(fail)
					w.Header().Set(receiptHeader, "verified-failure")
					w.Header().Set("Cache-Control", "private, no-store")
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(fail.HTTPStatus)
					_, _ = w.Write(body)
					log.Printf("flow apply failure receipt: flow=%s editor=%s status=%d code=%s elapsed=%s", a.flow, a.mode, fail.HTTPStatus, fail.Code, time.Since(a.start).Round(time.Millisecond))
					return true
				}
			}
			idleChecks++
			if idleChecks >= 3 {
				break
			}
		}
		wait := 250 * time.Millisecond
		if stillApplying {
			wait = 1500 * time.Millisecond
		}
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			log.Printf("flow apply receipt unavailable: flow=%s editor=%s stage=timeout transition=%q active=%q elapsed=%s", a.flow, a.mode, u.State.Applied.Transition, u.Active, time.Since(a.start).Round(time.Millisecond))
			return false
		}
		if stillApplying {
			if fresh, freshOK := a.readFlow(c, r); freshOK {
				u = fresh
			}
		}
	}
	log.Printf("flow apply receipt unavailable: flow=%s editor=%s stage=no-final-match transition=%q active=%q elapsed=%s", a.flow, a.mode, u.State.Applied.Transition, u.Active, time.Since(a.start).Round(time.Millisecond))
	return false
}
