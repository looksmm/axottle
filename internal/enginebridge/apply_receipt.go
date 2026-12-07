package enginebridge

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/looksmm/axottle/internal/applyreceipt"
)

const receiptHeader = "X-Axottle-Apply-Receipt"

func stampApply(r *http.Request) bool {
	if r.Header.Get(receiptHeader) != "1" || r.Header.Get("X-Axottle-Project") == "" {
		return false
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return false
	}
	// Never correlate a write with an ID supplied by the browser.
	r.Header.Set("X-Request-ID", "axo-apply-"+hex.EncodeToString(id[:]))
	return true
}

func partialReply(out *applyreceipt.Result) []byte {
	body, _ := json.Marshal(struct {
		Code    string               `json:"code"`
		Message string               `json:"message"`
		Result  *applyreceipt.Result `json:"result"`
	}{"flow.apply_partial", "Версия записана. Часть проверок Flow не прошла.", out})
	return body
}

func (c *Client) lookupRequest(ctx context.Context, r *http.Request) (*applyreceipt.Result, error) {
	flow := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/connection-units/"), "/apply")
	return c.ApplyReceipt(ctx, r.Header.Get("X-Axottle-Project"), flow, r.Header.Get("X-Request-ID"), "")
}

// Older Engine builds can also send HTTP 200 for a partial result. Only the
// opt-in editor requests the explicit warning and can render its receipt.
func (c *Client) projectApplyResult(resp *http.Response) {
	r := resp.Request
	if resp.StatusCode != 200 || r == nil || r.Header.Get(receiptHeader) != "1" || c.ApplyReceipt == nil {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Second)
	defer cancel()
	out, err := c.lookupRequest(ctx, r)
	if err != nil || out == nil || out.Status != "partial" {
		return
	}
	body := partialReply(out)
	resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.StatusCode = http.StatusConflict
	resp.Status = "409 Conflict"
	resp.ContentLength = int64(len(body))
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
	resp.Header.Del("Content-Encoding")
	resp.Header.Set("Content-Type", "application/json")
	resp.Header.Set("Cache-Control", "private, no-store")
	resp.Header.Set(receiptHeader, "verified")
}

// The signed Engine can finish an apply and close its HTTP connection before
// the result reaches Core. Read its final audit event as the same operator.
// Reading the journal never dispatches another apply or grants audit access.
func (c *Client) recoverApply(w http.ResponseWriter, r *http.Request) bool {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	r = r.WithContext(ctx)
	flow := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/connection-units/"), "/apply")
	project := r.Header.Get("X-Axottle-Project")
	if c.ApplyReceipt == nil || project == "" {
		return false
	}
	// The receipt requires our private per-dispatch ID and a fresh scoped
	// Engine read using the credentials of this same HTTP request.
	var unit struct {
		ID      string
		Project string `json:"project_id"`
	}
	if proto := r.Header.Get("X-Forwarded-Proto"); proto == "https" {
		u := *r.URL
		u.Scheme = proto
		r.URL = &u
	}
	if c.ReadJSON(r, "/api/v1/connection-units/"+flow, &unit) != 200 || unit.ID != flow || unit.Project != project {
		return false
	}
	for i := 0; i < 3; i++ {
		out, err := c.lookupRequest(ctx, r)
		if err != nil {
			return false
		}
		if out != nil {
			w.Header().Set(receiptHeader, "verified")
			w.Header().Set("Cache-Control", "private, no-store")
			w.Header().Set("Content-Type", "application/json")
			if out.Status == "partial" {
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write(partialReply(out))
			} else {
				_ = json.NewEncoder(w).Encode(out)
			}
			return true
		}
		if i < 2 {
			select {
			case <-time.After(250 * time.Millisecond):
			case <-ctx.Done():
				return false
			}
		}
	}
	return false
}
