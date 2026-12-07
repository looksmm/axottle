package enginebridge

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/looksmm/axottle/internal/applyreceipt"
)

func TestApplyLostResponse(t *testing.T) {
	for _, tc := range []struct {
		name, status        string
		access, record, opt bool
		native, want        int
	}{
		{"healthy", "applied", true, true, true, 0, 200},
		{"partial", "partial", true, true, true, 0, 409},
		{"no final event", "", true, false, true, 0, 503},
		{"access revoked", "applied", false, true, true, 0, 503},
		{"native partial", "partial", true, true, true, 200, 409},
		{"native denial", "", true, false, true, 403, 403},
		{"native upstream error", "", true, true, true, 503, 503},
		{"ordinary API caller", "applied", true, true, false, 0, 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := shortSocket(t)
			l, err := ListenUnix(path)
			if err != nil {
				t.Fatal(err)
			}
			var writes, lookups atomic.Int32
			var key atomic.Value
			engine := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == "POST" {
					writes.Add(1)
					key.Store(r.Header.Get("X-Request-ID"))
					if tc.native != 0 {
						http.Error(w, "native detail", tc.native)
						return
					}
					// Engine finishes the operation but closes the connection without headers.
					conn, _, e := w.(http.Hijacker).Hijack()
					if e != nil {
						t.Error(e)
						return
					}
					conn.Close()
					return
				}
				if r.Method != "GET" || r.URL.Path != "/api/v1/connection-units/f" || r.Header.Get("Cookie") != "session=test" || r.Header.Get("X-Axottle-Project") != "p" {
					t.Error("wrong receipt read", r.Method, r.URL.Path)
				}
				if !tc.access {
					http.Error(w, "forbidden", 403)
					return
				}
				fmt.Fprint(w, `{"id":"f","project_id":"p"}`)
			})}
			go engine.Serve(l)
			defer engine.Close()
			c, err := NewClient(path)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.ApplyReceipt = func(_ context.Context, project, flow, id, version string) (*applyreceipt.Result, error) {
				lookups.Add(1)
				if project != "p" || flow != "f" || version != "" || id != key.Load() || !strings.HasPrefix(id, "axo-apply-") || id == "browser-supplied" {
					t.Fatal("receipt scope mismatch")
				}
				if !tc.record {
					return nil, nil
				}
				return &applyreceipt.Result{Version: "v", Number: 37, Plan: "compiled", Status: tc.status}, nil
			}
			in := httptest.NewRequest("POST", "/api/v1/connection-units/f/apply", strings.NewReader("{}"))
			in.Header.Set("X-Axottle-Project", "p")
			in.Header.Set("Cookie", "session=test")
			in.Header.Set("X-Request-ID", "browser-supplied")
			if tc.opt {
				in.Header.Set(receiptHeader, "1")
			}
			w := httptest.NewRecorder()
			c.Proxy().ServeHTTP(w, in)
			if writes.Load() != 1 || w.Code != tc.want {
				t.Fatalf("writes %d, response %d: %s", writes.Load(), w.Code, w.Body.String())
			}
			verified := tc.want == 200 || tc.want == 409
			if (w.Header().Get(receiptHeader) == "verified") != verified {
				t.Fatal("wrong receipt marker")
			}
			if !tc.opt || !tc.access || (tc.native != 0 && tc.native != 200) {
				if lookups.Load() != 0 {
					t.Fatal("unexpected lookup")
				}
			}
			if tc.want == 409 {
				var d struct {
					Code   string
					Result applyreceipt.Result
				}
				if json.Unmarshal(w.Body.Bytes(), &d) != nil || d.Code != "flow.apply_partial" || d.Result.Number != 37 {
					t.Fatal("lost partial details")
				}
			}
		})
	}
}
