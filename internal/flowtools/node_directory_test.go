package flowtools

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDirectoryNativeScope(t *testing.T) {
	for _, tc := range []struct {
		name, account                     string
		authCode, healthCode, want, reads int
	}{
		{"expired", "{}", 401, 200, 401, 1},
		{"missing permission", `{"permissions":["health.view"]}`, 200, 200, 403, 1},
		{"forbidden native scope", `{"permissions":["nodes.view"]}`, 200, 403, 403, 2},
		{"scoped reader", `{"permissions":["nodes.view"]}`, 200, 200, 200, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			count := 0
			request := httptest.NewRequest("GET", "/api/v1/flow-tools/node-directory", nil)
			request.Header.Set("X-Axottle-Project", "current")
			read := func(r *http.Request, p string, out any) int {
				count++
				if r.Header.Get("X-Axottle-Project") != "current" {
					t.Fatal("scope changed")
				}
				if p == "/api/v1/auth/me" {
					json.Unmarshal([]byte(tc.account), out)
					return tc.authCode
				}
				if p != "/api/v1/health/nodes" {
					t.Fatal(p)
				}
				json.Unmarshal([]byte(`{"rows":[{"node_id":"n","name":"GE","internal":"private"}]}`), out)
				return tc.healthCode
			}
			w := httptest.NewRecorder()
			NodeDirectory(w, request, read, nil)
			if w.Code != tc.want || count != tc.reads || strings.Contains(w.Body.String(), "private") || !strings.Contains(w.Header().Get("Cache-Control"), "no-store") {
				t.Fatal(w.Code, count, w.Body.String())
			}
		})
	}
}
