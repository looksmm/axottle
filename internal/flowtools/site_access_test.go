package flowtools

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSiteAccessRejectsClientPathsAndChecksNodeScope(t *testing.T) {
	const project = "site-access-test-project"
	for _, test := range []struct {
		method, header, body, query string
		admin                       bool
		want                        int
		reads                       int
	}{
		{"GET", "", "", "", false, 405, 0},
		{"POST", "", "", "", false, 403, 0},
		{"POST", "flow-tools", "{}", "", true, 400, 0},
		{"POST", "flow-tools", "", "?path=/", true, 400, 0},
		{"POST", "flow-tools", "", "", false, 403, 1},
		{"POST", "flow-tools", "", "", true, 404, 2},
	} {
		t.Run(fmt.Sprintf("%s-%d-%d-%s", test.method, test.want, test.reads, test.query), func(t *testing.T) {
			r := httptest.NewRequest(test.method, "/api/v1/flow-tools/site-access/node"+test.query, strings.NewReader(test.body))
			r.Header.Set("X-Axottle-Action", test.header)
			r.Header.Set("X-Axottle-Project", project)
			w := httptest.NewRecorder()
			calls := 0
			SiteAccess(w, r, func(r *http.Request, path string, out any) int {
				calls++
				switch path {
				case "/api/v1/auth/me":
					out.(*session).Admin = test.admin
					return 200
				case "/api/v1/nodes/node":
					return 404
				default:
					t.Fatalf("unexpected call %s", path)
				}
				return 500
			})
			if w.Code != test.want || calls != test.reads {
				t.Fatalf("status %d calls %d", w.Code, calls)
			}
		})
	}
}
