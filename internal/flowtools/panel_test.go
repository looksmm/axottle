package flowtools

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNativeUpdatesKeepSourcePinned(t *testing.T) {
	cases := []struct {
		method, path, body, origin string
		admin                      bool
		want                       int
	}{
		{"GET", "update-config", "", "", true, 200},
		{"GET", "update-config", "", "", false, 403},
		{"PUT", "update-config", `{"channel":"stable"}`, "https://panel.test", true, 200},
		{"PUT", "update-config", `{"channel":"beta"}`, "https://panel.test", true, 400},
		{"PUT", "update-config", `{"channel":"stable","github_owner":"another"}`, "https://panel.test", true, 400},
		{"POST", "upgrade", `{"target_version":"flow-4"}`, "https://unrelated.test", true, 403},
		{"POST", "upgrade", `{"target_version":"flow-4"}`, "https://panel.test", false, 403},
		{"DELETE", "upgrade", "", "", true, 405},
	}
	for _, c := range cases {
		r := httptest.NewRequest(c.method, "https://panel.test/api/v1/panel/"+c.path, strings.NewReader(c.body))
		if c.origin != "" {
			r.Header.Set("Origin", c.origin)
		}
		w := httptest.NewRecorder()
		read := func(_ *http.Request, path string, out any) int {
			if path != "/api/v1/auth/me" {
				t.Fatalf("unexpected Engine route %s", path)
			}
			out.(*session).Admin = c.admin
			return 200
		}
		if !PanelRoute(w, r, read) || w.Code != c.want {
			t.Fatalf("%+v => %d", c, w.Code)
		}
		if c.want == 200 {
			var result struct {
				Config struct {
					Owner string `json:"github_owner"`
					Repo  string `json:"github_repo"`
				}
			}
			if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil || result.Config.Owner+"/"+result.Config.Repo != Repository {
				t.Fatalf("unexpected source %s", w.Body)
			}
		}
	}
}
