package nativeagent

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestServePinnedInstaller(t *testing.T) {
	rev := strings.Repeat("a", 40)
	for _, tc := range []struct {
		method, build, commit string
		code                  int
	}{{"GET", "35", rev, 200}, {"HEAD", "35", rev, 200}, {"POST", "35", rev, 405}, {"GET", "dev", rev, 503}, {"GET", "35", "unknown", 503}} {
		w := httptest.NewRecorder()
		Serve(w, httptest.NewRequest(tc.method, "/install/looksmm-agent.sh", nil), tc.build, tc.commit)
		if w.Code != tc.code {
			t.Fatal(tc, w.Code)
		}
		b := w.Body.String()
		if tc.method == "GET" && tc.code == 200 && (!strings.Contains(b, "BEGIN PUBLIC KEY") || !strings.Contains(b, rev) || strings.Contains(b, "@SEQUENCE@")) {
			t.Fatal("unbound source release")
		}
		if tc.method == "HEAD" && b != "" {
			t.Fatal("unexpected response body")
		}
	}
}
