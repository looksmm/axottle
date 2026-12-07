package nodediag

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestInstallRecovery(t *testing.T) {
	for _, tc := range []struct {
		name, msg string
		changed   bool
		want      int
	}{
		{"site permission", "open /var/lib/axottle/decoy-sites/x/current/index.html: permission denied", false, 1},
		{"bind conflict", "listen tcp :443: address already in use", false, 0},
		{"concurrent deployment", "resource temporarily unavailable", true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var s watchState
			ts := time.Now()
			d := &s.Deployment
			d.ID, d.Node, d.Template, d.Enabled = "deployment", "managed", "template", true
			m := &d.Metadata
			m.Scheduled = ts.Format(time.RFC3339Nano)
			m.Task, m.Kind, m.Status = "task", "decoy.install", "failed"
			writes, steps := 0, 0
			monitorInstall(httptest.NewRequest("POST", "/", nil), d.Node, ts, func(r *http.Request, path string, out any) int {
				switch v := out.(type) {
				case *watchState:
					*v = s
				case *installFailure:
					v.ID = m.Task
					v.Node = d.Node
					v.Kind = m.Kind
					v.Status = m.Status
					v.Payload.Deployment = d.ID
					v.Error = tc.msg
				default:
					t.Fatal("unexpected read")
				}
				return 200
			}, func(r *http.Request, path string, out any) int {
				writes++
				if !strings.HasSuffix(path, "/selfsteal/deploy") {
					t.Fatal(path)
				}
				return 202
			}, func(wait time.Duration) bool {
				steps++
				if tc.changed && wait == 32*time.Second {
					m.Task = "different"
				}
				return steps < 6
			})
			if writes != tc.want {
				t.Fatalf("writes %d, want %d", writes, tc.want)
			}
		})
	}
}
