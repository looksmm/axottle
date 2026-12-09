package nodediag

import (
	"io"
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
			monitorInstall(httptest.NewRequest("POST", "/", nil), d.Node, "", ts, func(r *http.Request, path string, out any) int {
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

func TestScheduledReceiptRetainsTheResponse(t *testing.T) {
	for _, test := range []struct{ body, want string }{
		{`{"deployment":{"enabled":true},"task_id":"fresh-install"}`, "fresh-install"},
		{strings.Repeat("x", 530000), ""},
	} {
		r := &http.Response{Header: http.Header{}, Body: io.NopCloser(strings.NewReader(test.body)), ContentLength: -1}
		if id := ScheduledSiteTask(r); id != test.want {
			t.Fatal(id)
		}
		got, e := io.ReadAll(r.Body)
		r.Body.Close()
		if e != nil || string(got) != test.body {
			t.Fatal("scheduling response changed")
		}
	}
}
func TestWatcherIgnoresEarlierInstallAndVerification(t *testing.T) {
	now := time.Now().UTC()
	stamp := now.Format(time.RFC3339Nano)
	request := httptest.NewRequest("POST", "/", nil)
	step := 0
	var site watchState
	d := &site.Deployment
	d.Node, d.ID, d.Template, d.Enabled = "node", "site", "template", true
	m := &d.Metadata
	m.Scheduled = stamp
	result := monitorInstall(request, d.Node, "requested", now, func(_ *http.Request, path string, out any) int {
		if strings.HasSuffix(path, "/selfsteal") {
			switch step {
			case 1:
				m.Task, m.Kind, m.Status = "prior-install", "decoy.install", "failed"
			case 2:
				m.Task, m.Kind, m.Status = "prior-verify", "decoy.verify", "succeeded"
			default:
				m.Task, m.Kind, m.Status = "current-verify", "decoy.verify", "succeeded"
			}
			*out.(*watchState) = site
			return 200
		}
		tk := out.(*installFailure)
		tk.Node = d.Node
		tk.Payload.Deployment = d.ID
		tk.Status = "succeeded"
		tk.Finished = stamp
		switch {
		case strings.HasSuffix(path, "/requested"):
			tk.ID = "requested"
			tk.Kind = "decoy.install"
			tk.Payload.Version = "v2"
		case strings.HasSuffix(path, "/prior-verify"):
			tk.ID = "prior-verify"
			tk.Kind = "decoy.verify"
			tk.Payload.Expected = "v1"
		case strings.HasSuffix(path, "/current-verify"):
			tk.ID = "current-verify"
			tk.Kind = "decoy.verify"
			tk.Payload.Expected = "v2"
		default:
			t.Fatal(path)
		}
		return 200
	}, func(*http.Request, string, any) int { t.Fatal("unnecessary second task"); return 0 }, func(time.Duration) bool { step++; return step <= 4 })
	if result != "current-verify" || step != 3 {
		t.Fatal(result, step)
	}
}
