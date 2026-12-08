package nodediag

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

const exampleSite = "server {\n    listen 127.0.0.1:8080;\n    server_name site.example;\n    root /var/lib/axottle/decoy-sites/test/current;\n    index index.html;\n    location / { try_files $uri $uri/ /index.html; }\n}\n"

func TestHTTPSPublication(t *testing.T) {
	ips := []netip.Addr{netip.MustParseAddr("1.2.3.4"), netip.MustParseAddr("2600::1122")}
	for _, tc := range []struct{ name, actions, state string }{
		{"loopback only", "listener.inspect,read,validate,apply", "verified"},
		{"assigned flow", "listener.inspect", "flow_owns_node"},
		{"occupied", "listener.inspect", "port_in_use"},
		{"custom config", "listener.inspect,read", "config_unrecognized"},
		{"changed between check and apply", "listener.inspect,read,validate", "deployment_changed"},
		{"invalid nginx", "listener.inspect,read,validate", "config_invalid"},
		{"already public", "", "verified"},
		{"partial dual stack", "", "external_check_failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var s siteDeployment
			d := &s.Deployment
			d.Node = "test"
			d.Domain = "site.example"
			d.Root = "/var/lib/axottle/decoy-sites/test/current"
			original := exampleSite
			if tc.name == "custom config" {
				original = strings.Replace(original, "index index.html;", "include custom.conf; index index.html;", 1)
			}
			rev := fmt.Sprintf("%x", sha256.Sum256([]byte(original)))
			var acts []string
			applied := false
			read := func(_ *http.Request, path string, out any) int {
				if v, ok := out.(*flowOccupancy); ok {
					if path != "/api/v1/connection-units/node-occupancies" {
						t.Fatal(path)
					}
					v.Occupancies = map[string][]json.RawMessage{}
					if tc.name == "assigned flow" {
						v.Occupancies["test"] = []json.RawMessage{json.RawMessage("{}")}
					}
					return 200
				}
				if !strings.HasSuffix(path, "/selfsteal") {
					t.Fatalf("unexpected path %s", path)
				}
				v := out.(*siteDeployment)
				*v = s
				if tc.name == "changed between check and apply" {
					v.Deployment.Metadata.Version = "changed"
				}
				return 200
			}
			write := func(_ *http.Request, path string, body, out any) int {
				if path != "/api/v1/nodes/test/agent/tasks" {
					t.Fatal(path)
				}
				b := body.(map[string]any)
				kind := b["kind"].(string)
				payload := b["payload"].(map[string]any)
				v := out.(*publicationTask)
				v.Node = "test"
				v.Kind = kind
				v.ID = "task"
				v.Status = "succeeded"
				if kind == "listener.inspect" {
					acts = append(acts, kind)
					free := tc.name != "occupied"
					v.Result.Targets = []target{{Free: &free, Supported: true, Protocol: "tcp", Port: 443}}
					return 201
				}
				action := payload["action"].(string)
				acts = append(acts, action)
				if payload["path"] != "/etc/nginx/conf.d/axottle-decoy-domain-site-example.conf" {
					t.Fatal(payload["path"])
				}
				if action == "read" {
					v.Result.Content = original
					v.Result.Path = payload["path"].(string)
					v.Result.Revision = rev
					return 201
				}
				content := payload["content"].(string)
				for _, line := range []string{"listen 127.0.0.1:8080;", "listen 1.2.3.4:443 ssl http2;", "listen [2600::1122]:443 ssl http2;", "ssl_certificate_key /etc/letsencrypt/live/site.example/privkey.pem;"} {
					if !strings.Contains(content, line) {
						t.Fatal(line)
					}
				}
				if payload["revision"] != rev || strings.Contains(content, ":80;") {
					t.Fatal("unscoped change")
				}
				v.Result.Valid = tc.name != "invalid nginx"
				if action == "apply" {
					applied = true
					v.Result.Applied = true
				}
				return 201
			}
			probe := func(_ context.Context, _ string, ip netip.Addr, _ string) siteResult {
				if applied || tc.name == "already public" || (tc.name == "partial dual stack" && ip.Is4()) {
					return siteResult{State: "verified", HTTP: 200}
				}
				return siteResult{State: "connection_error"}
			}
			r := (publisher{read, write}).ensureHTTPS(httptest.NewRequest("POST", "/", nil), "test", s, "hash", ips, probe)
			if r.State != tc.state || strings.Join(acts, ",") != tc.actions {
				t.Fatalf("%v %v", r, acts)
			}
		})
	}
}

func TestPublicationRejectsForeignDNS(t *testing.T) {
	var n siteNetwork
	n.Addresses = append(n.Addresses, struct {
		IP               string
		Present, Standby bool
	}{"1.2.3.4", true, false})
	v4 := netip.MustParseAddr("1.2.3.4")
	if a, ok := boundAddresses([]netip.Addr{v4, v4}, n); !ok || len(a) != 1 {
		t.Fatal(a)
	}
	for _, foreign := range []string{"1.2.3.5", "::1", "10.0.0.1"} {
		if _, ok := boundAddresses([]netip.Addr{v4, netip.MustParseAddr(foreign)}, n); ok {
			t.Fatal(foreign)
		}
	}
}

func TestWatcherPublishesVerifiedTaskOnly(t *testing.T) {
	now := time.Now()
	var state watchState
	d := &state.Deployment
	d.Node = "node"
	d.Template = "template"
	d.ID = "install"
	d.Enabled = true
	m := &d.Metadata
	m.Kind = "decoy.install"
	m.Task = "task"
	m.Scheduled = now.Format(time.RFC3339Nano)
	m.Status = "succeeded"
	writes, ticks := 0, 0
	got := monitorInstall(httptest.NewRequest("POST", "/", nil), d.Node, now, func(r *http.Request, path string, out any) int {
		switch v := out.(type) {
		case *watchState:
			*v = state
		case *installFailure:
			v.ID = m.Task
			v.Node = d.Node
			v.Kind = m.Kind
			v.Status = m.Status
			v.Payload.Deployment = d.ID
		}
		return 200
	}, func(*http.Request, string, any) int { writes++; return 202 }, func(time.Duration) bool {
		ticks++
		if ticks == 3 {
			m.Kind = "decoy.verify"
			m.Task = "verify"
			m.Status = "running"
		}
		if ticks == 4 {
			m.Status = "succeeded"
		}
		return ticks < 6
	})
	if got != "verify" || writes != 1 {
		t.Fatalf("%q %d", got, writes)
	}
}

func TestExistingBindingRoute(t *testing.T) {
	for _, tc := range []struct{ method, path, want string }{
		{"PUT", "/api/v1/nodes/ne2/selfsteal/existing", "ne2"},
		{"DELETE", "/api/v1/nodes/ne2/selfsteal/existing", ""},
		{"POST", "/api/v1/nodes/ne2/selfsteal/existing/inspect", ""},
		{"GET", "/api/v1/nodes/ne2/selfsteal/existing", ""},
	} {
		if n := ExistingNode(httptest.NewRequest(tc.method, tc.path, nil)); n != tc.want {
			t.Fatal(n)
		}
	}
}
func TestPartialPanelConnectivity(t *testing.T) {
	for _, tc := range []struct{ second, want string }{{"panel_no_route", "verification_limited"}, {"connection_error", "external_check_failed"}, {"different_content", "external_check_failed"}} {
		r := summarizeChecks(publication{State: "external_check_failed", Checks: []siteResult{{State: "verified"}, {State: tc.second}}})
		if r.State != tc.want {
			t.Fatal(r)
		}
	}
}
