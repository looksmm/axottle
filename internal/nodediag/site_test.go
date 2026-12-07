package nodediag

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func TestSiteChecksExactVersion(t *testing.T) {
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte("welcome")))
	for _, tc := range []struct {
		name, verifiedVersion, taskKind, address string
		bound, denied                            bool
		wantStatus                               int
		wantState                                string
	}{
		{"matching", "v7", "decoy.verify", "8.8.8.8", true, false, 200, "verified"},
		{"old digest", "v6", "decoy.verify", "8.8.8.8", true, false, 200, "unverified_content"},
		{"different task", "v7", "decoy.install", "8.8.8.8", true, false, 200, "unverified_content"},
		{"private node", "v7", "decoy.verify", "192.168.1.1", true, false, 200, "unavailable_target"},
		{"unbound", "v7", "decoy.verify", "8.8.8.8", false, false, 200, "unavailable_target"},
		{"no access", "v7", "decoy.verify", "8.8.8.8", true, true, 403, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", "/api/v1/node-diagnostics/nodes/test/site-check", nil)
			r.Header.Set("X-Axottle-Check", "site")
			read := func(_ *http.Request, path string, out any) int {
				if tc.denied {
					return 403
				}
				switch d := out.(type) {
				case *siteDeployment:
					if path != "/api/v1/nodes/test/selfsteal" {
						t.Fatal(path)
					}
					d.Deployment.ID = "deployment"
					d.Deployment.Node = "test"
					d.Deployment.Domain = "site.example"
					d.Deployment.Metadata.Version = "v7"
					d.Deployment.Metadata.Task = "tk_a"
					d.Validation.Domain = "site.example"
					d.Validation.IP = tc.address
					d.Validation.Bound = tc.bound
				case *verifiedIndex:
					if path != "/api/v1/nodes/test/agent/tasks/tk_a" {
						t.Fatal(path)
					}
					d.ID = "tk_a"
					d.Node = "test"
					d.Kind = tc.taskKind
					d.Status = "succeeded"
					d.Result.Deployment = "deployment"
					d.Result.Version = tc.verifiedVersion
					d.Result.Hash = digest
				default:
					t.Fatal("unexpected lookup")
				}
				return 200
			}
			probe := func(_ context.Context, domain string, ip netip.Addr, hash string) siteResult {
				if !tc.bound || tc.denied || ip.String() != "8.8.8.8" || domain != "site.example" {
					t.Fatal("unexpected origin")
				}
				resp := &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("welcome"))}
				return classifyPage(resp, hash)
			}
			w := httptest.NewRecorder()
			checkSite(w, r, "test", read, probe)
			if w.Code != tc.wantStatus {
				t.Fatal(w.Code)
			}
			if !tc.denied {
				var result siteResult
				if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil || result.State != tc.wantState {
					t.Fatalf("%v %v", result, err)
				}
			}
		})
	}
}
func TestSiteHTTPResponses(t *testing.T) {
	for _, test := range []struct {
		code                 int
		body, encoding, want string
	}{
		{403, "", "", "http_error"}, {404, "", "", "http_error"}, {302, "", "", "http_error"}, {200, "other", "", "different_content"},
		{200, "", "gzip", "unverified_content"}, {200, strings.Repeat("x", 2<<20+1), "", "page_too_large"},
	} {
		h := make(http.Header)
		h.Set("Content-Encoding", test.encoding)
		result := classifyPage(&http.Response{StatusCode: test.code, Header: h, Body: io.NopCloser(strings.NewReader(test.body))}, "digest")
		if result.State != test.want || result.HTTP != test.code {
			t.Fatalf("HTTP %d: %+v", test.code, result)
		}
	}
}
func TestSiteTargetRestrictions(t *testing.T) {
	for _, address := range []string{"127.0.0.1", "169.254.169.254", "::1", "64:ff9b::a9fe:a9fe", "::ffff:10.1.1.1", "224.0.0.1", "2002:7f00:1::", "fc00::1", "100.64.10.1", "240.0.0.1"} {
		if publicNodeIP(netip.MustParseAddr(address).Unmap()) {
			t.Errorf("accepted %s", address)
		}
	}
	for _, name := range []string{"host:8443", "example.org/path", "user@example.org", "127.0.0.1", "example..org", "localhost"} {
		if domainName(name) {
			t.Errorf("accepted host %s", name)
		}
	}
	for _, tc := range []struct {
		method, path, body, header string
		want                       int
	}{
		{"GET", "/site-check", "", "site", 405}, {"POST", "/site-check", "", "", 400}, {"POST", "/site-check?ip=127.0.0.1", "", "site", 400}, {"POST", "/site-check", "{}", "site", 400},
	} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		r.Header.Set("X-Axottle-Check", tc.header)
		checkSite(w, r, "test", nil, nil)
		if w.Code != tc.want {
			t.Error(w.Code)
		}
	}
}

func TestVerifyCompletedAfterInstallWithStalePendingFlag(t *testing.T) {
	var d siteDeployment
	d.Deployment.ID = "d"
	d.Deployment.Metadata.Version = "v"
	d.Deployment.Metadata.Task = "tk"
	d.Deployment.Metadata.VerificationPending = true
	d.Deployment.LastDeployed = "2026-01-02T03:04:05Z"
	d.Deployment.Metadata.LastScheduled = "2026-01-02T03:04:00Z"
	digest := strings.Repeat("a", 64)
	for _, tc := range []struct {
		finished string
		ok       bool
	}{
		{"2026-01-02T03:04:06Z", true}, {"2026-01-02T03:04:04Z", false}, {"", false}, {"invalid", false},
	} {
		got := d.expectedIndex(httptest.NewRequest("GET", "/", nil), func(_ *http.Request, _ string, doc any) int {
			v := doc.(*verifiedIndex)
			v.Node = "n"
			v.ID = "tk"
			v.Kind = "decoy.verify"
			v.Status = "succeeded"
			v.Result.Deployment = "d"
			v.Result.Version = "v"
			v.Result.Hash = digest
			v.Finished = tc.finished
			return 200
		}, "n")
		if (got == digest) != tc.ok {
			t.Errorf("verification time %q accepted: %t", tc.finished, got != "")
		}
	}
}
