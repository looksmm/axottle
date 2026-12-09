package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const exampleSiteDomain = "site.example.org"

func sampleSite(version, body string) siteInstall {
	return siteInstall{Deployment: "decoy_dep_fixture", Slug: "fixture-site", Version: version, Domain: exampleSiteDomain, Web: "nginx", Keep: 2, Files: map[string]string{"index.html": body, "assets/demo.txt": "hello"}}
}
func siteTask(id string, a siteInstall) productionTask {
	b, _ := json.Marshal(a)
	return productionTask{ID: id, Kind: "decoy.install", Payload: b}
}
func testSitePolicy() sitePolicy {
	return sitePolicy{"decoy_dep_fixture": {Slug: "fixture-site", Domain: exampleSiteDomain}}
}
func TestSitePublishRollbackAndReplay(t *testing.T) {
	base, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	conf := filepath.Join(base, "conf")
	if e = os.Mkdir(conf, 0750); e != nil {
		t.Fatal(e)
	}
	no := func(context.Context) error { return nil }
	r := siteRuntime{base: filepath.Join(base, "sites"), conf: conf, check: no, reload: no, repair: func(context.Context, string) error { return nil }, probe: func(context.Context, string, string) error { return nil }}
	a := sampleSite("release1", "hi")
	p := testSitePolicy()
	if _, e = r.install(t.Context(), siteTask("id1", a), p); e != nil {
		t.Fatal(e)
	}
	a.Version = "release2"
	a.Files["index.html"] = "new"
	fp := filepath.Join(conf, "axottle-decoy-domain-site-example-org.conf")
	cfg, e := os.ReadFile(fp)
	if e != nil {
		t.Fatal(e)
	}
	cfg = append(cfg, []byte("# extra managed TLS configuration\n")...)
	if e = os.WriteFile(fp, cfg, 0644); e != nil {
		t.Fatal(e)
	}
	if _, e = r.install(t.Context(), siteTask("id2", a), p); e != nil {
		t.Fatal(e)
	}
	if raw, _ := os.ReadFile(fp); string(raw) != string(cfg) {
		t.Fatal("existing TLS vhost was rewritten")
	}
	if _, e = r.install(t.Context(), siteTask("id1", sampleSite("release1", "hi")), p); e != nil {
		t.Fatal(e)
	}
	dir := filepath.Join(r.base, a.Slug)
	if v, _ := loadActive(dir, "current"); v != "release2" {
		t.Fatal("stale delivery promoted", v)
	}
	r.probe = func(context.Context, string, string) error { return fmt.Errorf("wrong project served") }
	a.Version = "release3"
	if _, e = r.install(t.Context(), siteTask("id3", a), p); e == nil {
		t.Fatal("failed origin accepted")
	}
	if v, _ := loadActive(dir, "current"); v != "release2" {
		t.Fatal(v)
	}
	if v, _ := loadActive(dir, "previous"); v != "release1" {
		t.Fatal(v)
	}
	if _, err := os.Lstat(filepath.Join(dir, "versions", "release3")); !os.IsNotExist(err) {
		t.Fatalf("uncommitted release survived rollback: %v", err)
	}
	unknown := filepath.Join(dir, "versions", "manually-staged")
	if err := os.Mkdir(unknown, 0755); err != nil {
		t.Fatal(err)
	}
	r.probe = func(context.Context, string, string) error { return nil }
	if _, err := r.install(t.Context(), siteTask("id6", sampleSite("release4", "published")), p); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(unknown); err != nil {
		t.Fatal("unrelated directory removed", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "versions", "release1")); !os.IsNotExist(err) {
		t.Fatalf("obsolete release retained: %v", err)
	}
	a.Files["../other.txt"] = "x"
	if _, e = r.install(t.Context(), siteTask("id4", a), p); e == nil {
		t.Fatal("invalid asset path accepted")
	}
	if _, e = r.install(t.Context(), siteTask("id5", sampleSite("r", "hi")), nil); e == nil {
		t.Fatal("unregistered deployment")
	}
}
func TestSiteEnvelopeSize(t *testing.T) {
	a := siteTask("id", sampleSite("release", strings.Repeat("x", 220000)))
	b, _ := json.Marshal(a)
	if _, e := readTaskEnvelope(strings.NewReader(string(b))); e != nil {
		t.Fatal(e)
	}
	a.Kind = "systemd.inspect"
	b, _ = json.Marshal(a)
	if _, e := readTaskEnvelope(strings.NewReader(string(b))); e == nil {
		t.Fatal("ordinary task size exceeded")
	}
}
func TestSiteWithLinuxNginx(t *testing.T) {
	if os.Getenv("AXOTTLE_TEST_NGINX_SANDBOX") != "1" {
		t.Skip("requires a disposable Linux filesystem and network namespace")
	}
	if raw, e := os.ReadFile("/run/axottle-site-sandbox"); e != nil || string(raw) != "isolated\n" {
		t.Fatal("sandbox marker required")
	}
	jobs := make(chan productionTask, 1)
	out := make(chan productionResult, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/agent/v1/heartbeat":
		case "/agent/v1/tasks/poll":
			json.NewEncoder(w).Encode(<-jobs)
		default:
			var result productionResult
			if e := json.NewDecoder(r.Body).Decode(&result); e != nil {
				t.Error(e)
			}
			out <- result
		}
	}))
	defer server.Close()
	run := func(task productionTask) productionResult {
		t.Helper()
		jobs <- task
		e := nativeQueueOnce(t.Context(), server.Client(), server.URL, "sample", nativePolicy{Sites: testSitePolicy()})
		if len(out) != 1 {
			t.Fatalf("missing result: %v", e)
		}
		return <-out
	}
	a := sampleSite("release1", strings.Repeat("0123456789", 22000))
	for _, pair := range []struct {
		id string
		a  siteInstall
	}{{"id1", a}, {"id2", sampleSite("release2", "second version")}, {"id1", a}} {
		if result := run(siteTask(pair.id, pair.a)); result.Status != "succeeded" {
			t.Fatal(result.Error)
		}
	}
	v := run(productionTask{ID: "verify", Kind: "decoy.verify", Payload: []byte(`{"slug":"fixture-site","deployment_id":"decoy_dep_fixture","expected_version":"release2"}`)})
	if v.Status != "succeeded" {
		t.Fatal(v.Error)
	}
	b, _ := json.Marshal(v.Result)
	var verified verifiedSite
	json.Unmarshal(b, &verified)
	if verified.Version != "release2" || verified.Drift || len(verified.Files) != 2 {
		t.Fatal(verified)
	}
	if e := siteLocalProbe(t.Context(), exampleSiteDomain, verified.SHA); e != nil {
		t.Fatal(e)
	}
}
