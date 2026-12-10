package core

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStaticUIHandlerRoutesAndFlowToolsInjection(t *testing.T) {
	dir := t.TempDir()
	mustWrite := func(rel, content string) {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite("index.html", "<html><head><title>Home</title></head><body>root</body></html>")
	mustWrite("new/connection-units.html", `<html><head></head><body>cu<script>self.__next_f.push([1,"1:\"$Sreact.fragment\"\n0:{\"P\":null,\"c\":[\"\",\"new\",\"connection-units\"]}\n"])</script></body></html>`)
	mustWrite("new/connection-units/_.html", `<html><head></head><body>flow-editor<script>self.__next_f.push([1,"2:T4,test0:{\"P\":null,\"c\":[\"\",\"new\",\"connection-units\",\"placeholder\"],\"f\":[[[\"id\",\"placeholder\",\"d\"]]]}\n"])</script></body></html>`)
	mustWrite("new/nodes/_.html", `<html><head></head><body>node-view<script>self.__next_f.push([1,"0:{\"P\":null,\"c\":[\"\",\"new\",\"nodes\",\"placeholder\"]}\n"])</script></body></html>`)
	mustWrite("_next/static/chunks/app.js", "console.log('ok');")
	mustWrite("_next/static/chunks/app/new/connection-units/%5Bid%5D/page-test.js", "console.log('flow-id-chunk');")
	mustWrite("_next/static/chunks/app/new/nodes/%5Bid%5D/page-node.js", "console.log('node-id-chunk');")
	mustWrite("install/axottle-agent.sh", "#!/usr/bin/env bash\necho ok\n")

	h := newStaticUIHandler(dir)
	if h == nil {
		t.Fatal("expected non-nil staticUIHandler")
	}

	// Dynamic flow route resolves to _.html and injects flow-tools.js
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/new/connection-units/6eec5da2535abf6bd5ed329bd5c6dd24", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "flow-editor") || !strings.Contains(rec.Body.String(), "/axottle-assets/flow-tools.js") {
		t.Fatalf("unexpected dynamic flow response: code=%d body=%q", rec.Code, rec.Body.String())
	}

	// Static chunk gets immutable cache control and is NOT wrapped with HTML
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/_next/static/chunks/app.js", nil))
	if rec.Code != 200 || !strings.Contains(rec.Header().Get("Cache-Control"), "immutable") || strings.Contains(rec.Body.String(), "flow-tools.js") {
		t.Fatalf("unexpected chunk response: code=%d cc=%q", rec.Code, rec.Header().Get("Cache-Control"))
	}

	// Missing static chunk returns 404 (not index.html)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/_next/static/chunks/missing.js", nil))
	if rec.Code != 404 {
		t.Fatalf("expected 404 for missing chunk, got %d", rec.Code)
	}

	// Percent-encoded dynamic Next.js chunks (%5Bid%5D) resolve both via encoded and decoded URLs
	for _, u := range []string{
		"/_next/static/chunks/app/new/connection-units/%5Bid%5D/page-test.js",
		"/_next/static/chunks/app/new/connection-units/[id]/page-test.js",
		"/_next/static/chunks/app/new/nodes/%5Bid%5D/page-node.js",
	} {
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, u, nil))
		if rec.Code != 200 || !strings.Contains(rec.Header().Get("Cache-Control"), "immutable") {
			t.Fatalf("expected 200 immutable for dynamic chunk %s, got code=%d body=%q", u, rec.Code, rec.Body.String())
		}
	}

	// Synthesized Next.js RSC .txt payloads (both static pages and dynamic [id] routes)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/new/connection-units.txt?_rsc=abc123", nil))
	if rec.Code != 200 || !strings.Contains(rec.Header().Get("Content-Type"), "text/x-component") || !strings.Contains(rec.Body.String(), `"connection-units"`) {
		t.Fatalf("unexpected static RSC .txt response: code=%d ct=%q body=%q", rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/new/connection-units/flow-42.txt?_rsc=xyz", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"flow-42"`) || strings.Contains(rec.Body.String(), `"placeholder"`) || !strings.HasPrefix(rec.Body.String(), "2:T4,test0:") {
		t.Fatalf("unexpected dynamic RSC .txt response: code=%d body=%q", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/new/nodes/node-99.txt?_rsc=xyz", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"node-99"`) {
		t.Fatalf("unexpected dynamic node RSC .txt response: code=%d body=%q", rec.Code, rec.Body.String())
	}

	// Installer script served with shell content-type
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/install/axottle-agent.sh", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "#!/usr/bin/env bash") {
		t.Fatalf("unexpected installer response: code=%d", rec.Code)
	}
}
