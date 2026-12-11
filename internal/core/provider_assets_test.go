package core

import (
	"bytes"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProviderCatalogAndIcons(t *testing.T) {
	dir := t.TempDir()
	name := "/_next/static/chunks/renamed.js"
	full := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{"\"", "'", `\x22`, `\u0022`, `\"`} {
		source := "[[" + q + "Aeza" + q + "," + q + "aeza.net" + q + "]] https://www.google.com/s2/favicons?domain="
		if err := os.WriteFile(full, []byte(source), 0600); err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		newStaticUIHandler(dir).ServeHTTP(w, httptest.NewRequest("GET", name, nil))
		if w.Code != 200 || !strings.Contains(w.Body.String(), q+"qwins.co"+q) || !strings.Contains(w.Body.String(), q+"dhost.su"+q) || strings.Contains(w.Body.String(), "google.com") || !bytes.Equal(providerCatalog(w.Body.Bytes()), w.Body.Bytes()) {
			t.Fatal(q, w.Code, w.Body)
		}
	}
	for _, domain := range []string{"dhost.su", "qwins.co"} {
		w := httptest.NewRecorder()
		serveProviderIcon(w, httptest.NewRequest("GET", "/axottle-assets/provider-icon?domain="+domain, nil))
		if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), "image/") || w.Body.Len() < 100 {
			t.Fatal(domain, w.Code)
		}
	}
}
