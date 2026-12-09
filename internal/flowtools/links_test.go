package flowtools

import (
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSavedEdgeMembershipAndAuthorization(t *testing.T) {
	docs := map[string]string{
		"/api/v1/auth/me":                  `{"permissions":["nodes.operate"]}`,
		"/api/v1/connection-units/f/graph": `{"edges":[{"id":"e","source_block_id":"a","target_block_id":"b"}],"blocks":[{"id":"a","data":{"assigned_node_ids":["ru"]}},{"id":"b","data":{"node_group_id":"g"}}]}`,
		"/api/v1/node-groups/g":            `{"members":[{"node_id":"ne","enabled":true,"node_name":"NL"},{"node_id":"po","enabled":false,"node_name":"PL"}],"graph":{"blocks":[{"data":{"assigned_node_ids":["ne","po"],"advanced":{"listen":"2606:4700:4700::1111","port":2053}}}]}}`,
		"/api/v1/nodes/ru":                 `{"id":"ru","name":"RU","ip":"1.0.0.1"}`,
		"/api/v1/nodes/ne":                 `{"id":"ne","name":"NL","ip":"1.1.1.1"}`,
		"/api/v1/nodes/ne/network":         `{"node_id":"ne","addresses":[{"ip":"2606:4700:4700::1111","present":true}]}`,
	}
	read := func(_ *http.Request, p string, v any) int {
		raw, ok := docs[p]
		if !ok {
			return 404
		}
		if err := json.Unmarshal([]byte(raw), v); err != nil {
			t.Fatal(err)
		}
		return 200
	}
	send := func(method, path, body string, origin string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "https://panel.test/api/v1/flow-tools/links/"+path, strings.NewReader(body))
		r.Header.Set("X-Axottle-Project", "p")
		r.Header.Set("Origin", origin)
		r.Header.Set("X-Axottle-Action", "flow-tools")
		w := httptest.NewRecorder()
		Link(w, r, read)
		return w
	}
	out := send("GET", "f/e", "", "")
	if out.Code != 200 || !strings.Contains(out.Body.String(), `"name":"NL"`) || strings.Contains(out.Body.String(), "2053") || strings.Contains(out.Body.String(), "PL") {
		t.Fatal(out.Code, out.Body.String())
	}
	for _, tc := range []struct {
		path, body, origin string
		code               int
	}{
		{"f/e", `{"source":"ru","target":"po","mode":"tcp"}`, "", 422},
		{"f/e", `{"source":"ru","target":"ne","mode":"tls","address":"1.1.1.1"}`, "", 400},
		{"f/e", `{}`, "https://else.test", 403}, {"f/absent", `{}`, "", 404},
	} {
		if w := send("POST", tc.path, tc.body, tc.origin); w.Code != tc.code {
			t.Fatal(tc, w.Code)
		}
	}
	group := "/api/v1/node-groups/g"
	original := docs[group]
	for _, tc := range []struct {
		dial    string
		visible bool
	}{
		{"2606:4700:4700::1111", true}, {"2606:4700:4700::2222", false}, {"::1", false}, {"", false},
	} {
		docs[group] = strings.Replace(original, `"advanced":{"listen":"2606:4700:4700::1111"`, `"address":"`+tc.dial+`","advanced":{"listen":"::1"`, 1)
		w := send("GET", "f/e", "", "")
		if w.Code != 200 || strings.Contains(w.Body.String(), `"name":"NL"`) != tc.visible {
			t.Fatal(tc, w.Body.String())
		}
	}
	docs[group] = original
	docs["/api/v1/nodes/ne/network"] = `{"node_id":"other","addresses":[{"ip":"2606:4700:4700::1111","present":true}]}`
	if w := send("GET", "f/e", "", ""); !strings.Contains(w.Body.String(), `"targets":[]`) {
		t.Fatal(w.Body.String())
	}
	docs["/api/v1/auth/me"] = `{"permissions":["nodes.view"]}`
	if w := send("POST", "f/e", `{}`, ""); w.Code != 403 {
		t.Fatal(w.Code)
	}
}
func TestInjectPreservesNonHTMLAndDropsOldValidator(t *testing.T) {
	for _, typ := range []string{"text/html", "text/x-component"} {
		const page = "<html><body>test</body></html>"
		resp := &http.Response{StatusCode: 200, ContentLength: int64(len(page)), Header: http.Header{"Content-Type": {typ}, "Etag": {"original"}}, Body: io.NopCloser(strings.NewReader(page))}
		if err := Inject(resp); err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		if (typ == "text/html") != (strings.Contains(string(body), "flow-tools.js") && resp.Header.Get("ETag") == "") {
			t.Fatal(typ, string(body), resp.Header)
		}
	}
}

func BenchmarkInjectPage(b *testing.B) {
	page := "<body>" + strings.Repeat("x", 512<<10) + "</body>"
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		resp := &http.Response{StatusCode: 200, ContentLength: int64(len(page)), Header: http.Header{"Content-Type": {"text/html"}}, Body: io.NopCloser(strings.NewReader(page))}
		if err := Inject(resp); err != nil {
			b.Fatal(err)
		}
		if _, err := io.Copy(io.Discard, resp.Body); err != nil {
			b.Fatal(err)
		}
	}
}

func TestVersionedAssets(t *testing.T) {
	old := Build
	Build = "28"
	t.Cleanup(func() { Build = old })
	for _, serve := range []http.HandlerFunc{Script, Styles} {
		for _, v := range []string{"28", "27", ""} {
			req := httptest.NewRequest("GET", "/asset?v="+v, nil)
			w := httptest.NewRecorder()
			serve(w, req)
			if w.Code != 200 || w.Body.Len() == 0 || strings.Contains(w.Header().Get("Cache-Control"), "immutable") != (v == "28") {
				t.Fatal(v, w.Code, w.Header())
			}
			req.Header.Set("If-None-Match", w.Header().Get("ETag"))
			w = httptest.NewRecorder()
			serve(w, req)
			if w.Code != 304 || w.Body.Len() != 0 {
				t.Fatal(v, w.Code)
			}
		}
	}
}

func TestAssetsServePrecompressedGzip(t *testing.T) {
	for name, serve := range map[string]http.HandlerFunc{"script": Script, "styles": Styles} {
		t.Run(name, func(t *testing.T) {
			plain := httptest.NewRecorder()
			serve(plain, httptest.NewRequest("GET", "/asset", nil))
			req := httptest.NewRequest("GET", "/asset", nil)
			req.Header.Set("Accept-Encoding", "gzip, br")
			gzRec := httptest.NewRecorder()
			serve(gzRec, req)
			if gzRec.Code != 200 || gzRec.Header().Get("Content-Encoding") != "gzip" || gzRec.Body.Len() >= plain.Body.Len() {
				t.Fatalf("gzip failed: code=%d enc=%q plain=%d gz=%d", gzRec.Code, gzRec.Header().Get("Content-Encoding"), plain.Body.Len(), gzRec.Body.Len())
			}
			r, err := gzip.NewReader(gzRec.Body)
			if err != nil {
				t.Fatal(err)
			}
			decoded, err := io.ReadAll(r)
			_ = r.Close()
			if err != nil || string(decoded) != plain.Body.String() {
				t.Fatal("gzip payload mismatch", err)
			}
			req.Header.Set("If-None-Match", gzRec.Header().Get("ETag"))
			cached := httptest.NewRecorder()
			serve(cached, req)
			if cached.Code != 304 || cached.Body.Len() != 0 {
				t.Fatalf("gzip 304 failed: %d", cached.Code)
			}
		})
	}
}

func TestInjectEncodedCompressesHTML(t *testing.T) {
	page := "<html><body>" + strings.Repeat("<div>panel content</div>", 80) + "</body></html>"
	resp := &http.Response{
		StatusCode:    200,
		ContentLength: int64(len(page)),
		Header:        http.Header{"Content-Type": {"text/html; charset=utf-8"}},
		Body:          io.NopCloser(strings.NewReader(page)),
	}
	if err := InjectEncoded(true)(resp); err != nil {
		t.Fatal(err)
	}
	if resp.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("expected gzip encoding, got %v", resp.Header)
	}
	gz, err := gzip.NewReader(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := io.ReadAll(gz)
	_ = gz.Close()
	if err != nil || !strings.Contains(string(decoded), "flow-tools.js") || resp.ContentLength >= int64(len(page)) {
		t.Fatalf("invalid compressed html: err=%v len=%d", err, resp.ContentLength)
	}
}
