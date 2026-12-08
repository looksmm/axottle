package pointjson

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type templateTransport string

func (body templateTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(body))), ContentLength: int64(len(body))}, nil
}

func BenchmarkTemplateList(b *testing.B) {
	item := `{"uuid":"aaaaaaaa-0000-4000-8000-000000000001","name":"Example","templateType":"XRAY_JSON","templateJson":{"data":"` + strings.Repeat("x", 64<<10) + `"}}`
	body := `{"response":{"templates":[` + strings.Repeat(item+",", 15) + item + `]}}`
	old := client
	client = &http.Client{Transport: templateTransport(body)}
	b.Cleanup(func() { client = old })
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		v, e := (upstream{"https://example.test", "token"}).templates(context.Background())
		if e != nil || len(v) != 16 || v[0].Document != nil {
			b.Fatal("unexpected list", e)
		}
	}
}

func TestCollapsedEditorReadsOnlyBoundLabel(t *testing.T) {
	const h = "aaaaaaaa-0000-4000-8000-000000000001"
	const id = "bbbbbbbb-0000-4000-8000-000000000001"
	for _, bound := range []string{"", id} {
		var paths []string
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			paths = append(paths, r.URL.Path)
			switch r.URL.Path {
			case "/api/hosts/" + h:
				_ = json.NewEncoder(w).Encode(map[string]any{"response": host{ID: h, Template: bound}})
			case "/api/subscription-templates/" + id:
				_, _ = io.WriteString(w, `{"response":{"uuid":"`+id+`","name":"Example","templateType":"XRAY_JSON","templateJson":{"private":"large template"}}}`)
			default:
				http.NotFound(w, r)
			}
		}))
		old := client
		client = server.Client()
		ed, err := summary(context.Background(), point{ID: h, api: upstream{server.URL, "test"}}, state{})
		client = old
		server.Close()
		if err != nil || ed.Actual != bound || ed.Document != nil || len(paths) != 1+len(ed.Templates) {
			t.Fatal(bound, paths, err)
		}
		if bound != "" && (len(ed.Templates) != 1 || ed.Templates[0].Name != "Example" || ed.Templates[0].Document != nil) {
			t.Fatal(ed.Templates)
		}
	}
}
