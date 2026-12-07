package flowtools

import (
	"bytes"
	_ "embed"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

//go:embed canvas.js
var script []byte

//go:embed selfsteal.js
var diagnosticsScript []byte

//go:embed ipv6.js
var ipv6Script []byte

//go:embed operations.js
var operationsScript []byte

//go:embed region.js
var regionScript []byte

//go:embed warp.js
var warpScript []byte

//go:embed pointjson.js
var pointJSONScript []byte

//go:embed local_reality.js
var localRealityScript []byte

//go:embed listeners.js
var listenersScript []byte

//go:embed operations.css
var stylesheet []byte

func Styles(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" && r.Method != "HEAD" {
		w.WriteHeader(405)
		return
	}
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	if r.Method == "GET" {
		_, _ = w.Write(stylesheet)
	}
}

var Build = "dev"
var ChannelOnly string

func Script(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" && r.Method != "HEAD" {
		w.WriteHeader(405)
		return
	}
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Axottle-Flow-Build", Build)
	if r.Method == "GET" {
		_, _ = io.WriteString(w, "const flowLinksEnabled = "+strconv.FormatBool(ChannelOnly != "true")+";\n")
		_, _ = w.Write(script)
		_, _ = w.Write(diagnosticsScript)
		_, _ = w.Write(ipv6Script)
		_, _ = w.Write(warpScript)
		_, _ = w.Write(regionScript)
		_, _ = w.Write(listenersScript)
		_, _ = w.Write(localRealityScript)
		_, _ = w.Write(pointJSONScript)
		_, _ = w.Write(operationsScript)
	}
}
func Document(r *http.Request) bool {
	return r.Method == "GET" && strings.Contains(r.Header.Get("Accept"), "text/html") && r.Header.Get("RSC") == "" && r.Header.Get("Range") == "" && (r.URL.Path == "/" || r.URL.Path == "/login" || r.URL.Path == "/setup" || strings.HasPrefix(r.URL.Path, "/new/") || r.URL.Path == "/new")
}
func Inject(resp *http.Response) error {
	typ, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if resp.StatusCode != 200 || typ != "text/html" || (resp.Header.Get("Content-Encoding") != "" && resp.Header.Get("Content-Encoding") != "identity") {
		return nil
	}
	const max = 4 << 20
	if resp.ContentLength > max {
		return nil
	}
	body := resp.Body
	prefix, err := io.ReadAll(io.LimitReader(body, max+1))
	if err != nil {
		_ = body.Close()
		return err
	}
	if len(prefix) > max {
		resp.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(prefix), body), body}
		return nil
	}
	_ = body.Close()
	i := bytes.LastIndex(prefix, []byte("</body>"))
	if i >= 0 {
		versionQuery := "?v=" + url.QueryEscape(Build)
		marker := []byte(`<link rel="stylesheet" href="/axottle-assets/operations.css` + versionQuery + `"><script type="module" src="/axottle-assets/flow-tools.js` + versionQuery + `"></script>`)
		prefix = bytes.Join([][]byte{prefix[:i], marker, prefix[i:]}, nil)
		for _, key := range []string{"ETag", "Last-Modified", "Content-MD5", "Accept-Ranges", "Digest"} {
			resp.Header.Del(key)
		}
		resp.Header.Set("Cache-Control", "private, no-store")
	}
	resp.Body = io.NopCloser(bytes.NewReader(prefix))
	resp.ContentLength = int64(len(prefix))
	resp.Header.Set("Content-Length", strconv.Itoa(len(prefix)))
	return nil
}
