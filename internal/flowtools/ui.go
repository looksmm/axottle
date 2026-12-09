package flowtools

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	buttontheme "github.com/looksmm/axottle/web/admin/components/new/button-theme"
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

//go:embed reality_defaults.js
var realityDefaultsScript []byte

//go:embed node_directory.js
var directoryScript []byte

//go:embed node_polling.js
var pollingScript []byte

//go:embed listeners.js
var listenersScript []byte

//go:embed operations.css
var stylesheet []byte

var Build = "dev"
var ChannelOnly string

var scriptAsset = sync.OnceValues(func() ([]byte, string) {
	body := bytes.Join([][]byte{
		[]byte("const flowLinksEnabled = " + strconv.FormatBool(ChannelOnly != "true") + ";\n"),
		[]byte("const nativeButtonTheme = "), buttontheme.JSON, []byte(";\n"), script, diagnosticsScript, ipv6Script, warpScript, regionScript, directoryScript, pollingScript, listenersScript, realityDefaultsScript, pointJSONScript, operationsScript,
	}, nil)
	return body, assetETag(body)
})

func assetETag(data []byte) string { return fmt.Sprintf(`"%x"`, sha256.Sum256(data)) }

var styleETag = assetETag(stylesheet)

func serveAsset(w http.ResponseWriter, r *http.Request, kind string, body []byte, etag string) {
	if r.Method != "GET" && r.Method != "HEAD" {
		w.WriteHeader(405)
		return
	}
	w.Header().Set("Content-Type", kind)
	w.Header().Set("ETag", etag)
	w.Header().Set("Cache-Control", "no-cache")
	if Build != "dev" && r.URL.Query().Get("v") == Build {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	}
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(body))
}
func Styles(w http.ResponseWriter, r *http.Request) {
	serveAsset(w, r, "text/css; charset=utf-8", stylesheet, styleETag)
}
func Script(w http.ResponseWriter, r *http.Request) {
	body, tag := scriptAsset()
	w.Header().Set("X-Axottle-Flow-Build", Build)
	serveAsset(w, r, "text/javascript; charset=utf-8", body, tag)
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
	var buf bytes.Buffer
	if resp.ContentLength > 0 {
		buf.Grow(int(resp.ContentLength) + bytes.MinRead)
	}
	_, err := buf.ReadFrom(io.LimitReader(body, max+1))
	prefix := buf.Bytes()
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
	var content io.Reader = bytes.NewReader(prefix)
	length := len(prefix)
	i := bytes.LastIndex(prefix, []byte("</body>"))
	if i >= 0 {
		versionQuery := "?v=" + url.QueryEscape(Build)
		marker := []byte(`<link rel="stylesheet" href="/axottle-assets/operations.css` + versionQuery + `"><script type="module" src="/axottle-assets/flow-tools.js` + versionQuery + `"></script>`)
		content = io.MultiReader(bytes.NewReader(prefix[:i]), bytes.NewReader(marker), bytes.NewReader(prefix[i:]))
		length += len(marker)
		for _, key := range []string{"ETag", "Last-Modified", "Content-MD5", "Accept-Ranges", "Digest"} {
			resp.Header.Del(key)
		}
		resp.Header.Set("Cache-Control", "private, no-store")
	}
	resp.Body = io.NopCloser(content)
	resp.ContentLength = int64(length)
	resp.Header.Set("Content-Length", strconv.Itoa(length))
	return nil
}
