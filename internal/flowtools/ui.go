package flowtools

import (
	"bytes"
	"compress/gzip"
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

//go:embed pool_geo.js
var poolGeoScript []byte

//go:embed warp.js
var warpScript []byte

//go:embed pointjson.js
var pointJSONScript []byte

//go:embed configurator.js
var configuratorScript []byte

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

type encodedAsset struct {
	raw      []byte
	etag     string
	gzipped  []byte
	gzipETag string
}

func buildAsset(raw []byte) encodedAsset {
	tag := assetETag(raw)
	var gz bytes.Buffer
	w, err := gzip.NewWriterLevel(&gz, gzip.BestCompression)
	if err == nil {
		if _, werr := w.Write(raw); werr == nil && w.Close() == nil && gz.Len() < len(raw) {
			return encodedAsset{
				raw:      raw,
				etag:     tag,
				gzipped:  gz.Bytes(),
				gzipETag: `"` + strings.Trim(tag, `"`) + `-gzip"`,
			}
		}
	}
	return encodedAsset{raw: raw, etag: tag}
}

var scriptAsset = sync.OnceValue(func() encodedAsset {
	body := bytes.Join([][]byte{
		[]byte("const flowLinksEnabled = " + strconv.FormatBool(ChannelOnly != "true") + ";\n"),
		[]byte("const nativeButtonTheme = "), buttontheme.JSON, []byte(";\n"), script, diagnosticsScript, ipv6Script, warpScript, regionScript, poolGeoScript, directoryScript, pollingScript, listenersScript, realityDefaultsScript, configuratorScript, pointJSONScript, operationsScript,
	}, nil)
	return buildAsset(body)
})

var styleAsset = sync.OnceValue(func() encodedAsset {
	return buildAsset(stylesheet)
})

var injectGzipPool = sync.Pool{
	New: func() any {
		w, _ := gzip.NewWriterLevel(io.Discard, gzip.BestSpeed)
		return w
	},
}

func assetETag(data []byte) string { return fmt.Sprintf(`"%x"`, sha256.Sum256(data)) }

// AcceptsGzip reports whether the client accepts gzip encoding and has not requested a byte range.
func AcceptsGzip(r *http.Request) bool {
	if r == nil || r.Header.Get("Range") != "" {
		return false
	}
	for _, part := range strings.Split(r.Header.Get("Accept-Encoding"), ",") {
		enc, params, _ := strings.Cut(strings.TrimSpace(part), ";")
		if !strings.EqualFold(strings.TrimSpace(enc), "gzip") {
			continue
		}
		if strings.Contains(strings.ReplaceAll(params, " ", ""), "q=0") &&
			!strings.Contains(strings.ReplaceAll(params, " ", ""), "q=0.") {
			return false
		}
		return true
	}
	return false
}

func serveAsset(w http.ResponseWriter, r *http.Request, kind string, asset encodedAsset) {
	if r.Method != "GET" && r.Method != "HEAD" {
		w.WriteHeader(405)
		return
	}
	w.Header().Set("Content-Type", kind)
	w.Header().Add("Vary", "Accept-Encoding")
	w.Header().Set("Cache-Control", "no-cache")
	if Build != "dev" && r.URL.Query().Get("v") == Build {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	}
	if len(asset.gzipped) > 0 && AcceptsGzip(r) {
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("ETag", asset.gzipETag)
		http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(asset.gzipped))
		return
	}
	w.Header().Set("ETag", asset.etag)
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(asset.raw))
}
func Styles(w http.ResponseWriter, r *http.Request) {
	serveAsset(w, r, "text/css; charset=utf-8", styleAsset())
}
func Script(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Axottle-Flow-Build", Build)
	serveAsset(w, r, "text/javascript; charset=utf-8", scriptAsset())
}
func Document(r *http.Request) bool {
	return r.Method == "GET" && strings.Contains(r.Header.Get("Accept"), "text/html") && r.Header.Get("RSC") == "" && r.Header.Get("Range") == "" && (r.URL.Path == "/" || r.URL.Path == "/login" || r.URL.Path == "/setup" || strings.HasPrefix(r.URL.Path, "/new/") || r.URL.Path == "/new")
}
func Inject(resp *http.Response) error {
	return injectResponse(resp, false)
}
func InjectEncoded(wantGzip bool) func(*http.Response) error {
	return func(resp *http.Response) error {
		return injectResponse(resp, wantGzip)
	}
}
func injectResponse(resp *http.Response, wantGzip bool) error {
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
	if wantGzip && length >= 512 {
		var compressed bytes.Buffer
		gz := injectGzipPool.Get().(*gzip.Writer)
		gz.Reset(&compressed)
		_, copyErr := io.Copy(gz, content)
		closeErr := gz.Close()
		injectGzipPool.Put(gz)
		if copyErr == nil && closeErr == nil && compressed.Len() < length {
			out := compressed.Bytes()
			resp.Header.Set("Content-Encoding", "gzip")
			resp.Header.Add("Vary", "Accept-Encoding")
			resp.Body = io.NopCloser(bytes.NewReader(out))
			resp.ContentLength = int64(len(out))
			resp.Header.Set("Content-Length", strconv.Itoa(len(out)))
			return nil
		}
		// Fallback to uncompressed if compression did not shrink the body.
		if i >= 0 {
			versionQuery := "?v=" + url.QueryEscape(Build)
			marker := []byte(`<link rel="stylesheet" href="/axottle-assets/operations.css` + versionQuery + `"><script type="module" src="/axottle-assets/flow-tools.js` + versionQuery + `"></script>`)
			content = io.MultiReader(bytes.NewReader(prefix[:i]), bytes.NewReader(marker), bytes.NewReader(prefix[i:]))
		} else {
			content = bytes.NewReader(prefix)
		}
	}
	resp.Body = io.NopCloser(content)
	resp.ContentLength = int64(length)
	resp.Header.Set("Content-Length", strconv.Itoa(length))
	return nil
}
