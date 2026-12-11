package core

import (
	"bytes"
	_ "embed"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// Official site icons from https://dhost.su/assets/logo/favicon-120.png and https://qwins.co/favicon.ico.
//
//go:embed providers/dhost.png
var dhostIcon []byte

//go:embed providers/qwins.ico
var qwinsIcon []byte

func serveProviderIcon(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" && r.Method != "HEAD" {
		w.Header().Set("Allow", "GET, HEAD")
		w.WriteHeader(405)
		return
	}
	var data []byte
	switch domain := strings.ToLower(r.URL.Query().Get("domain")); domain {
	case "dhost.su":
		data = dhostIcon
		w.Header().Set("Content-Type", "image/png")
	case "qwins.co":
		data = qwinsIcon
		w.Header().Set("Content-Type", "image/x-icon")
	default:
		if domain == "" || len(domain) > 253 {
			http.NotFound(w, r)
			return
		}
		http.Redirect(w, r, "https://www.google.com/s2/favicons?domain="+url.QueryEscape(domain)+"&sz=64", http.StatusTemporaryRedirect)
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=86400")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	if r.Method != "HEAD" {
		w.Write(data)
	}
}

func providerChunk(path string) bool {
	return strings.HasPrefix(path, "/_next/static/chunks/") && strings.HasSuffix(path, ".js")
}

// Match a row of the provider directory in both an array literal and an encoded JSON array.
var catalogRow = regexp.MustCompile(`\[\s*("|'|\\"|\\x22|\\u0022)(?:Aeza|AdminVPS|1cloud)(?:"|'|\\"|\\x22|\\u0022)\s*,\s*(?:"|'|\\"|\\x22|\\u0022)(?:aeza\.net|adminvps\.ru|1cloud\.ru)(?:"|'|\\"|\\x22|\\u0022)\s*\]`)

func providerCatalog(raw []byte) []byte {
	m := catalogRow.FindSubmatchIndex(raw)
	if m == nil {
		return raw
	}
	q := string(raw[m[2]:m[3]])
	var rows strings.Builder
	for _, p := range [][2]string{{"dhost.su", "dhost.su"}, {"QWINS hoster", "qwins.co"}} {
		if !bytes.Contains(raw, []byte(q+p[1]+q)) {
			rows.WriteString(",[" + q + p[0] + q + "," + q + p[1] + q + "]")
		}
	}
	out := make([]byte, 0, len(raw)+rows.Len())
	out = append(out, raw[:m[1]]...)
	out = append(out, rows.String()...)
	out = append(out, raw[m[1]:]...)
	return bytes.ReplaceAll(out, []byte("https://www.google.com/s2/favicons?domain="), []byte("/axottle-assets/provider-icon?domain="))
}

func projectProviderChunk(resp *http.Response) error {
	if resp.StatusCode != 200 || resp.Body == nil || resp.Header.Get("Content-Encoding") != "" && resp.Header.Get("Content-Encoding") != "identity" {
		return nil
	}
	const max = 8 << 20
	if resp.ContentLength > max {
		return nil
	}
	body := resp.Body
	raw, err := io.ReadAll(io.LimitReader(body, max+1))
	if err != nil {
		body.Close()
		return err
	}
	if len(raw) > max {
		resp.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(raw), body), body}
		return nil
	}
	body.Close()
	out := providerCatalog(raw)
	resp.Body = io.NopCloser(bytes.NewReader(out))
	if !bytes.Equal(raw, out) {
		resp.ContentLength = int64(len(out))
		resp.Header.Set("Content-Length", strconv.Itoa(len(out)))
		resp.Header.Del("ETag")
		resp.Header.Del("Last-Modified")
		resp.Header.Del("Content-MD5")
		resp.Header.Del("Digest")
		resp.Header.Set("Cache-Control", "no-cache")
	}
	return nil
}
