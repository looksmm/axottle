package core

import (
	"bytes"
	"encoding/json"
	"mime"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"github.com/looksmm/axottle/internal/flowtools"
)

var (
	nextFPushRe  = regexp.MustCompile(`self\.__next_f\.push\(\[1,("(?:[^"\\]|\\.)*")\]\)`)
	rscDynamicID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
)

type staticUIHandler struct {
	root string

	rscMu    sync.RWMutex
	rscCache map[string][]byte
}

func newStaticUIHandler(dir string) *staticUIHandler {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return nil
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil
	}
	if info, err := os.Stat(abs); err != nil || !info.IsDir() {
		return nil
	}
	return &staticUIHandler{
		root:     abs,
		rscCache: make(map[string][]byte),
	}
}

func (h *staticUIHandler) resolvePath(rel string) (string, os.FileInfo, bool) {
	cleaned := filepath.Clean("/" + rel)
	full := filepath.Join(h.root, filepath.FromSlash(strings.TrimPrefix(cleaned, "/")))
	if full != h.root && !strings.HasPrefix(full, h.root+string(filepath.Separator)) {
		return "", nil, false
	}
	info, err := os.Stat(full)
	if err != nil || info.IsDir() {
		return "", nil, false
	}
	return full, info, true
}

func (h *staticUIHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	reqPath := path.Clean("/" + r.URL.Path)

	// 1. Direct exact file match (JS chunks, CSS, images, fonts, RSC .txt, /install/axottle-agent.sh).
	// Next.js static export emits dynamic chunk directories with percent-encoded brackets
	// (e.g. %5Bid%5D, %5Bsection%5D) while Go's r.URL.Path auto-decodes them to [id], [section].
	// Try decoded path, raw escaped path, and bracket-escaped path so both layouts resolve cleanly.
	if reqPath != "/" {
		fileCandidates := []string{reqPath}
		if esc := path.Clean("/" + r.URL.EscapedPath()); esc != reqPath {
			fileCandidates = append(fileCandidates, esc)
		}
		if strings.ContainsAny(reqPath, "[]") {
			bracketEsc := strings.NewReplacer("[", "%5B", "]", "%5D").Replace(reqPath)
			fileCandidates = append(fileCandidates, bracketEsc)
		}
		for _, cand := range fileCandidates {
			if full, _, ok := h.resolvePath(cand); ok {
				h.serveFile(w, r, full, reqPath)
				return
			}
		}
	}

	// 2. Next.js App Router RSC Flight payload (.txt):
	// Static export embeds the exact Flight stream inside every page's HTML
	// via self.__next_f.push([1,"..."]). Synthesizing .txt on demand (cached
	// in memory) makes client-side prefetching & soft navigation return 200 OK
	// across all 62 static routes and dynamic [id]/[section] routes with zero 404s.
	if strings.HasSuffix(reqPath, ".txt") && reqPath != "/robots.txt" && !strings.HasPrefix(reqPath, "/_next/") && !strings.HasPrefix(reqPath, "/api/") {
		if payload, ok := h.resolveRSC(reqPath); ok {
			w.Header().Set("Content-Type", "text/x-component; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Vary", "RSC, Next-Router-State-Tree, Next-Router-Prefetch")
			w.WriteHeader(http.StatusOK)
			if r.Method != http.MethodHead {
				_, _ = w.Write(payload)
			}
			return
		}
		http.NotFound(w, r)
		return
	}

	// 2b. Built-in crisp vector SVG country flags & OS badges for /assets/flags/*.svg & /assets/os/*.svg
	if strings.HasPrefix(reqPath, "/assets/flags/") && strings.HasSuffix(strings.ToLower(reqPath), ".svg") {
		if svg, ok := renderFlagSVG(path.Base(reqPath)); ok {
			w.Header().Set("Content-Type", "image/svg+xml; charset=utf-8")
			w.Header().Set("Cache-Control", "public, max-age=86400")
			w.WriteHeader(http.StatusOK)
			if r.Method != http.MethodHead {
				_, _ = w.Write(svg)
			}
			return
		}
	}
	if strings.HasPrefix(reqPath, "/assets/os/") && strings.HasSuffix(strings.ToLower(reqPath), ".svg") {
		if svg, ok := renderOSIconSVG(path.Base(reqPath)); ok {
			w.Header().Set("Content-Type", "image/svg+xml; charset=utf-8")
			w.Header().Set("Cache-Control", "public, max-age=86400")
			w.WriteHeader(http.StatusOK)
			if r.Method != http.MethodHead {
				_, _ = w.Write(svg)
			}
			return
		}
	}

	// 3. Static asset paths that do not exist should return 404 (never HTML).
	if strings.HasPrefix(reqPath, "/_next/") || strings.HasPrefix(reqPath, "/_assets/") || strings.HasPrefix(reqPath, "/assets/") || strings.HasPrefix(reqPath, "/api/") {
		http.NotFound(w, r)
		return
	}

	// 4. HTML route resolution
	candidates := []string{}
	if reqPath == "/" {
		candidates = append(candidates, "/index.html")
	} else {
		trimmed := strings.TrimSuffix(reqPath, "/")
		candidates = append(candidates, trimmed+".html", trimmed+"/index.html")
		if strings.HasPrefix(trimmed, "/new/connection-units/") {
			candidates = append(candidates, "/new/connection-units/_.html")
		} else if strings.HasPrefix(trimmed, "/new/nodes/") {
			candidates = append(candidates, "/new/nodes/_.html")
		} else if strings.HasPrefix(trimmed, "/new/support/") {
			candidates = append(candidates, "/new/support/tickets.html")
		}
		candidates = append(candidates, "/index.html")
	}

	for _, c := range candidates {
		if full, _, ok := h.resolvePath(c); ok {
			h.serveHTML(w, r, full)
			return
		}
	}
	http.NotFound(w, r)
}

func (h *staticUIHandler) serveFile(w http.ResponseWriter, r *http.Request, full, reqPath string) {
	if strings.HasSuffix(full, ".html") {
		h.serveHTML(w, r, full)
		return
	}
	if reqPath == "/install/axottle-agent.sh" {
		w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		http.ServeFile(w, r, full)
		return
	}
	// Augment the frontend provider catalog chunk with fork hosting providers
	// (QWINS hoster, dhost.su alongside existing Aeza, REG.RU, Serv.Host).
	if strings.HasPrefix(reqPath, "/_next/static/chunks/8988-") && strings.HasSuffix(reqPath, ".js") {
		if raw, err := os.ReadFile(full); err == nil {
			anchor := []byte(`[\x22Aeza\x22,\x22aeza.net\x22]`)
			if bytes.Contains(raw, anchor) && !bytes.Contains(raw, []byte(`qwins.co`)) {
				repl := []byte(`[\x22Aeza\x22,\x22aeza.net\x22],[\x22dhost.su\x22,\x22dhost.su\x22],[\x22QWINS\x20hoster\x22,\x22qwins.co\x22]`)
				raw = bytes.Replace(raw, anchor, repl, 1)
			}
			w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
			w.Header().Set("Cache-Control", "no-cache")
			w.WriteHeader(http.StatusOK)
			if r.Method != http.MethodHead {
				_, _ = w.Write(raw)
			}
			return
		}
	}
	if ct := mime.TypeByExtension(filepath.Ext(full)); ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	if strings.HasPrefix(reqPath, "/_next/static/") || strings.HasPrefix(reqPath, "/_assets/") {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		w.Header().Set("Cache-Control", "no-cache")
	}
	http.ServeFile(w, r, full)
}

func (h *staticUIHandler) serveHTML(w http.ResponseWriter, r *http.Request, full string) {
	raw, err := os.ReadFile(full)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	// Inject our fork's operations.css and flow-tools.js cleanly before </head> (or </body>).
	versionQuery := ""
	if flowtools.Build != "" {
		versionQuery = "?v=" + flowtools.Build
	}
	marker := []byte(`<link rel="stylesheet" href="/axottle-assets/operations.css` + versionQuery + `"><script type="module" src="/axottle-assets/flow-tools.js` + versionQuery + `"></script>`)
	if !bytes.Contains(raw, []byte("/axottle-assets/flow-tools.js")) {
		if idx := bytes.Index(raw, []byte("</head>")); idx >= 0 {
			out := make([]byte, 0, len(raw)+len(marker))
			out = append(out, raw[:idx]...)
			out = append(out, marker...)
			out = append(out, raw[idx:]...)
			raw = out
		} else if idx := bytes.Index(raw, []byte("</body>")); idx >= 0 {
			out := make([]byte, 0, len(raw)+len(marker))
			out = append(out, raw[:idx]...)
			out = append(out, marker...)
			out = append(out, raw[idx:]...)
			raw = out
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(raw)
	}
}

func (h *staticUIHandler) resolveRSC(reqPath string) ([]byte, bool) {
	base := strings.TrimSuffix(reqPath, ".txt")
	base = strings.TrimSuffix(base, "/index")
	if base == "" {
		base = "/"
	}

	var candidates []string
	var dynID string
	if base == "/" {
		candidates = append(candidates, "/index.html")
	} else {
		trimmed := strings.TrimSuffix(base, "/")
		candidates = append(candidates, trimmed+".html", trimmed+"/index.html")
		if id, ok := strings.CutPrefix(trimmed, "/new/connection-units/"); ok && !strings.Contains(id, "/") && rscDynamicID.MatchString(id) {
			candidates = append(candidates, "/new/connection-units/_.html")
			dynID = id
		} else if id, ok := strings.CutPrefix(trimmed, "/new/nodes/"); ok && !strings.Contains(id, "/") && rscDynamicID.MatchString(id) {
			candidates = append(candidates, "/new/nodes/_.html")
			dynID = id
		} else if sec, ok := strings.CutPrefix(trimmed, "/new/support/"); ok && !strings.Contains(sec, "/") && rscDynamicID.MatchString(sec) {
			candidates = append(candidates, "/new/support/tickets.html")
		}
	}

	for _, cand := range candidates {
		full, _, ok := h.resolvePath(cand)
		if !ok {
			continue
		}
		payload, ok := h.extractRSCFromHTML(full)
		if !ok {
			continue
		}
		if dynID != "" && strings.HasSuffix(cand, "/_.html") {
			// Replace only the JSON segment tokens "placeholder" after row 0:
			// so length-prefixed T<hex> chunks before row 0 are never modified.
			if idx := bytes.Index(payload, []byte(`0:{"P":`)); idx >= 0 {
				tail := bytes.ReplaceAll(payload[idx:], []byte(`"placeholder"`), []byte(`"`+dynID+`"`))
				out := make([]byte, 0, idx+len(tail))
				out = append(out, payload[:idx]...)
				out = append(out, tail...)
				return out, true
			}
		}
		return payload, true
	}
	return nil, false
}

func (h *staticUIHandler) extractRSCFromHTML(full string) ([]byte, bool) {
	h.rscMu.RLock()
	cached, found := h.rscCache[full]
	h.rscMu.RUnlock()
	if found {
		return cached, len(cached) > 0
	}

	raw, err := os.ReadFile(full)
	if err != nil {
		return nil, false
	}
	matches := nextFPushRe.FindAllSubmatch(raw, -1)
	if len(matches) == 0 {
		h.rscMu.Lock()
		h.rscCache[full] = nil
		h.rscMu.Unlock()
		return nil, false
	}
	var buf bytes.Buffer
	for _, m := range matches {
		if len(m) < 2 {
			continue
		}
		var chunk string
		if err := json.Unmarshal(m[1], &chunk); err == nil {
			buf.WriteString(chunk)
		}
	}
	out := buf.Bytes()
	h.rscMu.Lock()
	h.rscCache[full] = out
	h.rscMu.Unlock()
	return out, len(out) > 0
}
