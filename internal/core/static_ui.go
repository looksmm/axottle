package core

import (
	"bytes"
	"mime"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/looksmm/axottle/internal/flowtools"
)

type staticUIHandler struct {
	root string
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
	return &staticUIHandler{root: abs}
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

	// 2. Dynamic Next.js RSC payload (.txt) fallback for /new/connection-units/<id>.txt and /new/nodes/<id>.txt
	if strings.HasSuffix(reqPath, ".txt") {
		if strings.HasPrefix(reqPath, "/new/connection-units/") {
			if full, _, ok := h.resolvePath("/new/connection-units/_.txt"); ok {
				h.serveFile(w, r, full, reqPath)
				return
			}
		}
		if strings.HasPrefix(reqPath, "/new/nodes/") {
			if full, _, ok := h.resolvePath("/new/nodes/_.txt"); ok {
				h.serveFile(w, r, full, reqPath)
				return
			}
		}
		http.NotFound(w, r)
		return
	}

	// 3. Static asset paths that do not exist should return 404 (never HTML).
	if strings.HasPrefix(reqPath, "/_next/") || strings.HasPrefix(reqPath, "/_assets/") || strings.HasPrefix(reqPath, "/api/") {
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
