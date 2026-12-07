// Package nodediag serves the fork's node diagnostics alongside the Engine UI.
package nodediag

import (
	"bytes"
	"embed"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strings"
)

//go:embed assets/*
var assets embed.FS

func Page(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	name := strings.TrimPrefix(r.URL.Path, "/hidepanel/")
	types := map[string]string{"": "text/html; charset=utf-8", "panel.js": "text/javascript; charset=utf-8", "panel.css": "text/css; charset=utf-8"}
	mime, ok := types[name]
	if !ok {
		http.NotFound(w, r)
		return
	}
	if name == "" {
		name = "index.html"
	}
	data, err := assets.ReadFile("assets/" + name)
	if err != nil {
		http.Error(w, "Missing panel asset", 500)
		return
	}
	w.Header().Set("Content-Type", mime)
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodGet {
		_, _ = w.Write(data)
	}
}

var id = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,128}$`)

type owner struct {
	Process   string `json:"process"`
	PID       int    `json:"pid"`
	Container string `json:"container,omitempty"`
}
type socket struct {
	Address string `json:"local_addr"`
}
type target struct {
	Port      int      `json:"port"`
	Protocol  string   `json:"protocol"`
	Supported bool     `json:"supported"`
	Free      *bool    `json:"free"`
	Owners    []owner  `json:"owners"`
	Sockets   []socket `json:"sockets"`
}
type task struct {
	ID     string `json:"id"`
	Node   string `json:"node_id"`
	Kind   string `json:"kind"`
	Status string `json:"status"`
	Result struct {
		Targets []target `json:"targets"`
	} `json:"result"`
}

// Prepare translates exactly two operations to the native authenticated task API.
// The client supplies only the port. The task kind and transport are fixed here.
func Prepare(w http.ResponseWriter, r *http.Request) bool {
	items := strings.Split(strings.TrimPrefix(r.URL.Path, "/hidepanel/api/"), "/")
	if (len(items) != 3 && len(items) != 4) || items[0] != "nodes" || !id.MatchString(items[1]) || items[2] != "listeners" {
		http.NotFound(w, r)
		return false
	}
	path := "/api/v1/nodes/" + items[1] + "/agent/tasks"
	if len(items) == 4 {
		if !id.MatchString(items[3]) || r.Method != http.MethodGet {
			http.NotFound(w, r)
			return false
		}
		path += "/" + items[3]
	} else {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return false
		}
		if strings.Split(r.Header.Get("Content-Type"), ";")[0] != "application/json" {
			http.Error(w, "JSON required", 415)
			return false
		}
		var input struct {
			Port int `json:"port"`
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
		dec.DisallowUnknownFields()
		if dec.Decode(&input) != nil || dec.Decode(&struct{}{}) != io.EOF || input.Port < 1 || input.Port > 65535 {
			http.Error(w, "Invalid TCP port", 400)
			return false
		}
		body, _ := json.Marshal(map[string]any{"kind": "listener.inspect", "payload": map[string]any{"targets": []any{map[string]any{"port": input.Port, "protocol": "tcp"}}}})
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.ContentLength = int64(len(body))
	}
	r.URL.Path, r.URL.RawPath, r.URL.RawQuery = path, "", ""
	r.Header.Set("Accept-Encoding", "identity")
	r.Header.Del("If-None-Match")
	r.Header.Del("If-Modified-Since")
	r.Header.Del("Range")
	return true
}

// Project exposes the fields needed to identify a listener. Process arguments and
// results belonging to other task kinds must never be forwarded by this view.
func Project(res *http.Response) error {
	defer res.Body.Close()
	var out []byte
	res.Header.Del("Content-Encoding")
	res.Header.Del("ETag")
	res.Header.Del("Content-Length")
	res.Header.Del("Location")
	res.Header.Set("Cache-Control", "no-store")
	res.Header.Set("Content-Type", "application/json")
	if res.StatusCode >= 200 && res.StatusCode < 300 {
		var t task
		raw, err := io.ReadAll(io.LimitReader(res.Body, (1<<20)+1))
		if err != nil || len(raw) > 1<<20 || json.Unmarshal(raw, &t) != nil || !id.MatchString(t.ID) {
			res.StatusCode = http.StatusBadGateway
		} else if t.Kind != "listener.inspect" || !matchesRequest(res.Request, t) {
			res.StatusCode = http.StatusNotFound
		} else {
			out, _ = json.Marshal(t)
		}
	} else if res.StatusCode < 400 {
		res.StatusCode = http.StatusBadGateway
	}
	if out == nil {
		out, _ = json.Marshal(map[string]string{"error": http.StatusText(res.StatusCode)})
	}
	res.Body = io.NopCloser(bytes.NewReader(out))
	res.ContentLength = int64(len(out))
	return nil
}

// Bind the result to the node, and for polling also to the requested task ID.
func matchesRequest(r *http.Request, t task) bool {
	if r == nil {
		return false
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/v1/nodes/"), "/")
	if len(parts) < 3 || parts[0] != t.Node {
		return false
	}
	return (len(parts) == 3 && r.Method == http.MethodPost) || (len(parts) == 4 && r.Method == http.MethodGet && parts[3] == t.ID)
}
