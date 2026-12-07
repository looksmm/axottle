package flowtools

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

type accessRequest struct {
	Mode  string   `json:"mode"`
	Slug  string   `json:"slug"`
	Files []string `json:"files"`
}
type accessResult struct {
	State string `json:"state"`
	Path  string `json:"path,omitempty"`
	UID   int    `json:"uid,omitempty"`
	Count int    `json:"count,omitempty"`
}

// Only the Engine's deployment can supply a filesystem target. Browsers cannot
// select a path or supply anything to the forced SSH command.
func SiteAccess(w http.ResponseWriter, r *http.Request, read Reader) {
	nodeID := strings.TrimPrefix(r.URL.Path, "/api/v1/flow-tools/site-access/")
	project := r.Header.Get("X-Axottle-Project")
	if !identifier.MatchString(nodeID) || !identifier.MatchString(project) {
		http.NotFound(w, r)
		return
	}
	if r.Method != "POST" {
		w.Header().Set("Allow", "POST")
		w.WriteHeader(405)
		return
	}
	if !sameSite(r) {
		w.WriteHeader(403)
		return
	}
	if r.ContentLength != 0 || r.URL.RawQuery != "" {
		w.WriteHeader(400)
		return
	}
	if status := authorize(r, read, "nodes.operate"); status != 200 {
		w.WriteHeader(status)
		return
	}
	var n node
	if status := read(r, "/api/v1/nodes/"+nodeID, &n); status != 200 {
		w.WriteHeader(status)
		return
	}
	if n.ID != nodeID {
		w.WriteHeader(502)
		return
	}
	config := filepath.Join("/etc/axottle-flow-probes", project, nodeID, "ssh_config")
	if _, err := os.Stat(config); err != nil {
		response(w, 200, accessResult{State: "not_enrolled"})
		return
	}
	var site struct {
		Deployment struct {
			ID       string
			Node     string `json:"node_id"`
			Path     string `json:"deployed_path"`
			Server   string `json:"web_server"`
			Template struct{ Slug string }
			Metadata struct {
				Files []string `json:"files_written"`
			}
		}
	}
	if status := read(r, "/api/v1/nodes/"+nodeID+"/selfsteal", &site); status != 200 {
		w.WriteHeader(status)
		return
	}
	d := site.Deployment
	request := accessRequest{Mode: "site-access", Files: []string{}}
	if d.ID != "" {
		if d.Node != nodeID || d.Server != "nginx" || !identifier.MatchString(d.Template.Slug) || d.Path != "/var/lib/axottle/decoy-sites/"+d.Template.Slug+"/current" || len(d.Metadata.Files) > 128 {
			response(w, 200, accessResult{State: "unchecked"})
			return
		}
		request.Slug, request.Files = d.Template.Slug, d.Metadata.Files
	}
	select {
	case slots <- struct{}{}:
		defer func() { <-slots }()
	default:
		w.WriteHeader(429)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 11*time.Second)
	defer cancel()
	arg, _ := json.Marshal(request)
	cmd := exec.CommandContext(ctx, "/usr/bin/ssh", "-T", "-F", config, "source")
	cmd.Stdin = bytes.NewReader(arg)
	stdout, err := cmd.StdoutPipe()
	if err != nil || cmd.Start() != nil {
		response(w, 200, accessResult{State: "unchecked"})
		return
	}
	data, err := io.ReadAll(io.LimitReader(stdout, 4097))
	_ = stdout.Close()
	wait := cmd.Wait()
	var result accessResult
	if err != nil || wait != nil || len(data) > 4096 || json.Unmarshal(data, &result) != nil || result.State == "" {
		result = accessResult{State: "unchecked"}
	}
	response(w, 200, result)
}
