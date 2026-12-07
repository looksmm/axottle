package flowtools

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/looksmm/axottle/internal/applyreceipt"
)

// Read a single version's final checks when a browser loses the original
// response. Require the existing audit permission and native Flow access.
func ApplyOutcome(w http.ResponseWriter, r *http.Request, read Reader, lookup applyreceipt.Reader) {
	w.Header().Set("Cache-Control", "private, no-store")
	if r.Method != "GET" {
		w.Header().Set("Allow", "GET")
		w.WriteHeader(405)
		return
	}
	flow, version, ok := strings.Cut(strings.TrimPrefix(r.URL.Path, "/api/v1/flow-tools/apply-outcome/"), "/")
	project := r.Header.Get("X-Axottle-Project")
	if !ok || !identifier.MatchString(flow) || !identifier.MatchString(version) || !identifier.MatchString(project) {
		http.NotFound(w, r)
		return
	}
	if code := authorize(r, read, "audit.view"); code != 200 {
		w.WriteHeader(code)
		return
	}
	var unit struct {
		ID      string
		Project string `json:"project_id"`
	}
	if code := read(r, "/api/v1/connection-units/"+flow, &unit); code != 200 {
		w.WriteHeader(code)
		return
	}
	if unit.ID != flow || unit.Project != project {
		http.NotFound(w, r)
		return
	}
	if lookup == nil {
		w.WriteHeader(503)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	out, err := lookup(ctx, project, flow, "", version)
	if err != nil {
		w.WriteHeader(503)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"outcome": out})
}
