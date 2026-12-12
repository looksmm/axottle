package flowtools

import (
	"database/sql"
	"net/http"
	"strings"

	"github.com/looksmm/axottle/internal/flowconfig"
)

const (
	ConfiguratorModeInjectHosts       = flowconfig.ConfiguratorModeInjectHosts
	ConfiguratorModeInjectHostsRelays = flowconfig.ConfiguratorModeInjectHostsRelays
	ConfiguratorModeServerBalancer    = flowconfig.ConfiguratorModeServerBalancer
)

// FlowConfigurator serves GET/PUT /api/v1/flow-tools/configurator/<flowID> so
// operators can choose between client-side Remnawave injectHosts and server-side
// burstObservatory per Flow directly from the panel UI.
func FlowConfigurator(w http.ResponseWriter, r *http.Request, read Reader, db *sql.DB) {
	flow := strings.TrimPrefix(r.URL.Path, "/api/v1/flow-tools/configurator/")
	project := r.Header.Get("X-Axottle-Project")
	if flow == "" || strings.Contains(flow, "/") || !identifier.MatchString(flow) || !identifier.MatchString(project) {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPut {
		w.Header().Set("Allow", "GET, PUT")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if r.Method == http.MethodPut && !sameSite(r) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if c := authorize(r, read, "remnawave.manage"); c != http.StatusOK {
		if c2 := authorize(r, read, "connection_units.apply"); c2 != http.StatusOK {
			w.WriteHeader(c)
			return
		}
	}
	var u struct {
		ID      string `json:"id"`
		Project string `json:"project_id"`
	}
	if c := read(r, "/api/v1/connection-units/"+flow, &u); c != http.StatusOK {
		w.WriteHeader(c)
		return
	}
	if u.ID != flow || u.Project != project {
		http.NotFound(w, r)
		return
	}

	flowconfig.Serve(w, r, db, project, flow, authorize(r, read, "connection_units.edit") == http.StatusOK)
}
