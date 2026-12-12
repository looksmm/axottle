package nativeengine

import (
	"context"
	"database/sql"
	"errors"
	"net/http"

	"github.com/looksmm/axottle/internal/flowconfig"
)

func (a *APIPlane) ensureConfiguratorTable(ctx context.Context) error {
	return flowconfig.Ensure(ctx, a.db)
}

// HandleFlowConfigurator serves GET/PUT /api/v1/connection-units/{id}/configurator
// and the legacy alias /api/v1/flow-tools/configurator/{id}.
func (a *APIPlane) HandleFlowConfigurator(w http.ResponseWriter, r *http.Request, flowID string) {
	if r.Method != http.MethodGet && r.Method != http.MethodPut {
		w.Header().Set("Allow", "GET, PUT")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("remnawave.manage") && !op.Can("connection_units.apply") && !op.Can("connection_units.view") && !op.Can("connection_units.edit") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission required"})
		return
	}
	if r.Method == http.MethodPut && !op.Can("remnawave.manage") && !op.Can("connection_units.apply") && !op.Can("connection_units.edit") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission required"})
		return
	}
	_, projID, err := a.loadFlowDoc(r.Context(), flowID)
	if errors.Is(err, sql.ErrNoRows) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "flow not found"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "flow lookup failed"})
		return
	}
	if !op.allowsResource(r, projID) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "project access denied"})
		return
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	flowconfig.Serve(w, r, a.db, projID, flowID, op.Can("connection_units.edit"))
}
