package flowtools

import (
	"net/http"

	"github.com/looksmm/axottle/internal/auth"
)

type session struct {
	Admin       bool `json:"is_bootstrap_superuser"`
	Permissions []string
}

// IsBootstrap verifies the current Engine session for administrator-only reads.
func IsBootstrap(r *http.Request, read Reader) bool {
	return authorize(r, read, "") == http.StatusOK
}

func authorize(r *http.Request, read Reader, permission string) int {
	var u session
	if status := read(r, "/api/v1/auth/me", &u); status != 200 {
		return status
	}
	admin := auth.Admin{Permissions: u.Permissions, IsBootstrapSuperuser: u.Admin}
	if u.Admin || permission != "" && admin.Can(auth.Permission(permission)) {
		return 200
	}
	return 403
}
func Update(w http.ResponseWriter, r *http.Request, read Reader) {
	if r.Method != "GET" && r.Method != "POST" {
		w.WriteHeader(405)
		return
	}
	if status := authorize(r, read, ""); status != 200 {
		w.WriteHeader(status)
		return
	}
	if r.Method == "POST" && !sameSite(r) {
		w.WriteHeader(403)
		return
	}
	state, err := diskState()
	if err != nil {
		w.WriteHeader(503)
		return
	}
	if r.Method == "GET" {
		response(w, 200, map[string]any{"installed": Build, "latest": state.Latest, "status": state.Status, "base": state.Base})
		return
	}
	if state.Status != "available" {
		response(w, 409, map[string]string{"error": "no_update"})
		return
	}
	if queueUpdate(state.Latest) != nil {
		w.WriteHeader(503)
		return
	}
	response(w, 202, map[string]string{"status": "queued"})
}
