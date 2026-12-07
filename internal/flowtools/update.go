package flowtools

import (
	"encoding/json"
	"net/http"
	"os"
	"slices"
)

type session struct {
	Admin       bool `json:"is_bootstrap_superuser"`
	Permissions []string
}

func authorize(r *http.Request, read Reader, permission string) int {
	var u session
	if status := read(r, "/api/v1/auth/me", &u); status != 200 {
		return status
	}
	if u.Admin || (permission != "" && (slices.Contains(u.Permissions, permission) || slices.Contains(u.Permissions, "*"))) {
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
	var state struct {
		Latest int    `json:"latest"`
		Status string `json:"status"`
		Base   string `json:"base"`
	}
	data, err := os.ReadFile("/var/lib/axottle-fork/status.json")
	if err != nil || json.Unmarshal(data, &state) != nil {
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
	f, err := os.OpenFile("/run/axottle-fork/request", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if os.IsExist(err) {
		response(w, 202, map[string]string{"status": "queued"})
		return
	}
	if err != nil {
		w.WriteHeader(503)
		return
	}
	_ = f.Close()
	response(w, 202, map[string]string{"status": "queued"})
}
