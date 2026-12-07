// Package agentupdates distributes the node-local schedule with the signed panel.
package agentupdates

import (
	_ "embed"
	"net/http"
)

//go:embed install.sh
var install string

//go:embed update.py
var helper string

func Script() string {
	return "#!/bin/sh\nset -eu\nwork=$(mktemp -d)\ntrap 'rm -rf -- \"$work\"' EXIT\ncat >\"$work/update.py\" <<'AXOTTLE_LOCAL_AGENT_PY'\n" + helper + "\nAXOTTLE_LOCAL_AGENT_PY\ncat >\"$work/install.sh\" <<'AXOTTLE_LOCAL_AGENT_SH'\n" + install + "\nAXOTTLE_LOCAL_AGENT_SH\nsh \"$work/install.sh\"\n"
}
func Serve(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" && r.Method != "HEAD" {
		w.Header().Set("Allow", "GET, HEAD")
		w.WriteHeader(405)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	if r.Method == "GET" {
		_, _ = w.Write([]byte(Script()))
	}
}
