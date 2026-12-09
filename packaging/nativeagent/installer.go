// Package nativeagent serves the stable fork's node installer.
package nativeagent

import (
	_ "embed"
	"net/http"
	"regexp"
	"strings"

	"github.com/looksmm/axottle/packaging/fork"
)

//go:embed install.sh
var template string
var sequence = regexp.MustCompile("^[1-9][0-9]{0,5}$")
var commit = regexp.MustCompile("^[0-9a-f]{40}$")

func Serve(w http.ResponseWriter, r *http.Request, build, revision string) {
	if r.Method != "GET" && r.Method != "HEAD" {
		w.Header().Set("Allow", "GET, HEAD")
		w.WriteHeader(405)
		return
	}
	if !sequence.MatchString(build) || !commit.MatchString(revision) {
		http.Error(w, "A signed panel release is required", 503)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method == "GET" {
		_, _ = w.Write([]byte(strings.NewReplacer("@SEQUENCE@", build, "@REVISION@", revision, "@PUBLIC_KEY@", strings.TrimSpace(fork.PublicKey)).Replace(template)))
	}
}
