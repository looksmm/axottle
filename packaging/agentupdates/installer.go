// Package agentupdates distributes the node-local schedule with the signed panel.
package agentupdates

import (
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/looksmm/axottle/packaging/fork"
)

//go:embed install.sh
var install string

//go:embed update.py
var helper string

//go:embed region.py
var regionProbe string

type Package struct {
	Version string `json:"version"`
	Tag     string `json:"tag"`
	Date    string `json:"release_date"`
	Runtime string `json:"runtime"`
}

//go:embed release.json
var metadata []byte
var Release = func() Package {
	var r Package
	if err := json.Unmarshal(metadata, &r); err != nil {
		panic(err)
	}
	return r
}()

//go:embed install-source.sh
var sourceInstall string

//go:embed source-schedule.py
var sourceSchedule string

type scriptFile struct{ name, content string }

func Script() string { return render(install, nil) }

// SourceScript installs the same diagnostic workers with a fork-only update policy.
func SourceScript() string {
	return render(sourceInstall, []scriptFile{{"source-schedule.py", sourceSchedule}})
}

func render(bootstrap string, extras []scriptFile) string {
	var script = "#!/bin/sh\nset -eu\nwork=$(mktemp -d)\ntrap 'rm -rf -- \"$work\"' EXIT\n"
	files := []scriptFile{{"release.pub", fork.PublicKey}, {"update.py", helper}, {"region.py", regionProbe}, {"install.sh", bootstrap}}
	for _, f := range append(files, extras...) {
		script += fmt.Sprintf("cat >\"$work/%s\" <<'AXOTTLE_LOCAL_PAYLOAD'\n%s\nAXOTTLE_LOCAL_PAYLOAD\n", f.name, strings.TrimSuffix(f.content, "\n"))
	}
	return script + "sh \"$work/install.sh\"\n"
}

var InstallerSHA = fmt.Sprintf("%x", sha256.Sum256([]byte(Script())))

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
