// Package siterecovery adds the node-side reconciler to successful native node installs.
package siterecovery

import (
	"bytes"
	_ "embed"
	"fmt"
	"github.com/looksmm/axottle/packaging/agentupdates"
	"io"
	"net/http"
	"strconv"
	"strings"
)

//go:embed install.sh
var install string

//go:embed recover.py
var helper string

//go:embed renew-nginx.sh
var renewHook string

// Script renders the node-local site recovery installer.
func Script() string {
	var out bytes.Buffer
	out.WriteString("set -eu\nwork=$(mktemp -d)\ntrap 'rm -rf -- \"$work\"' EXIT\n")
	for _, file := range []struct{ name, content string }{{"recover.py", helper}, {"install.sh", install}, {"renew-nginx.sh", renewHook}} {
		fmt.Fprintf(&out, "cat >\"$work/%s\" <<'AXOTTLE_SITE_PAYLOAD'\n%s\nAXOTTLE_SITE_PAYLOAD\n", file.name, file.content)
	}
	out.WriteString("sh \"$work/install.sh\"\n")
	return out.String()
}

func Installer(res *http.Response) error {
	if res.StatusCode != 200 {
		return nil
	}
	if v := res.Header.Get("Content-Encoding"); v != "" && v != "identity" {
		return fmt.Errorf("unexpected installer encoding")
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 512*1024+1))
	if err != nil {
		return err
	}
	if len(raw) > 512*1024 {
		return fmt.Errorf("installer too large")
	}
	// Replace upstream closed Axottle agent binary URL with our open-source looksmm-agent
	// release so even SSH-provisioned new nodes never download the closed upstream binary.
	const upstreamAgentURL = "https://github.com/Axottle/axottle-agent-releases/releases/latest/download/axottle-agent-linux-${GOARCH}"
	const forkAgentURL = "https://github.com/looksmm/axottle/releases/latest/download/looksmm-agent-linux-${GOARCH}"
	if bytes.Contains(raw, []byte(upstreamAgentURL)) {
		raw = bytes.ReplaceAll(raw, []byte(upstreamAgentURL), []byte(forkAgentURL))
	}

	// Insert before the final successful exit only. The native script also has
	// early exits for binding Remnawave, failed ownership checks and piped stdin.
	if bytes.HasPrefix(raw, []byte("#!/usr/bin/env bash\n# Axottle Agent installer.")) && strings.HasSuffix(strings.TrimSpace(string(raw)), "\nexit 0") {
		at := bytes.LastIndex(raw, []byte("\nexit 0"))
		var out bytes.Buffer
		out.Write(raw[:at])
		out.WriteString("\nif [ \"$AXE_ROLE\" = node ]; then\n(\n")
		out.WriteString(Script())
		out.WriteString(") || echo 'SelfSteal recovery installation failed; check the installer output.' >&2\n(\n")
		out.WriteString(agentupdates.Script())
		out.WriteString(") || echo 'Node update scheduler installation failed.' >&2\nfi\nexit 0\n")
		raw = out.Bytes()
	}
	res.Body = io.NopCloser(bytes.NewReader(raw))
	res.ContentLength = int64(len(raw))
	res.Header.Set("Content-Length", strconv.Itoa(len(raw)))
	for _, k := range []string{"ETag", "Last-Modified", "Content-MD5", "Digest"} {
		res.Header.Del(k)
	}
	res.Header.Set("Cache-Control", "no-store")
	return nil
}
