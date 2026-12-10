package siterecovery

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestInstallerAugmentsOnlyNativeSuccess(t *testing.T) {
	for _, s := range []struct {
		script string
		want   bool
	}{
		{"#!/usr/bin/env bash\n# Axottle Agent installer.\nGH_BIN_URL=\"${AXE_AGENT_GITHUB_URL:-https://github.com/Axottle/axottle-agent-releases/releases/latest/download/axottle-agent-linux-${GOARCH}}\"\nif false; then exit 1; fi\nexit 0\n", true},
		{"echo unknown\nexit 0\n", false},
	} {
		r := &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(s.script)), Header: http.Header{}}
		if err := Installer(r); err != nil {
			t.Fatal(err)
		}
		result, _ := io.ReadAll(r.Body)
		text := string(result)
		if strings.Contains(text, "axottle-site-recovery.timer") != s.want || strings.Contains(text, "AXE_ROLE\" = node") != s.want || !strings.HasSuffix(text, "exit 0\n") {
			t.Fatal("unexpected install script")
		}
		if s.want && (strings.Contains(text, "https://github.com/Axottle/axottle-agent-releases/releases/latest/download/axottle-agent-linux-${GOARCH}") || !strings.Contains(text, "looksmm/axottle/releases/latest/download/looksmm-agent-linux-${GOARCH}")) {
			t.Fatal("installer did not rewrite upstream agent binary URL to looksmm-agent")
		}
	}
}
