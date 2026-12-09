package main

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// A task cannot grant consent or select a different node-local WARP runtime.
// Only the operator's private local policy controls the CLI consent flag.
type warpControl struct {
	Backend      string `json:"backend"`
	Interface    string `json:"interface,omitempty"`
	ProxyPort    uint16 `json:"proxy_port,omitempty"`
	PsiphonPort  uint16 `json:"psiphon_port,omitempty"`
	AllowInstall bool   `json:"allow_install,omitempty"`
	AcceptTerms  bool   `json:"accept_cli_terms,omitempty"`
}

func (c *warpControl) validate() error {
	if c == nil {
		return nil
	}
	switch c.Backend {
	case "cloudflare_proxy":
		if c.Interface != "" {
			return errors.New("proxy policy cannot select a WireGuard interface")
		}
	case "native_wireguard":
		if c.AcceptTerms || c.ProxyPort != 0 || !interfaceName.MatchString(c.Interface) || strings.HasPrefix(c.Interface, "-") || c.Interface == "." || c.Interface == ".." || c.Interface == "lo" || c.Interface == "all" || c.Interface == "default" {
			return errors.New("invalid WireGuard control policy")
		}
	default:
		return errors.New("unsupported local WARP control backend")
	}
	return nil
}
func managedWireGuard(name string) bool {
	path := filepath.Join("/etc/wireguard", name+".conf")
	info, e := os.Lstat(path)
	if e != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 65536 {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 0 {
		return false
	}
	raw, e := privateNativeFile(path)
	if e != nil {
		return false
	}
	return managedWGConfig(string(raw))
}
func managedWGConfig(raw string) bool {
	marker, off, inInterface := false, false, false
	for line := range strings.SplitSeq(raw, "\n") {
		l := strings.TrimSpace(line)
		if l == "# axottle-managed-warp-native-v1" {
			marker = true
		}
		if strings.HasPrefix(l, "[") {
			inInterface = strings.EqualFold(l, "[Interface]")
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "table":
			if !inInterface || off || strings.TrimSpace(v) != "off" {
				return false
			}
			off = true
		case "preup", "postup", "predown", "postdown", "saveconfig":
			return false
		}
	}
	return marker && off
}
func cliState(ctx context.Context, cli string, accept bool) string {
	args := []string{"status"}
	if accept {
		args = append([]string{"--accept-tos"}, args...)
	}
	raw, ok := nodeStatusCommand(ctx, cli, args...)
	if !ok {
		return ""
	}
	for l := range strings.SplitSeq(raw, "\n") {
		s, ok := strings.CutPrefix(strings.TrimSpace(l), "Status update: ")
		if ok && (s == "Connected" || s == "Disconnected") {
			return s
		}
	}
	return ""
}
func controlNativeWarp(ctx context.Context, c *warpControl, t productionTask) (map[string]any, error) {
	if c == nil {
		return nil, errors.New("WARP changes are disabled for this registration")
	}
	if e := c.validate(); e != nil {
		return nil, e
	}
	o, e := decodeWarpOptions(t.Payload)
	if e != nil {
		return nil, e
	}
	var requested struct {
		Backend   string
		Interface string
		ProxyPort uint16 `json:"proxy_port"`
	}
	if e = json.Unmarshal(t.Payload, &requested); e != nil {
		return nil, e
	}
	if requested.Backend != "" && requested.Backend != "auto" && requested.Backend != c.Backend {
		return nil, errors.New("task selects a different WARP backend")
	}
	if o.InspectOnly {
		return nil, errors.New("inspect_only is not a transition")
	}
	connect := t.Kind == "warp.connect"
	var action func() bool
	var reached func() bool
	if c.Backend == "cloudflare_proxy" {
		port := c.ProxyPort
		if port == 0 {
			port = 40000
		}
		if requested.ProxyPort != 0 && requested.ProxyPort != port {
			return nil, errors.New("task selects a different WARP proxy")
		}
		cli := warpCLIPath()
		if cli == "" {
			return nil, errors.New("warp-cli not found")
		}
		state, err := c.proxyState(ctx, cli)
		if err != nil {
			return nil, err
		}
		if state.Mode != "proxy" || state.Port != port {
			return nil, errors.New("existing WARP mode or proxy port differs from the enrolled local proxy")
		}
		op := "disconnect"
		if connect {
			op = "connect"
		}
		args := []string{op}
		if c.AcceptTerms {
			args = append([]string{"--accept-tos"}, args...)
		}
		action = func() bool { _, ok := nodeStatusCommand(ctx, cli, args...); return ok }
		reached = func() bool {
			if !connect {
				return cliState(ctx, cli, c.AcceptTerms) == "Disconnected"
			}
			trace, ok := warpTrace(ctx, warpEnvironment{run: nodeStatusCommand}, localSOCKS("127.0.0.1", port))
			return ok && (trace == "on" || trace == "plus")
		}
	} else {
		if requested.Interface != "" && requested.Interface != c.Interface {
			return nil, errors.New("task selects a different WireGuard interface")
		}
		if !managedWireGuard(c.Interface) {
			return nil, errors.New("expected a protected Axottle-managed Table=off WireGuard configuration")
		}
		unit := "wg-quick@" + c.Interface + ".service"
		op := "stop"
		if connect {
			op = "start"
		}
		action = func() bool { _, ok := nodeStatusCommand(ctx, "systemctl", op, "--", unit); return ok }
		reached = func() bool {
			if !connect {
				state, ok := nodeStatusCommand(ctx, "systemctl", "show", "--property=ActiveState", "--value", "--", unit)
				interfaces, e := net.Interfaces()
				if !ok || strings.TrimSpace(state) != "inactive" || e != nil {
					return false
				}
				for _, i := range interfaces {
					if i.Name == c.Interface {
						return false
					}
				}
				return true
			}
			trace, ok := warpTrace(ctx, warpEnvironment{run: nodeStatusCommand}, []string{"--noproxy", "*", "--interface", "if!" + c.Interface})
			return ok && (trace == "on" || trace == "plus")
		}
	}
	done := map[string]any{"ok": true, "output": ""}
	if reached() {
		return done, nil
	}
	issued := action()
	timeout, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	for {
		if reached() {
			return done, nil
		}
		if !issued {
			return nil, errors.New("WARP command was not confirmed; verify the installed runtime and local CLI consent")
		}
		select {
		case <-timeout.Done():
			return nil, errors.New("WARP transition did not reach the requested state")
		case <-time.After(time.Second):
		}
	}
}
