// Package flowtools measures a single saved Flow link from its source node.
package flowtools

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

type Reader func(*http.Request, string, any) int

var identifier = regexp.MustCompile(`^[A-Za-z0-9_-]{1,80}$`)

type block struct {
	ID   string
	Data struct {
		Address  string
		Assigned []string `json:"assigned_node_ids"`
		Group    string   `json:"node_group_id"`
		Advanced struct {
			Port   int
			Listen string
		}
		Reality struct {
			Names []string `json:"serverNames"`
		}
	}
}
type graph struct {
	Blocks []block
	Edges  []struct {
		ID     string
		Source string `json:"source_block_id"`
		Target string `json:"target_block_id"`
	}
}
type endpoint struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	IP      string `json:"-"`
	Port    int    `json:"-"`
	NameTLS string `json:"-"`
}
type node struct{ ID, Name, IP, Domain string }

func endpoints(r *http.Request, read Reader, b block, destination bool) ([]endpoint, int) {
	blocks := []block{b}
	names := map[string]string{}
	if b.Data.Group != "" {
		if !identifier.MatchString(b.Data.Group) {
			return nil, 422
		}
		var group struct {
			Graph   graph
			Members []struct {
				ID      string `json:"node_id"`
				Name    string `json:"node_name"`
				Enabled bool
			}
		}
		if code := read(r, "/api/v1/node-groups/"+b.Data.Group, &group); code != 200 {
			return nil, code
		}
		blocks = group.Graph.Blocks
		for _, m := range group.Members {
			if m.Enabled {
				names[m.ID] = m.Name
			}
		}
	}
	result := []endpoint{}
	seen := map[string]bool{}
	for _, part := range blocks {
		for _, id := range part.Data.Assigned {
			if !identifier.MatchString(id) || seen[id] || (b.Data.Group != "" && names[id] == "") {
				continue
			}
			if len(result) >= 64 {
				return nil, 422
			}
			var n node
			if code := read(r, "/api/v1/nodes/"+id, &n); code != 200 {
				return nil, code
			}
			if n.ID != id {
				return nil, 502
			}
			e := endpoint{ID: id, Name: n.Name, IP: n.IP}
			if destination {
				e.Port = part.Data.Advanced.Port
				listen := part.Data.Advanced.Listen
				if e.Port == 0 {
					e.Port = b.Data.Advanced.Port
				}
				if listen == "" {
					listen = b.Data.Advanced.Listen
				}
				if e.Port < 1 || e.Port > 65535 {
					continue
				}
				ip, err := netip.ParseAddr(n.IP)
				if local, parseErr := netip.ParseAddr(listen); parseErr == nil && local.IsLoopback() {
					// A shared transit accepts connections at its public dial address.
					// Inventory ownership is checked below, just like a public bind.
					ip, err = netip.ParseAddr(part.Data.Address)
				} else if listen != "" && listen != "::" && listen != "0.0.0.0" {
					ip, err = netip.ParseAddr(listen)
				}
				if err != nil || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Zone() != "" {
					continue
				}
				if ip.String() != n.IP {
					var network struct {
						Node      string `json:"node_id"`
						Addresses []struct {
							IP      string
							Present bool
						}
					}
					if code := read(r, "/api/v1/nodes/"+id+"/network", &network); code != 200 {
						return nil, code
					}
					owned := false
					for _, a := range network.Addresses {
						if x, err := netip.ParseAddr(a.IP); err == nil && x == ip && a.Present && network.Node == id {
							owned = true
						}
					}
					if !owned {
						continue
					}
				}
				e.IP = ip.String()
				e.NameTLS = n.Domain
				if len(part.Data.Reality.Names) > 0 {
					e.NameTLS = part.Data.Reality.Names[0]
				}
			}
			seen[id] = true
			result = append(result, e)
		}
	}
	return result, 200
}
func choices(r *http.Request, read Reader, flow, edge string) ([]endpoint, []endpoint, int) {
	var g graph
	if code := read(r, "/api/v1/connection-units/"+flow+"/graph", &g); code != 200 {
		return nil, nil, code
	}
	for _, e := range g.Edges {
		if e.ID == edge {
			var src, dst block
			for _, b := range g.Blocks {
				if b.ID == e.Source {
					src = b
				}
				if b.ID == e.Target {
					dst = b
				}
			}
			a, s := endpoints(r, read, src, false)
			if s != 200 {
				return nil, nil, s
			}
			b, s := endpoints(r, read, dst, true)
			return a, b, s
		}
	}
	return nil, nil, 404
}
func response(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "private, no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}
func sameSite(r *http.Request) bool {
	return r.Header.Get("X-Axottle-Action") == "flow-tools" && (r.Header.Get("Origin") == "" || r.Header.Get("Origin") == r.URL.Scheme+"://"+r.Host)
}

var slots = make(chan struct{}, 4)

type sample struct {
	TCP   *float64 `json:"tcp_ms,omitempty"`
	TLS   *float64 `json:"tls_ms,omitempty"`
	Error string   `json:"error,omitempty"`
}

func Link(w http.ResponseWriter, r *http.Request, read Reader) {
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/v1/flow-tools/links/"), "/")
	if len(parts) != 2 || !identifier.MatchString(parts[0]) || !identifier.MatchString(parts[1]) {
		http.NotFound(w, r)
		return
	}
	if r.Method != "GET" && r.Method != "POST" {
		w.WriteHeader(405)
		return
	}
	if !identifier.MatchString(r.Header.Get("X-Axottle-Project")) {
		w.WriteHeader(400)
		return
	}
	if r.Method == "POST" && !sameSite(r) {
		w.WriteHeader(403)
		return
	}
	if r.Method == "POST" {
		if status := authorize(r, read, "nodes.operate"); status != 200 {
			w.WriteHeader(status)
			return
		}
	}
	a, b, status := choices(r, read, parts[0], parts[1])
	if status != 200 {
		w.WriteHeader(status)
		return
	}
	if r.Method == "GET" {
		response(w, 200, map[string]any{"sources": a, "targets": b})
		return
	}
	var input struct{ Source, Target, Mode string }
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
	dec.DisallowUnknownFields()
	if dec.Decode(&input) != nil || dec.Decode(&struct{}{}) != io.EOF || (input.Mode != "tcp" && input.Mode != "tls") {
		w.WriteHeader(400)
		return
	}
	var src, dst endpoint
	for _, e := range a {
		if e.ID == input.Source {
			src = e
		}
	}
	for _, e := range b {
		if e.ID == input.Target {
			dst = e
		}
	}
	if src.ID == "" || dst.ID == "" || src.ID == dst.ID {
		w.WriteHeader(422)
		return
	}
	// Enrollment binds the installation, project and node to a limited SSH identity.
	dir := filepath.Join("/etc/axottle-flow-probes", r.Header.Get("X-Axottle-Project"), src.ID)
	if _, err := os.Stat(filepath.Join(dir, "ssh_config")); err != nil {
		response(w, 409, map[string]string{"error": "source_not_enrolled"})
		return
	}
	select {
	case slots <- struct{}{}:
		defer func() { <-slots }()
	default:
		w.WriteHeader(429)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/ssh", "-T", "-F", filepath.Join(dir, "ssh_config"), "source")
	arg, _ := json.Marshal(map[string]any{"id": dst.ID, "ip": dst.IP, "port": dst.Port, "sni": dst.NameTLS, "mode": input.Mode})
	cmd.Stdin = strings.NewReader(string(arg))
	stdout, err := cmd.StdoutPipe()
	if err != nil || cmd.Start() != nil {
		w.WriteHeader(502)
		return
	}
	data, err := io.ReadAll(io.LimitReader(stdout, 4097))
	_ = stdout.Close()
	wait := cmd.Wait()
	var out sample
	if err != nil || wait != nil || len(data) > 4096 || json.Unmarshal(data, &out) != nil {
		response(w, 502, map[string]string{"error": "source_unreachable"})
		return
	}
	if out.TCP == nil && out.Error == "" {
		w.WriteHeader(502)
		return
	}
	response(w, 200, map[string]any{"source": src.Name, "target": dst.Name, "address": fmt.Sprintf("%s", netip.AddrPortFrom(netip.MustParseAddr(dst.IP), uint16(dst.Port))), "mode": input.Mode, "result": out})
}
