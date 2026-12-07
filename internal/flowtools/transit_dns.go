package flowtools

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

// Check only the managed peer's configured name. A DNS response is evidence
// about name resolution, not proof of connectivity from the entry node.
func TransitDNS(w http.ResponseWriter, r *http.Request, read Reader) {
	nodeID := strings.TrimPrefix(r.URL.Path, "/api/v1/flow-tools/transit-dns/")
	if !identifier.MatchString(nodeID) || !identifier.MatchString(r.Header.Get("X-Axottle-Project")) {
		http.NotFound(w, r)
		return
	}
	if r.Method != "GET" {
		w.WriteHeader(405)
		return
	}
	var n node
	if code := read(r, "/api/v1/nodes/"+nodeID, &n); code != 200 {
		w.WriteHeader(code)
		return
	}
	if n.ID != nodeID {
		w.WriteHeader(502)
		return
	}
	host := strings.TrimSuffix(n.Domain, ".")
	if host == "" {
		host = n.IP
	}
	var ips []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		ips = []netip.Addr{ip}
	} else {
		if !strings.Contains(host, ".") || len(host) > 253 || strings.ContainsAny(host, "/:@ %") {
			w.WriteHeader(422)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
		defer cancel()
		addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host+".")
		if err != nil {
			w.WriteHeader(502)
			return
		}
		ips = addrs
	}
	response(w, 200, map[string]any{"host": host, "addresses": ips})
}
