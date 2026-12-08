// Check a live loopback listener or the local HTTPS terminus of a proposed pair.
// The socket destination is always numeric and local to this machine.
package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	tls "github.com/refraction-networking/utls"
)

type target struct {
	Address, SNI, Fingerprint string
	Limit                     int
	PlannedSiteIP             string `json:"planned_site_ip,omitempty"`
}
type result struct {
	Status  string `json:"status"`
	Largest int    `json:"largest"`
}

var browsers = map[string]tls.ClientHelloID{"chrome": tls.HelloChrome_Auto, "firefox": tls.HelloFirefox_Auto, "safari": tls.HelloSafari_Auto, "ios": tls.HelloIOS_Auto, "edge": tls.HelloEdge_Auto, "android": tls.HelloAndroid_11_OkHttp}

// Count wire record payload sizes, including headers split across TCP reads.
type records struct {
	net.Conn
	header              [5]byte
	have, left, largest int
}

func (r *records) observe(p []byte) {
	for len(p) > 0 {
		if r.left > 0 {
			n := min(len(p), r.left)
			r.left -= n
			p = p[n:]
			continue
		}
		n := copy(r.header[r.have:], p)
		r.have += n
		p = p[n:]
		if r.have == 5 {
			r.have = 0
			r.left = int(binary.BigEndian.Uint16(r.header[3:]))
			r.largest = max(r.largest, r.left)
		}
	}
}
func (r *records) Read(p []byte) (int, error) { n, e := r.Conn.Read(p); r.observe(p[:n]); return n, e }

// The site may be dual-stack. Every DNS answer must be an address present on
// this node, and the proposed public listener must be among those answers.
func siteOwned(site netip.Addr, answers []netip.Addr, interfaces []net.Addr) bool {
	owned := make(map[netip.Addr]bool)
	for _, iface := range interfaces {
		if prefix, err := netip.ParsePrefix(iface.String()); err == nil {
			owned[prefix.Addr().Unmap()] = true
		}
	}
	found := false
	for _, ip := range answers {
		ip = ip.Unmap()
		if !owned[ip] || !ip.IsGlobalUnicast() || ip.IsPrivate() {
			return false
		}
		if ip == site {
			found = true
		}
	}
	return found
}
func plannedDestination(ctx context.Context, t target, local netip.AddrPort) (netip.AddrPort, string) {
	site, err := netip.ParseAddr(t.PlannedSiteIP)
	if err != nil || local.Addr() != netip.IPv6Loopback() || local.Port() == 443 ||
		!site.Is6() || site.Is4In6() || !site.IsGlobalUnicast() || site.IsPrivate() || site.Zone() != "" {
		return netip.AddrPort{}, "unsupported"
	}
	answers, err := net.DefaultResolver.LookupNetIP(ctx, "ip", t.SNI)
	if err != nil {
		return netip.AddrPort{}, "site_address"
	}
	ifaces, err := net.InterfaceAddrs()
	if err != nil || !siteOwned(site, answers, ifaces) {
		return netip.AddrPort{}, "site_address"
	}
	// A wildcard or foreign listener must remain a genuine conflict. Release
	// the reservation immediately. Engine checks ownership again at apply.
	l, err := net.ListenTCP("tcp6", net.TCPAddrFromAddrPort(local))
	if err != nil {
		return netip.AddrPort{}, "port_occupied"
	}
	l.Close()
	return netip.AddrPortFrom(site, 443), ""
}
func probe(t target) result {
	addr, e := netip.ParseAddrPort(t.Address)
	hello, ok := browsers[t.Fingerprint]
	if e != nil || !(addr.Addr() == netip.IPv6Loopback() || addr.Addr() == netip.AddrFrom4([4]byte{127, 0, 0, 1})) || addr.Port() == 0 || t.SNI == "" || len(t.SNI) > 253 || !strings.Contains(t.SNI, ".") || net.ParseIP(t.SNI) != nil || !ok || t.Limit < 1 || t.Limit > 8192 {
		return result{Status: "unsupported"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	success := "ready"
	if t.PlannedSiteIP != "" {
		var reason string
		addr, reason = plannedDestination(ctx, t, addr)
		if reason != "" {
			return result{Status: reason}
		}
		success = "planned_ready"
	}
	raw, e := (&net.Dialer{}).DialContext(ctx, "tcp", addr.String())
	if e != nil {
		return result{Status: "tcp_failed"}
	}
	defer raw.Close()
	deadline, _ := ctx.Deadline()
	raw.SetDeadline(deadline)
	wire := &records{Conn: raw}
	conn := tls.UClient(wire, &tls.Config{ServerName: t.SNI, MinVersion: tls.VersionTLS13, NextProtos: []string{"h2", "http/1.1"}}, hello)
	if e = conn.HandshakeContext(ctx); e != nil {
		var cert *tls.CertificateVerificationError
		if errors.As(e, &cert) {
			return result{Status: "certificate"}
		}
		return result{Status: "tls_failed"}
	}
	s := conn.ConnectionState()
	switch {
	case s.Version != tls.VersionTLS13:
		return result{Status: "tls_version"}
	case s.NegotiatedProtocol != "h2":
		return result{Status: "h2_unsupported"}
	case wire.largest == 0 || wire.largest > t.Limit:
		return result{"record_size", wire.largest}
	}
	return result{success, wire.largest}
}
func main() {
	var t target
	d := json.NewDecoder(io.LimitReader(os.Stdin, 2049))
	d.DisallowUnknownFields()
	v := result{Status: "unsupported"}
	if d.Decode(&t) == nil && d.Decode(&struct{}{}) == io.EOF {
		v = probe(t)
	}
	json.NewEncoder(os.Stdout).Encode(v)
}
