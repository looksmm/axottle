// The enrolled node runs one TLS handshake on a loopback socket. It sends no
// application data and accepts no hostnames as network destinations.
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
func probe(t target) result {
	addr, e := netip.ParseAddrPort(t.Address)
	hello, ok := browsers[t.Fingerprint]
	if e != nil || !(addr.Addr() == netip.IPv6Loopback() || addr.Addr() == netip.AddrFrom4([4]byte{127, 0, 0, 1})) || addr.Port() == 0 || t.SNI == "" || len(t.SNI) > 253 || !strings.Contains(t.SNI, ".") || net.ParseIP(t.SNI) != nil || !ok || t.Limit < 1 || t.Limit > 8192 {
		return result{Status: "unsupported"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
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
	return result{"ready", wire.largest}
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
