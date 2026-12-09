package nodediag

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"syscall"
	"time"
)

type siteDeployment struct {
	Deployment struct {
		ID           string `json:"id"`
		Template     string `json:"template_id"`
		Node         string `json:"node_id"`
		Domain       string `json:"domain"`
		Enabled      bool   `json:"enabled"`
		Root         string `json:"deployed_path"`
		LastDeployed string `json:"last_deployed_at"`
		Metadata     struct {
			Kind                string `json:"last_task_kind"`
			Status              string `json:"last_task_status"`
			LastScheduled       string `json:"last_install_scheduled_at"`
			Version             string `json:"active_version"`
			Task                string `json:"last_task_id"`
			VerificationPending bool   `json:"post_install_verification_required"`
		} `json:"metadata"`
	} `json:"deployment"`
	Validation struct {
		Domain   string `json:"domain"`
		SSLValid bool   `json:"ssl_valid"`
		Bound    bool   `json:"domain_bound"`
		IP       string `json:"node_ip"`
	} `json:"validation"`
}

type verifiedIndex struct {
	Node     string `json:"node_id"`
	ID       string `json:"id"`
	Kind     string `json:"kind"`
	Status   string `json:"status"`
	Finished string `json:"finished_at"`
	Result   struct {
		Deployment string `json:"deployment_id"`
		Version    string `json:"active_version"`
		Hash       string `json:"local_index_sha256"`
		Drift      bool   `json:"drift_detected"`
	} `json:"result"`
}
type siteResult struct {
	Domain   string `json:"domain,omitempty"`
	Address  string `json:"address,omitempty"`
	Protocol string `json:"protocol,omitempty"`
	State    string `json:"state"`
	HTTP     int    `json:"http_status,omitempty"`
	Version  string `json:"version,omitempty"`
}
type engineReader func(*http.Request, string, any) int
type probeSite func(context.Context, string, netip.Addr, string) siteResult

var dnsLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func domainName(name string) bool {
	if len(name) > 253 || !strings.Contains(name, ".") {
		return false
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if !dnsLabel.MatchString(label) {
			return false
		}
	}
	return true
}

// Skip non-public, translation and transition networks even if they appear in
// a node record. The probe never resolves a caller-supplied host or follows a redirect.
var specialNetworks = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("2001::/23"), netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("3fff::/20"),
}
var globalIPv6 = netip.MustParsePrefix("2000::/3")

// PublicNodeIP accepts only addresses usable for public node diagnostics.
func PublicNodeIP(ip netip.Addr) bool { return publicNodeIP(ip.Unmap()) }

func publicNodeIP(ip netip.Addr) bool {
	if !ip.IsValid() || ip.Zone() != "" || !ip.IsGlobalUnicast() || ip.IsPrivate() || (ip.Is6() && !globalIPv6.Contains(ip)) {
		return false
	}
	for _, p := range specialNetworks {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

func (s siteDeployment) expectedIndex(r *http.Request, read engineReader, node string) string {
	d := s.Deployment
	if d.Metadata.Version == "" || !id.MatchString(d.Metadata.Task) {
		return ""
	}
	var v verifiedIndex
	code := read(r, "/api/v1/nodes/"+node+"/agent/tasks/"+d.Metadata.Task, &v)
	if code != 200 || v.Node != node || v.ID != d.Metadata.Task || v.Kind != "decoy.verify" || v.Status != "succeeded" || v.Result.Drift || v.Result.Deployment != d.ID || v.Result.Version != d.Metadata.Version {
		return ""
	}
	// Some agent versions retain the installation-pending flag after a successful
	// verification. Accept that result only when it also postdates the installation.
	if d.Metadata.VerificationPending || d.LastDeployed != "" || d.Metadata.LastScheduled != "" {
		finished, err := time.Parse(time.RFC3339Nano, v.Finished)
		if err != nil || (d.Metadata.VerificationPending && d.LastDeployed == "") {
			return ""
		}
		for _, raw := range []string{d.LastDeployed, d.Metadata.LastScheduled} {
			if raw == "" {
				continue
			}
			when, err := time.Parse(time.RFC3339Nano, raw)
			if err != nil || finished.Before(when) {
				return ""
			}
		}
	}
	digest, err := hex.DecodeString(v.Result.Hash)
	if err != nil || len(digest) != sha256.Size {
		return ""
	}
	return hex.EncodeToString(digest)
}

var siteSlots = make(chan struct{}, 4)

func CheckSite(w http.ResponseWriter, r *http.Request, node string, read engineReader) {
	checkSite(w, r, node, read, probeHTTPS)
}

func checkSite(w http.ResponseWriter, r *http.Request, node string, read engineReader, probe probeSite) {
	if !id.MatchString(node) {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		w.WriteHeader(405)
		return
	}
	if r.Header.Get("X-Axottle-Check") != "site" {
		http.Error(w, "Missing check header", 400)
		return
	}
	if r.ContentLength != 0 || len(r.URL.Query()) != 0 {
		http.Error(w, "No parameters accepted", 400)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	r = r.WithContext(ctx)
	var state siteDeployment
	code := read(r, "/api/v1/nodes/"+node+"/selfsteal", &state)
	if code != 200 {
		http.Error(w, http.StatusText(code), code)
		return
	}
	d, v := state.Deployment, state.Validation
	domain := strings.ToLower(strings.TrimSuffix(d.Domain, "."))
	ip, err := netip.ParseAddr(v.IP)
	ip = ip.Unmap()
	result := siteResult{State: "unavailable_target"}
	if d.ID != "" && d.Node == node && v.Bound && domain == strings.ToLower(strings.TrimSuffix(v.Domain, ".")) && domainName(domain) && err == nil && publicNodeIP(ip) {
		select {
		case siteSlots <- struct{}{}:
			defer func() { <-siteSlots }()
		default:
			w.Header().Set("Retry-After", "3")
			http.Error(w, "Site checks busy", 429)
			return
		}
		expected := state.expectedIndex(r, read, node)
		result = probe(ctx, domain, ip, expected)
		result.Version = d.Metadata.Version
		result.Domain, result.Address = domain, ip.String()
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(result)
}

func probeHTTPS(ctx context.Context, domain string, ip netip.Addr, expected string) siteResult {
	addr := net.JoinHostPort(ip.String(), "443")
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		},
		TLSClientConfig:   &tls.Config{ServerName: domain, MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2: true, DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 32768,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, "GET", "https://"+domain+"/", nil)
	if err != nil {
		return siteResult{State: "unavailable_target"}
	}
	req.Header.Set("Accept-Encoding", "identity")
	resp, err := client.Do(req)
	if err != nil {
		if errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EAFNOSUPPORT) || errors.Is(err, syscall.EADDRNOTAVAIL) {
			return siteResult{State: "panel_no_route"}
		}
		var cert *tls.CertificateVerificationError
		var record tls.RecordHeaderError
		var unknown x509.UnknownAuthorityError
		if errors.As(err, &cert) || errors.As(err, &record) || errors.As(err, &unknown) {
			return siteResult{State: "tls_error"}
		}
		return siteResult{State: "connection_error"}
	}
	defer resp.Body.Close()
	result := classifyPage(resp, expected)
	result.Protocol = resp.Proto
	return result
}
func classifyPage(resp *http.Response, expected string) siteResult {
	result := siteResult{State: "http_error", HTTP: resp.StatusCode}
	if resp.StatusCode != http.StatusOK {
		return result
	}
	if expected == "" {
		result.State = "unverified_content"
		return result
	}
	if enc := resp.Header.Get("Content-Encoding"); enc != "" && !strings.EqualFold(enc, "identity") {
		result.State = "unverified_content"
		return result
	}
	const maxPage = 2 << 20
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(resp.Body, maxPage+1))
	switch {
	case err != nil:
		result.State = "read_error"
	case n > maxPage:
		result.State = "page_too_large"
	case fmt.Sprintf("%x", h.Sum(nil)) == expected:
		result.State = "verified"
	default:
		result.State = "different_content"
	}
	return result
}
