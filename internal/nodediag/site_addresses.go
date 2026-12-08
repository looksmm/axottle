package nodediag

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"time"
)

type siteNetwork struct {
	Node      string `json:"node_id"`
	Addresses []struct {
		IP               string
		Present, Standby bool
	}
	Routes []struct{ Gateway string }
}

type siteAddressCheck struct {
	State    string       `json:"state"`
	DNS      []netip.Addr `json:"dns,omitempty"`
	Local    []netip.Addr `json:"local,omitempty"`
	Gateways []netip.Addr `json:"gateways,omitempty"`
}

func sortedIPs(ips []netip.Addr) []netip.Addr {
	slices.SortFunc(ips, netip.Addr.Compare)
	return slices.Compact(ips)
}

func compareSiteAddresses(ips []netip.Addr, inventory siteNetwork) siteAddressCheck {
	c := siteAddressCheck{State: "matched"}
	for _, ip := range ips {
		c.DNS = append(c.DNS, ip.Unmap())
	}
	c.DNS = sortedIPs(c.DNS)
	if len(c.DNS) == 0 {
		c.State = "dns_empty"
		return c
	}
	if len(c.DNS) > 8 {
		c.State = "dns_too_many"
		return c
	}
	for _, a := range inventory.Addresses {
		ip, err := netip.ParseAddr(a.IP)
		if err == nil && a.Present && !a.Standby && publicNodeIP(ip.Unmap()) {
			c.Local = append(c.Local, ip.Unmap())
		}
	}
	c.Local = sortedIPs(c.Local)
	if len(c.Local) == 0 {
		c.State = "inventory_empty"
		return c
	}
	for _, ip := range c.DNS {
		if slices.Contains(c.Local, ip) {
			continue
		}
		c.State = "dns_mismatch"
		for _, route := range inventory.Routes {
			gateway, err := netip.ParseAddr(route.Gateway)
			if err == nil && gateway.Unmap() == ip {
				c.Gateways = append(c.Gateways, ip)
				break
			}
		}
	}
	return c
}

// StrictErrors makes a temporary failure of one address family fail the whole
// lookup. A domain that genuinely has only A or only AAAA remains supported.
var siteResolver = net.Resolver{PreferGo: true, StrictErrors: true}

func discoverSiteAddresses(r *http.Request, node, domain string, read engineReader) siteAddressCheck {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	ips, err := siteResolver.LookupNetIP(ctx, "ip", domain+".")
	if err != nil {
		var dns *net.DNSError
		if errors.As(err, &dns) && dns.IsNotFound {
			return siteAddressCheck{State: "dns_empty"}
		}
		return siteAddressCheck{State: "dns_unavailable"}
	}
	var network siteNetwork
	if read(r, "/api/v1/nodes/"+node+"/network", &network) != 200 || network.Node != node {
		return siteAddressCheck{State: "inventory_unavailable"}
	}
	return compareSiteAddresses(ips, network)
}

func withCurrentSiteAddresses(result publication, check siteAddressCheck) publication {
	if check.State != "matched" {
		return publication{State: check.State, Addresses: &check}
	} else if result.Addresses != nil && result.Addresses.State != "matched" {
		// The DNS block cleared. Only a new publish can establish HTTPS readiness.
		result.State = "idle"
	}
	result.Addresses = &check
	return result
}

// A recently changed DNS record may still point to the gateway in the panel's
// resolver. Retry only the read-only comparison. Never bind an unmatched IP.
func waitForSiteDNS(ctx context.Context, lookup func() siteAddressCheck, interval time.Duration, retries int) siteAddressCheck {
	for {
		check := lookup()
		if retries == 0 || (check.State != "dns_mismatch" && check.State != "dns_unavailable" && check.State != "dns_empty") {
			return check
		}
		select {
		case <-ctx.Done():
			return check
		case <-time.After(interval):
		}
		retries--
	}
}
