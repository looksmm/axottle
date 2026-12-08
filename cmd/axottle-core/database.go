package main

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
)

// Only the administrator can opt in to a reserved endpoint on the local
// database network. Keep the published loopback port as pgx's second host.
func localDatabaseURL(original, endpoint string) (string, error) {
	if endpoint == "" {
		return original, nil
	}
	direct, err := netip.ParseAddrPort(endpoint)
	if err != nil || !direct.Addr().Is4() || !direct.Addr().IsPrivate() || direct.Port() == 0 {
		return "", fmt.Errorf("invalid local PostgreSQL endpoint")
	}
	u, err := url.Parse(original)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
		return "", fmt.Errorf("local PostgreSQL requires a PostgreSQL URL")
	}
	host := u.Hostname()
	ip, _ := netip.ParseAddr(host)
	if host != "localhost" && !ip.IsLoopback() {
		return "", fmt.Errorf("local PostgreSQL requires an existing loopback endpoint")
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil || q.Has("host") || q.Has("hostaddr") || q.Has("port") || strings.Contains(u.Host, ",") || q.Get("sslmode") != "disable" {
		return "", fmt.Errorf("unsupported local PostgreSQL connection options")
	}
	port := u.Port()
	if port == "" {
		port = "5432"
	}
	// Query form also works with parsers that expect a single URL authority.
	q.Set("host", direct.Addr().String()+","+host)
	q.Set("port", fmt.Sprintf("%d,%s", direct.Port(), port))
	u.Host = net.JoinHostPort(host, port)
	u.RawQuery = q.Encode()
	return u.String(), nil
}
