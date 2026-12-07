package enginebridge

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httputil"
)

// ReadJSON reads a bounded native API document using the caller's project and
// session. path is constructed by the Core from validated resource identifiers.
func (c *Client) ReadJSON(r *http.Request, path string, result any) int {
	out, err := http.NewRequestWithContext(r.Context(), http.MethodGet, "http://engine"+path, nil)
	if err != nil {
		return http.StatusBadGateway
	}
	out.Host = r.Host
	for _, key := range []string{"Cookie", "Authorization", "X-Axottle-Project"} {
		for _, v := range r.Header.Values(key) {
			out.Header.Add(key, v)
		}
	}
	p := httputil.ProxyRequest{In: r, Out: out}
	p.SetXForwarded()
	out.Header.Set("X-Forwarded-Proto", r.URL.Scheme)
	out.Header.Set(PeerHeader, r.RemoteAddr)
	resp, err := c.transport.RoundTrip(out)
	if err != nil {
		return http.StatusBadGateway
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode >= 400 && resp.StatusCode <= 599 {
			return resp.StatusCode
		}
		return http.StatusBadGateway
	}
	const maxDocument = 1 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDocument+1))
	if err != nil || len(body) > maxDocument || json.Unmarshal(body, result) != nil {
		return http.StatusBadGateway
	}
	return http.StatusOK
}
