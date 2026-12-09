package enginebridge

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httputil"
	"strings"
)

// ReadJSON reads a bounded native API document using the caller's project and
// session. path is constructed by the Core from validated resource identifiers.
func (c *Client) ReadJSON(r *http.Request, path string, result any) int {
	return c.callJSON(r, http.MethodGet, path, nil, result)
}

// PostEmptyJSON sends a native operation under the same operator permissions.
func (c *Client) PostEmptyJSON(r *http.Request, path string, result any) int {
	return c.callJSON(r, http.MethodPost, path, strings.NewReader("{}"), result)
}

// PostJSON submits a typed native task under the initiating operator's session.
func (c *Client) PostJSON(r *http.Request, path string, body any, result any) int {
	raw, err := json.Marshal(body)
	if err != nil {
		return http.StatusBadRequest
	}
	return c.callJSON(r, http.MethodPost, path, bytes.NewReader(raw), result)
}

func (c *Client) callJSON(r *http.Request, method, path string, bodyReader io.Reader, result any) int {
	out, err := http.NewRequestWithContext(r.Context(), method, "http://engine"+path, bodyReader)
	if err != nil {
		return http.StatusBadGateway
	}
	out.Host = r.Host
	if method == http.MethodPost {
		out.Header.Set("Content-Type", "application/json")
		out.Header.Set("Origin", r.URL.Scheme+"://"+r.Host)
	}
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
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if resp.StatusCode >= 400 && resp.StatusCode <= 599 {
			return resp.StatusCode
		}
		return http.StatusBadGateway
	}
	maxDocument := 1 << 20
	if method == http.MethodGet && strings.HasPrefix(path, "/api/v1/connection-units/") && strings.HasSuffix(path, "/compile-plan") {
		maxDocument = 8 << 20
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(maxDocument)+1))
	if err != nil || len(body) > maxDocument || (result != nil && json.Unmarshal(body, result) != nil) {
		return http.StatusBadGateway
	}
	return resp.StatusCode
}
