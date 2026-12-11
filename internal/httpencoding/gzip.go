package httpencoding

import (
	"net/http"
	"strconv"
	"strings"
)

// AcceptsGzip checks the negotiated coding, preserving byte ranges on the original representation.
func AcceptsGzip(r *http.Request) bool {
	if r == nil || r.Header.Get("Range") != "" {
		return false
	}
	wildcard := false
	for _, line := range r.Header.Values("Accept-Encoding") {
		for _, part := range strings.Split(line, ",") {
			coding, params, _ := strings.Cut(part, ";")
			coding = strings.ToLower(strings.TrimSpace(coding))
			if coding != "gzip" && coding != "*" {
				continue
			}
			accepted := true
			for _, param := range strings.Split(params, ";") {
				key, value, _ := strings.Cut(param, "=")
				if strings.EqualFold(strings.TrimSpace(key), "q") {
					weight, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
					accepted = err == nil && weight > 0 && weight <= 1
					break
				}
			}
			if coding == "gzip" {
				return accepted
			}
			wildcard = accepted
		}
	}
	return wildcard
}
