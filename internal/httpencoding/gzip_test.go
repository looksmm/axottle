package httpencoding

import (
	"net/http/httptest"
	"testing"
)

func TestAcceptsGzip(t *testing.T) {
	for _, tc := range []struct {
		header, byteRange string
		want              bool
	}{
		{"gzip;q=0", "", false}, {"gzip;q=0.000", "", false}, {"gzip;q=0.5", "", true}, {"gzip ; q = 1", "", true}, {"gzip", "bytes=0-4", false}, {"*;q=1, GZIP; q=0", "", false}, {"br", "", false},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("Accept-Encoding", tc.header)
		r.Header.Set("Range", tc.byteRange)
		if got := AcceptsGzip(r); got != tc.want {
			t.Errorf("%q range %q: %v", tc.header, tc.byteRange, got)
		}
	}
}
