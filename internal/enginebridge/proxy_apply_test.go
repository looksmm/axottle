package enginebridge

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestApplyWaitsForEngineCommit(t *testing.T) {
	path := shortSocket(t)
	listener, err := ListenUnix(path)
	if err != nil {
		t.Fatal(err)
	}
	engine := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(90 * time.Millisecond)
		fmt.Fprint(w, "committed")
	})}
	go engine.Serve(listener)
	defer engine.Close()
	client, err := NewClient(path)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	client.transport.ResponseHeaderTimeout = 20 * time.Millisecond
	client.applyTransport.ResponseHeaderTimeout = time.Second
	handler := client.Proxy()
	for _, tc := range []struct {
		method, path string
		status       int
	}{
		{"POST", "/api/v1/connection-units/test/apply", 200},
		{"GET", "/api/v1/connection-units/test/apply", 503},
		{"POST", "/api/v1/connection-units/test/compile", 503},
		{"POST", "/api/v1/connection-units/test/member/apply", 503},
	} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, nil))
		if w.Code != tc.status || (tc.status == 200 && w.Body.String() != "committed") {
			t.Fatalf("%s %s: %d", tc.method, tc.path, w.Code)
		}
	}
}
