package flowtools

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestGraphWriteProtectsEdgeEdit(t *testing.T) {
	for _, tc := range []struct {
		stamp string
		want  int
	}{{"id@before", 409}, {"id@now", 204}, {"", 204}} {
		r := httptest.NewRequest("PUT", "/api/v1/connection-units/test/graph", nil)
		r.Header.Set("X-Axottle-Graph-Stamp", tc.stamp)
		w := httptest.NewRecorder()
		GraphWrite(w, r, func(_ *http.Request, _ string, v any) int {
			_ = json.Unmarshal([]byte(`{"id":"id","updated_at":"now"}`), v)
			return 200
		}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("X-Axottle-Graph-Stamp") != "" {
				t.Fatal("leaked internal header")
			}
			w.WriteHeader(204)
		}))
		if w.Code != tc.want {
			t.Fatalf("%s: %d", tc.stamp, w.Code)
		}
	}
}
