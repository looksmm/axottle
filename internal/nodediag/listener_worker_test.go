package nodediag

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDelegateOnlyCurrentAuthenticatedReadOnlyLease(t *testing.T) {
	for _, submit := range []bool{false, true} {
		var b ListenerWorkers
		token := "example-enrollment-credential"
		auth := func(_ context.Context, a, s string) bool { return a == "ag_node" && s == token }
		makeReq := func(method, path, body, key string) *http.Request {
			r := httptest.NewRequest(method, path, strings.NewReader(body))
			r.Header.Set("Authorization", "Bearer "+key)
			return r
		}
		path := "/agent-policy/v1/listener-worker/ag_node"
		w := httptest.NewRecorder()
		b.Serve(w, makeReq("GET", path, "", "wrong-enrollment"), auth)
		if w.Code != 401 {
			t.Fatal(w.Code)
		}
		got := make(chan *httptest.ResponseRecorder, 1)
		go func() { w := httptest.NewRecorder(); b.Serve(w, makeReq("GET", path, "", token), auth); got <- w }()
		deadline := time.Now().Add(time.Second)
		ready := false
		for time.Now().Before(deadline) {
			b.mu.Lock()
			ready = len(b.waiting) == 1
			b.mu.Unlock()
			if ready {
				break
			}
			time.Sleep(time.Millisecond)
		}
		if !ready {
			t.Fatal("worker missing")
		}
		native := makeReq("GET", "/agent/v1/tasks/poll", "", "example-enrollment-credential")
		view := func(data string) *http.Response {
			return &http.Response{StatusCode: 200, ContentLength: int64(len(data)), Body: io.NopCloser(strings.NewReader(data)), Header: http.Header{}}
		}
		for _, data := range []string{`{"id":"job","kind":"ufw.apply_rule","payload":{}}`, `{"id":"job","kind":"listener.inspect","payload":{"axottle_expected_agent_id":"different","targets":[{"port":2053,"protocol":"tcp"}]}}`} {
			resp := view(data)
			if e := b.Forward(native, resp); e != nil {
				t.Fatal(e)
			}
			raw, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != 200 || string(raw) != data {
				t.Fatal("unrelated task consumed")
			}
		}
		data := `{"id":"job","kind":"listener.inspect","payload":{"axottle_expected_agent_id":"ag_node","targets":[{"port":2053,"protocol":"tcp"}]}}`
		resp := view(data)
		done := make(chan error, 1)
		go func() { done <- b.Forward(native, resp) }()
		var q listenerLease
		select {
		case w := <-got:
			if json.Unmarshal(w.Body.Bytes(), &q) != nil || string(q.Job) != data {
				t.Fatal("wrong job")
			}
		case <-time.After(time.Second):
			t.Fatal("not delivered")
		}
		ack, _ := json.Marshal(map[string]any{"id": q.ID, "submitted": submit})
		for _, key := range []string{"wrong-enrollment", token} {
			w := httptest.NewRecorder()
			b.Serve(w, makeReq("POST", path, string(ack), key), auth)
			if key == token && w.Code != 204 || key != token && w.Code != 409 {
				t.Fatal(w.Code)
			}
		}
		if e := <-done; e != nil {
			t.Fatal(e)
		}
		raw, _ := io.ReadAll(resp.Body)
		if submit && (resp.StatusCode != 204 || len(raw) != 0) || !submit && (resp.StatusCode != 200 || string(raw) != data) {
			t.Fatal("lost or duplicated lease", resp.StatusCode)
		}
	}
}
