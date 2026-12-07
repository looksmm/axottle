package flowtools

import (
	"hash/fnv"
	"net/http"
	"strings"
	"sync"
)

var graphWriters [64]sync.Mutex

// Serialize native canvas saves with conditional saves from the edge menu.
func GraphWrite(w http.ResponseWriter, r *http.Request, read Reader, next http.Handler) bool {
	if r.Method != "PUT" {
		return false
	}
	id, ok := strings.CutPrefix(r.URL.Path, "/api/v1/connection-units/")
	if !ok {
		return false
	}
	id, ok = strings.CutSuffix(id, "/graph")
	if !ok || !identifier.MatchString(id) {
		return false
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(id))
	lock := &graphWriters[int(h.Sum32()%64)]
	lock.Lock()
	defer lock.Unlock()
	if stamp := r.Header.Get("X-Axottle-Graph-Stamp"); stamp != "" {
		var g struct {
			ID      string
			Updated string `json:"updated_at"`
		}
		if code := read(r, r.URL.Path, &g); code != 200 {
			w.WriteHeader(code)
			return true
		}
		if g.ID == "" || g.Updated == "" || stamp != g.ID+"@"+g.Updated {
			w.WriteHeader(409)
			return true
		}
		r.Header.Del("X-Axottle-Graph-Stamp")
	}
	next.ServeHTTP(w, r)
	return true
}
