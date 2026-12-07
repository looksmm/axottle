package flowtools

import (
	"github.com/looksmm/axottle/internal/pointjson"
	"net/http"
	"strings"
)

func PointJSON(w http.ResponseWriter, r *http.Request, read Reader, svc *pointjson.Service) {
	path := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/v1/flow-tools/xray-json/"), "/")
	project := r.Header.Get("X-Axottle-Project")
	if len(path) > 2 || !identifier.MatchString(project) || !identifier.MatchString(path[0]) {
		http.NotFound(w, r)
		return
	}
	flow := path[0]
	host := ""
	if len(path) == 2 {
		host = path[1]
		if !identifier.MatchString(host) {
			http.NotFound(w, r)
			return
		}
	}
	if r.Method != "GET" && (r.Method != "PUT" || host == "") {
		w.Header().Set("Allow", "GET, PUT")
		w.WriteHeader(405)
		return
	}
	if r.Method == "PUT" && !sameSite(r) {
		w.WriteHeader(403)
		return
	}
	if c := authorize(r, read, "remnawave.manage"); c != 200 {
		w.WriteHeader(c)
		return
	}
	var u struct {
		ID      string
		Project string `json:"project_id"`
	}
	if c := read(r, "/api/v1/connection-units/"+flow, &u); c != 200 {
		w.WriteHeader(c)
		return
	}
	if u.ID != flow || u.Project != project {
		http.NotFound(w, r)
		return
	}
	svc.Serve(w, r, project, flow, host, func(id string) int {
		if !identifier.MatchString(id) {
			return 403
		}
		var conn struct{ ID string }
		c := read(r, "/api/v1/remnawave/connections/"+id, &conn)
		if c == 200 && conn.ID != id {
			return 403
		}
		return c
	}, func(id string) string {
		if !identifier.MatchString(id) {
			return ""
		}
		var g struct{ ID, Name, Type string }
		if read(r, "/api/v1/node-groups/"+id, &g) != 200 || g.ID != id || g.Type != "transit_pool" {
			return ""
		}
		return g.Name
	})
}
