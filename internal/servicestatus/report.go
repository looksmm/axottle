// Package servicestatus defines the limited service inventory that a node reports.
package servicestatus

import (
	"slices"
	"time"
)

var Units = []string{"axottle-agent.service", "axottle-source-agent.service", "axottle-haproxy.service", "caddy.service", "crowdsec.service", "docker.service", "fail2ban.service", "firewalld.service", "nginx.service", "remnanode.service", "ufw.service", "warp-svc.service", "wg-quick@warp.service", "xray.service"}
var Containers = []string{"caddy", "nginx", "remnanode", "warp", "xray"}

type Service struct {
	Name     string `json:"name"`
	State    string `json:"state"`
	SubState string `json:"sub_state,omitempty"`
}
type Report struct {
	CheckedAt time.Time `json:"checked_at"`
	Services  []Service `json:"services"`
}

func (r Report) Valid(now time.Time) bool {
	if r.CheckedAt.After(now.Add(2*time.Minute)) || r.CheckedAt.Before(now.Add(-20*time.Minute)) || len(r.Services) == 0 || len(r.Services) > len(Units)+len(Containers) {
		return false
	}
	seen := map[string]bool{}
	for _, s := range r.Services {
		if seen[s.Name] || !slices.Contains(Units, s.Name) && !(len(s.Name) > 7 && s.Name[:7] == "docker:" && slices.Contains(Containers, s.Name[7:])) {
			return false
		}
		if !slices.Contains([]string{"active", "inactive", "failed", "activating", "deactivating", "reloading", "maintenance", "refreshing", "absent", "unknown"}, s.State) {
			return false
		}
		if len(s.SubState) > 32 {
			return false
		}
		for _, c := range s.SubState {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
		seen[s.Name] = true
	}
	return true
}
