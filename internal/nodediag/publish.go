package nodediag

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// These are the only native edits allowed by automatic HTTPS publication.
var simpleSite = regexp.MustCompile(`^server \{ listen 127\.0\.0\.1:([1-9][0-9]{0,4}); server_name ([a-z0-9.-]+); root (/var/lib/axottle/decoy-sites/[a-zA-Z0-9_-]+/current); index index\.html; location / \{ try_files \$uri \$uri/ /index\.html; \} \}$`)

func withHTTPS(content, domain, root string, addresses []netip.Addr) (string, bool) {
	m := simpleSite.FindStringSubmatch(strings.Join(strings.Fields(content), " "))
	if m == nil || !domainName(domain) || m[2] != domain || m[3] != root || len(addresses) == 0 {
		return "", false
	}
	var lines strings.Builder
	for _, ip := range addresses {
		if !publicNodeIP(ip) {
			return "", false
		}
		fmt.Fprintf(&lines, "    listen %s ssl http2;\n", net.JoinHostPort(ip.String(), "443"))
	}
	fmt.Fprintf(&lines, "    ssl_certificate /etc/letsencrypt/live/%s/fullchain.pem;\n    ssl_certificate_key /etc/letsencrypt/live/%s/privkey.pem;\n", domain, domain)
	// Insert beside the backend listener without changing the existing document root.
	i := strings.Index(content, "server_name")
	prefix := strings.TrimRight(content[:i], " \t")
	return prefix + lines.String() + content[len(prefix):], true
}

type engineWriter func(*http.Request, string, any, any) int
type publisher struct {
	read engineReader
	post engineWriter
}
type publication struct {
	State  string       `json:"state"`
	Checks []siteResult `json:"checks,omitempty"`
}
type publicationKey struct{ project, node, deployment, version, scheduled string }
type report struct {
	publication
	at time.Time
}

var publications = struct {
	sync.Mutex
	jobs map[publicationKey]report
}{jobs: make(map[publicationKey]report)}

func publishKey(r *http.Request, node string, s siteDeployment) publicationKey {
	d := s.Deployment
	return publicationKey{r.Header.Get("X-Axottle-Project"), node, d.ID, d.Metadata.Version, d.Metadata.LastScheduled}
}

// The operation can take several agent round trips. It survives the browser request.
// A second click joins the existing operation. Status is scoped to the exact install.
func (p publisher) start(r *http.Request, k publicationKey, s siteDeployment) publication {
	publications.Lock()
	defer publications.Unlock()
	now := time.Now()
	for key, v := range publications.jobs {
		if now.Sub(v.at) > 10*time.Minute {
			delete(publications.jobs, key)
		}
	}
	if previous, ok := publications.jobs[k]; ok && (previous.State == "publishing" || now.Sub(previous.at) < 5*time.Second) {
		return previous.publication
	}
	if len(publications.jobs) >= 128 {
		return publication{State: "busy"}
	}
	pending := publication{State: "publishing"}
	publications.jobs[k] = report{pending, now}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	req := r.Clone(ctx)
	req.Body = nil
	req.GetBody = nil
	go func() {
		defer cancel()
		result := p.publish(req, k.node, s)
		publications.Lock()
		publications.jobs[k] = report{result, time.Now()}
		publications.Unlock()
	}()
	return pending
}

// A saved existing-site binding has its own lifecycle, independent of template installs.
func ExistingNode(r *http.Request) string {
	if r.Method != "PUT" {
		return ""
	}
	path, ok := strings.CutPrefix(r.URL.Path, "/api/v1/nodes/")
	node, ok2 := strings.CutSuffix(path, "/selfsteal/existing")
	if ok && ok2 && id.MatchString(node) {
		return node
	}
	return ""
}

func FollowExisting(r *http.Request, node string, read engineReader, post engineWriter) {
	if !id.MatchString(node) || !id.MatchString(r.Header.Get("X-Axottle-Project")) {
		return
	}
	var s siteDeployment
	path := "/api/v1/nodes/" + node + "/selfsteal"
	if read(r, path, &s) != 200 || !s.Deployment.Enabled || s.Deployment.Node != node || !id.MatchString(s.Deployment.ID) {
		return
	}
	var b struct {
		Binding struct {
			Service, Path string
			Valid         bool
		}
	}
	if read(r, path+"/existing", &b) != 200 || !b.Binding.Valid || b.Binding.Service != "nginx.service" {
		return
	}
	managed := "/etc/nginx/conf.d/axottle-decoy-domain-" + strings.ReplaceAll(s.Deployment.Domain, ".", "-") + ".conf"
	if b.Binding.Path == "/etc/nginx/nginx.conf" || b.Binding.Path == managed {
		(publisher{read, post}).start(r, publishKey(r, node, s), s)
	}
}

func PublishSite(w http.ResponseWriter, r *http.Request, node string, read engineReader, post engineWriter) {
	if !id.MatchString(node) || !id.MatchString(r.Header.Get("X-Axottle-Project")) {
		http.NotFound(w, r)
		return
	}
	if r.Method != "POST" && r.Method != "GET" {
		w.Header().Set("Allow", "GET, POST")
		w.WriteHeader(405)
		return
	}
	if r.Header.Get("X-Axottle-Check") != "site" || len(r.URL.RawQuery) > 0 || r.ContentLength != 0 {
		w.WriteHeader(400)
		return
	}
	var s siteDeployment
	if c := read(r, "/api/v1/nodes/"+node+"/selfsteal", &s); c != 200 {
		w.WriteHeader(c)
		return
	}
	result := publication{State: "idle"}
	if s.Deployment.Node != node || !s.Deployment.Enabled || !id.MatchString(s.Deployment.ID) {
		result.State = "unavailable_target"
	} else {
		k := publishKey(r, node, s)
		if r.Method == "POST" {
			result = (publisher{read, post}).start(r, k, s)
		} else {
			publications.Lock()
			v, ok := publications.jobs[k]
			publications.Unlock()
			if ok {
				result = v.publication
			}
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	if result.State == "publishing" {
		w.WriteHeader(http.StatusAccepted)
	}
	_ = json.NewEncoder(w).Encode(result)
}

type publicationTask struct {
	ID, Kind, Status string
	Node             string `json:"node_id"`
	Result           struct {
		Targets                 []target
		Content, Revision, Path string
		Applied, Valid          bool
	}
}

func (p publisher) agent(r *http.Request, node, kind string, payload any) (publicationTask, bool) {
	path := "/api/v1/nodes/" + node + "/agent/tasks"
	var t publicationTask
	status := p.post(r, path, map[string]any{"kind": kind, "payload": payload}, &t)
	if status < 200 || status >= 300 || !id.MatchString(t.ID) {
		return t, false
	}
	tid := t.ID
	for t.ID == tid && t.Node == node && t.Kind == kind {
		switch t.Status {
		case "succeeded":
			return t, true
		case "failed", "cancelled", "canceled", "expired":
			return t, false
		}
		select {
		case <-r.Context().Done():
			return t, false
		case <-time.After(1500 * time.Millisecond):
		}
		t = publicationTask{}
		if p.read(r, path+"/"+tid, &t) != 200 {
			return t, false
		}
	}
	return t, false
}

type flowOccupancy struct {
	Occupancies map[string][]json.RawMessage `json:"occupancies"`
}

type siteNetwork struct {
	Node      string `json:"node_id"`
	Addresses []struct {
		IP               string
		Present, Standby bool
	}
}

func boundAddresses(ips []netip.Addr, network siteNetwork) ([]netip.Addr, bool) {
	owned := map[netip.Addr]bool{}
	for _, a := range network.Addresses {
		ip, e := netip.ParseAddr(a.IP)
		if e == nil && a.Present && !a.Standby {
			owned[ip.Unmap()] = true
		}
	}
	targets := map[netip.Addr]bool{}
	for _, ip := range ips {
		ip = ip.Unmap()
		if !publicNodeIP(ip) || !owned[ip] {
			return nil, false
		}
		targets[ip] = true
	}
	if len(targets) == 0 || len(targets) > 8 {
		return nil, false
	}
	out := make([]netip.Addr, 0, len(targets))
	for ip := range targets {
		out = append(out, ip)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Less(out[j]) })
	return out, true
}

func checkPublication(ctx context.Context, domain, hash string, ips []netip.Addr, probe probeSite) publication {
	result := publication{State: "verified"}
	for _, ip := range ips {
		check, cancel := context.WithTimeout(ctx, 5*time.Second)
		v := probe(check, domain, ip, hash)
		cancel()
		v.Address = ip.String()
		result.Checks = append(result.Checks, v)
		if v.State != "verified" {
			result.State = "external_check_failed"
		}
	}
	return summarizeChecks(result)
}

func summarizeChecks(result publication) publication {
	verified, limited := false, false
	for _, c := range result.Checks {
		switch c.State {
		case "verified":
			verified = true
		case "panel_no_route":
			limited = true
		default:
			return result
		}
	}
	if limited && verified {
		result.State = "verification_limited"
	}
	return result
}

func (p publisher) publish(r *http.Request, node string, s siteDeployment) publication {
	fail := func(state string) publication { return publication{State: state} }
	d, v := s.Deployment, s.Validation
	name := d.Domain
	if !d.Enabled || d.Node != node || !id.MatchString(d.ID) || !v.Bound || !domainName(name) || name != v.Domain {
		return fail("unavailable_target")
	}
	if !v.SSLValid {
		return fail("certificate_pending")
	}
	hash := s.expectedIndex(r, p.read, node)
	if hash == "" {
		return fail("verification_pending")
	}
	dns, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	ips, err := net.DefaultResolver.LookupNetIP(dns, "ip", name+".")
	cancel()
	var network siteNetwork
	if err != nil || p.read(r, "/api/v1/nodes/"+node+"/network", &network) != 200 || network.Node != node {
		return fail("addresses_unverified")
	}
	addresses, ok := boundAddresses(ips, network)
	if !ok {
		return fail("addresses_unverified")
	}
	return p.ensureHTTPS(r, node, s, hash, addresses, probeHTTPS)
}

func (p publisher) ensureHTTPS(r *http.Request, node string, s siteDeployment, hash string, addresses []netip.Addr, probe probeSite) publication {
	fail := func(state string) publication { return publication{State: state} }
	d := s.Deployment
	name := d.Domain
	checks := checkPublication(r.Context(), name, hash, addresses, probe)
	if checks.State == "verified" {
		return checks
	}
	for _, v := range checks.Checks {
		if v.State == "verified" {
			return checks
		}
	}
	t, ok := p.agent(r, node, "listener.inspect", map[string]any{"targets": []map[string]any{{"port": 443, "protocol": "tcp"}}})
	if !ok || len(t.Result.Targets) != 1 {
		return fail("listener_unknown")
	}
	target := t.Result.Targets[0]
	if target.Protocol != "tcp" || target.Port != 443 || !target.Supported || target.Free == nil {
		return fail("listener_unknown")
	}
	if !*target.Free {
		checks.State = "port_in_use"
		return checks
	}
	// An idle socket can belong to a temporarily stopped Flow.
	var flows flowOccupancy
	if p.read(r, "/api/v1/connection-units/node-occupancies", &flows) != 200 || flows.Occupancies == nil {
		return fail("flow_unknown")
	}
	if len(flows.Occupancies[node]) != 0 {
		return fail("flow_owns_node")
	}
	path := "/etc/nginx/conf.d/axottle-decoy-domain-" + strings.ReplaceAll(name, ".", "-") + ".conf"
	config := map[string]any{"service": "nginx.service", "path": path, "action": "read"}
	t, ok = p.agent(r, node, "webserver.config", config)
	if !ok || t.Result.Path != path || fmt.Sprintf("%x", sha256.Sum256([]byte(t.Result.Content))) != t.Result.Revision {
		return fail("config_unrecognized")
	}
	content, ok := withHTTPS(t.Result.Content, name, d.Root, addresses)
	if !ok {
		return fail("config_unrecognized")
	}
	config["content"] = content
	config["revision"] = t.Result.Revision
	config["action"] = "validate"
	t, ok = p.agent(r, node, "webserver.config", config)
	if !ok || !t.Result.Valid {
		return fail("config_invalid")
	}
	// Recheck the deployment before committing. The agent checks the file revision again.
	var latest siteDeployment
	if p.read(r, "/api/v1/nodes/"+node+"/selfsteal", &latest) != 200 || latest != s {
		return fail("deployment_changed")
	}
	config["action"] = "apply"
	t, ok = p.agent(r, node, "webserver.config", config)
	if !ok || !t.Result.Valid || !t.Result.Applied {
		return fail("apply_unconfirmed")
	}
	return checkPublication(r.Context(), name, hash, addresses, probe)
}
