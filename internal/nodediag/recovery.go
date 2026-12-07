package nodediag

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Watch successful scheduling of a native SelfSteal install. Verification and a
// single bounded retry continue if the operator navigates away.
func InstallNode(r *http.Request) string {
	if r.Method != "POST" {
		return ""
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/v1/nodes/"), "/")
	if !strings.HasPrefix(r.URL.Path, "/api/v1/nodes/") || len(parts) < 2 || !id.MatchString(parts[0]) || parts[1] != "selfsteal" {
		return ""
	}
	if len(parts) == 2 || (len(parts) == 3 && parts[2] == "deploy") {
		return parts[0]
	}
	return ""
}

type watchState struct {
	Deployment struct {
		ID       string
		Node     string `json:"node_id"`
		Template string `json:"template_id"`
		Enabled  bool
		Metadata struct {
			Scheduled string `json:"last_install_scheduled_at"`
			Kind      string `json:"last_task_kind"`
			Status    string `json:"last_task_status"`
			Task      string `json:"last_task_id"`
		}
	}
}
type installFailure struct {
	ID, Kind, Status string
	Node             string `json:"node_id"`
	Error            string `json:"error"`
	Result           struct {
		Error   string
		Message string
	}
	Payload struct {
		Deployment string `json:"deployment_id"`
	}
}

func repairable(message string) bool {
	s := strings.ToLower(message)
	return (strings.Contains(s, "/var/lib/axottle/decoy-sites/") && (strings.Contains(s, "permission denied") || strings.Contains(s, "no such file"))) ||
		strings.Contains(s, "resource temporarily unavailable") || strings.Contains(s, "temporary failure in name resolution")
}

type watch struct{ cancel context.CancelFunc }

var watchers struct {
	sync.Mutex
	nodes map[string]*watch
}

func FollowInstall(r *http.Request, node string, started time.Time, read, post engineReader) {
	project := r.Header.Get("X-Axottle-Project")
	if !id.MatchString(node) || !id.MatchString(project) {
		return
	}
	key := project + "/" + node
	watchers.Lock()
	if watchers.nodes == nil {
		watchers.nodes = make(map[string]*watch)
	}
	if old := watchers.nodes[key]; old != nil {
		old.cancel()
	} else if len(watchers.nodes) >= 64 {
		watchers.Unlock()
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	job := &watch{cancel}
	watchers.nodes[key] = job
	watchers.Unlock()
	// Keep credentials only in memory and only for the lifetime of this native operation.
	req := r.Clone(ctx)
	req.Body = nil
	req.GetBody = nil
	go func() {
		defer func() {
			watchers.Lock()
			if watchers.nodes[key] == job {
				delete(watchers.nodes, key)
			}
			watchers.Unlock()
			cancel()
		}()
		monitorInstall(req, node, started, read, post, func(d time.Duration) bool {
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-ctx.Done():
				return false
			case <-t.C:
				return true
			}
		})
	}()
}

func monitorInstall(r *http.Request, node string, started time.Time, read, post engineReader, sleep func(time.Duration) bool) {
	const success = "succeeded"
	path := "/api/v1/nodes/" + node
	var deployment, template, schedule string
	retried := false
	for sleep(2 * time.Second) {
		var state watchState
		if read(r, path+"/selfsteal", &state) != 200 {
			return
		}
		d := state.Deployment
		m := d.Metadata
		if d.Node != node || !id.MatchString(d.ID) || !d.Enabled || d.Template == "" {
			return
		}
		ts, err := time.Parse(time.RFC3339Nano, m.Scheduled)
		if err != nil || ts.Before(started.Add(-time.Second)) {
			continue
		}
		if deployment == "" {
			deployment, template = d.ID, d.Template
		}
		if schedule == "" {
			schedule = m.Scheduled
		}
		if d.ID != deployment || d.Template != template {
			return
		}
		if m.Scheduled != schedule {
			return
		}
		if m.Kind == "decoy.verify" {
			return
		}
		if m.Kind != "decoy.install" || !id.MatchString(m.Task) {
			continue
		}
		if m.Status != success && m.Status != "failed" {
			continue
		}
		var task installFailure
		if read(r, path+"/agent/tasks/"+m.Task, &task) != 200 || task.ID != m.Task || task.Node != node || task.Kind != "decoy.install" || task.Status != m.Status || task.Payload.Deployment != d.ID {
			return
		}
		if m.Status == success {
			post(r, "/api/v1/decoy/deployments/"+d.ID+"/verify", nil)
			return
		}
		if retried || !repairable(task.Error+" "+task.Result.Error+" "+task.Result.Message) || !sleep(32*time.Second) {
			return
		}
		var latest watchState
		if read(r, path+"/selfsteal", &latest) != 200 || latest.Deployment != d {
			return
		}
		// A timeout or ambiguous write never triggers another install.
		retryAt := time.Now()
		code := post(r, path+"/selfsteal/deploy", nil)
		if code < 200 || code >= 300 {
			return
		}
		retried = true
		started = retryAt
		schedule = ""
	}
}
