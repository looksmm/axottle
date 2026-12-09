package nodediag

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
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

// Preserve the complete Engine response, including older layouts which don't
// include a task ID. Only a bounded prefix is buffered for inspection.
func ScheduledSiteTask(response *http.Response) string {
	if response.Body == nil || response.Header.Get("Content-Encoding") != "" && response.Header.Get("Content-Encoding") != "identity" {
		return ""
	}
	const limit = 512 << 10
	if response.ContentLength > limit {
		return ""
	}
	body := response.Body
	raw, err := io.ReadAll(io.LimitReader(body, limit+1))
	response.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(raw), body), body}
	if err != nil || len(raw) > limit {
		return ""
	}
	var receipt struct {
		Task string `json:"task_id"`
	}
	if json.Unmarshal(raw, &receipt) != nil || !id.MatchString(receipt.Task) {
		return ""
	}
	return receipt.Task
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
	Finished         string `json:"finished_at"`
	Error            string `json:"error"`
	Result           struct {
		Error   string
		Message string
	}
	Payload struct {
		Deployment string `json:"deployment_id"`
		Version    string `json:"version"`
		Expected   string `json:"expected_version"`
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

func installInProgress(project, node string) bool {
	watchers.Lock()
	defer watchers.Unlock()
	return watchers.nodes[project+"/"+node] != nil
}

func FollowInstall(r *http.Request, node, taskID string, started time.Time, read, post engineReader, write engineWriter) {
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
		verified := monitorInstall(req, node, taskID, started, read, post, func(d time.Duration) bool {
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-ctx.Done():
				return false
			case <-t.C:
				return true
			}
		})
		for verified != "" && ctx.Err() == nil {
			var s siteDeployment
			code := read(req, "/api/v1/nodes/"+node+"/selfsteal", &s)
			if code == 502 || code == 503 || code == 504 {
				select {
				case <-ctx.Done():
					return
				case <-time.After(2 * time.Second):
				}
				continue
			}
			if code == 200 && s.Deployment.Node == node && s.Deployment.Metadata.Task == verified && s.Deployment.Enabled {
				(publisher{read, write}).start(req, publishKey(req, node, s), s)
			}
			return
		}
	}()
}

func monitorInstall(r *http.Request, node, taskID string, started time.Time, read, post engineReader, sleep func(time.Duration) bool) string {
	const success = "succeeded"
	path := "/api/v1/nodes/" + node
	var deployment, template, schedule string
	retried, verifyScheduled := false, false
	var issued installFailure
	for sleep(2 * time.Second) {
		if taskID != "" && issued.ID == "" {
			var actual installFailure
			code := read(r, path+"/agent/tasks/"+taskID, &actual)
			if code == 404 || code == 502 || code == 503 || code == 504 {
				continue
			}
			if code != 200 || actual.ID != taskID || actual.Node != node || actual.Kind != "decoy.install" {
				return ""
			}
			switch actual.Status {
			case "succeeded", "failed":
				issued = actual
			case "canceled", "cancelled", "expired":
				return ""
			default:
				continue
			}
		}
		var state watchState
		code := read(r, path+"/selfsteal", &state)
		if code == 502 || code == 503 || code == 504 {
			continue
		}
		if code != 200 {
			return ""
		}
		d := state.Deployment
		m := d.Metadata
		if d.Node != node || !id.MatchString(d.ID) || !d.Enabled || d.Template == "" {
			return ""
		}
		ts, err := time.Parse(time.RFC3339Nano, m.Scheduled)
		if err != nil || ts.Before(started.Add(-time.Second)) {
			continue
		}
		if taskID != "" {
			if d.ID != issued.Payload.Deployment {
				continue
			}
			if m.Kind == "decoy.install" && m.Task != taskID {
				continue
			}
		}
		if deployment == "" {
			deployment, template = d.ID, d.Template
		}
		if schedule == "" {
			schedule = m.Scheduled
		}
		if d.ID != deployment || d.Template != template {
			return ""
		}
		if m.Scheduled != schedule {
			return ""
		}
		if m.Kind == "decoy.verify" {
			if taskID != "" {
				var verification installFailure
				code := read(r, path+"/agent/tasks/"+m.Task, &verification)
				if code == 404 || code == 502 || code == 503 || code == 504 {
					continue
				}
				if code != 200 {
					return ""
				}
				if verification.ID != m.Task || verification.Kind != "decoy.verify" || verification.Node != node ||
					verification.Payload.Deployment != d.ID || verification.Payload.Expected != issued.Payload.Version {
					continue
				}
				when, err := time.Parse(time.RFC3339Nano, verification.Finished)
				start, e := time.Parse(time.RFC3339Nano, issued.Finished)
				if err != nil || e != nil || when.Before(start) {
					continue
				}
			}
			if m.Status == success && id.MatchString(m.Task) {
				return m.Task
			}
			if m.Status == "failed" {
				return ""
			}
			continue
		}
		if m.Kind != "decoy.install" || !id.MatchString(m.Task) {
			continue
		}
		if m.Status != success && m.Status != "failed" {
			continue
		}
		if verifyScheduled {
			continue
		}
		var task installFailure
		code = read(r, path+"/agent/tasks/"+m.Task, &task)
		if code == 502 || code == 503 || code == 504 {
			continue
		}
		if code != 200 || task.ID != m.Task || task.Node != node || task.Kind != "decoy.install" || task.Status != m.Status || task.Payload.Deployment != d.ID {
			return ""
		}
		if m.Status == success {
			code := post(r, "/api/v1/decoy/deployments/"+d.ID+"/verify", nil)
			if (code < 200 || code >= 300) && code != 409 && code != 502 && code != 503 && code != 504 {
				return ""
			}
			verifyScheduled = true
			continue
		}
		if retried || !repairable(task.Error+" "+task.Result.Error+" "+task.Result.Message) || !sleep(32*time.Second) {
			return ""
		}
		var latest watchState
		if read(r, path+"/selfsteal", &latest) != 200 || latest.Deployment != d {
			return ""
		}
		// A timeout or ambiguous write never triggers another install.
		retryAt := time.Now()
		code = post(r, path+"/selfsteal/deploy", nil)
		if code < 200 || code >= 300 {
			return ""
		}
		retried = true
		taskID = ""
		started = retryAt
		schedule = ""
	}
	return ""
}

// The library also dispatches a reinstall by deployment ID.
func InstallDeployment(r *http.Request) string {
	if r.Method != "POST" {
		return ""
	}
	path, ok := strings.CutPrefix(r.URL.Path, "/api/v1/decoy/deployments/")
	deployment, operation, ok2 := strings.Cut(path, "/")
	if ok && ok2 && id.MatchString(deployment) && (operation == "deploy" || operation == "install") {
		return deployment
	}
	return ""
}

func DeploymentNode(r *http.Request, deployment string, read engineReader) string {
	var d struct {
		ID      string
		Node    string `json:"node_id"`
		Enabled bool
	}
	if read(r, "/api/v1/decoy/deployments/"+deployment, &d) == 200 && d.ID == deployment && d.Enabled && id.MatchString(d.Node) {
		return d.Node
	}
	return ""
}
