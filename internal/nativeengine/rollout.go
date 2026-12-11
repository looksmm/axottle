package nativeengine

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"time"
)

// The paired Engine also has a rollout worker, for a different distribution.
// Keep fork orders separate so only the signed node schedule can consume them.
const rolloutSchema = `CREATE TABLE IF NOT EXISTS core_agent_rollouts (
 id text PRIMARY KEY,project_id text NOT NULL,active boolean NOT NULL,created_at timestamptz NOT NULL,body jsonb NOT NULL);
 CREATE UNIQUE INDEX IF NOT EXISTS core_agent_rollout_active ON core_agent_rollouts(project_id) WHERE active`

type rolloutNode struct {
	ID, Name, Agent, Enrollment, Phase, Status, Reason string
	Started                                            time.Time
}
type rollout struct {
	ID, Target, Tag, Status, Creator, Error, Attempt string
	Parallel, Canary                                 int
	Stop                                             bool
	Created, Updated                                 time.Time
	Nodes                                            []rolloutNode
}

func (j *rollout) active() bool { return j.Status == "canary" || j.Status == "rolling" }
func (j *rollout) view() map[string]any {
	nodes := make([]map[string]any, 0, len(j.Nodes))
	for i, n := range j.Nodes {
		nodes = append(nodes, map[string]any{"node_id": n.ID, "node_name": n.Name, "ordinal": i + 1, "phase": n.Phase, "status": n.Status, "reason": n.Reason})
	}
	out := map[string]any{"id": j.ID, "requested_version": j.Target, "target_version": j.Target, "tag_name": j.Tag, "status": j.Status,
		"canary_size": j.Canary, "max_parallel": j.Parallel, "stop_on_failure": j.Stop, "created_by": j.Creator, "created_at": j.Created, "updated_at": j.Updated, "error_message": j.Error, "nodes": nodes}
	if !j.active() {
		out["finished_at"] = j.Updated
	}
	return out
}

var forkAgentVersion = regexp.MustCompile("^looksmm-[0-9a-f]{12}$")

func (a *APIPlane) createRollout(w http.ResponseWriter, r *http.Request) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("nodes.operate") {
		writeJSON(w, 403, map[string]string{"error": "permission required"})
		return
	}
	pid, ok := a.requireProject(w, r, op)
	if !ok {
		return
	}
	if a.RolloutPolicy == nil {
		writeJSON(w, 501, map[string]string{"error": "signed Agent scheduler unavailable"})
		return
	}
	version, tag := a.RolloutPolicy.Release()
	if version == "" {
		writeJSON(w, 503, map[string]string{"error": "this build has no paired Agent release"})
		return
	}
	var input struct {
		NodeIDs   []string `json:"node_ids"`
		Version   string   `json:"version"`
		Target    string   `json:"target_version"`
		Requested string   `json:"requested_version"`
		Parallel  int      `json:"max_parallel"`
		Canary    int      `json:"canary_size"`
		Stop      bool     `json:"stop_on_failure"`
	}
	input.Parallel, input.Canary, input.Stop = 1, 1, true
	if err := decodeJSONLimit(r, &input, 128<<10); err != nil || len(input.NodeIDs) == 0 || input.Parallel < 1 || input.Parallel > 100 || input.Canary < 1 || input.Canary > 100 || input.Canary > len(input.NodeIDs) {
		writeJSON(w, 400, map[string]string{"error": "invalid node_ids, canary_size or max_parallel"})
		return
	}
	for _, v := range []string{input.Version, input.Target, input.Requested} {
		if v != "" && v != "latest" && v != version && v != tag {
			writeJSON(w, 409, map[string]string{"error": "only the Agent paired with this release can be scheduled"})
			return
		}
	}
	ctx := r.Context()
	ids := map[string]bool{}
	for _, id := range input.NodeIDs {
		if !agentIDPattern.MatchString(id) || ids[id] {
			writeJSON(w, 400, map[string]string{"error": "invalid or duplicate node"})
			return
		}
		ids[id] = true
	}
	// Use the same database clock as Engine history and heartbeat freshness.
	var now time.Time
	if err := a.db.QueryRowContext(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
		storageFailure(w)
		return
	}
	now = now.UTC()
	j := rollout{
		ID: "fork_" + randomHex(12), Attempt: randomHex(8), Target: version, Tag: tag,
		Status: "canary", Parallel: input.Parallel, Canary: input.Canary, Stop: input.Stop,
		Created: now, Updated: now, Creator: op.Username,
	}
	type registration struct{ ID, Prefix, Name, Version string }
	registrations := map[string]registration{}
	rows, err := a.db.QueryContext(ctx, `SELECT n.id,n.name,g.id,g.auth_token_prefix,g.agent_version FROM nodes n JOIN agents g ON g.node_id=n.id
 WHERE n.id=ANY($1::text[]) AND n.project_id=$2 AND n.status<>'removed' AND g.status='online' AND g.last_heartbeat_at>now()-interval '3 minutes'`, input.NodeIDs, pid)
	if err != nil {
		storageFailure(w)
		return
	}
	defer rows.Close()
	for rows.Next() {
		var node string
		var g registration
		if err := rows.Scan(&node, &g.Name, &g.ID, &g.Prefix, &g.Version); err != nil {
			storageFailure(w)
			return
		}
		if forkAgentVersion.MatchString(g.Version) {
			registrations[node] = g
		}
	}
	if rows.Err() != nil {
		storageFailure(w)
		return
	}
	if len(registrations) != len(input.NodeIDs) {
		writeJSON(w, 409, map[string]string{"error": "every selected node must have an online fork Agent in this project"})
		return
	}
	for i, id := range input.NodeIDs {
		g := registrations[id]
		n := rolloutNode{ID: id, Name: g.Name, Agent: g.ID, Phase: "rolling", Status: "waiting"}
		if i < j.Canary {
			n.Phase = "canary"
		}
		if g.Version == version {
			n.Status = "succeeded"
		} else {
			n.Enrollment, err = a.RolloutPolicy.RegisterRollout(pid, id, g.ID, g.Prefix)
			if err != nil {
				writeJSON(w, 409, map[string]string{"error": "agent schedule unavailable or already managed", "node_id": id})
				return
			}
		}
		j.Nodes = append(j.Nodes, n)
	}
	if _, err = a.db.ExecContext(ctx, rolloutSchema); err != nil {
		storageFailure(w)
		return
	}
	if _, _, err = a.refreshRollout(ctx, pid, "", "", ""); err != nil && !errors.Is(err, sql.ErrNoRows) {
		storageFailure(w)
		return
	}
	j.advance(now)
	b, err := json.Marshal(j)
	if err != nil {
		storageFailure(w)
		return
	}
	result, err := a.db.ExecContext(ctx, `INSERT INTO core_agent_rollouts(id,project_id,active,created_at,body) VALUES($1,$2,$3,$4,$5::jsonb) ON CONFLICT DO NOTHING`, j.ID, pid, j.active(), now, b)
	if err != nil {
		storageFailure(w)
		return
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		writeJSON(w, 409, map[string]string{"error": "rollout already active"})
		return
	}
	a.recordAudit(ctx, op, "agent.rollout.create", "agent_rollout", j.ID, version, "Запланировано обновление Agent", true)
	writeJSON(w, 201, j.view())
}

// Reserve slots in request order. Advance the canary only after observing
// each selected version in a heartbeat. Polling alone never proves success.
func (j *rollout) advance(now time.Time) {
	failed, canaryPending, running := false, false, 0
	for _, n := range j.Nodes {
		if n.Status == "failed" {
			failed = true
		}
		if n.Status == "in_progress" {
			running++
		}
		if n.Phase == "canary" && (n.Status == "waiting" || n.Status == "in_progress") {
			canaryPending = true
		}
	}
	if !canaryPending {
		j.Status = "rolling"
	}
	if failed {
		j.Error = "one or more Agent updates failed"
	}
	for i := range j.Nodes {
		n := &j.Nodes[i]
		if n.Status != "waiting" {
			continue
		}
		if failed && j.Stop {
			n.Status, n.Reason = "blocked", "stopped after failure"
			continue
		}
		if n.Phase == j.Status && running < j.Parallel {
			n.Status, n.Started = "in_progress", now
			running++
		}
	}
	if running == 0 {
		j.Status = "succeeded"
		if failed {
			j.Status = "failed"
		}
	}
}

func (a *APIPlane) rolloutTable(ctx context.Context) (bool, error) {
	var present bool
	err := a.db.QueryRowContext(ctx, "SELECT to_regclass('core_agent_rollouts') IS NOT NULL").Scan(&present)
	return present, err
}

func (a *APIPlane) PollRollout(ctx context.Context, project, key, state string) (string, error) {
	has, err := a.rolloutTable(ctx)
	if err != nil || !has {
		return "", err
	}
	_, attempt, err := a.refreshRollout(ctx, project, "", key, state)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return attempt, err
}

func (a *APIPlane) refreshRollout(ctx context.Context, project, id, key, state string) (*rollout, string, error) {
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, "", err
	}
	defer tx.Rollback()
	var raw []byte
	var now time.Time
	err = tx.QueryRowContext(ctx, `SELECT body,clock_timestamp() FROM core_agent_rollouts WHERE project_id=$1 AND (($2='' AND active) OR id=$2) FOR UPDATE`, project, id).Scan(&raw, &now)
	if err != nil {
		return nil, "", err
	}
	var j rollout
	if err = json.Unmarshal(raw, &j); err != nil {
		return nil, "", err
	}
	if !j.active() {
		return &j, "", nil
	}
	before, _ := json.Marshal(j)
	var version, tag string
	if a.RolloutPolicy != nil {
		version, tag = a.RolloutPolicy.Release()
	}
	now = now.UTC()
	ids := make([]string, 0, len(j.Nodes))
	for _, n := range j.Nodes {
		if n.Status == "in_progress" || n.Status == "waiting" {
			ids = append(ids, n.ID)
		}
	}
	rows, err := tx.QueryContext(ctx, `SELECT n.id,g.id,g.agent_version FROM nodes n JOIN agents g ON g.node_id=n.id WHERE n.id=ANY($1::text[]) AND n.project_id=$2 AND n.status<>'removed'`, ids, project)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	type enrolled struct{ agent, version string }
	current := map[string]enrolled{}
	for rows.Next() {
		var node string
		var g enrolled
		if err := rows.Scan(&node, &g.agent, &g.version); err != nil {
			return nil, "", err
		}
		current[node] = g
	}
	if rows.Err() != nil {
		return nil, "", rows.Err()
	}
	for i := range j.Nodes {
		n := &j.Nodes[i]
		if n.Status != "in_progress" && n.Status != "waiting" {
			continue
		}
		switch {
		case current[n.ID].agent != n.Agent:
			n.Status, n.Reason = "failed", "agent registration changed"
		case current[n.ID].version == j.Target:
			n.Status = "succeeded"
		case version != j.Target || tag != j.Tag:
			n.Status, n.Reason = "failed", "paired release changed"
		case n.Status == "in_progress" && now.Sub(n.Started) > time.Hour:
			n.Status, n.Reason = "failed", "no update confirmation within one hour"
		case n.Status == "in_progress" && key != "" && n.Enrollment == key && (state == "restored" || state == "failed"):
			n.Status, n.Reason = "failed", state
		}
	}
	j.advance(now)
	attempt := ""
	for _, n := range j.Nodes {
		if key != "" && n.Status == "in_progress" && n.Enrollment == key {
			attempt = j.Attempt
		}
	}
	after, _ := json.Marshal(j)
	if string(before) != string(after) {
		j.Updated = now
		b, err := json.Marshal(j)
		if err != nil {
			return nil, "", err
		}
		if _, err = tx.ExecContext(ctx, `UPDATE core_agent_rollouts SET active=$2,body=$3::jsonb WHERE id=$1`, j.ID, j.active(), b); err != nil {
			return nil, "", err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, "", err
	}
	return &j, attempt, nil
}

func (a *APIPlane) listRollouts(ctx context.Context, project string) ([]map[string]any, error) {
	items := make([]map[string]any, 0)
	has, err := a.rolloutTable(ctx)
	if err != nil || !has {
		return items, err
	}
	if _, _, err := a.refreshRollout(ctx, project, "", "", ""); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	rows, err := a.db.QueryContext(ctx, "SELECT body FROM core_agent_rollouts WHERE project_id=$1 ORDER BY created_at DESC LIMIT 30", project)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var raw []byte
		var j rollout
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &j); err != nil {
			return nil, err
		}
		items = append(items, j.view())
	}
	return items, rows.Err()
}
