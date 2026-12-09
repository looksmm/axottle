package coreapi

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"time"

	"github.com/looksmm/axottle/internal/auth"
	"github.com/looksmm/axottle/internal/bridgecompile"

	"github.com/looksmm/axottle/internal/pointjson"
)

const publicationSchema = `
 CREATE TABLE IF NOT EXISTS fork_profile_plans (
 id text PRIMARY KEY, flow_id text NOT NULL REFERENCES fork_flow_archives(id) ON DELETE CASCADE,
 revision integer NOT NULL, origin text NOT NULL, host text NOT NULL, profile text NOT NULL,
 secret_id text NOT NULL UNIQUE REFERENCES secrets(id), state text NOT NULL, created_at timestamptz NOT NULL DEFAULT now());
 CREATE INDEX IF NOT EXISTS fork_profile_plans_flow ON fork_profile_plans(flow_id,revision,created_at DESC);
 CREATE UNIQUE INDEX IF NOT EXISTS fork_profile_plans_pending ON fork_profile_plans(origin,profile)
 WHERE state IN ('applying','rolling_back');
 CREATE OR REPLACE TRIGGER fork_profile_plan_deleted AFTER DELETE ON fork_profile_plans
 FOR EACH ROW EXECUTE FUNCTION fork_delete_flow_revision_secret();`

// Both preparing a replacement plan and claiming a write lock the same Flow row.
const lockPublicationFlow = `SELECT revision,bridge_origin,bridge_host FROM fork_flow_archives WHERE id=$1 FOR UPDATE`
const latestPublication = `SELECT id,state FROM fork_profile_plans WHERE flow_id=$1 AND revision=$2 ORDER BY created_at DESC,id DESC LIMIT 1`

type planData struct {
	Changed       []string `json:"changed_paths,omitempty"`
	Before, After json.RawMessage
	Consumers     pointjson.Consumers
	EntryTag      string
}
type planInfo struct {
	Changed   []string `json:"changed_paths,omitempty"`
	ID        string   `json:"id"`
	State     string   `json:"state"`
	HostCount int      `json:"hosts"`
	NodeCount int      `json:"nodes"`
}
type profilePlan struct {
	planInfo
	Revision              int
	Origin, Host, Profile string
	Data                  planData
}

func validateCandidate(ctx context.Context, raw json.RawMessage) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	test, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(test, filepath.Join(filepath.Dir(exe), "xray"), "run", "-test", "-format", "json", "-config", "stdin:")
	cmd.Stdin = bytes.NewReader(raw)
	cmd.Env = []string{"LANG=C"}
	if assets := os.Getenv("XRAY_LOCATION_ASSET"); assets != "" {
		cmd.Env = append(cmd.Env, "XRAY_LOCATION_ASSET="+assets)
	}
	return cmd.Run()
}

func (s *Server) getProfilePlan(ctx context.Context, project, flow string, rev int) (profilePlan, error) {
	var p profilePlan
	var secret string
	err := s.db.QueryRowContext(ctx, `SELECT p.id,p.state,p.origin,p.host,p.profile,p.revision,p.secret_id FROM fork_profile_plans p
 JOIN fork_flow_archives a ON a.id=p.flow_id WHERE a.project_id=$1 AND a.id=$2 AND p.revision=$3 ORDER BY p.created_at DESC,p.id DESC LIMIT 1`, project, flow, rev).
		Scan(&p.ID, &p.State, &p.Origin, &p.Host, &p.Profile, &p.Revision, &secret)
	if err != nil {
		return p, err
	}
	raw, _, err := s.secrets.Get(ctx, secret)
	if err != nil {
		return p, err
	}
	if err = json.Unmarshal(raw, &p.Data); err != nil {
		return p, err
	}
	if p.State == "prepared" {
		p.Changed = p.Data.Changed
		if p.Changed == nil {
			p.Changed, err = bridgecompile.ChangedPaths(p.Data.Before, p.Data.After)
			if err != nil {
				return p, err
			}
		}
	}
	p.HostCount = len(p.Data.Consumers.Hosts)
	p.NodeCount = len(p.Data.Consumers.Nodes)
	return p, nil
}
func (s *Server) publishBridge(w http.ResponseWriter, r *http.Request) {
	c, ok := s.bridgeAccess(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	project, flow := r.PathValue("id"), r.PathValue("flow")
	if r.Method == "GET" {
		revision, err := strconv.Atoi(r.PathValue("revision"))
		if err != nil || revision <= 0 {
			failure(w, 400, "invalid flow revision")
			return
		}
		var exists bool
		if err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM fork_flow_revisions r JOIN fork_flow_archives a ON a.id=r.flow_id WHERE a.project_id=$1 AND a.id=$2 AND r.revision=$3)`, project, flow, revision).Scan(&exists); err != nil {
			failure(w, 503, "flow revision unavailable")
			return
		}
		if !exists {
			failure(w, 404, "flow revision not found")
			return
		}
		plan, e := s.getProfilePlan(ctx, project, flow, revision)
		if e != nil && !errors.Is(e, sql.ErrNoRows) {
			failure(w, 503, "Не удалось прочитать план")
			return
		}
		respond(w, 200, plan.planInfo)
		return
	}
	graph, revision, ok := s.readFlowRevision(w, r)
	if !ok {
		return
	}
	plan, e := s.getProfilePlan(ctx, project, flow, revision)
	if e != nil && !errors.Is(e, sql.ErrNoRows) {
		failure(w, 503, "Не удалось прочитать план")
		return
	}
	var input struct {
		Action string `json:"action"`
		ID     string `json:"id"`
	}
	if !decode(w, r, &input) {
		return
	}
	if !auth.AdminFromContext(ctx).Can(auth.PermUnitsEdit) {
		failure(w, 403, "Недостаточно прав на редактирование Flow")
		return
	}
	var origin, host string
	var current int
	if err := s.db.QueryRowContext(ctx, "SELECT bridge_origin,bridge_host,revision FROM fork_flow_archives WHERE project_id=$1 AND id=$2", project, flow).Scan(&origin, &host, &current); err != nil {
		failure(w, 503, "Привязка недоступна")
		return
	}
	if c.Origin != origin || host == "" {
		failure(w, 409, "Сначала привяжите опубликованную точку")
		return
	}
	prof, tag, err := pointjson.ReadBridge(ctx, origin, c.Token, host)
	if err != nil {
		failure(w, 502, err.Error())
		return
	}
	used, err := pointjson.ProfileConsumers(ctx, origin, c.Token, prof.ID)
	if err != nil {
		failure(w, 502, err.Error())
		return
	}
	if input.Action == "prepare" {
		if current != revision {
			failure(w, 409, "Выберите последнюю версию Flow")
			return
		}
		if plan.State == "applying" || plan.State == "rolling_back" {
			failure(w, 409, "Сначала проверьте результат предыдущей операции")
			return
		}
		report, err := s.projectBridge(ctx, project, flow, host, c, graph, prof, false, true)
		if err != nil {
			failure(w, 422, err.Error())
			return
		}
		if report.EntryTag != tag {
			failure(w, 409, "Опубликованный вход изменился")
			return
		}
		if len(report.Changed) == 0 {
			if plan.State == "applied" && plan.Host == host && plan.Profile == prof.ID && sameConfig(prof.Config, plan.Data.After) {
				respond(w, 200, plan.planInfo)
				return
			}
			respond(w, 200, planInfo{State: "unchanged", HostCount: len(used.Hosts), NodeCount: len(used.Nodes)})
			return
		}
		if validateCandidate(ctx, report.Config) != nil {
			failure(w, 422, "Xray не подтвердил конфигурацию. Проверьте конфиг и доступность файлов геоданных")
			return
		}
		next := planInfo{ID: rand.Text(), State: "prepared", Changed: report.Changed, HostCount: len(used.Hosts), NodeCount: len(used.Nodes)}
		payload, _ := json.Marshal(planData{Before: prof.Config, After: report.Config, Consumers: used, EntryTag: tag, Changed: report.Changed})
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			failure(w, 503, "База недоступна")
			return
		}
		defer tx.Rollback()
		var lockedRev int
		var lockedOrigin, lockedHost, latestID, latestState string
		if err = tx.QueryRowContext(ctx, lockPublicationFlow, flow).Scan(&lockedRev, &lockedOrigin, &lockedHost); err != nil {
			failure(w, 503, "Не удалось проверить версию Flow")
			return
		}
		err = tx.QueryRowContext(ctx, latestPublication, flow, revision).Scan(&latestID, &latestState)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			failure(w, 503, "Не удалось проверить последний план")
			return
		}
		if lockedRev != revision || lockedHost != host || lockedOrigin != origin || latestID != plan.ID || latestState != plan.State {
			failure(w, 409, "Flow или план изменился. Обновите результат")
			return
		}
		sid := "bridge_plan_" + next.ID
		if err = s.secrets.WithTx(tx).Put(ctx, sid, "bridge-profile-plan", payload, nil); err == nil {
			_, err = tx.ExecContext(ctx, "INSERT INTO fork_profile_plans(id,flow_id,revision,origin,host,profile,secret_id,state) VALUES($1,$2,$3,$4,$5,$6,$7,$8)", next.ID, flow, revision, origin, host, prof.ID, sid, next.State)
		}
		if err != nil || tx.Commit() != nil {
			failure(w, 503, "Не удалось сохранить план")
			return
		}
		s.log(r, "bridge.plan.prepared", "flow", flow)
		respond(w, 201, next)
		return
	}
	if input.ID == "" || plan.ID != input.ID || plan.Origin != origin || plan.Host != host || plan.Profile != prof.ID || plan.Data.EntryTag != tag {
		failure(w, 409, "План или привязка изменились")
		return
	}
	if !reflect.DeepEqual(used, plan.Data.Consumers) {
		failure(w, 409, "Состав нод или точек профиля изменился")
		return
	}
	switch input.Action {
	case "apply", "rollback", "check":
	default:
		failure(w, 400, "Неизвестная операция")
		return
	}
	if input.Action == "apply" && current != revision {
		failure(w, 409, "Черновик изменился")
		return
	}
	unlock, err := s.mutationLock(ctx, c.Origin)
	if err != nil {
		failure(w, 409, err.Error())
		return
	}
	defer unlock()
	if input.Action == "apply" && plan.State == "prepared" {
		now, err := s.projectBridge(ctx, project, flow, host, c, graph, prof, false, true)
		if err != nil {
			failure(w, 409, err.Error())
			return
		}
		if !sameConfig(now.Config, plan.Data.After) {
			failure(w, 409, "конфигурация или доступность участников изменилась. Подготовьте новый план")
			return
		}
	}
	if input.Action == "rollback" && plan.State == "applied" {
		if err := s.checkRollbackDestinations(ctx, c, project, flow, plan); err != nil {
			failure(w, 409, err.Error())
			return
		}
	}
	s.runPublication(w, r, c, plan, input.Action, prof.Config)
}

func sameConfig(a, b json.RawMessage) bool {
	x, e := pointjson.ConfigDigest(a)
	y, f := pointjson.ConfigDigest(b)
	return e == nil && f == nil && x == y
}

func (s *Server) runPublication(w http.ResponseWriter, r *http.Request, c bridgeConnection, p profilePlan, action string, current json.RawMessage) {
	ctx := r.Context()
	rolling := action == "rollback" || (action == "check" && p.State == "rolling_back")
	expected, pending, done := "prepared", "applying", "applied"
	from, to := p.Data.Before, p.Data.After
	if rolling {
		expected, pending, done = "applied", "rolling_back", "rolled_back"
		from, to = to, from
	}

	result := func(state string) { p.State = state; respond(w, 200, p.planInfo) }
	finish := func() {
		u, err := s.db.ExecContext(ctx, "UPDATE fork_profile_plans SET state=$1 WHERE id=$2 AND state=$3", done, p.ID, pending)
		if err != nil {
			failure(w, 503, "Повторите сверку результата")
			return
		}
		n, _ := u.RowsAffected()
		if n != 1 {
			failure(w, 409, "Состояние уже изменилось. Обновите результат")
			return
		}
		s.log(r, "bridge.profile."+done, "flow", r.PathValue("flow"))
		result(done)
	}
	if p.State == pending {
		if sameConfig(current, to) {
			finish()
		} else {
			result(pending)
		}
		return
	}
	if action == "check" || p.State == done {
		result(p.State)
		return
	}
	if p.State != expected || !sameConfig(current, from) {
		failure(w, 409, "Опубликованный профиль изменился. Перезапись остановлена")
		return
	}
	if validateCandidate(ctx, to) != nil {
		failure(w, 422, "Xray не подтвердил конфигурацию")
		return
	}
	// Commit intent before sending the write. A retry of a pending operation only reads upstream.
	if err := s.claimPublication(ctx, r.PathValue("flow"), p, expected, pending, rolling); err != nil {
		failure(w, 409, "План, версия или привязка изменились либо профиль уже обновляется. Обновите результат")
		return
	}
	// An independent editor may have changed the binding since preview.
	fresh, tag, err := pointjson.ReadBridge(ctx, c.Origin, c.Token, p.Host)
	freshConsumers, consumerErr := pointjson.ProfileConsumers(ctx, c.Origin, c.Token, p.Profile)
	if err != nil || consumerErr != nil || !reflect.DeepEqual(freshConsumers, p.Data.Consumers) || fresh.ID != p.Profile || tag != p.Data.EntryTag || !sameConfig(fresh.Config, from) {
		_, _ = s.db.ExecContext(ctx, "UPDATE fork_profile_plans SET state=$1 WHERE id=$2 AND state=$3", expected, p.ID, pending)
		failure(w, 409, "Исходное состояние не подтверждено")
		return
	}
	err = pointjson.UpdateBridgeProfile(ctx, c.Origin, c.Token, p.Profile, to)
	actual, tag, readErr := pointjson.ReadBridge(ctx, c.Origin, c.Token, p.Host)
	if readErr == nil && actual.ID == p.Profile && tag == p.Data.EntryTag && sameConfig(actual.Config, to) {
		finish()
		return
	}
	if pointjson.UpdateWasRejected(err) && readErr == nil && actual.ID == p.Profile && sameConfig(actual.Config, from) {
		state := "rejected"
		if rolling {
			state = expected
		}
		if _, e := s.db.ExecContext(ctx, "UPDATE fork_profile_plans SET state=$1 WHERE id=$2 AND state=$3", state, p.ID, pending); e != nil {
			failure(w, 503, "Сверьте состояние плана")
			return
		}
		failure(w, 409, err.Error())
		return
	}
	result(pending)
}

// claimPublication serializes the final plan selection with new previews. The partial
// unique index also prevents two different Flows from updating the same profile.
func (s *Server) claimPublication(ctx context.Context, flow string, plan profilePlan, expected, pending string, rollback bool) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var rev int
	var origin, host, id, state string
	if err := tx.QueryRowContext(ctx, lockPublicationFlow, flow).Scan(&rev, &origin, &host); err != nil {
		return err
	}
	if err := tx.QueryRowContext(ctx, latestPublication, flow, plan.Revision).Scan(&id, &state); err != nil {
		return err
	}
	if id != plan.ID || state != expected || origin != plan.Origin || host != plan.Host || (!rollback && rev != plan.Revision) {
		return errors.New("publication superseded")
	}
	r, err := tx.ExecContext(ctx, "UPDATE fork_profile_plans SET state=$1 WHERE id=$2 AND state=$3", pending, id, expected)
	if err != nil {
		return err
	}
	if n, err := r.RowsAffected(); err != nil || n != 1 {
		return errors.New("publication already claimed")
	}
	return tx.Commit()
}
