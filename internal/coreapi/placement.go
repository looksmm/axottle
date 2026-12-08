package coreapi

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/looksmm/axottle/internal/auth"
	"github.com/looksmm/axottle/internal/pointjson"
)

const placementSchema = `
 CREATE TABLE IF NOT EXISTS fork_transit_placements (
 flow_id text NOT NULL,node_id text NOT NULL,origin text NOT NULL,target text NOT NULL,
 state text NOT NULL CHECK(state IN ('installing','ready','restoring','restored')),
 receipt jsonb NOT NULL, PRIMARY KEY(flow_id,node_id),
 FOREIGN KEY(flow_id,node_id) REFERENCES fork_transit_drafts(flow_id,node_id) ON DELETE CASCADE);
 CREATE UNIQUE INDEX IF NOT EXISTS fork_one_active_placement ON fork_transit_placements(origin,target) WHERE state <> 'restored';`

type placementReceipt struct {
	Block                                                   string
	Target, Squad, Service, OldName, OldDigest, StageDigest string
	Before, After                                           pointjson.NodeBinding
	Added                                                   []string
}
type placementView struct {
	State       string `json:"state"`
	Previous    string `json:"previous_profile"`
	Destination string `json:"destination"`
	OldCount    int    `json:"previous_listeners"`
	Added       int    `json:"squad_additions"`
	Blocked     string `json:"blocked,omitempty"`
	Token       string `json:"token,omitempty"`
}
type stageRecord struct {
	Local, Remote, Name, Domain, IP, State string
	Material                               preparedTransit
}
type placementSnapshot struct {
	Receipt placementReceipt
	Node    pointjson.TransitNode
	Squad   pointjson.ServiceSquad
	Hosts   []pointjson.BridgeHost
}

func (s *Server) stageRecord(ctx context.Context, project, flow, node, origin, host, entry string) (stageRecord, error) {
	var d stageRecord
	var sid string
	err := s.db.QueryRowContext(ctx, `SELECT d.node_id,d.remote_id,n.name,n.domain,n.ip,d.secret_id,COALESCE(p.state,'')
 FROM fork_transit_drafts d JOIN fork_flow_archives a ON a.id=d.flow_id JOIN nodes n ON n.id=d.node_id AND n.project_id=a.project_id
 LEFT JOIN fork_transit_placements p USING(flow_id,node_id)
 WHERE a.project_id=$1 AND d.flow_id=$2 AND d.node_id=$3 AND d.origin=$4 AND d.host=$5 AND d.entry=$6 AND d.state='saved' AND n.remnawave_deleted_at IS NULL`, project, flow, node, origin, host, entry).Scan(&d.Local, &d.Remote, &d.Name, &d.Domain, &d.IP, &sid, &d.State)
	if err != nil {
		return d, errors.New("подготовленный профиль этой ноды не найден")
	}
	raw, _, err := s.secrets.Get(ctx, sid)
	if err != nil || json.Unmarshal(raw, &d.Material) != nil {
		return d, errors.New("не удалось открыть подготовленную пару")
	}
	return d, nil
}

func applicableHosts(hosts []pointjson.BridgeHost, target string, b pointjson.NodeBinding) int {
	count := 0
	for _, h := range hosts {
		if !h.Disabled && h.Inbound.Profile == b.Profile && slices.Contains(b.Inbounds, h.Inbound.ID) && (len(h.Nodes) == 0 || slices.Contains(h.Nodes, target)) {
			count++
		}
	}
	return count
}
func (s *Server) placementSnapshot(ctx context.Context, c bridgeConnection, d stageRecord, journal *placementReceipt) (placementSnapshot, error) {
	var snap placementSnapshot
	nodes, err := pointjson.TransitNodes(ctx, c.Origin, c.Token)
	if err != nil {
		return snap, err
	}
	to, err := verifiedNode(nodes, catalogNode{Remote: d.Material.Target, Address: d.IP, Domain: d.Domain})
	if err != nil {
		return snap, err
	}
	snap.Node = to
	stage, err := pointjson.TransitProfile(ctx, c.Origin, c.Token, d.Remote)
	if err != nil {
		return snap, err
	}
	if !sameConfig(stage.Config, d.Material.Draft.Profile) {
		return snap, errors.New("содержимое профиля транзита изменилось")
	}
	identity, tags, err := d.Material.Draft.TransitIdentity()
	if err != nil {
		return snap, err
	}
	after := pointjson.NodeBinding{Profile: stage.ID}
	for _, i := range stage.Inbounds {
		if slices.Contains(tags, i.Tag) {
			after.Inbounds = append(after.Inbounds, i.ID)
		}
	}
	slices.Sort(after.Inbounds)
	if len(after.Inbounds) != 2 || after.Inbounds[0] == after.Inbounds[1] {
		return snap, errors.New("Remnawave не подтвердил два входа")
	}
	for _, n := range nodes {
		if n.ID != to.ID && n.Profile.ID == stage.ID {
			return snap, errors.New("транзитный профиль используется другой нодой")
		}
	}
	hs, err := pointjson.BridgeHosts(ctx, c.Origin, c.Token)
	if err != nil {
		return snap, err
	}
	snap.Hosts = hs
	for _, h := range hs {
		if h.Inbound.Profile == stage.ID {
			return snap, errors.New("к отдельному профилю уже привязан хост")
		}
	}
	var service string
	if journal == nil {
		for _, n := range nodes {
			if n.ID == d.Material.Template && !n.Disabled {
				p, err := pointjson.TransitProfile(ctx, c.Origin, c.Token, n.Profile.ID)
				if err != nil {
					return snap, err
				}
				service = p.Name
				break
			}
		}
	} else {
		service = journal.Service
	}
	if service == "" {
		return snap, errors.New("не найдена нода-образец")
	}
	squad, err := pointjson.ServiceAccess(ctx, c.Origin, c.Token, service, identity)
	if err != nil {
		return snap, err
	}
	snap.Squad = squad
	before := to.Binding()
	if journal != nil {
		before = journal.Before
	}
	previous, err := pointjson.TransitProfile(ctx, c.Origin, c.Token, before.Profile)
	if err != nil {
		return snap, err
	}
	previousIDs := map[string]bool{}
	for _, in := range previous.Inbounds {
		previousIDs[in.ID] = true
	}
	for _, id := range before.Inbounds {
		if !previousIDs[id] {
			return snap, errors.New("исходный вход ноды удалён из Remnawave")
		}
	}
	oldDigest, err := pointjson.ConfigDigest(previous.Config)
	if err != nil {
		return snap, err
	}
	stageDigest, err := pointjson.ConfigDigest(stage.Config)
	if err != nil {
		return snap, err
	}
	rec := placementReceipt{Target: to.ID, Squad: squad.ID, Service: service, OldName: previous.Name, Before: before, After: after, OldDigest: oldDigest, StageDigest: stageDigest}
	if journal == nil {
		if before.Profile != d.Material.TargetProfile || before.Profile == after.Profile {
			return snap, errors.New("действующий профиль ноды изменён вне этого плана")
		}
		for _, id := range after.Inbounds {
			if !slices.Contains(squad.IDs(), id) {
				rec.Added = append(rec.Added, id)
			}
		}
	} else {
		if rec.Target != journal.Target || rec.Squad != journal.Squad || rec.OldDigest != journal.OldDigest || rec.StageDigest != journal.StageDigest || !rec.After.Equal(journal.After) {
			return snap, errors.New("привязки или содержимое профилей изменились после проверки")
		}
		if b := to.Binding(); !b.Equal(before) && !b.Equal(after) {
			return snap, errors.New("у ноды появилась другая привязка. Перезапись остановлена")
		}
		rec = *journal
	}
	snap.Receipt = rec
	return snap, nil
}
func (p placementSnapshot) initialBlock() string {
	if !p.Node.Connected || p.Node.Connecting {
		return "Нода ещё не подключена к Remnawave"
	}
	if p.Node.Online == nil || *p.Node.Online != 0 {
		return "На ноде есть подключения или их число неизвестно"
	}
	if applicableHosts(p.Hosts, p.Node.ID, p.Receipt.Before) > 0 {
		return "Действующие входы обслуживают опубликованную точку"
	}
	return ""
}
func (p placementSnapshot) ready() bool {
	if !p.Node.Binding().Equal(p.Receipt.After) || !p.Node.Connected || p.Node.Connecting {
		return false
	}
	for _, id := range p.Receipt.After.Inbounds {
		if !slices.Contains(p.Squad.IDs(), id) {
			return false
		}
	}
	return true
}
func placementToken(rec placementReceipt, revision int, entryDigest string) string {
	data, _ := json.Marshal([]any{rec, revision, entryDigest})
	d := sha256.Sum256(data)
	return hex.EncodeToString(d[:])
}

// A single connection-scoped transaction lock spans remote mutations, without
// locking the Flow or holding its database transaction across network calls.
func (s *Server) mutationLock(ctx context.Context, origin string) (func(), error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	var held bool
	if err = tx.QueryRowContext(ctx, "SELECT pg_try_advisory_xact_lock(hashtextextended($1,0))", "fork-placement:"+origin).Scan(&held); err != nil || !held {
		tx.Rollback()
		return nil, errors.New("панель уже применяет изменение. Повторите проверку")
	}
	return func() { tx.Rollback() }, nil
}
func (s *Server) receipt(ctx context.Context, flow, node string) (*placementReceipt, string, error) {
	var data []byte
	var state string
	err := s.db.QueryRowContext(ctx, "SELECT receipt,state FROM fork_transit_placements WHERE flow_id=$1 AND node_id=$2", flow, node).Scan(&data, &state)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && state == "restored") {
		return nil, state, nil
	}
	var rec placementReceipt
	if err != nil || json.Unmarshal(data, &rec) != nil {
		return nil, "", errors.New("план ноды недоступен")
	}
	return &rec, state, nil
}
func (s *Server) placeNode(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Node          string `json:"node_id"`
		Block         string `json:"block_id"`
		Action, Token string
		Host          string `json:"host_uuid"`
		Entry         string `json:"profile_id"`
		Digest        string `json:"profile_sha256"`
	}
	if !decode(w, r, &input) {
		return
	}
	ctx := r.Context()
	c, ok := s.bridgeAccess(w, r)
	if !ok {
		return
	}
	a := auth.AdminFromContext(ctx)
	if !a.Can(auth.PermNodesView) || !a.Can(auth.PermUnitsEdit) {
		failure(w, 403, "недостаточно прав")
		return
	}
	if !slices.Contains([]string{"preview", "install", "restore", "resume"}, input.Action) {
		failure(w, 400, "неизвестное действие")
		return
	}
	if input.Action != "preview" {
		if !a.Can(auth.PermUnitsApply) || !a.Can(auth.PermNodesOperate) || !a.Can(auth.PermRemnawaveManage) {
			failure(w, 403, "недостаточно прав для переключения ноды")
			return
		}
		unlock, err := s.mutationLock(ctx, c.Origin)
		if err != nil {
			failure(w, 409, err.Error())
			return
		}
		defer unlock()
	}
	graph, rev, ok := s.readFlowRevision(w, r)
	if !ok {
		return
	}
	flow, project := r.PathValue("flow"), r.PathValue("id")
	var current int
	var origin, host string
	err := s.db.QueryRowContext(ctx, "SELECT revision,bridge_origin,bridge_host FROM fork_flow_archives WHERE id=$1 AND project_id=$2", flow, project).Scan(&current, &origin, &host)
	if err != nil || current != rev || c.Origin != origin || host == "" || input.Host != host {
		failure(w, 409, "обновите версию Flow")
		return
	}
	entry, tag, err := pointjson.ReadBridge(ctx, origin, c.Token, host)
	if err != nil {
		failure(w, 502, err.Error())
		return
	}
	digest, err := pointjson.ConfigDigest(entry.Config)
	if err != nil || entry.ID != input.Entry || digest != input.Digest {
		failure(w, 409, "обновите список выходов")
		return
	}
	d, err := s.stageRecord(ctx, project, flow, input.Node, origin, host, entry.ID)
	if err != nil {
		failure(w, 409, err.Error())
		return
	}
	rec, state, err := s.receipt(ctx, flow, d.Local)
	if err != nil {
		failure(w, 503, err.Error())
		return
	}
	if (rec == nil || input.Action == "install") && input.Action != "restore" {
		report, err := s.flowCompiler(ctx, flow).InspectPools(graph, entry.Config)
		if err != nil || report.EntryTag != tag {
			failure(w, 409, "не удалось сверить вход Flow")
			return
		}
		var member bool
		for _, b := range report.Branches {
			if b.BlockID == input.Block {
				err = s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM node_group_members m JOIN node_groups g ON g.id=m.group_id WHERE m.node_id=$1 AND g.id=$2 AND g.project_id=$3 AND m.enabled AND NOT m.drained)`, d.Local, b.Group, project).Scan(&member)
				break
			}
		}
		if err != nil || !member {
			failure(w, 409, "нода не входит в эту группу")
			return
		}
	}
	snap, err := s.placementSnapshot(ctx, c, d, rec)
	if err != nil {
		failure(w, 409, err.Error())
		return
	}
	if rec == nil {
		snap.Receipt.Block = input.Block
	}
	view := placementView{State: state, Previous: snap.Receipt.OldName, Destination: d.Material.Summary.Name, OldCount: len(snap.Receipt.Before.Inbounds), Added: len(snap.Receipt.Added), Token: placementToken(snap.Receipt, rev, digest)}
	if rec == nil {
		view.Blocked = snap.initialBlock()
	}
	if state == "ready" && !snap.ready() {
		view.Blocked = "Remnawave не подтверждает активные входы, связь с нодой или доступ служебного пользователя"
	}
	if input.Action == "preview" {
		respond(w, 200, view)
		return
	}
	if input.Token != view.Token {
		failure(w, 409, "состав плана изменился. Проверьте ноду ещё раз")
		return
	}
	if input.Action == "install" && state == "ready" && snap.ready() {
		respond(w, 200, view)
		return
	}
	undo := input.Action == "restore" || (input.Action == "resume" && state == "restoring")
	if undo && state == "restored" {
		respond(w, 200, view)
		return
	}
	if undo && rec == nil || input.Action == "resume" && state != "installing" && state != "restoring" || !undo && state == "restoring" {
		failure(w, 409, "состояние операции изменилось")
		return
	}
	if undo {
		used, e := d.Material.Draft.PresentIn(entry.Config)
		if e != nil || used {
			failure(w, 409, "сначала откатите публикацию входного профиля с этой нодой")
			return
		}
		var pending bool
		err = s.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM fork_profile_plans WHERE origin=$1 AND profile=$2 AND state IN ('applying','rolling_back'))", origin, entry.ID).Scan(&pending)
		if err != nil || pending {
			failure(w, 409, "сначала завершите сверку публикации")
			return
		}
	} else if snap.Node.Binding().Equal(snap.Receipt.Before) && snap.initialBlock() != "" {
		failure(w, 409, snap.initialBlock())
		return
	}
	pending, done := "installing", "ready"
	if undo {
		pending, done = "restoring", "restored"
	}
	payload, _ := json.Marshal(snap.Receipt)
	journalWrite, err := s.db.ExecContext(ctx, `INSERT INTO fork_transit_placements(flow_id,node_id,origin,target,state,receipt) SELECT a.id,$2,$3,$4,$5,$6 FROM fork_flow_archives a
 WHERE a.id=$1 AND a.revision=$7 AND a.bridge_host=$8 AND a.bridge_origin=$3
 ON CONFLICT(flow_id,node_id) DO UPDATE SET state=EXCLUDED.state,receipt=EXCLUDED.receipt`, flow, d.Local, origin, snap.Node.ID, pending, payload, rev, host)
	if err != nil {
		failure(w, 409, "привязку уже использует другой Flow или журнал недоступен")
		return
	}
	if rows, err := journalWrite.RowsAffected(); err != nil || rows != 1 {
		failure(w, 409, "версия плана изменилась")
		return
	}
	view.State = pending
	err = s.moveTransit(ctx, c, d, snap, undo)
	if err != nil {
		view.Blocked = err.Error()
		respond(w, 200, view)
		return
	}
	if _, err = s.db.ExecContext(ctx, "UPDATE fork_transit_placements SET state=$3 WHERE flow_id=$1 AND node_id=$2 AND state=$4", flow, d.Local, done, pending); err != nil {
		failure(w, 503, "повторите сверку состояния")
		return
	}
	s.log(r, "transit."+done, "node", d.Local)
	view.State = done
	view.Blocked = ""
	respond(w, 200, view)
}

func (s *Server) moveTransit(ctx context.Context, c bridgeConnection, d stageRecord, p placementSnapshot, undo bool) error {
	rec := p.Receipt
	identity, _, err := d.Material.Draft.TransitIdentity()
	if err != nil {
		return err
	}
	nodeState := func() (pointjson.TransitNode, error) {
		n, err := pointjson.TransitNodeByID(ctx, c.Origin, c.Token, rec.Target)
		if err != nil {
			return n, err
		}
		if n.Disabled || (n.Address != d.IP && !strings.EqualFold(strings.TrimSuffix(n.Address, "."), d.Domain)) || (!n.Binding().Equal(rec.Before) && !n.Binding().Equal(rec.After)) {
			return n, errors.New("привязка ноды изменилась во время переключения")
		}
		return n, nil
	}
	readSquad := func() (pointjson.ServiceSquad, error) {
		squad, err := pointjson.ServiceAccess(ctx, c.Origin, c.Token, rec.Service, identity)
		if err == nil && squad.ID != rec.Squad {
			err = errors.New("служебный сквад заменён во время переключения")
		}
		return squad, err
	}
	// Grant before assigning; restore the node before revoking. Read the
	// resource being changed immediately before and after each PATCH.
	for _, setNode := range []bool{undo, !undo} {
		p.Node, err = nodeState()
		if err != nil {
			return err
		}
		p.Squad, err = readSquad()
		if err != nil {
			return err
		}
		if setNode {
			want := rec.After
			if undo {
				want = rec.Before
			}
			if p.Node.Binding().Equal(want) {
				continue
			}
			if !undo {
				p.Hosts, err = pointjson.BridgeHosts(ctx, c.Origin, c.Token)
				if err != nil {
					return err
				}
			}
			if !undo && p.initialBlock() != "" {
				return errors.New(p.initialBlock())
			}
			if !undo {
				for _, id := range rec.After.Inbounds {
					if !slices.Contains(p.Squad.IDs(), id) {
						return errors.New("служебный доступ ещё не подтверждён")
					}
				}
			}
			err = pointjson.ChangeNodeBinding(ctx, c.Origin, c.Token, rec.Target, want)
			fresh, readErr := nodeState()
			if readErr != nil {
				return readErr
			}
			if !fresh.Binding().Equal(want) {
				if err != nil {
					return err
				}
				return errors.New("ожидается подтверждение привязки ноды")
			}
		} else {
			ids := p.Squad.IDs()
			want := slices.Clone(ids)
			if undo {
				if !p.Node.Binding().Equal(rec.Before) {
					return errors.New("сначала требуется восстановить привязку ноды")
				}
				want = slices.DeleteFunc(want, func(id string) bool { return slices.Contains(rec.Added, id) })
			} else {
				for _, id := range rec.After.Inbounds {
					if !slices.Contains(want, id) {
						want = append(want, id)
					}
				}
			}
			if slices.Equal(ids, want) {
				continue
			}
			slices.Sort(want)
			err = pointjson.ChangeSquadInbounds(ctx, c.Origin, c.Token, rec.Squad, want)
			fresh, readErr := readSquad()
			if readErr != nil {
				return readErr
			}
			if !slices.Equal(fresh.IDs(), want) {
				if err != nil {
					return err
				}
				return errors.New("состав сквада изменился. Повторите сверку")
			}
		}
	}
	p, err = s.placementSnapshot(ctx, c, d, &rec)
	if err != nil {
		return err
	}
	if undo {
		if !p.Node.Binding().Equal(rec.Before) {
			return errors.New("ожидается исходная привязка")
		}
		for _, id := range rec.Added {
			if slices.Contains(p.Squad.IDs(), id) {
				return errors.New("ожидается восстановление сквада")
			}
		}
	} else if !p.ready() {
		return errors.New("профиль назначен. Дождитесь подключения ноды и нажмите «Сверить»")
	}
	return nil
}
