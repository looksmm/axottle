package coreapi

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/looksmm/axottle/internal/auth"
	"github.com/looksmm/axottle/internal/bridgecompile"
	"github.com/looksmm/axottle/internal/pointjson"
)

const transitSchema = `
CREATE TABLE IF NOT EXISTS fork_transit_drafts (
 flow_id text NOT NULL REFERENCES fork_flow_archives(id) ON DELETE CASCADE,
 node_id text NOT NULL, origin text NOT NULL, host text NOT NULL, entry text NOT NULL,
 secret_id text NOT NULL UNIQUE REFERENCES secrets(id), remote_id text NOT NULL DEFAULT '',
 claimed_at timestamptz, summary jsonb NOT NULL, state text NOT NULL CHECK(state IN ('prepared','publishing','saved')), PRIMARY KEY(flow_id,node_id));
CREATE OR REPLACE TRIGGER fork_transit_deleted AFTER DELETE ON fork_transit_drafts
 FOR EACH ROW EXECUTE FUNCTION fork_delete_flow_revision_secret();`

type transitRequest struct {
	Block  string `json:"block_id"`
	Node   string `json:"node_id"`
	IPv6   string `json:"ipv6"`
	Host   string `json:"host_uuid"`
	Entry  string `json:"profile_id"`
	Digest string `json:"profile_sha256"`
	Action string `json:"action"`
}
type transitSummary struct {
	Placement string `json:"placement,omitempty"`
	State     string `json:"state"`
	Name      string `json:"profile_name"`
	IPv6      string `json:"ipv6"`
	Template  string `json:"template_node"`
	Roles     int    `json:"entry_outbounds"`
}
type preparedTransit struct {
	Summary                         transitSummary
	Target, Template, TargetProfile string
	Draft                           bridgecompile.TransitDraft
}

var stageNamePart = regexp.MustCompile("[^a-z0-9]+")

func stageName(n catalogNode) string {
	label := stageNamePart.ReplaceAllString(strings.ToLower(n.Name), "")
	if len(label) > 24 || label == "" {
		label = n.ID
	}
	return "stage-" + label + "-ipv6"
}

// Use the published donor that serves the most roles in this graph. The key
// pairing in PrepareBoundTransit independently verifies both corresponding hops.
func stageEndpoints(pools []poolDisplay, req transitRequest) (catalogNode, catalogNode, error) {
	var target, source catalogNode
	weights := map[string]int{}
	for _, p := range pools {
		for _, c := range p.Choices {
			if c.Published {
				weights[p.Sources[c.Tag].ID]++
			}
		}
	}
	for _, p := range pools {
		if p.BlockID != req.Block {
			continue
		}
		for _, n := range p.Unprepared {
			if n.ID == req.Node {
				target = n
			}
		}
		for _, c := range p.Choices {
			n := p.Sources[c.Tag]
			if c.Published && n.ID != "" && (source.ID == "" || weights[n.ID] > weights[source.ID] || weights[n.ID] == weights[source.ID] && n.ID < source.ID) {
				source = n
			}
		}
	}
	if target.Remote == "" || source.Remote == "" || target.Remote == source.Remote {
		return target, source, errors.New("выберите новую ноду и пул с рабочим транзитом")
	}
	if !slices.Contains(target.IPv6, req.IPv6) {
		return target, source, errors.New("IPv6 отсутствует в списке интерфейсов ноды")
	}
	return target, source, nil
}

func verifiedNode(nodes []pointjson.TransitNode, n catalogNode) (pointjson.TransitNode, error) {
	for _, r := range nodes {
		if r.ID == n.Remote && !r.Disabled && (r.Address == n.Address || strings.EqualFold(strings.TrimSuffix(r.Address, "."), n.Domain)) {
			return r, nil
		}
	}
	return pointjson.TransitNode{}, errors.New("нода отключена или её адрес и идентификатор изменились в Remnawave")
}

func checkTemplateListeners(profile pointjson.BridgeProfile, node pointjson.TransitNode, domain string) error {
	var config struct {
		Inbounds []struct {
			Tag            string
			StreamSettings struct {
				RealitySettings struct{ ServerNames []string }
			}
		}
	}
	if json.Unmarshal(profile.Config, &config) != nil {
		return errors.New("повреждён профиль образца")
	}
	activeTags := map[string]bool{}
	for _, p := range profile.Inbounds {
		for _, i := range node.Profile.Inbounds {
			if i.ID == p.ID && (i.Tag == "" || i.Tag == p.Tag) && (i.Profile == "" || i.Profile == profile.ID) {
				activeTags[p.Tag] = true
				break
			}
		}
	}
	for _, in := range config.Inbounds {
		if !slices.Contains(in.StreamSettings.RealitySettings.ServerNames, domain) {
			continue
		}
		if !activeTags[in.Tag] {
			return errors.New("один из входов образца выключен в Remnawave")
		}
	}
	return nil
}

func unusedStage(ctx context.Context, c bridgeConnection, p pointjson.BridgeProfile) error {
	users, err := pointjson.ProfileConsumers(ctx, c.Origin, c.Token, p.ID)
	if err != nil {
		return err
	}
	if len(users.Nodes)+len(users.Hosts) > 0 {
		return errors.New("этот профиль уже используется нодой или точкой")
	}
	return nil
}

func (s *Server) stageTransit(w http.ResponseWriter, r *http.Request) {
	c, ok := s.bridgeAccess(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	var req transitRequest
	if !decode(w, r, &req) {
		return
	}
	if req.Action != "prepare" && req.Action != "save" {
		failure(w, 400, "неизвестное действие")
		return
	}
	admin := auth.AdminFromContext(ctx)
	if !admin.Can(auth.PermNodesView) || (req.Action == "save" && !admin.Can(auth.PermRemnawaveManage)) {
		failure(w, 403, "недостаточно прав для этого действия")
		return
	}
	graph, rev, ok := s.readFlowRevision(w, r)
	if !ok {
		return
	}
	project, flow := r.PathValue("id"), r.PathValue("flow")
	var origin, host string
	var latest int
	if err := s.db.QueryRowContext(ctx, "SELECT revision,bridge_origin,bridge_host FROM fork_flow_archives WHERE id=$1 AND project_id=$2", flow, project).Scan(&latest, &origin, &host); err != nil {
		failure(w, 503, "привязка Flow недоступна")
		return
	}
	if rev != latest || origin != c.Origin || host == "" || host != req.Host {
		failure(w, 409, "обновите карточку Flow")
		return
	}
	entry, tag, err := pointjson.ReadBridge(ctx, origin, c.Token, host)
	if err != nil {
		failure(w, 502, err.Error())
		return
	}
	digest, err := pointjson.ConfigDigest(entry.Config)
	if err != nil || entry.ID != req.Entry || digest != req.Digest {
		failure(w, 409, "входной профиль изменился. Обновите список выходов")
		return
	}
	result, err := s.flowCompiler(ctx, flow).InspectPools(graph, entry.Config)
	if err != nil || result.EntryTag != tag {
		failure(w, 409, "не удалось сверить вход Flow")
		return
	}
	pools, err := s.describePools(ctx, project, result.Branches)
	if err != nil {
		failure(w, 503, "список нод недоступен")
		return
	}
	target, source, err := stageEndpoints(pools, req)
	if err != nil {
		failure(w, 422, err.Error())
		return
	}
	nodes, err := pointjson.TransitNodes(ctx, origin, c.Token)
	if err != nil {
		failure(w, 502, err.Error())
		return
	}
	to, err := verifiedNode(nodes, target)
	if err != nil {
		failure(w, 409, err.Error())
		return
	}
	from, err := verifiedNode(nodes, source)
	if err != nil {
		failure(w, 409, err.Error())
		return
	}
	template, err := pointjson.TransitProfile(ctx, origin, c.Token, from.Profile.ID)
	if err != nil {
		failure(w, 502, err.Error())
		return
	}
	if err = checkTemplateListeners(template, from, source.Domain); err != nil {
		failure(w, 409, err.Error())
		return
	}

	var old preparedTransit
	var sid, remote, state, storedOrigin, storedHost, storedEntry, generation string
	var mayRetry bool
	err = s.db.QueryRowContext(ctx, "SELECT secret_id,remote_id,state,origin,host,entry,xmin::text, COALESCE(claimed_at < now() - interval '30 seconds',true) FROM fork_transit_drafts WHERE flow_id=$1 AND node_id=$2", flow, target.ID).Scan(&sid, &remote, &state, &storedOrigin, &storedHost, &storedEntry, &generation, &mayRetry)
	exists := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		failure(w, 503, "черновик недоступен")
		return
	}
	if !exists && req.Action == "save" {
		failure(w, 409, "сначала подготовьте ноду")
		return
	}
	if exists {
		raw, _, err := s.secrets.Get(ctx, sid)
		if err != nil || json.Unmarshal(raw, &old) != nil {
			failure(w, 503, "не удалось прочитать черновик")
			return
		}
		if storedOrigin != origin || storedEntry != entry.ID || storedHost != host || old.Target != to.ID || old.Template != from.ID || old.TargetProfile != to.Profile.ID || old.Summary.IPv6 != req.IPv6 {
			failure(w, 409, "привязка подготовленного профиля изменилась. Сверьте ноду и Flow")
			return
		}
	}
	name := stageName(target)
	if exists {
		name = old.Summary.Name
	}
	found, err := pointjson.FindTransitProfile(ctx, origin, c.Token, name)
	if err != nil {
		failure(w, 502, err.Error())
		return
	}
	if remote != "" && found.ID != remote {
		failure(w, 409, "сохранённый профиль удалён или заменён в Remnawave")
		return
	}
	existing := found.Config
	if exists {
		existing = old.Draft.Profile
		if found.ID != "" && !sameConfig(existing, found.Config) {
			failure(w, 409, "профиль с этим именем имеет другую конфигурацию")
			return
		}
	}
	if found.ID != "" {
		if err = unusedStage(ctx, c, found); err != nil {
			failure(w, 409, err.Error())
			return
		}
	}
	spec := bridgecompile.TransitSpec{Profile: template.Config, Entry: entry.Config, NodeID: target.ID, Domain: target.Domain, IPv6: req.IPv6, TemplateDomain: source.Domain}
	draft, err := bridgecompile.PrepareBoundTransit(spec, existing)
	if err != nil {
		failure(w, 422, err.Error())
		return
	}
	matched := false
	for _, b := range pools {
		if b.BlockID != req.Block {
			continue
		}
		for _, choice := range b.Choices {
			if choice.Published && draft.Replacements[choice.Tag] != "" {
				matched = true
			}
		}
	}
	if !matched {
		failure(w, 422, "транзит образца не связан с выбранным пулом")
		return
	}
	candidate, err := bridgecompile.TransitEntryCandidate(entry.Config, draft)
	if err != nil {
		failure(w, 422, err.Error())
		return
	}
	if validateCandidate(ctx, draft.Profile) != nil || validateCandidate(ctx, candidate) != nil {
		failure(w, 422, "Xray отклонил подготовленный профиль или встречные выходы")
		return
	}
	if found.ID != "" {
		state = "saved"
		remote = found.ID
	} else if state == "" {
		state = "prepared"
	}
	info := transitSummary{State: state, Name: name, IPv6: req.IPv6, Template: source.Name, Roles: len(draft.Outbounds)}
	payload, err := json.Marshal(preparedTransit{Summary: info, Target: to.ID, Template: from.ID, TargetProfile: to.Profile.ID, Draft: draft})
	if err != nil {
		failure(w, 500, "ошибка сборки черновика")
		return
	}
	// Keep remote reads and both Xray checks outside the Flow row lock.
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		failure(w, 503, "хранилище недоступно")
		return
	}
	defer tx.Rollback()
	if err = tx.QueryRowContext(ctx, lockPublicationFlow, flow).Scan(&latest, &origin, &host); err != nil || rev != latest || origin != c.Origin || host != req.Host {
		failure(w, 409, "версия Flow изменилась. Обновите список выходов")
		return
	}
	var current string
	err = tx.QueryRowContext(ctx, "SELECT xmin::text FROM fork_transit_drafts WHERE flow_id=$1 AND node_id=$2 FOR UPDATE", flow, target.ID).Scan(&current)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		failure(w, 503, "черновик недоступен")
		return
	}
	if generation != current {
		failure(w, 409, "черновик уже изменён. Повторите проверку")
		return
	}
	if !exists {
		sid = "transit_" + rand.Text()
	}
	if err = s.secrets.WithTx(tx).Put(ctx, sid, "transit-pair", payload, nil); err != nil {
		failure(w, 503, "не удалось сохранить пару профилей")
		return
	}
	claim := req.Action == "save" && (state == "prepared" || state == "publishing" && mayRetry)
	if claim {
		state = "publishing"
	}
	summaryJSON, _ := json.Marshal(info)
	_, err = tx.ExecContext(ctx, `INSERT INTO fork_transit_drafts(flow_id,node_id,origin,host,entry,secret_id,remote_id,state,summary,claimed_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,CASE WHEN $10 THEN now() END)
 ON CONFLICT(flow_id,node_id) DO UPDATE SET state=excluded.state,remote_id=excluded.remote_id,summary=excluded.summary,claimed_at=COALESCE(excluded.claimed_at,fork_transit_drafts.claimed_at)`, flow, target.ID, origin, host, entry.ID, sid, remote, state, summaryJSON, claim)
	if err != nil || tx.Commit() != nil {
		failure(w, 503, "не удалось сохранить черновик")
		return
	}
	if claim {
		writeErr := pointjson.CreateTransitProfile(ctx, origin, c.Token, name, draft.Profile)
		found, err = pointjson.FindTransitProfile(ctx, origin, c.Token, name)
		if err != nil || found.ID == "" {
			if err == nil && pointjson.UpdateWasRejected(writeErr) {
				_, _ = s.db.ExecContext(ctx, "UPDATE fork_transit_drafts SET state='prepared' WHERE secret_id=$1 AND state='publishing'", sid)
				failure(w, 502, writeErr.Error())
				return
			}
			failure(w, 503, "запрос отправлен. Проверьте сохранение, когда Remnawave ответит")
			return
		}
		if !sameConfig(found.Config, draft.Profile) {
			failure(w, 409, "найден другой профиль с этим именем")
			return
		}
		if err = unusedStage(ctx, c, found); err != nil {
			failure(w, 409, err.Error())
			return
		}
		if _, err = s.db.ExecContext(ctx, "UPDATE fork_transit_drafts SET state='saved',remote_id=$1 WHERE secret_id=$2 AND state='publishing'", found.ID, sid); err != nil {
			failure(w, 503, "повторите сверку сохранения")
			return
		}
		state = "saved"
	}
	info.State = state
	s.log(r, "transit."+req.Action, "flow", flow)
	respond(w, 200, info)
}
