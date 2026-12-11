package pointjson

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"regexp"
	"strings"
	"time"
)

type editor struct {
	Owned     string          `json:"owned"`
	Point     point           `json:"point"`
	Templates []template      `json:"templates"`
	Actual    string          `json:"actual"`
	Pinned    string          `json:"pinned"`
	Source    string          `json:"source"`
	Document  json.RawMessage `json:"document"`
	Revision  string          `json:"revision"`
	Issue     string          `json:"issue,omitempty"`
}
type change struct {
	Mode     string          `json:"mode"`
	Template string          `json:"template"`
	Revision string          `json:"revision"`
	Document json.RawMessage `json:"document"`
}

// A collapsed editor needs only the live binding and the name of its template.
func summary(ctx context.Context, p point, v state) (editor, error) {
	out := editor{Point: p, Owned: v.owned, Pinned: v.pinned, Issue: v.lastError}
	h, err := p.api.host(ctx, p.ID)
	if err != nil {
		return out, err
	}
	out.Actual = h.Template
	if h.Template != "" && h.Template != v.owned {
		if !uuid.MatchString(h.Template) {
			return out, fail(409, "Некорректный UUID назначенного шаблона.")
		}
		var label templateLabel
		if err := p.api.call(ctx, "GET", "/subscription-templates/"+h.Template, nil, &label); err != nil {
			return out, err
		}
		if label.ID != h.Template || label.Type != "XRAY_JSON" {
			return out, fail(409, "Выбранный шаблон не относится к Xray JSON.")
		}
		out.Templates = []template{{ID: label.ID, Name: label.Name, Type: label.Type}}
	}
	return out, nil
}

func view(ctx context.Context, p point, v state, id string) (editor, error) {
	out := editor{Point: p, Pinned: v.pinned, Owned: v.owned, Issue: v.lastError}
	h, err := p.api.host(ctx, p.ID)
	if err != nil {
		return out, err
	}
	out.Actual = h.Template
	out.Templates, err = p.api.templates(ctx)
	if err != nil {
		return out, err
	}
	if id == "" {
		id = h.Template
	}
	if id == "" {
		for _, t := range out.Templates {
			if t.Name == "Default" {
				id = t.ID
				break
			}
		}
	}
	t, err := p.api.template(ctx, id)
	if err != nil {
		return out, err
	}
	doc, err := canonical(t.Document)
	if err != nil {
		return out, fail(409, "Этот шаблон не содержит объект Xray JSON.")
	}
	out.Document = t.Document
	out.Source = t.ID
	out.Revision = stamp(p.project, p.flow, p.ID, p.version, h.Template, v.pinned, t.ID, string(doc))
	return out, nil
}

var cleanName = regexp.MustCompile(`[^A-Za-z0-9_-]+`)

func copyName(name string) (string, error) {
	var nonce [8]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	s := strings.Trim(cleanName.ReplaceAllString(name, "-"), "-")
	if len(s) > 19 {
		s = s[:19]
	}
	if s == "" {
		s = "Flow"
	}
	return s + "-" + hex.EncodeToString(nonce[:6]), nil
}
func (p point) privateCopy(ctx context.Context, q queryer, v *state, templates []template, doc []byte) (string, error) {
	// Reuse a copy only while exclusive to this point. Global and unrelated
	// upstream templates are never a PATCH target, even if they have one user.
	owner := ""
	for _, t := range templates {
		if t.Name == v.copyName && (v.owned == "" || v.owned == t.ID) {
			owner = t.ID
			break
		}
	}
	if owner != "" {
		var hosts []host
		if err := p.api.call(ctx, "GET", "/hosts", nil, &hosts); err != nil {
			return "", err
		}
		var reserved bool
		if err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM axottle_fork_xray_points WHERE pinned=$1 AND (project,flow,connection,slot)<>($2,$3,$4,$5))`, owner, p.project, p.flow, p.conn, p.slot).Scan(&reserved); err != nil {
			return "", err
		}
		for _, h := range hosts {
			if h.ID != p.ID && h.Template == owner {
				reserved = true
				break
			}
		}
		if reserved {
			owner = ""
			v.copyName = ""
			v.owned = ""
		}
	}
	if owner == "" {
		if v.copyName == "" || v.owned != "" {
			var err error
			v.copyName, err = copyName(p.Name)
			if err != nil {
				return "", err
			}
			v.owned = ""
			if err = p.save(ctx, q, *v); err != nil {
				return "", err
			}
		}
		var created template
		if err := p.api.call(ctx, "POST", "/subscription-templates", map[string]string{"name": v.copyName, "templateType": "XRAY_JSON"}, &created); err != nil {
			return "", err
		}
		if !uuid.MatchString(created.ID) || created.Name != v.copyName || created.Type != "XRAY_JSON" {
			return "", fail(502, "Remnawave не подтвердил создание личной копии.")
		}
		owner = created.ID
	}
	if v.owned != owner {
		v.owned = owner
		if err := p.save(ctx, q, *v); err != nil {
			return "", err
		}
	}
	current, err := p.api.template(ctx, owner)
	if err != nil {
		return "", err
	}
	if current.Name != v.copyName || current.Name == "Default" {
		return "", fail(409, "Личная копия была переименована. Обновите список.")
	}
	before, _ := canonical(current.Document)
	if !bytes.Equal(before, doc) {
		if err = p.api.call(ctx, "PATCH", "/subscription-templates", map[string]any{"uuid": owner, "templateJson": json.RawMessage(doc)}, nil); err != nil {
			return "", err
		}
		current, err = p.api.template(ctx, owner)
		if err != nil {
			return "", err
		}
		confirmed, _ := canonical(current.Document)
		if !bytes.Equal(confirmed, doc) {
			return "", fail(502, "Remnawave не подтвердил содержимое шаблона.")
		}
	}
	return owner, nil
}
func validate(doc json.RawMessage) ([]byte, error) {
	b, err := canonical(doc)
	if err != nil {
		return nil, fail(400, err.Error())
	}
	var cfg struct {
		Outbounds []struct {
			Tag      string
			Protocol string
		}
		Remnawave struct {
			AddVirtualHostAsOutbound bool
			InjectHosts              []struct {
				TagPrefix                           string
				UseHostRemarkAsTag, UseHostTagAsTag bool
			}
		}
		Routing *struct {
			Rules     []map[string]any
			Balancers []struct {
				Tag      string
				Selector []string
			}
		}
	}
	if err = json.Unmarshal(b, &cfg); err != nil {
		return nil, fail(400, "Проверьте типы полей outbounds и routing в JSON.")
	}
	outbounds := map[string]bool{}
	for _, out := range cfg.Outbounds {
		if out.Tag != "" && outbounds[out.Tag] {
			return nil, fail(400, "Теги выходов в outbounds должны быть уникальны.")
		}
		if out.Tag != "" {
			outbounds[out.Tag] = true
		}
	}
	if len(cfg.Remnawave.InjectHosts) == 0 || cfg.Remnawave.AddVirtualHostAsOutbound {
		outbounds["proxy"] = true
	}
	if cfg.Routing != nil {
		tags := map[string]bool{}
		for _, pool := range cfg.Routing.Balancers {
			if pool.Tag == "" || len(pool.Selector) == 0 || tags[pool.Tag] {
				return nil, fail(400, "Для каждого пула нужны уникальный tag и непустой selector.")
			}
			tags[pool.Tag] = true
		}
		for i, rule := range cfg.Routing.Rules {
			ob, hasOB := rule["outboundTag"]
			bal, hasBal := rule["balancerTag"]
			if hasOB && hasBal {
				return nil, fail(400, fmt.Sprintf("Правило %d содержит два выхода.", i+1))
			}
			if hasBal {
				tag, ok := bal.(string)
				if !ok || !tags[tag] {
					return nil, fail(400, fmt.Sprintf("Правило %d ссылается на отсутствующий пул.", i+1))
				}
			}
			if hasOB {
				if tag, ok := ob.(string); !ok || tag == "" {
					return nil, fail(400, fmt.Sprintf("В правиле %d нужен тег выхода.", i+1))
				} else if !outbounds[tag] {
					dynamic := false
					for _, group := range cfg.Remnawave.InjectHosts {
						if group.UseHostRemarkAsTag || group.UseHostTagAsTag || group.TagPrefix == "" || strings.HasPrefix(tag, group.TagPrefix) {
							dynamic = true
							break
						}
					}
					if !dynamic {
						return nil, fail(400, fmt.Sprintf("Правило %d указывает на отсутствующий выход %q.", i+1, tag))
					}
				}
			}
		}
	}
	return b, nil
}
func (s *Service) update(ctx context.Context, p point, ch change) error {
	return s.locked(ctx, p.conn, func(q *sql.Conn) error {
		// Resolve the active version again after acquiring the lock.
		rows, err := s.points(ctx, q, p.project, p.flow)
		if err != nil {
			return err
		}
		current := false
		for _, r := range rows {
			if r.ID == p.ID && r.version == p.version && r.conn == p.conn && r.slot == p.slot {
				p = r
				current = true
				break
			}
		}
		if !current {
			return fail(409, "Flow изменился. Откройте настройки точки заново.")
		}
		v, err := p.load(ctx, q)
		if err != nil {
			return err
		}
		ed, err := view(ctx, p, v, ch.Template)
		if err != nil {
			return err
		}
		if ch.Revision == "" || ch.Revision != ed.Revision {
			return fail(409, "Точка или шаблон уже изменились. Обновите данные перед сохранением.")
		}
		target := ch.Template
		switch ch.Mode {
		case "edit":
			doc, err := validate(ch.Document)
			if err != nil {
				return err
			}
			target, err = p.privateCopy(ctx, q, &v, ed.Templates, doc)
			if err != nil {
				return err
			}
		case "bind":
			if !uuid.MatchString(target) {
				return fail(400, "Выберите шаблон.")
			}
		case "release":
			// Release the persistent override and inherit the subscription default.
			target = ""
		default:
			return fail(400, "Неизвестный способ сохранения.")
		}
		v.pinned = target
		v.seenHost = ""
		v.seenVersion = ""
		v.lastError = ""
		if ch.Mode == "release" {
			v.pinned = "inherit"
		}
		if err = p.save(ctx, q, v); err != nil {
			return err
		}
		return p.sync(ctx, q, &v)
	})
}
func (p point) sync(ctx context.Context, q queryer, v *state) error {
	target := v.pinned
	if target == "inherit" {
		target = ""
	}
	if err := p.api.bind(ctx, p.ID, target); err != nil {
		v.lastError = "Ожидает подтверждения Remnawave."
		_ = p.save(ctx, q, *v)
		return err
	}
	if target == "" {
		v.pinned = ""
	}
	v.seenHost = p.ID
	v.seenVersion = p.version
	v.lastError = ""
	return p.save(ctx, q, *v)
}

// Recheck only previously pinned points when Engine records a new active
// version or a write lost its reply. A slow audit also catches a late host reset.
func (s *Service) watch(ctx context.Context) {
	defer close(s.done)
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := s.reconcile(ctx); err != nil && ctx.Err() == nil {
				log.Print("Xray JSON: could not check pending point bindings")
			}
		}
	}
}
func (s *Service) reconcile(ctx context.Context) error {
	if err := s.init(ctx); err != nil {
		return err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT x.project,x.flow FROM axottle_fork_xray_points x JOIN connection_bundles b ON b.project_id=x.project AND b.id=x.flow WHERE x.pinned<>'' AND (x.seen_version IS DISTINCT FROM b.active_version_id OR x.checked_at < now()-interval '10 minutes') AND b.active_version_id IS NOT NULL AND b.work_state<>'applying'`)
	if err != nil {
		return err
	}
	var flows [][2]string
	for rows.Next() {
		var f [2]string
		if err = rows.Scan(&f[0], &f[1]); err != nil {
			rows.Close()
			return err
		}
		flows = append(flows, f)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for _, f := range flows {
		active, err := s.points(ctx, s.db, f[0], f[1])
		if err != nil {
			continue
		}
		for _, p := range active {
			action, cancel := context.WithTimeout(ctx, 25*time.Second)
			err = s.locked(action, p.conn, func(q *sql.Conn) error {
				latest, e := s.points(action, q, p.project, p.flow)
				if e != nil {
					return e
				}
				for _, n := range latest {
					if n.ID == p.ID && n.version == p.version && n.slot == p.slot {
						v, e := n.load(action, q)
						if e != nil {
							return e
						}
						if v.pinned != "" && (v.seenVersion != n.version || v.seenHost != n.ID || time.Since(v.checked) > 10*time.Minute) {
							return n.sync(action, q, &v)
						}
					}
				}
				return nil
			})
			cancel()
			if err != nil && ctx.Err() != nil {
				return ctx.Err()
			}
		}
	}
	return nil
}
