package flowtools

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"time"

	"github.com/looksmm/axottle/internal/pointjson"
)

// A shared REALITY listener owns its keys, but Remnawave supplies the VLESS
// clients at runtime from squad membership. A cached profile's clients array
// (including a non-empty one) cannot establish that an identity has access.
type transitAccess struct {
	name, squad, vless string
	selected           map[string]transitBinding
}

type transitBinding struct{ node, tag, profile, inbound string }

var errNoTransitUser = errors.New("служебный пользователь не найден (A063)")
var remnaUUID = regexp.MustCompile("^[a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12}$")

func (a *transitAccess) readUser(ctx context.Context, rw *remnawaveClient) (string, error) {
	var user struct {
		Username, Status, VlessUUID string
		ExpireAt                    time.Time
		ActiveInternalSquads        []remnaSquadRef
	}
	if err := rw.call(ctx, http.MethodGet, "/users/by-username/"+url.PathEscape(a.name), nil, &user); err != nil {
		return "", err
	}
	if user.Username != a.name || user.Status != "ACTIVE" || !user.ExpireAt.After(time.Now()) || !remnaUUID.MatchString(user.VlessUUID) {
		return "", fmt.Errorf("проверьте статус, срок и VLESS UUID служебного пользователя %s", a.name)
	}
	if !remnaUUID.MatchString(a.squad) || !slices.Contains(user.ActiveInternalSquads, remnaSquadRef{UUID: a.squad, Name: a.name}) {
		return "", fmt.Errorf("пользователь %s не привязан к одноимённому служебному скваду", a.name)
	}
	return user.VlessUUID, nil
}

func (a *transitAccess) readSquad(ctx context.Context, rw *remnawaveClient, members int) ([]string, error) {
	var sq pointjson.ServiceSquad
	if err := rw.call(ctx, http.MethodGet, "/internal-squads/"+url.PathEscape(a.squad), nil, &sq); err != nil {
		return nil, err
	}
	if sq.ID != a.squad || sq.Name != a.name || sq.Info.Members != members || sq.Inbounds == nil {
		return nil, fmt.Errorf("проверьте состав служебного сквада %s", a.name)
	}
	ids := sq.IDs()
	for _, id := range ids {
		if !remnaUUID.MatchString(id) {
			return nil, fmt.Errorf("неверный вход в служебном скваде %s", a.name)
		}
	}
	return ids, nil
}

// Preflight is read-only. Never borrow a different Flow's service account.
func inspectTransitAccess(ctx context.Context, rw *remnawaveClient, flow string, refs []remnaSquadRef) (transitAccess, error) {
	a := transitAccess{name: "axottle-cu-" + shortIDPrefix(flow) + "-transit"}
	for _, sq := range refs {
		if sq.Name != a.name {
			continue
		}
		if a.squad != "" || !remnaUUID.MatchString(sq.UUID) {
			return a, fmt.Errorf("неоднозначный сквад %s", a.name)
		}
		a.squad = sq.UUID
	}
	id, err := a.readUser(ctx, rw)
	if errors.Is(err, errNoTransitUser) {
		if a.squad == "" {
			return a, nil
		}
		// Only resume creation of an empty pair. Never give a replacement user
		// access to a pre-existing, populated squad.
		ids, err := a.readSquad(ctx, rw, 0)
		if err != nil {
			return a, err
		}
		if len(ids) > 0 {
			return a, fmt.Errorf("нет служебного пользователя для существующего сквада %s", a.name)
		}
		return a, nil
	}
	if err != nil {
		return a, err
	}
	a.vless = id
	_, err = a.readSquad(ctx, rw, 1)
	return a, err
}

// Called under the project lock after recording the durable Apply intent.
func (a *transitAccess) provision(ctx context.Context, rw *remnawaveClient) error {
	if a.name == "" || a.vless != "" {
		return nil
	}
	if a.squad == "" {
		var created remnaSquadRef
		if err := rw.call(ctx, http.MethodPost, "/internal-squads", map[string]any{"name": a.name, "inbounds": []string{}}, &created); err != nil {
			return err
		}
		if created.Name != a.name || !remnaUUID.MatchString(created.UUID) {
			return errors.New("Remnawave не подтвердил создание служебного сквада")
		}
		a.squad = created.UUID
	}
	if err := rw.call(ctx, http.MethodPost, "/users", map[string]any{
		"username": a.name, "expireAt": "2099-01-01T00:00:00.000Z", "activeInternalSquads": []string{a.squad},
	}, nil); err != nil {
		return err
	}
	id, err := a.readUser(ctx, rw)
	if err != nil {
		return err
	}
	a.vless = id
	_, err = a.readSquad(ctx, rw, 1)
	return err
}

// Resolve only listeners actually used by the entry. A merged node profile
// may contain additional roles and XHTTP listeners belonging to other Flows.
func (a *transitAccess) attach(ctx context.Context, rw *remnawaveClient, nodes map[string]nodeMeta) error {
	if a.name == "" {
		return nil
	}
	if a.vless == "" || len(a.selected) == 0 {
		return errors.New("нет подтверждённых транзитных входов для каскада")
	}
	required := make([]string, 0, len(a.selected))
	live := map[string]remnaNode{}
	for _, in := range a.selected {
		if !isTransitTag(in.tag) {
			return fmt.Errorf("неверный тип транзитного входа %s", in.tag)
		}
		id := in.inbound
		if in.profile == "" {
			// Legacy plans can reuse an existing exit without pushing its profile.
			node, ok := live[in.node]
			if !ok {
				remote := nodes[in.node].RemnawaveNodeID
				if remote == "" {
					return fmt.Errorf("нет узла Remnawave для %s", in.tag)
				}
				var err error
				node, err = rw.getNode(ctx, remote)
				if err != nil {
					return err
				}
				live[in.node] = node
			}
			id = findInboundUUID(node.ConfigProfile.ActiveInbounds, in.tag)
		}
		if !remnaUUID.MatchString(id) {
			return fmt.Errorf("Remnawave не подтвердил вход %s", in.tag)
		}
		if !slices.Contains(required, id) {
			required = append(required, id)
		}
	}
	ids, err := a.readSquad(ctx, rw, 1)
	if err != nil {
		return err
	}
	slices.Sort(required)
	merged := slices.Clone(ids)
	for _, id := range required {
		if !slices.Contains(merged, id) {
			merged = append(merged, id)
		}
	}
	if len(merged) > len(ids) {
		if err := rw.call(ctx, http.MethodPatch, "/internal-squads", map[string]any{"uuid": a.squad, "inbounds": merged}, nil); err != nil {
			return err
		}
		ids, err = a.readSquad(ctx, rw, 1)
		if err != nil {
			return err
		}
	}
	for _, id := range merged {
		if !slices.Contains(ids, id) {
			return fmt.Errorf("Remnawave не подтвердил все входы сквада %s", a.name)
		}
	}
	id, err := a.readUser(ctx, rw)
	if err != nil {
		return err
	}
	if id != a.vless {
		return errors.New("транзитный UUID изменился во время применения, пересоберите план")
	}
	return nil
}

// Verify the persisted shared profile, including re-applies that replace an
// old, otherwise well-formed credential. Ignore unrelated Flows' outbounds.
func (a *transitAccess) verifyEntry(ctx context.Context, rw *remnawaveClient, profileID string) error {
	if len(a.selected) == 0 {
		return nil
	}
	saved, err := rw.getConfigProfile(ctx, profileID)
	if err != nil {
		return err
	}
	if saved.UUID != profileID {
		return errors.New("Remnawave вернул другой профиль входа")
	}
	seen := make(map[string]bool)
	for _, raw := range sliceAny(saved.Config["outbounds"]) {
		out, _ := raw.(map[string]any)
		tag := stringVal(out["tag"])
		if _, ok := a.selected[tag]; !ok {
			continue
		}
		settings, _ := out["settings"].(map[string]any)
		targets := sliceAny(settings["vnext"])
		if seen[tag] || stringVal(out["protocol"]) != "vless" || len(targets) != 1 {
			return fmt.Errorf("неоднозначный транзитный выход %s", tag)
		}
		target, _ := targets[0].(map[string]any)
		users := sliceAny(target["users"])
		if len(users) != 1 {
			return fmt.Errorf("нет единственного служебного пользователя для выхода %s", tag)
		}
		user, _ := users[0].(map[string]any)
		if stringVal(user["id"]) != a.vless {
			return fmt.Errorf("неверный служебный пользователь на выходе %s", tag)
		}
		seen[tag] = true
	}
	if len(seen) != len(a.selected) {
		return errors.New("в сохранённом профиле отсутствуют транзитные выходы")
	}
	return nil
}
