package pointjson

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"time"
)

// Only UUIDs leave the control plane. Service credentials are compared in memory.
type ServiceSquad struct {
	ID   string `json:"uuid"`
	Name string `json:"name"`
	Info struct {
		Members int `json:"membersCount"`
	} `json:"info"`
	Inbounds []struct {
		ID string `json:"uuid"`
	} `json:"inbounds"`
}

func (s ServiceSquad) IDs() []string {
	ids := make([]string, 0, len(s.Inbounds))
	for _, i := range s.Inbounds {
		ids = append(ids, i.ID)
	}
	slices.Sort(ids)
	return ids
}
func ServiceAccess(ctx context.Context, origin, token, name, identity string) (ServiceSquad, error) {
	var squad ServiceSquad
	if !uuid.MatchString(identity) || name == "" || len(name) > 128 {
		return squad, errors.New("неверная привязка служебного пользователя")
	}
	api := upstream{origin, token}
	var user struct {
		Name    string `json:"username"`
		Vless   string `json:"vlessUuid"`
		Status  string
		Expires time.Time `json:"expireAt"`
		Squads  []struct {
			ID   string `json:"uuid"`
			Name string
		} `json:"activeInternalSquads"`
	}
	if err := api.call(ctx, "GET", "/users/by-username/"+url.PathEscape(name), nil, &user); err != nil {
		return squad, err
	}
	if user.Name != name || user.Vless != identity || user.Status != "ACTIVE" || !user.Expires.After(time.Now()) {
		return squad, errors.New("служебный VLESS-пользователь этого моста не подтверждён")
	}
	var id string
	for _, s := range user.Squads {
		if s.Name == name {
			if id != "" {
				return squad, errors.New("неоднозначный служебный сквад")
			}
			id = s.ID
		}
	}
	if !uuid.MatchString(id) {
		return squad, errors.New("служебная учётная запись не привязана к скваду моста")
	}
	return readServiceSquad(ctx, api, name, id)
}

func readServiceSquad(ctx context.Context, api upstream, name, id string) (ServiceSquad, error) {
	var squad ServiceSquad
	if err := api.call(ctx, "GET", "/internal-squads/"+id, nil, &squad); err != nil {
		return squad, err
	}
	if squad.ID != id || squad.Name != name || squad.Info.Members != 1 || squad.Inbounds == nil {
		return squad, errors.New("требуется отдельный сквад с одной служебной учётной записью")
	}
	for _, in := range squad.Inbounds {
		if !uuid.MatchString(in.ID) {
			return squad, errors.New("сквад вернул неизвестный вход")
		}
	}
	return squad, nil
}

type NodeBinding struct {
	Profile  string   `json:"activeConfigProfileUuid"`
	Inbounds []string `json:"activeInbounds"`
}

func (n TransitNode) Binding() NodeBinding {
	b := NodeBinding{n.Profile.ID, []string{}}
	for _, i := range n.Profile.Inbounds {
		b.Inbounds = append(b.Inbounds, i.ID)
	}
	slices.Sort(b.Inbounds)
	return b
}
func (b NodeBinding) Equal(other NodeBinding) bool {
	return b.Profile == other.Profile && slices.Equal(b.Inbounds, other.Inbounds)
}
func ChangeNodeBinding(ctx context.Context, origin, token, node string, b NodeBinding) error {
	if !uuid.MatchString(node) || !uuid.MatchString(b.Profile) {
		return errors.New("неверная привязка профиля")
	}
	for _, id := range b.Inbounds {
		if !uuid.MatchString(id) {
			return errors.New("неверная привязка входа")
		}
	}
	return (upstream{origin, token}).call(ctx, "PATCH", "/nodes", map[string]any{"uuid": node, "configProfile": b}, nil)
}
func ChangeSquadInbounds(ctx context.Context, origin, token, id string, ids []string) error {
	if !uuid.MatchString(id) {
		return errors.New("неверный сквад")
	}
	for _, in := range ids {
		if !uuid.MatchString(in) {
			return errors.New("неверный вход сквада")
		}
	}
	return (upstream{origin, token}).call(ctx, "PATCH", "/internal-squads", map[string]any{"uuid": id, "inbounds": ids}, nil)
}

func TransitNodeByID(ctx context.Context, origin, token, id string) (TransitNode, error) {
	var n TransitNode
	if !uuid.MatchString(id) {
		return n, errors.New("неверный UUID ноды")
	}
	err := (upstream{origin, token}).call(ctx, "GET", "/nodes/"+id, nil, &n)
	if err == nil && n.ID != id {
		err = errors.New("Remnawave вернул другую ноду")
	}
	return n, err
}
