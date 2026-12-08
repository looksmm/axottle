package pointjson

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
)

type TransitNode struct {
	Connected  bool   `json:"isConnected"`
	Connecting bool   `json:"isConnecting"`
	Online     *int   `json:"usersOnline"`
	ID         string `json:"uuid"`
	Address    string `json:"address"`
	Disabled   bool   `json:"isDisabled"`
	Profile    struct {
		ID       string          `json:"activeConfigProfileUuid"`
		Inbounds []activeInbound `json:"activeInbounds"`
	} `json:"configProfile"`
}

type activeInbound struct {
	ID      string `json:"uuid"`
	Tag     string `json:"tag"`
	Profile string `json:"profileUuid"`
}

func (in *activeInbound) UnmarshalJSON(data []byte) error {
	if len(data) > 0 && data[0] == '"' {
		return json.Unmarshal(data, &in.ID)
	}
	type fields activeInbound
	return json.Unmarshal(data, (*fields)(in))
}

type nodeInventory []TransitNode

func (n *nodeInventory) UnmarshalJSON(data []byte) error {
	var list []TransitNode
	if len(data) > 0 && data[0] == '[' {
		if err := json.Unmarshal(data, &list); err != nil {
			return err
		}
	} else {
		var wrapped struct {
			Nodes []TransitNode `json:"nodes"`
		}
		if err := json.Unmarshal(data, &wrapped); err != nil {
			return err
		}
		list = wrapped.Nodes
	}
	if list == nil {
		return errors.New("неизвестный формат списка нод Remnawave")
	}
	*n = list
	return nil
}

func TransitNodes(ctx context.Context, origin, token string) ([]TransitNode, error) {
	var nodes nodeInventory
	err := (upstream{origin, token}).call(ctx, "GET", "/nodes", nil, &nodes)
	return nodes, err
}

func TransitProfile(ctx context.Context, origin, token, id string) (BridgeProfile, error) {
	var p BridgeProfile
	if !uuid.MatchString(id) {
		return p, errors.New("профиль ноды не назначен")
	}
	if err := (upstream{origin, token}).call(ctx, "GET", "/config-profiles/"+id, nil, &p); err != nil {
		return p, err
	}
	if p.ID != id || len(p.Config) == 0 {
		return p, errors.New("Remnawave вернул другой профиль")
	}
	return p, nil
}

func FindTransitProfile(ctx context.Context, origin, token, name string) (BridgeProfile, error) {
	var index struct {
		Profiles []struct {
			ID   string `json:"uuid"`
			Name string `json:"name"`
		} `json:"configProfiles"`
	}
	if err := (upstream{origin, token}).call(ctx, "GET", "/config-profiles", nil, &index); err != nil {
		return BridgeProfile{}, err
	}
	if index.Profiles == nil {
		return BridgeProfile{}, errors.New("неизвестный формат списка профилей Remnawave")
	}
	var id string
	for _, p := range index.Profiles {
		if strings.EqualFold(p.Name, name) {
			if id != "" || !uuid.MatchString(p.ID) {
				return BridgeProfile{}, errors.New("неоднозначное имя профиля в Remnawave")
			}
			id = p.ID
		}
	}
	if id == "" {
		return BridgeProfile{}, nil
	}
	p, err := TransitProfile(ctx, origin, token, id)
	if err == nil && p.Name != name {
		return p, errors.New("имя профиля в Remnawave изменилось")
	}
	return p, err
}

func CreateTransitProfile(ctx context.Context, origin, token, name string, config json.RawMessage) error {
	return (upstream{origin, token}).call(ctx, "POST", "/config-profiles", map[string]any{"name": name, "config": config}, nil)
}
