package pointjson

import (
	"context"
	"encoding/json"
	"errors"
)

type BridgeHost struct {
	Disabled bool     `json:"isDisabled"`
	Nodes    []string `json:"nodes"`
	ID       string   `json:"uuid"`
	Name     string   `json:"remark"`
	Address  string   `json:"address"`
	Port     int      `json:"port"`
	Inbound  struct {
		Profile string `json:"configProfileUuid"`
		ID      string `json:"configProfileInboundUuid"`
	} `json:"inbound"`
}
type BridgeProfile struct {
	ID       string          `json:"uuid"`
	Name     string          `json:"name"`
	Config   json.RawMessage `json:"config"`
	Inbounds []struct {
		ID  string `json:"uuid"`
		Tag string `json:"tag"`
	} `json:"inbounds"`
}

func BridgeHosts(ctx context.Context, origin, token string) ([]BridgeHost, error) {
	var hosts []BridgeHost
	err := (upstream{origin, token}).call(ctx, "GET", "/hosts", nil, &hosts)
	return hosts, err
}

// Resolve a published point by its host and inbound UUIDs. A domain or remark
// is not unique, especially when health and legacy points share a listener.
func ReadBridge(ctx context.Context, origin, token, hostID string) (BridgeProfile, string, error) {
	var profile BridgeProfile
	var h BridgeHost
	a := upstream{origin, token}
	if !uuid.MatchString(hostID) {
		return profile, "", errors.New("invalid host UUID")
	}
	if err := a.call(ctx, "GET", "/hosts/"+hostID, nil, &h); err != nil {
		return profile, "", err
	}
	if h.ID != hostID || !uuid.MatchString(h.Inbound.Profile) || !uuid.MatchString(h.Inbound.ID) {
		return profile, "", errors.New("host has no published inbound binding")
	}
	if err := a.call(ctx, "GET", "/config-profiles/"+h.Inbound.Profile, nil, &profile); err != nil {
		return profile, "", err
	}
	if profile.ID == h.Inbound.Profile {
		for _, in := range profile.Inbounds {
			if in.ID == h.Inbound.ID && in.Tag != "" {
				return profile, in.Tag, nil
			}
		}
	}
	return profile, "", errors.New("host references a missing profile inbound")
}
