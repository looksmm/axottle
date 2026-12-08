package pointjson

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
)

// The digest ignores whitespace and object ordering but preserves array order and JSON numbers.
func ConfigDigest(doc json.RawMessage) (string, error) {
	raw, err := canonical(doc)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:]), nil
}

type Consumers struct {
	Hosts []string `json:"hosts"`
	Nodes []string `json:"nodes"`
}

func ProfileConsumers(ctx context.Context, origin, token, id string) (Consumers, error) {
	c := Consumers{Hosts: []string{}, Nodes: []string{}}
	if !uuid.MatchString(id) {
		return c, errors.New("invalid profile UUID")
	}
	hs, err := BridgeHosts(ctx, origin, token)
	if err != nil {
		return c, err
	}
	for _, h := range hs {
		if h.Inbound.Profile == id {
			c.Hosts = append(c.Hosts, h.ID)
		}
	}
	nodes, err := TransitNodes(ctx, origin, token)
	if err != nil {
		return c, err
	}
	for _, n := range nodes {
		if n.Profile.ID == id {
			c.Nodes = append(c.Nodes, n.ID)
		}
	}
	sort.Strings(c.Hosts)
	sort.Strings(c.Nodes)
	return c, nil
}

// UpdateWasRejected distinguishes a definite refusal from a lost HTTP response.
func UpdateWasRejected(err error) bool { return updateRejected(err) }

func UpdateBridgeProfile(ctx context.Context, origin, token, id string, config json.RawMessage) error {
	if !uuid.MatchString(id) || !json.Valid(config) {
		return errors.New("invalid profile update")
	}
	return (upstream{origin, token}).call(ctx, "PATCH", "/config-profiles", map[string]any{"uuid": id, "config": config}, nil)
}
