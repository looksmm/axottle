package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/looksmm/axottle/internal/networkstatus"
)

type guardRule struct {
	ID      string `json:"id"`
	Enabled *bool  `json:"enabled"`
	networkstatus.PortRule
}
type guardReport struct {
	Backend      string      `json:"backend"`
	CheckedAt    time.Time   `json:"checked_at"`
	Status       string      `json:"status"`
	DesiredHash  string      `json:"desired_hash"`
	AppliedHash  string      `json:"applied_hash,omitempty"`
	AppliedRules []guardRule `json:"applied_rules,omitempty"`
}

func productionGuardStatus(ctx context.Context, payload json.RawMessage) (any, error) {
	return inspectGuard(payload, func() networkstatus.Egress { return networkstatus.ReadEgress(ctx) })
}

func inspectGuard(payload json.RawMessage, observe func() networkstatus.Egress) (guardReport, error) {
	var p struct {
		Node    string `json:"node_id"`
		Version *int64
		Hash    string
		Rules   []guardRule
	}
	var report guardReport
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	if dec.Decode(&p) != nil || p.Node == "" || p.Version == nil || *p.Version < 0 || p.Rules == nil || len(p.Rules) > networkstatus.MaxRules {
		return report, errors.New("invalid egress_guard.status policy")
	}
	if h, e := hex.DecodeString(p.Hash); e != nil || len(h) != 32 {
		return report, errors.New("invalid policy digest")
	}
	want := make([]networkstatus.PortRule, 0, len(p.Rules))
	var enabled []guardRule
	for _, r := range p.Rules {
		if r.Enabled == nil || r.ID == "" || len(r.ID) > 128 || !r.PortRule.Valid() {
			return report, errors.New("invalid egress port rule")
		}
		if *r.Enabled {
			want = append(want, r.PortRule)
			enabled = append(enabled, r)
		}
	}
	observed := observe()
	if observed.CompareRules(want) != "match" || observed.Policy != "accept" {
		return report, errors.New("effective nftables output chain does not confirm the requested policy")
	}
	report = guardReport{Backend: "nft", CheckedAt: time.Now().UTC(), Status: "applied", DesiredHash: p.Hash, AppliedHash: p.Hash, AppliedRules: enabled}
	return report, nil
}
