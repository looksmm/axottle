package networkstatus

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"slices"
	"strconv"
)

type listenerTarget struct {
	Port     uint16 `json:"port"`
	Protocol string `json:"protocol"`
}
type listenerSocket struct {
	Inode    string          `json:"inode,omitempty"`
	Owners   []listenerOwner `json:"owners,omitempty"`
	Local    string          `json:"local_addr"`
	Protocol string          `json:"proto"`
	State    string          `json:"state"`
}
type listenerOwner struct {
	Executable  string `json:"exe,omitempty"`
	StartTicks  uint64 `json:"start_ticks,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	Cgroup      string `json:"cgroup,omitempty"`
	SocketInode string `json:"socket_inode,omitempty"`
	Process     string `json:"process"`
	PID         int    `json:"pid"`
}
type inspectedListener struct {
	listenerTarget
	Supported  bool             `json:"supported"`
	Free       *bool            `json:"free,omitempty"`
	Sockets    []listenerSocket `json:"sockets"`
	Owners     []listenerOwner  `json:"owners"`
	OwnerCount int              `json:"owner_count"`
}
type listenerReport struct {
	ReadOnly bool                `json:"read_only"`
	Targets  []inspectedListener `json:"targets"`
}

// OwnsLoopbackTCP checks the IPv4 listener used by a local SOCKS client.
func OwnsLoopbackTCP(ctx context.Context, port uint16, pid int) bool {
	inventory := sockets(ctx, command, false, "sport", "=", ":"+strconv.Itoa(int(port)))
	return ownsLoopbackTCP(inventory, port, pid)
}

func ownsLoopbackTCP(inventory Family, port uint16, pid int) bool {
	if inventory.Status != OK || port == 0 || pid <= 0 {
		return false
	}
	found := false
	for _, sock := range inventory.Sockets {
		if sock.Protocol != "tcp" || sock.Port != port {
			continue
		}
		if sock.Address == "0.0.0.0" {
			return false
		}
		if sock.Address != "127.0.0.1" {
			continue
		}
		if sock.MoreOwners || len(sock.Owners) != 1 || sock.Owners[0].PID != pid {
			return false
		}
		found = true
	}
	return found
}

// InspectNativeListeners uses the node's network namespace and reports an
// address as free only after a complete IPv4 and IPv6 socket inventory.
func InspectNativeListeners(ctx context.Context, payload json.RawMessage) (any, error) {
	return inspectNativeListeners(ctx, payload, command)
}
func inspectNativeListeners(ctx context.Context, payload json.RawMessage, run runner) (listenerReport, error) {
	var p struct{ Targets []listenerTarget }
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	if !json.Valid(payload) || dec.Decode(&p) != nil || len(p.Targets) == 0 || len(p.Targets) > 64 {
		return listenerReport{}, errors.New("invalid listener targets")
	}
	seen := map[uint16]bool{}
	filter := []string{}
	for _, t := range p.Targets {
		if t.Port == 0 || (t.Protocol != "tcp" && t.Protocol != "udp") {
			return listenerReport{}, errors.New("invalid listener port or protocol")
		}
		if seen[t.Port] {
			continue
		}
		seen[t.Port] = true
		if len(filter) > 0 {
			filter = append(filter, "or")
		}
		filter = append(filter, "sport", "=", ":"+strconv.Itoa(int(t.Port)))
	}
	v4 := sockets(ctx, run, false, filter...)
	v6 := sockets(ctx, run, true, filter...)
	if v4.Status != OK || v6.Status != OK {
		return listenerReport{}, errors.New("incomplete listener inventory")
	}
	all := append(v4.Sockets, v6.Sockets...)
	report := listenerReport{ReadOnly: true}
	for _, t := range p.Targets {
		item := inspectedListener{listenerTarget: t, Supported: true}
		for _, s := range all {
			if s.Port != t.Port || s.Protocol != t.Protocol {
				continue
			}
			host := s.Address
			if s.Interface != "" {
				host += "%" + s.Interface
			}
			addr := net.JoinHostPort(host, strconv.Itoa(int(s.Port)))
			state := "LISTEN"
			if s.Protocol == "udp" {
				state = "UNCONN"
			}
			sock := listenerSocket{Inode: s.inode, Local: addr, Protocol: s.Protocol, State: state}
			if s.MoreOwners {
				return listenerReport{}, errors.New("listener owner list was truncated")
			}
			for _, o := range s.Owners {
				owner := listenerOwner{SocketInode: s.inode, Process: o.Name, PID: o.PID}
				owner.readIdentity("/proc", s.descriptors[o.PID])
				sock.Owners = append(sock.Owners, owner)
				if !slices.Contains(item.Owners, owner) {
					item.Owners = append(item.Owners, owner)
				}
			}
			item.Sockets = append(item.Sockets, sock)
		}
		item.Free = boolRef(len(item.Sockets) == 0)
		item.OwnerCount = len(item.Owners)
		report.Targets = append(report.Targets, item)
	}
	return report, nil
}
