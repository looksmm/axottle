package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

// Only inventory and runtime properties are returned. In particular Environment,
// command lines and credentials are never requested from systemd.
const unitProperties = "Id,Names,Description,LoadState,ActiveState,SubState,UnitFileState,FragmentPath,DropInPaths,MainPID,User,Group,ControlGroup,ActiveEnterTimestamp,InactiveEnterTimestamp,Result,ExecMainCode,ExecMainStatus,NRestarts,MemoryCurrent,CPUUsageNSec,TasksCurrent,CanStart,CanStop,CanReload,RefuseManualStart,RefuseManualStop"

var escapedUnit = regexp.MustCompile(`^(?:[A-Za-z0-9_.:@-]|\\x[0-9a-fA-F]{2})+\.service$`)

func serviceName(name string) bool {
	return len(name) > len(".service") && len(name) <= 255 && !strings.HasPrefix(name, "-") && escapedUnit.MatchString(name)
}
func strictTask(raw []byte, target any) error {
	data := bytes.TrimSpace(raw)
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if len(data) == 0 || data[0] != '{' || !json.Valid(data) || d.Decode(target) != nil {
		return errors.New("invalid or unsupported task parameters")
	}
	return nil
}

type systemUnit struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Load        string `json:"load_state"`
	Active      string `json:"active_state"`
	Sub         string `json:"sub_state"`
	File        string `json:"file_state"`
}
type systemDetail struct {
	Captured   time.Time         `json:"captured_at"`
	Unit       systemUnit        `json:"unit"`
	Properties map[string]string `json:"properties"`
	Protected  bool              `json:"protected"`
	Actions    []string          `json:"actions"`
}
type systemInventory struct {
	Captured time.Time    `json:"captured_at"`
	Units    []systemUnit `json:"units"`
}

func runSystemctl(ctx context.Context, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "systemctl", args...)
	cmd.Env = []string{"LC_ALL=C", "SYSTEMD_COLORS=0", "SYSTEMD_PAGER=cat", "PATH=/usr/bin:/usr/sbin:/bin:/sbin"}
	cmd.WaitDelay = time.Second
	pipe, e := cmd.StdoutPipe()
	if e != nil {
		return "", e
	}
	if e = cmd.Start(); e != nil {
		return "", errors.New("systemctl unavailable")
	}
	const limit = 4 << 20
	raw, e := io.ReadAll(io.LimitReader(pipe, limit+1))
	if e != nil || len(raw) > limit {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return "", errors.New("incomplete or oversized systemd response")
	}
	if e = cmd.Wait(); e != nil {
		return "", fmt.Errorf("systemctl %s failed: %w", args[0], e)
	}
	return string(raw), nil
}
func parseUnitInventory(loaded, files string) []systemUnit {
	all := map[string]systemUnit{}
	for line := range strings.SplitSeq(loaded, "\n") {
		fields := strings.Fields(strings.TrimPrefix(strings.TrimSpace(line), "● "))
		if len(fields) < 4 || !serviceName(fields[0]) {
			continue
		}
		all[fields[0]] = systemUnit{Name: fields[0], Load: fields[1], Active: fields[2], Sub: fields[3], Description: strings.Join(fields[4:], " ")}
	}
	for line := range strings.SplitSeq(files, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || !serviceName(fields[0]) {
			continue
		}
		u, ok := all[fields[0]]
		if !ok {
			u = systemUnit{Name: fields[0], Load: "not-loaded", Active: "unknown"}
		}
		u.File = fields[1]
		all[u.Name] = u
	}
	units := make([]systemUnit, 0, len(all))
	for _, u := range all {
		units = append(units, u)
	}
	sort.Slice(units, func(i, j int) bool { return units[i].Name < units[j].Name })
	return units
}
func unitInfo(ctx context.Context, name string, policy nativePolicy) (systemDetail, error) {
	var detail systemDetail
	if !serviceName(name) {
		return detail, errors.New("invalid systemd service name")
	}
	raw, e := runSystemctl(ctx, "show", "--no-pager", "--property="+unitProperties, "--", name)
	if e != nil {
		return detail, e
	}
	prop := map[string]string{}
	allowed := strings.Split(unitProperties, ",")
	for line := range strings.SplitSeq(raw, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if ok && slices.Contains(allowed, k) {
			prop[k] = v
		}
	}
	id := prop["Id"]
	if !serviceName(id) || prop["LoadState"] == "" || prop["LoadState"] == "not-found" {
		return detail, fmt.Errorf("service %s was not found", name)
	}
	detail = systemDetail{Captured: time.Now().UTC(), Unit: systemUnit{Name: id, Load: prop["LoadState"], Active: prop["ActiveState"], Sub: prop["SubState"], File: prop["UnitFileState"], Description: prop["Description"]}, Properties: prop, Actions: []string{}}
	// Permissions bind to the canonical unit, never to an alias that can be redirected.
	permitted := policy.SystemdActions[id]
	protected := protectedUnit(id)
	detail.Protected = protected
	if protected || prop["LoadState"] != "loaded" {
		return detail, nil
	}
	start := prop["CanStart"] == "yes" && prop["RefuseManualStart"] != "yes"
	stop := prop["CanStop"] == "yes" && prop["RefuseManualStop"] != "yes"
	active := prop["ActiveState"] == "active"
	if name != id {
		return detail, nil
	}
	available := map[string]bool{
		"start":   start && (prop["ActiveState"] == "inactive" || prop["ActiveState"] == "failed"),
		"stop":    stop && active,
		"restart": start && stop && active,
		"reload":  prop["CanReload"] == "yes" && active,
	}
	for _, op := range unitActions {
		if available[op] && slices.Contains(permitted, op) {
			detail.Actions = append(detail.Actions, op)
		}
	}

	return detail, nil
}
func inspectSystemd(ctx context.Context, raw json.RawMessage, policy nativePolicy) (any, error) {
	var args struct {
		Unit string `json:"unit"`
	}
	if err := strictTask(raw, &args); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if args.Unit != "" {
		return unitInfo(ctx, args.Unit, policy)
	}
	loaded, e := runSystemctl(ctx, "list-units", "--type=service", "--all", "--plain", "--no-legend", "--no-pager", "--full")
	if e != nil {
		return nil, e
	}
	files, e := runSystemctl(ctx, "list-unit-files", "--type=service", "--no-legend", "--no-pager", "--full")
	if e != nil {
		return nil, e
	}
	return systemInventory{time.Now().UTC(), parseUnitInventory(loaded, files)}, nil
}
