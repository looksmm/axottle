package networkstatus

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type crowdBouncer struct {
	Name     string `json:"name"`
	Type     string `json:"type,omitempty"`
	Valid    bool   `json:"valid"`
	IP       string `json:"ip,omitempty"`
	LastPull string `json:"last_pull,omitempty"`
}
type crowdDecision struct {
	Source   string `json:"source,omitempty"`
	Value    string `json:"value,omitempty"`
	Reason   string `json:"reason,omitempty"`
	Action   string `json:"action,omitempty"`
	Duration string `json:"duration,omitempty"`
}
type CrowdSec struct {
	Presence        firewallPresence `json:"presence"`
	Client          bool             `json:"cscli_available"`
	ClientError     string           `json:"cscli_error,omitempty"`
	LAPI            bool             `json:"lapi_reachable"`
	Collections     []string         `json:"collections"`
	Scenarios       []string         `json:"scenarios"`
	Parsers         []string         `json:"parsers"`
	Bouncers        []crowdBouncer   `json:"bouncers"`
	Decisions       []crowdDecision  `json:"decisions"`
	Count           int              `json:"decision_count"`
	Sources         []string         `json:"acquisition_sources"`
	FirewallBouncer bool             `json:"firewall_bouncer_present"`
	Remediation     bool             `json:"profiles_has_remediation"`
	Metrics         bool             `json:"metrics_read"`
	Hint            string           `json:"metrics_hint,omitempty"`
	CheckedAt       time.Time        `json:"checked_at"`
}

func InspectCrowdSec(ctx context.Context) (CrowdSec, error) {
	return inspectCrowdSec(ctx, command, "/etc/crowdsec")
}

var csVersion = regexp.MustCompile(`v?[0-9]+\.[0-9]+\.[0-9]+(?:[.+~-][a-zA-Z0-9_.+~-]+)?`)

func csRows(ctx context.Context, run runner, section string) ([]map[string]string, error) {
	raw, s := run(ctx, "cscli", section, "list", "-o", "raw")
	if s != OK {
		return nil, fmt.Errorf("could not read CrowdSec %s", section)
	}
	return csParseRows(raw, section)
}
func csParseRows(raw []byte, section string) ([]map[string]string, error) {
	c := csv.NewReader(bytes.NewReader(raw))
	c.TrimLeadingSpace = true
	header, e := c.Read()
	if errors.Is(e, io.EOF) {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	required := "name"
	if section == "decisions" {
		required = "id"
	}
	found := false
	for i, k := range header {
		header[i] = strings.ToLower(strings.TrimSpace(k))
		if header[i] == required {
			found = true
		}
	}
	if !found {
		return nil, errors.New("unrecognized CrowdSec CSV header")
	}
	var rows []map[string]string
	for {
		values, e := c.Read()
		if errors.Is(e, io.EOF) {
			break
		}
		if e != nil || len(rows) >= 16384 {
			return nil, errors.New("invalid or oversized CrowdSec inventory")
		}
		r := map[string]string{}
		for i, v := range values {
			if safeText(v, 640) {
				r[header[i]] = v
			}
		}
		rows = append(rows, r)
	}
	return rows, nil
}
func csConfig(dir, name string, consume func(*yaml.Decoder) error) error {
	p := filepath.Join(dir, name)
	st, e := os.Lstat(p)
	if errors.Is(e, os.ErrNotExist) {
		return nil
	}
	if e != nil || !st.Mode().IsRegular() || st.Size() > 256<<10 {
		return errors.New("invalid CrowdSec configuration file")
	}
	f, e := os.Open(p)
	if e != nil {
		return e
	}
	defer f.Close()
	return consume(yaml.NewDecoder(io.LimitReader(f, 256<<10)))
}
func csSettings(dir string, r *CrowdSec) error {
	paths := []string{"acquis.yaml"}
	list, e := os.ReadDir(filepath.Join(dir, "acquis.d"))
	if e != nil && !errors.Is(e, os.ErrNotExist) {
		return e
	}
	for _, v := range list {
		if len(paths) > 128 {
			return errors.New("too many CrowdSec acquisition files")
		}
		if v.Type().IsRegular() && (filepath.Ext(v.Name()) == ".yaml" || filepath.Ext(v.Name()) == ".yml") {
			paths = append(paths, filepath.Join("acquis.d", v.Name()))
		}
	}
	r.Sources = []string{}
	for _, p := range paths {
		e = csConfig(dir, p, func(d *yaml.Decoder) error {
			for {
				var v struct {
					Source   string   `yaml:"source"`
					Files    []string `yaml:"filenames"`
					Filename string   `yaml:"filename"`
					Journal  []string `yaml:"journalctl_filter"`
				}
				if e := d.Decode(&v); e != nil {
					if errors.Is(e, io.EOF) {
						return nil
					}
					return e
				}
				if safeText(v.Source, 80) {
					r.Sources = append(r.Sources, "source "+v.Source)
				}
				for _, f := range append(v.Files, v.Filename) {
					if filepath.IsAbs(f) && safeText(f, 256) {
						r.Sources = append(r.Sources, f)
					}
				}
				// A journal filter may contain personal or application-specific values.
				// Show unit filters only; no other service configuration is returned.
				for _, filter := range v.Journal {
					if strings.HasPrefix(filter, "_SYSTEMD_UNIT=") && safeText(filter, 190) {
						r.Sources = append(r.Sources, "journald: "+filter)
					}
				}
				if len(r.Sources) > 1024 {
					return errors.New("too many acquisition sources")
				}
			}
		})
		if e != nil {
			return e
		}
	}
	return csConfig(dir, "profiles.yaml", func(d *yaml.Decoder) error {
		for {
			var v struct {
				Filters   []string `yaml:"filters"`
				Decisions []struct {
					Type string `yaml:"type"`
				} `yaml:"decisions"`
			}
			if e := d.Decode(&v); e != nil {
				if errors.Is(e, io.EOF) {
					return nil
				}
				return e
			}
			for _, filter := range v.Filters {
				if strings.Contains(filter, "Alert.Remediation") && len(v.Decisions) > 0 {
					r.Remediation = true
				}
			}
		}
	})
}
func inspectCrowdSec(ctx context.Context, run runner, dir string) (CrowdSec, error) {
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	r := CrowdSec{Collections: []string{}, Scenarios: []string{}, Parsers: []string{}, Bouncers: []crowdBouncer{}, Decisions: []crowdDecision{}, CheckedAt: time.Now().UTC()}
	raw, s := run(ctx, "systemctl", "show", "--property=LoadState,ActiveState,UnitFileState", "--", "crowdsec.service")
	if s != OK {
		return r, errors.New("CrowdSec systemd state unavailable")
	}
	p := map[string]string{}
	for l := range strings.SplitSeq(string(raw), "\n") {
		k, v, ok := strings.Cut(l, "=")
		if ok {
			p[k] = v
		}
	}
	switch p["LoadState"] {
	case "not-found":
		r.Presence.State = "absent"
	case "loaded", "masked":
		r.Presence.Installed = true
		r.Presence.State = p["ActiveState"]
		if !safeText(r.Presence.State, 32) {
			return r, errors.New("incomplete CrowdSec service state")
		}
		r.Presence.Running = r.Presence.State == "active"
		r.Presence.UnitFileState = p["UnitFileState"]
		r.Presence.EnabledOnBoot = p["UnitFileState"] == "enabled"
	default:
		return r, errors.New("unknown CrowdSec unit state")
	}
	r.Presence.Managed = boolRef(false)
	raw, s = run(ctx, "cscli", "version")
	if s == Missing {
		if r.Presence.Installed {
			r.ClientError = "cscli missing"
		}
		return r, nil
	}
	if s != OK {
		return r, errors.New("cscli unavailable")
	}
	r.Client = true
	r.Presence.Installed = true
	if r.Presence.State == "absent" {
		r.Presence.State = "inactive"
	}
	r.Presence.Version = csVersion.FindString(string(raw))
	if r.Presence.Version == "" {
		if v, st := run(ctx, "dpkg-query", "-W", "-f=${Version}", "crowdsec"); st == OK {
			r.Presence.Version = csVersion.FindString(string(v))
		}
	}
	if e := csSettings(dir, &r); e != nil {
		return r, errors.New("CrowdSec acquisition or profiles configuration unreadable")
	}
	_, s = run(ctx, "cscli", "lapi", "status")
	r.LAPI = s == OK
	for _, item := range []struct {
		name string
		out  *[]string
	}{{"collections", &r.Collections}, {"scenarios", &r.Scenarios}, {"parsers", &r.Parsers}} {
		rows, e := csRows(ctx, run, item.name)
		if e != nil {
			return r, e
		}
		for _, row := range rows {
			if n := row["name"]; n != "" && !strings.Contains(strings.ToLower(row["status"]), "disabled") {
				*item.out = append(*item.out, n)
			}
		}
	}
	if !r.LAPI {
		r.ClientError = "CrowdSec local API unavailable"
		return r, nil
	}
	rows, e := csRows(ctx, run, "bouncers")
	if e != nil {
		rows, e = readOnlyCSBouncers(ctx, run, dir)
		if e != nil {
			return r, e
		}
	}

	for _, row := range rows {
		valid := false
		if v, e := strconv.ParseBool(row["revoked"]); e == nil {
			valid = !v
		} else if v, e := strconv.ParseBool(row["valid"]); e == nil {
			valid = v
		}
		b := crowdBouncer{Name: row["name"], IP: row["ip"], Type: row["type"], LastPull: row["last_pull"], Valid: valid}
		r.Bouncers = append(r.Bouncers, b)
		if strings.Contains(strings.ToLower(b.Type+" "+b.Name), "firewall") {
			r.FirewallBouncer = true
		}
	}
	rows, e = csRows(ctx, run, "decisions")
	if e != nil {
		return r, e
	}
	r.Count = len(rows)
	for _, row := range rows[:min(100, len(rows))] {
		v := row["ip"]
		if v == "" {
			v = row["value"]
		}
		r.Decisions = append(r.Decisions, crowdDecision{row["source"], v, row["reason"], row["action"], row["expiration"]})
	}
	raw, s = run(ctx, "cscli", "metrics", "-o", "json")
	if s == OK {
		d := json.NewDecoder(bytes.NewReader(raw))
		for {
			var section map[string]json.RawMessage
			if e := d.Decode(&section); e != nil {
				break
			}
			for _, value := range section {
				var observation struct {
					Parsed uint64  `json:"parsed"`
					Reads  *uint64 `json:"reads"`
				}
				if json.Unmarshal(value, &observation) == nil && observation.Reads != nil && observation.Parsed > 0 {
					r.Metrics = true
					break
				}
			}
			if r.Metrics {
				break
			}
		}
	}

	if !r.Metrics {
		r.Hint = "No parsed acquisition lines confirmed by CrowdSec"
	}
	return r, ctx.Err()
}

// cscli can try chmod(db) even for a list operation. Under ProtectSystem=strict
// open the configured local SQLite database read-only and project public fields.
const csBouncersSQL = `import csv,pathlib,sqlite3,sys
uri=pathlib.Path(sys.argv[1]).as_uri()+"?mode=ro"
with sqlite3.connect(uri,uri=True,timeout=1) as db:
    db.execute("PRAGMA query_only=ON")
    db.execute("PRAGMA trusted_schema=OFF")
    if db.execute("SELECT type FROM sqlite_schema WHERE name='bouncers'").fetchone()!=('table',):
        raise SystemExit(1)
    rows=db.execute("SELECT name,ip_address,revoked,last_pull,type FROM bouncers ORDER BY id LIMIT 1025").fetchall()
    if len(rows)>1024: raise SystemExit(1)
    writer=csv.writer(sys.stdout)
    writer.writerow(("name","ip","revoked","last_pull","type"))
    writer.writerows(rows)`

func readOnlyCSBouncers(ctx context.Context, run runner, dir string) ([]map[string]string, error) {
	var settings struct {
		Database struct {
			Type string `yaml:"type"`
			Path string `yaml:"db_path"`
		} `yaml:"db_config"`
	}
	e := csConfig(dir, "config.yaml", func(d *yaml.Decoder) error { return d.Decode(&settings) })
	if e != nil || settings.Database.Type != "sqlite" || settings.Database.Path != "/var/lib/crowdsec/data/crowdsec.db" {
		return nil, errors.New("CrowdSec bouncer inventory unavailable for the configured database")
	}
	raw, s := run(ctx, "python3", "-I", "-c", csBouncersSQL, settings.Database.Path)
	if s != OK {
		return nil, errors.New("CrowdSec bouncer database could not be read in read-only mode")
	}
	return csParseRows(raw, "bouncers")
}
