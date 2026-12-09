package networkstatus

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCrowdSecNodeInventory(t *testing.T) {
	dir := t.TempDir()
	if e := os.WriteFile(filepath.Join(dir, "acquis.yaml"), []byte("filenames: [/var/log/auth.log]\nlabels: {type: syslog}"), 0644); e != nil {
		t.Fatal(e)
	}
	run := func(_ context.Context, cmd string, args ...string) ([]byte, Status) {
		switch cmd {
		case "systemctl":
			return []byte("LoadState=loaded\nActiveState=active\nUnitFileState=enabled"), OK
		}
		switch args[0] {
		case "version":
			return []byte("version: v1.6.4"), OK
		case "lapi":
			return nil, OK
		case "collections", "parsers", "scenarios":
			return []byte("name,status,version,description\ncrowdsecurity/linux,enabled,0.2,\"Linux, common\""), OK
		case "bouncers":
			return []byte("name,ip,revoked,last_pull,type,version,auth_type\nfilter,127.0.0.1,false,,firewall,1.0,api-key"), OK
		case "decisions":
			return []byte("id,source,ip,reason,action,expiration\n1,cscli,192.0.2.1,fixture,ban,1h"), OK
		case "metrics":
			return []byte(`{"nginx":{"reads":100,"parsed":85}} {"unrelated":{}}`), OK
		}
		return nil, Missing
	}
	r, e := inspectCrowdSec(t.Context(), run, dir)
	if e != nil || !r.Client || !r.LAPI || !r.Metrics || len(r.Decisions) != 1 || !r.Bouncers[0].Valid || !strings.Contains(strings.Join(r.Sources, ","), "auth.log") {
		t.Fatal(r, e)
	}
}

func TestCrowdSecReadOnlyBouncerFallback(t *testing.T) {
	dir := t.TempDir()
	if e := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte("db_config:\n  type: sqlite\n  db_path: /var/lib/crowdsec/data/crowdsec.db\n"), 0600); e != nil {
		t.Fatal(e)
	}
	rows, e := readOnlyCSBouncers(t.Context(), func(_ context.Context, program string, args ...string) ([]byte, Status) {
		if program != "python3" || args[0] != "-I" || !strings.Contains(args[2], "?mode=ro") {
			t.Fatal("expected scoped read-only query")
		}
		return []byte("name,ip,revoked,last_pull,type\nworker,127.0.0.1,0,,firewall\n"), OK
	}, dir)
	if e != nil || len(rows) != 1 || rows[0]["name"] != "worker" {
		t.Fatal(rows, e)
	}
}
