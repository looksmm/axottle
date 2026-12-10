package flowtools

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"regexp"
	"strings"
	"time"
)

var ruNodeNameRe = regexp.MustCompile(`(?i)^ru(?:[-_ ]?\d|\b)`)

// AdjustNewNodeInstallRequest disables auto-WARP installation during initial
// node provisioning when the target node is in Russia (where Roskomnadzor blocks
// api.cloudflareclient.com and Cloudflare WARP UDP endpoints, causing Step #18
// to fail unconditionally with "Failed to communicate with the WARP API").
// Operators can still install WARP manually from the node's Services tab.
func AdjustNewNodeInstallRequest(r *http.Request) bool {
	if r == nil || r.Method != http.MethodPost || r.URL.Path != "/api/v1/nodes" || r.Body == nil {
		return false
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 2<<20))
	if err != nil {
		return false
	}
	r.Body = io.NopCloser(bytes.NewReader(raw))
	r.ContentLength = int64(len(raw))

	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil || doc == nil {
		return false
	}
	changed := false
	if !isRussianNodePayload(doc) {
		return false
	}
	if v, ok := doc["install_warp"].(bool); ok && v {
		doc["install_warp"] = false
		changed = true
	}
	for _, key := range []string{"install_params", "recipe_params", "params", "provisioning"} {
		if sub, ok := doc[key].(map[string]any); ok {
			if v, ok := sub["install_warp"].(bool); ok && v {
				sub["install_warp"] = false
				changed = true
			}
		}
	}
	if !changed {
		return false
	}
	updated, err := json.Marshal(doc)
	if err != nil {
		return false
	}
	r.Body = io.NopCloser(bytes.NewReader(updated))
	r.ContentLength = int64(len(updated))
	r.Header.Del("Content-Length")
	return true
}

func isRussianNodePayload(doc map[string]any) bool {
	for _, k := range []string{"country_code", "country"} {
		if strings.EqualFold(strings.TrimSpace(stringVal(doc[k])), "RU") {
			return true
		}
	}
	if strings.Contains(strings.ToLower(stringVal(doc["country_name"])), "russia") {
		return true
	}
	for _, lk := range []string{"location", "location_json"} {
		if loc, ok := doc[lk].(map[string]any); ok {
			for _, k := range []string{"country_code", "country"} {
				if strings.EqualFold(strings.TrimSpace(stringVal(loc[k])), "RU") {
					return true
				}
			}
			if strings.Contains(strings.ToLower(stringVal(loc["country_name"])), "russia") {
				return true
			}
		}
	}
	if name := strings.TrimSpace(stringVal(doc["name"])); name != "" && ruNodeNameRe.MatchString(name) {
		return true
	}
	return false
}

// AgentTaskResultID extracts <taskID> from POST /agent/v1/tasks/<taskID>/result.
func AgentTaskResultID(r *http.Request) string {
	if r == nil || r.Method != http.MethodPost {
		return ""
	}
	tail, ok := strings.CutPrefix(r.URL.Path, "/agent/v1/tasks/")
	if !ok {
		return ""
	}
	id, ok := strings.CutSuffix(tail, "/result")
	if !ok || id == "" || strings.Contains(id, "/") {
		return ""
	}
	return id
}

func parseCertExpiresAt(raw string) (time.Time, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{
		time.RFC3339,
		time.RFC3339Nano,
		"Jan _2 15:04:05 2006 MST",
		"Jan 02 15:04:05 2006 MST",
		"2006-01-02 15:04:05 MST",
		"2006-01-02",
	} {
		if t, err := time.Parse(layout, raw); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

// SyncCertStatusForTask guarantees that a succeeded cert.issue task persists
// nodes.cert_not_after / cert_days_left / cert_issuer even when axottle-engine's
// async post-result DB write gets canceled under load (which otherwise causes
// the subsequent SelfSteal recipe step to skip as "missing TLS certificate").
func SyncCertStatusForTask(ctx context.Context, db *sql.DB, taskID string) {
	if db == nil || taskID == "" {
		return
	}
	var nodeID, kind, status string
	var resultRaw []byte
	err := db.QueryRowContext(ctx, `
		SELECT COALESCE(node_id,''), COALESCE(kind,''), COALESCE(status,''), COALESCE(result_json, '{}'::jsonb)
		FROM agent_tasks
		WHERE id=$1`, taskID).Scan(&nodeID, &kind, &status, &resultRaw)
	if err != nil || nodeID == "" || kind != "cert.issue" || status != "succeeded" {
		return
	}
	applyCertResultToNode(ctx, db, nodeID, resultRaw)
}

// HealRecentCertStatuses backfills nodes.cert_not_after for any node whose
// recent cert.issue task succeeded while nodes.cert_not_after is still NULL.
func HealRecentCertStatuses(ctx context.Context, db *sql.DB) {
	if db == nil {
		return
	}
	rows, err := db.QueryContext(ctx, `
		SELECT DISTINCT ON (t.node_id) t.node_id, COALESCE(t.result_json, '{}'::jsonb)
		FROM agent_tasks t
		JOIN nodes n ON n.id = t.node_id
		WHERE t.kind = 'cert.issue'
		  AND t.status = 'succeeded'
		  AND t.created_at > now() - interval '48 hours'
		  AND n.cert_not_after IS NULL
		ORDER BY t.node_id, t.created_at DESC
		LIMIT 20`)
	if err != nil {
		return
	}
	type item struct {
		nodeID string
		raw    []byte
	}
	var items []item
	for rows.Next() {
		var it item
		if rows.Scan(&it.nodeID, &it.raw) == nil && it.nodeID != "" {
			items = append(items, it)
		}
	}
	rows.Close()
	for _, it := range items {
		applyCertResultToNode(ctx, db, it.nodeID, it.raw)
	}
}

func applyCertResultToNode(ctx context.Context, db *sql.DB, nodeID string, resultRaw []byte) {
	var res struct {
		Test      bool   `json:"test"`
		Domain    string `json:"domain"`
		CertPath  string `json:"cert_path"`
		ExpiresAt string `json:"expires_at"`
	}
	if json.Unmarshal(resultRaw, &res) != nil || res.Test {
		return
	}
	exp, ok := parseCertExpiresAt(res.ExpiresAt)
	if !ok {
		exp = time.Now().UTC().Add(89 * 24 * time.Hour)
	}
	days := int(math.Floor(time.Until(exp).Hours() / 24))
	if days < 0 {
		days = 0
	}
	source := "certbot"
	if strings.TrimSpace(res.CertPath) != "" {
		source = "file:" + strings.TrimSpace(res.CertPath)
	}
	domain := strings.TrimSpace(res.Domain)
	if domain != "" {
		_, _ = db.ExecContext(ctx, `
			UPDATE nodes
			SET cert_issuer = COALESCE(NULLIF(cert_issuer, ''), 'Let''s Encrypt'),
			    cert_not_after = COALESCE(cert_not_after, $2),
			    cert_days_left = COALESCE(cert_days_left, $3),
			    cert_dns_names = CASE WHEN cert_dns_names IS NULL OR cardinality(cert_dns_names)=0 THEN ARRAY[$4]::text[] ELSE cert_dns_names END,
			    cert_checked_at = COALESCE(cert_checked_at, now()),
			    cert_source = COALESCE(NULLIF(cert_source, ''), $5),
			    cert_last_error = NULL
			WHERE id = $1 AND cert_not_after IS NULL`,
			nodeID, exp, days, domain, source)
	} else {
		_, _ = db.ExecContext(ctx, `
			UPDATE nodes
			SET cert_issuer = COALESCE(NULLIF(cert_issuer, ''), 'Let''s Encrypt'),
			    cert_not_after = COALESCE(cert_not_after, $2),
			    cert_days_left = COALESCE(cert_days_left, $3),
			    cert_checked_at = COALESCE(cert_checked_at, now()),
			    cert_source = COALESCE(NULLIF(cert_source, ''), $4),
			    cert_last_error = NULL
			WHERE id = $1 AND cert_not_after IS NULL`,
			nodeID, exp, days, source)
	}
}
