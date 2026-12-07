// Package applyreceipt reads the final result recorded by Engine after its
// post-apply checks. A committed version alone cannot establish that result.
package applyreceipt

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
)

type Result struct {
	Status  string   `json:"status"`
	Version string   `json:"apply_version_id"`
	Number  int      `json:"version_number"`
	Plan    string   `json:"compile_plan_id"`
	Health  string   `json:"health"`
	Issues  []string `json:"issues,omitempty"`
}

type Reader func(ctx context.Context, project, flow, requestID, version string) (*Result, error)

func Store(db *sql.DB) Reader {
	return func(ctx context.Context, project, flow, requestID, version string) (*Result, error) {
		if (requestID == "") == (version == "") {
			return nil, errors.New("expected exactly one receipt selector")
		}
		// Project only check names and states. The full audit evidence can
		// contain credentials and never belongs in the panel response.
		const base = `SELECT m->>'status',v.id,v.version_number,v.compile_plan_id,coalesce(m->'post_checks'->>'status',''),
		 coalesce((SELECT jsonb_agg(c->>'key') FROM jsonb_array_elements(m->'post_checks'->'checks') c WHERE c->>'status' IN ('failed','warning')),'[]'),
		 coalesce(m->'errors','[]'),
         EXISTS (SELECT 1 FROM jsonb_array_elements(m->'post_checks'->'checks') c
           WHERE c->>'key'='panel_bindings' AND c->>'status'='failed'
           AND jsonb_typeof(c#>'{evidence,missing_inbounds}')='array'
           AND c#>'{evidence,missing_inbounds}' <> '[]'::jsonb
           AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements_text(c#>'{evidence,missing_inbounds}') AS missing(id)
             WHERE NOT EXISTS (SELECT 1 FROM flow_generated_resources r WHERE r.bundle_id=b.id AND r.version_id=v.id
               AND r.resource_type='remnawave_transit_host' AND r.metadata_json->>'role'='cu_transit'
               AND r.metadata_json->>'inbound_uuid'=missing.id)
             OR EXISTS (SELECT 1 FROM flow_generated_resources r WHERE r.bundle_id=b.id AND r.version_id=v.id
               AND r.resource_type='remnawave_host' AND r.metadata_json->>'inbound_uuid'=missing.id)))
		 FROM audit_log a CROSS JOIN LATERAL (SELECT a.metadata_json::jsonb AS m) meta
		 JOIN connection_bundle_versions v ON v.id=m->>'apply_version_id' AND v.compile_plan_id=m->>'compile_plan_id'
		 JOIN connection_bundles b ON b.id=v.bundle_id AND b.project_id=$1
		 WHERE a.action='connection_unit.apply_post_checks' AND a.method='POST' AND a.path='/api/v1/connection-units/'||$2||'/apply'
		 AND a.resource_type='connection_unit' AND a.resource_id=$2 AND b.id=$2 AND v.status='applied'
		 AND m->>'operation_kind'='apply' AND m->>'project_id'=$1 AND m->>'bundle_id'=$2
		 AND m->>'status' IN ('applied','partial')`
		query := base + ` AND a.request_id=$3 AND m->>'correlation_id'=$3 AND a.created_at>=now()-interval '15 minutes'`
		key := requestID
		if version != "" {
			key = version
			query = base + ` AND v.id=$3 AND a.created_at BETWEEN v.applied_at-interval '1 minute' AND v.applied_at+interval '1 day'`
		}
		var out Result
		var issueJSON, errorJSON []byte
		var transitOnly bool
		err := db.QueryRowContext(ctx, query+" ORDER BY a.created_at DESC LIMIT 1", project, flow, key).Scan(&out.Status, &out.Version, &out.Number, &out.Plan, &out.Health, &issueJSON, &errorJSON, &transitOnly)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		var messages []string
		if err = json.Unmarshal(issueJSON, &out.Issues); err != nil {
			return nil, err
		}
		if err = json.Unmarshal(errorJSON, &messages); err != nil {
			return nil, err
		}
		if transitOnly {
			for i, key := range out.Issues {
				if key == "panel_bindings" {
					out.Issues[i] = "transit_squad_check"
				}
			}
		}
		if len(messages) > 0 || out.Health != "healthy" || len(out.Issues) > 0 {
			out.Status = "partial"
		}
		for _, msg := range messages {
			if strings.Contains(msg, "Remnawave") && strings.Contains(msg, "context deadline exceeded") {
				out.Issues = append(out.Issues, "remnawave_sync_timeout")
				break
			}
		}
		return &out, nil
	}
}
