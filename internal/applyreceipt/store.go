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

type Failure struct {
	HTTPStatus    int    `json:"-"`
	Code          string `json:"code"`
	Message       string `json:"message"`
	CorrelationID string `json:"correlation_id,omitempty"`
}

type Reader func(ctx context.Context, project, flow, requestID, version string) (*Result, error)
type FailureReader func(ctx context.Context, project, flow, requestID string) (*Failure, error)
type ActiveVersionReader func(ctx context.Context, project, flow string) (string, bool)

// ActiveVersionStore performs a lightweight primary-key lookup so Core can
// detect a newly committed Flow version without polling Engine over HTTP.
func ActiveVersionStore(db *sql.DB) ActiveVersionReader {
	return func(ctx context.Context, project, flow string) (string, bool) {
		if project == "" || flow == "" {
			return "", false
		}
		var active string
		err := db.QueryRowContext(ctx,
			`SELECT coalesce(active_version_id,'') FROM connection_bundles WHERE id=$1 AND project_id=$2`,
			flow, project,
		).Scan(&active)
		if err != nil {
			return "", false
		}
		return active, true
	}
}

// FailureStore reads a confirmed apply rejection recorded by Engine in
// audit_log so Core returns the real 4xx failure instead of a misleading 503
// when Engine closes the socket after its write timeout.
func FailureStore(db *sql.DB) FailureReader {
	return func(ctx context.Context, project, flow, requestID string) (*Failure, error) {
		if project == "" || flow == "" || requestID == "" {
			return nil, nil
		}
		var f Failure
		err := db.QueryRowContext(ctx, `
			SELECT coalesce(NULLIF(a.metadata_json->>'http_status','')::int, 400),
			       coalesce(NULLIF(a.metadata_json->>'issue_code',''), NULLIF(a.metadata_json->>'reason_code',''), 'flow.apply_failed'),
			       coalesce(NULLIF(a.summary,''), 'Применение Flow завершилось ошибкой')
			FROM audit_log a
			JOIN connection_bundles b ON b.id=a.resource_id AND b.project_id=$1
			WHERE a.action='connection_units.apply' AND a.status='failed'
			  AND a.resource_id=$2 AND a.request_id=$3
			  AND a.metadata_json->>'project_id'=$1
			  AND a.created_at>=now()-interval '15 minutes'
			ORDER BY a.created_at DESC LIMIT 1`,
			project, flow, requestID,
		).Scan(&f.HTTPStatus, &f.Code, &f.Message)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		if f.HTTPStatus < 400 || f.HTTPStatus >= 600 || f.HTTPStatus == 503 {
			f.HTTPStatus = 400
		}
		f.CorrelationID = requestID
		return &f, nil
	}
}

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
