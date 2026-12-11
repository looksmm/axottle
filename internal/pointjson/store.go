package pointjson

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/looksmm/axottle/internal/secretstore"
	"sync"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
)

type Service struct {
	secrets *secretstore.Service
	db      *sql.DB
	cancel  context.CancelFunc
	done    chan struct{}
	initMu  sync.Mutex
	ready   bool
}

func New(db *sql.DB, secrets *secretstore.Service) *Service {
	ctx, cancel := context.WithCancel(context.Background())
	s := &Service{secrets: secrets, db: db, cancel: cancel, done: make(chan struct{})}
	go s.watch(ctx)
	return s
}
func (s *Service) Close() {
	if s != nil {
		s.cancel()
		<-s.done
	}
}
func (s *Service) init(ctx context.Context) error {
	s.initMu.Lock()
	defer s.initMu.Unlock()
	if s.ready {
		return nil
	}
	_, err := s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS axottle_fork_xray_points (
 project text NOT NULL, flow text NOT NULL REFERENCES connection_bundles(id) ON DELETE CASCADE, connection text NOT NULL REFERENCES remnawave_connections(id) ON DELETE CASCADE, slot text NOT NULL,
 pinned text NOT NULL DEFAULT '', owned text NOT NULL DEFAULT '', copy_name text NOT NULL DEFAULT '',
 seen_host text NOT NULL DEFAULT '', seen_version text NOT NULL DEFAULT '', last_error text NOT NULL DEFAULT '', checked_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(project,flow,connection,slot))`)
	s.ready = err == nil
	return err
}

type point struct {
	ID                                 string `json:"id"`
	Name                               string `json:"name"`
	conn, slot, version, flow, project string
	api                                upstream
}
type state struct {
	pinned, owned, copyName, seenHost, seenVersion, lastError string
	checked                                                   time.Time
}
type queryer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

// A rebuilt host gets a different UUID. Its Flow role, graph references and
// connection identify the same published point; names and ports can be edited.
const pointsSQL = `SELECT r.resource_id,COALESCE(r.metadata_json->>'name',''),c.id,
 jsonb_build_array(r.metadata_json->>'role',r.metadata_json->>'local_ref',r.metadata_json->>'inbound_tag')::text,
 b.active_version_id,b.id,b.project_id,c.api_url,c.api_token_encrypted
 FROM connection_bundles b JOIN flow_generated_resources r ON r.bundle_id=b.id AND r.version_id=b.active_version_id
 JOIN remnawave_connections c ON c.project_id=b.project_id AND c.id=r.metadata_json->>'connection_id'
 WHERE b.project_id=$1 AND b.id=$2 AND r.resource_type='remnawave_host' AND r.ownership='managed_by_flow_builder'
 AND coalesce(r.metadata_json->>'role','') NOT IN ('','health_probe','cu_transit')
 AND coalesce(r.metadata_json->>'local_ref','')<>''`

func (s *Service) points(ctx context.Context, q queryer, project, flow string) ([]point, error) {
	rows, err := q.QueryContext(ctx, pointsSQL, project, flow)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := []point{}
	seen := map[[2]string]bool{}
	for rows.Next() {
		var p point
		if err = rows.Scan(&p.ID, &p.Name, &p.conn, &p.slot, &p.version, &p.flow, &p.project, &p.api.base, &p.api.token); err != nil {
			return nil, err
		}
		key := [2]string{p.conn, p.slot}
		if seen[key] || !uuid.MatchString(p.ID) {
			return nil, fail(409, "Flow опубликовал неоднозначную привязку точек. Проверьте его активную версию.")
		}
		seen[key] = true
		list = append(list, p)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	for i := range list {
		p := &list[i]
		p.api.token, err = s.secrets.RemnawaveToken(ctx, p.conn, p.api.token)
		if err != nil {
			return nil, err
		}
	}
	return list, nil
}
func (p point) load(ctx context.Context, q queryer) (state, error) {
	var v state
	err := q.QueryRowContext(ctx, `SELECT pinned,owned,copy_name,seen_host,seen_version,last_error,checked_at FROM axottle_fork_xray_points WHERE project=$1 AND flow=$2 AND connection=$3 AND slot=$4`, p.project, p.flow, p.conn, p.slot).Scan(&v.pinned, &v.owned, &v.copyName, &v.seenHost, &v.seenVersion, &v.lastError, &v.checked)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return v, err
}
func (p point) save(ctx context.Context, q queryer, v state) error {
	_, err := q.ExecContext(ctx, `INSERT INTO axottle_fork_xray_points(project,flow,connection,slot,pinned,owned,copy_name,seen_host,seen_version,last_error) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
 ON CONFLICT(project,flow,connection,slot) DO UPDATE SET pinned=excluded.pinned,owned=excluded.owned,copy_name=excluded.copy_name,seen_host=excluded.seen_host,seen_version=excluded.seen_version,last_error=excluded.last_error,checked_at=now()`, p.project, p.flow, p.conn, p.slot, v.pinned, v.owned, v.copyName, v.seenHost, v.seenVersion, v.lastError)
	return err
}
func (s *Service) locked(ctx context.Context, key string, fn func(*sql.Conn) error) error {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	// Session locks span several short, durable writes and verified upstream calls.
	var acquired bool
	if err = conn.QueryRowContext(ctx, `SELECT pg_try_advisory_lock(hashtextextended($1, 741035))`, key).Scan(&acquired); err != nil {
		return err
	}
	if !acquired {
		return fail(409, "На этом подключении уже сохраняется шаблон. Повторите после завершения.")
	}
	defer func() {
		c, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if _, e := conn.ExecContext(c, `SELECT pg_advisory_unlock(hashtextextended($1,741035))`, key); e != nil {
			conn.Raw(func(any) error { return driver.ErrBadConn })
		}
	}()
	return fn(conn)
}
func stamp(parts ...any) string {
	b, _ := json.Marshal(parts)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Use actual Remnawave visibility. Agent checks and server-only transit listeners
// are intentionally excluded from the list of client-dialable points.
func (s *Service) choices(ctx context.Context, p point) ([]point, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT r.resource_id FROM flow_generated_resources r JOIN connection_bundles b ON b.id=r.bundle_id AND b.active_version_id=r.version_id WHERE b.project_id=$1 AND r.metadata_json->>'connection_id'=$2 AND (r.resource_type='remnawave_transit_host' OR r.metadata_json->>'role'='health_probe')`, p.project, p.conn)
	if err != nil {
		return nil, err
	}
	exclude := map[string]bool{}
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		exclude[id] = true
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	var raw []struct {
		host
		Disabled bool `json:"isDisabled"`
	}
	if err = p.api.call(ctx, "GET", "/hosts", nil, &raw); err != nil {
		return nil, err
	}
	out := []point{}
	for _, h := range raw {
		if !exclude[h.ID] && !h.Disabled && !h.Hidden && uuid.MatchString(h.ID) {
			out = append(out, point{ID: h.ID, Name: h.Name})
		}
	}
	return out, nil
}
