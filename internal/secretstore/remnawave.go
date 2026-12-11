package secretstore

import (
	"context"
	"database/sql"
	"errors"
	"strings"
)

const connectionPrefix = "secretstore:remnawave:"

func RemnawaveReference(id string) string { return connectionPrefix + id }

// A reference is bound to the connection whose row was selected.
func (s *Service) RemnawaveToken(ctx context.Context, id, stored string) (string, error) {
	if !strings.HasPrefix(stored, connectionPrefix) {
		return stored, nil
	}
	if s == nil || stored != RemnawaveReference(id) {
		return "", errors.New("invalid Remnawave credential reference")
	}
	raw, _, err := s.Get(ctx, stored)
	return string(raw), err
}

func (s *Service) MigrateRemnawave(ctx context.Context, db *sql.DB) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var present bool
	if err := tx.QueryRowContext(ctx, `SELECT to_regclass('remnawave_connections') IS NOT NULL`).Scan(&present); err != nil || !present {
		return err
	}
	rows, err := tx.QueryContext(ctx, `SELECT id,api_token_encrypted FROM remnawave_connections
	 WHERE api_token_encrypted<>'' AND api_token_encrypted<>$1 || id ORDER BY id FOR UPDATE`, connectionPrefix)
	if err != nil {
		return err
	}
	type credential struct{ id, value string }
	var pending []credential
	for rows.Next() {
		var c credential
		if err := rows.Scan(&c.id, &c.value); err != nil {
			rows.Close()
			return err
		}
		pending = append(pending, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	vault := s.WithTx(tx)
	for _, c := range pending {
		ref := RemnawaveReference(c.id)
		if strings.HasPrefix(c.value, connectionPrefix) {
			return errors.New("invalid stored Remnawave credential reference")
		}
		if err := vault.Put(ctx, ref, "remnawave-token", []byte(c.value), nil); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE remnawave_connections SET api_token_encrypted=$1 WHERE id=$2", ref, c.id); err != nil {
			return err
		}
	}
	return tx.Commit()
}
