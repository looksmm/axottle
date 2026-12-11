package coredata

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

var ErrInvalidPreference = errors.New("invalid preference")
var preferenceKeys = map[string]int{"panel.name": 120, "panel.language": 16, "panel.timezone": 80}

func SavePreferences(ctx context.Context, database *sql.DB, settings map[string]string) error {
	for key, value := range settings {
		limit, ok := preferenceKeys[key]
		if !ok || len(value) > limit {
			return fmt.Errorf("%w: %s", ErrInvalidPreference, "unknown or invalid preference")
		}
		if key == "panel.language" && value != "ru" && value != "en" {
			return fmt.Errorf("%w: %s", ErrInvalidPreference, "unsupported panel language")
		}
		if key == "panel.timezone" {
			if _, err := time.LoadLocation(value); err != nil {
				return fmt.Errorf("%w: %s", ErrInvalidPreference, "unknown timezone")
			}
		}
		if key == "panel.name" && strings.TrimSpace(value) == "" {
			return fmt.Errorf("%w: %s", ErrInvalidPreference, "panel name is required")
		}
	}
	tx, err := database.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for key, value := range settings {
		raw, _ := json.Marshal(value)
		if _, err := tx.ExecContext(ctx, `INSERT INTO system_settings(key,value_json) VALUES($1,$2::jsonb) ON CONFLICT(key) DO UPDATE SET value_json=EXCLUDED.value_json,updated_at=NOW()`, key, string(raw)); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return nil
}
