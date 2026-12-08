package coreapi

import (
	"context"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"strings"

	"github.com/looksmm/axottle/internal/bridgecompile"
)

// Raw legacy graphs store a generated short ID outside the revision. Reuse the
// existing profile only when its whole ID set matches that exact Flow and block.
func (s *Server) flowCompiler(ctx context.Context, flow string) bridgecompile.Compiler {
	if !s.restoredInventory {
		return bridgecompile.Compiler{}
	}
	return bridgecompile.Compiler{VerifyEmptyShortIDs: func(block string, published []string) error {
		mismatch := errors.New("Привязка REALITY short ID входа не совпала с восстановленной копией")
		if len(published) != 1 || len(published[0]) == 0 || len(published[0]) > 16 {
			return mismatch
		}
		if _, err := hex.DecodeString(published[0]); err != nil {
			return mismatch
		}
		rows, err := s.db.QueryContext(ctx, "SELECT value FROM flow_secrets WHERE bundle_id=$1 AND block_id=$2 AND kind='reality_short_id' LIMIT 2", flow, block)
		if err != nil {
			return errors.New("Не удалось прочитать восстановленную привязку входа")
		}
		defer rows.Close()
		count := 0
		for rows.Next() {
			var value string
			if err := rows.Scan(&value); err != nil {
				return mismatch
			}
			count++
			if subtle.ConstantTimeCompare([]byte(strings.ToLower(value)), []byte(strings.ToLower(published[0]))) != 1 {
				return mismatch
			}
		}
		if rows.Err() != nil || count != 1 {
			return mismatch
		}
		return nil
	}}
}
