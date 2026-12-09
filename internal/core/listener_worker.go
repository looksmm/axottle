package core

import (
	"context"
	"golang.org/x/crypto/bcrypt"
	"time"
)

var listenerAuthSlots = make(chan struct{}, 4)

// Verify the same enrollment Engine authenticates for task polls and receipts.
func (s *Server) listenerWorkerIdentity(ctx context.Context, agent, token string) bool {
	if s.database == nil || len(token) < 12 {
		return false
	}
	select {
	case listenerAuthSlots <- struct{}{}:
		defer func() { <-listenerAuthSlots }()
	default:
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var hash string
	e := s.database.QueryRowContext(ctx, `SELECT a.auth_token_hash FROM agents a JOIN nodes n ON n.id=a.node_id WHERE a.id=$1 AND a.auth_token_prefix=$2`, agent, token[:12]).Scan(&hash)
	return e == nil && bcrypt.CompareHashAndPassword([]byte(hash), []byte(token)) == nil
}
