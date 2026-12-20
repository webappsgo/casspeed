package store

import (
	"context"
	"fmt"
	"time"
)

func (s *SQLiteStore) DeleteClusterNodeWithRevocations(ctx context.Context, nodeID string, revokedAt time.Time) (bool, error) {
	return s.removeClusterNodeWithRevocations(ctx, nodeID, nil, revokedAt)
}

func (s *SQLiteStore) PruneClusterNodeWithRevocations(ctx context.Context, nodeID string, staleBefore, revokedAt time.Time) (bool, error) {
	if staleBefore.IsZero() {
		return false, fmt.Errorf("cluster prune cutoff is required")
	}
	return s.removeClusterNodeWithRevocations(ctx, nodeID, &staleBefore, revokedAt)
}

func (s *SQLiteStore) HasClusterNodeRevocation(ctx context.Context, nodeID string) (bool, error) {
	if s == nil || s.server() == nil || s.server().DB == nil {
		return false, fmt.Errorf("cluster database is unavailable")
	}
	var exists bool
	if err := s.server().QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM app_secret_revocations WHERE node_id=?)`, nodeID).Scan(&exists); err != nil {
		return false, fmt.Errorf("read cluster node revocation: %w", err)
	}
	return exists, nil
}

func (s *SQLiteStore) removeClusterNodeWithRevocations(ctx context.Context, nodeID string, staleBefore *time.Time, revokedAt time.Time) (bool, error) {
	if s == nil || s.server() == nil || s.server().DB == nil {
		return false, fmt.Errorf("cluster database is unavailable")
	}
	if nodeID == "" {
		return false, fmt.Errorf("cluster node ID is required")
	}
	if revokedAt.IsZero() {
		revokedAt = time.Now().UTC()
	}
	var removed bool
	err := writeStoreTransaction(ctx, s.server(), func(transaction sqlTransaction) error {
		removed = false
		query := `DELETE FROM cluster_nodes WHERE id=?`
		args := []any{nodeID}
		if staleBefore != nil {
			query += ` AND last_heartbeat < ?`
			args = append(args, staleBefore.UTC())
		}
		result, err := transaction.ExecContext(ctx, query, args...)
		if err != nil {
			return fmt.Errorf("delete cluster node: %w", err)
		}
		rows, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("read cluster node removal result: %w", err)
		}
		removed = rows > 0
		if removed {
			if _, err := transaction.ExecContext(ctx, `INSERT OR IGNORE INTO app_secret_revocations(name,version,node_id,revoked_at) SELECT name,version,?,? FROM app_secrets`, nodeID, revokedAt.UTC().Format(time.RFC3339Nano)); err != nil {
				return fmt.Errorf("record cluster secret revocations: %w", err)
			}
		}
		return nil
	})
	if err != nil {
		return false, fmt.Errorf("remove cluster node: %w", err)
	}
	return removed, nil
}
