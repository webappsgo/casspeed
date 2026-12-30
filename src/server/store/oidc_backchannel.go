package store

import (
	"context"
	"database/sql"
	"fmt"
)

var _ OIDCBackchannelLogoutStore = (*SQLiteStore)(nil)

func (s *SQLiteStore) ListOIDCBackchannelSessions(ctx context.Context, provider, claim string, bySID bool) ([]string, []string, error) {
	column := "idp_sub"
	if bySID {
		column = "idp_sid"
	}
	query := fmt.Sprintf("SELECT id FROM sessions WHERE source = ? AND %s = ?", column)
	userRows, err := s.db.QueryContext(ctx, query, "oidc:"+provider, claim)
	if err != nil {
		return nil, nil, err
	}
	userIDs, err := scanOIDCSessionIDs(userRows)
	if err != nil {
		return nil, nil, err
	}
	adminRows, err := s.server().QueryContext(ctx, query, "oidc:"+provider, claim)
	if err != nil {
		return nil, nil, err
	}
	adminIDs, err := scanOIDCSessionIDs(adminRows)
	return userIDs, adminIDs, err
}

func scanOIDCSessionIDs(rows *sql.Rows) ([]string, error) {
	defer func() { _ = rows.Close() }()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func (s *SQLiteStore) DeleteOIDCBackchannelSessions(ctx context.Context, userIDs, adminIDs []string) error {
	type deletionBatch struct {
		table string
		ids   []string
	}
	deleteBatches := func(write func(context.Context, func(sqlTransaction) error) error, batches ...deletionBatch) error {
		allEmpty := true
		for _, batch := range batches {
			if len(batch.ids) > 0 {
				allEmpty = false
				break
			}
		}
		if allEmpty {
			return nil
		}
		return write(ctx, func(tx sqlTransaction) error {
			for _, batch := range batches {
				for _, id := range batch.ids {
					if _, err := tx.ExecContext(ctx, "DELETE FROM "+batch.table+" WHERE id = ?", id); err != nil {
						return err
					}
				}
			}
			return nil
		})
	}
	userBatch := deletionBatch{table: "sessions", ids: userIDs}
	adminBatch := deletionBatch{table: "admin_sessions", ids: adminIDs}
	if s.server() == s.db {
		return deleteBatches(s.WriteUser, userBatch, adminBatch)
	}
	if err := deleteBatches(s.WriteUser, userBatch); err != nil {
		return err
	}
	return deleteBatches(s.WriteServer, adminBatch)
}
