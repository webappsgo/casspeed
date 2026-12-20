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
	deleteIDs := func(db *instrumentedDB, table string, ids []string) error {
		for _, id := range ids {
			if _, err := db.ExecContext(ctx, "DELETE FROM "+table+" WHERE id = ?", id); err != nil {
				return err
			}
		}
		return nil
	}
	if err := deleteIDs(s.db, "sessions", userIDs); err != nil {
		return err
	}
	return deleteIDs(s.server(), "admin_sessions", adminIDs)
}
