package store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strconv"
	"time"
)

func (s *SQLiteStore) AppendUserConsents(ctx context.Context, userID string, records []UserConsentRecord) error {
	ownerID, err := strconv.ParseInt(userID, 10, 64)
	if err != nil || ownerID < 1 || len(records) == 0 || len(records) > 2 {
		return fmt.Errorf("invalid user consent records")
	}
	return s.WriteUser(ctx, func(tx sqlTransaction) error {
		for _, record := range records {
			if record.Category != "preferences" && record.Category != "analytics" {
				return fmt.Errorf("invalid user consent category")
			}
			if record.Source != "account_update" && record.Source != "user_import" {
				return fmt.Errorf("invalid user consent source")
			}
			if record.PolicyVersion == "" {
				return fmt.Errorf("user consent policy version is required")
			}
			idBytes := make([]byte, 16)
			if _, err := rand.Read(idBytes); err != nil {
				return fmt.Errorf("generate consent record id: %w", err)
			}
			occurredAt := record.OccurredAt
			if occurredAt.IsZero() {
				occurredAt = time.Now().UTC()
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO user_consents(id,user_id,category,granted,policy_version,source,occurred_at) VALUES(?,?,?,?,?,?,?)`, hex.EncodeToString(idBytes), ownerID, record.Category, boolInt(record.Granted), record.PolicyVersion, record.Source, occurredAt.UTC().Format(time.RFC3339Nano)); err != nil {
				return fmt.Errorf("append user consent: %w", err)
			}
		}
		return nil
	})
}

func (s *SQLiteStore) ListUserConsents(ctx context.Context, userID string) ([]UserConsentRecord, error) {
	ownerID, err := strconv.ParseInt(userID, 10, 64)
	if err != nil || ownerID < 1 {
		return nil, fmt.Errorf("invalid user id")
	}
	rows, err := s.db.QueryContext(ctx, `SELECT category,granted,policy_version,source,occurred_at FROM user_consents WHERE user_id=? ORDER BY occurred_at DESC,id DESC`, ownerID)
	if err != nil {
		return nil, fmt.Errorf("list user consents: %w", err)
	}
	defer func() { _ = rows.Close() }()
	records := make([]UserConsentRecord, 0)
	for rows.Next() {
		var record UserConsentRecord
		var granted int
		var occurredAt string
		if err := rows.Scan(&record.Category, &granted, &record.PolicyVersion, &record.Source, &occurredAt); err != nil {
			return nil, err
		}
		record.Granted = granted != 0
		record.OccurredAt, err = time.Parse(time.RFC3339Nano, occurredAt)
		if err != nil {
			return nil, fmt.Errorf("parse user consent timestamp: %w", err)
		}
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return records, nil
}

var _ UserConsentStore = (*SQLiteStore)(nil)
