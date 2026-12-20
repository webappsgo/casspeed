package store

import (
	"context"
	"time"
)

// TrackAPILoginFingerprint stores a privacy-preserving API login fingerprint
// and reports whether this IP and device combination is new for the user.
func (s *SQLiteStore) TrackAPILoginFingerprint(ctx context.Context, userID, ipHash, deviceHash string, now time.Time) (bool, error) {
	if err := deleteSQLiteRowsInBatches(ctx, s.db, "api_login_fingerprints", `created_at <= ?`, now.UTC().Add(-90*24*time.Hour)); err != nil {
		return false, err
	}
	added := false
	err := s.WriteUser(ctx, func(tx sqlTransaction) error {
		result, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO api_login_fingerprints(user_id, ip_hash, device_hash, created_at) VALUES(?, ?, ?, ?)`, userID, ipHash, deviceHash, now.UTC())
		if err != nil {
			return err
		}
		rows, err := result.RowsAffected()
		if err != nil {
			return err
		}
		added = rows == 1
		return nil
	})
	return added, err
}
