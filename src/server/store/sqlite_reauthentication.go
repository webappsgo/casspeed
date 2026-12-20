package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"strconv"
	"time"

	"github.com/casapps/casspeed/src/server/model"
)

func (s *SQLiteStore) SaveUserReauthenticationProof(ctx context.Context, proof *model.UserReauthenticationProof) error {
	userID, err := strconv.ParseInt(proof.UserID, 10, 64)
	if err != nil || userID < 1 || proof.Fingerprint == "" || !proof.ExpiresAt.After(time.Now().UTC()) {
		return fmt.Errorf("invalid reauthentication proof")
	}
	if proof.ID == "" {
		id := make([]byte, 32)
		if _, err := rand.Read(id); err != nil {
			return fmt.Errorf("generate reauthentication proof id: %w", err)
		}
		proof.ID = hex.EncodeToString(id)
	}
	return s.WriteUser(ctx, func(tx sqlTransaction) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM reauth_proofs WHERE expires_at<=? OR user_id=? AND fingerprint=?`, time.Now().UTC(), userID, proof.Fingerprint); err != nil {
			return fmt.Errorf("replace reauthentication proof: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO reauth_proofs(id,user_id,fingerprint,expires_at) VALUES(?,?,?,?)`, proof.ID, userID, proof.Fingerprint, proof.ExpiresAt.UTC()); err != nil {
			return fmt.Errorf("save reauthentication proof: %w", err)
		}
		return nil
	})
}

func (s *SQLiteStore) ConsumeUserReauthenticationProof(ctx context.Context, userID, fingerprint, proofID string, now time.Time) (bool, error) {
	ownerID, err := strconv.ParseInt(userID, 10, 64)
	if err != nil || ownerID < 1 || fingerprint == "" {
		return false, fmt.Errorf("invalid reauthentication identity")
	}
	consumed := false
	err = s.WriteUser(ctx, func(tx sqlTransaction) error {
		if proofID == "" {
			if err := tx.QueryRowContext(ctx, `SELECT id FROM reauth_proofs WHERE user_id=? AND fingerprint=? AND expires_at>? AND used_at IS NULL ORDER BY created_at DESC,id DESC LIMIT 1`, ownerID, fingerprint, now.UTC()).Scan(&proofID); err != nil {
				if err == sql.ErrNoRows {
					return nil
				}
				return err
			}
		}
		result, err := tx.ExecContext(ctx, `DELETE FROM reauth_proofs WHERE id=? AND user_id=? AND fingerprint=? AND expires_at>? AND used_at IS NULL`, proofID, ownerID, fingerprint, now.UTC())
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		consumed = count == 1
		return nil
	})
	return consumed, err
}

var _ UserReauthenticationStore = (*SQLiteStore)(nil)
