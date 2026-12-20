package store

import (
	"context"
	"testing"
)

func TestRemoteRecoveryMigrationImportsHashSetAndAcknowledgmentOnce(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	hashes := `[
		"hash-1","hash-2","hash-3","hash-4","hash-5",
		"hash-6","hash-7","hash-8","hash-9","hash-10"
	]`
	for attempt := 0; attempt < 2; attempt++ {
		if err := st.WriteUser(ctx, func(tx sqlTransaction) error {
			return importRemoteRecoveryHashSet(ctx, tx, "user", "41", hashes, "ack-hash", false, "totp", "7")
		}); err != nil {
			t.Fatal(err)
		}
	}
	var keyCount, acknowledgmentCount int
	if err := st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM recovery_keys WHERE user_type='user' AND user_id=41 AND state='pending_ack'`).Scan(&keyCount); err != nil {
		t.Fatal(err)
	}
	if err := st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM recovery_acknowledgements WHERE id_hash='ack-hash' AND credential_id='7'`).Scan(&acknowledgmentCount); err != nil {
		t.Fatal(err)
	}
	if keyCount != 10 || acknowledgmentCount != 1 {
		t.Fatalf("migrated shared recovery rows = keys:%d acknowledgments:%d, want 10 and 1", keyCount, acknowledgmentCount)
	}
}
