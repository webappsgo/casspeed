package store

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
)

func migrateRemoteSessionTokenHashes(database sqlTransaction) error {
	rows, err := database.Query(`SELECT id FROM sessions`)
	if err != nil {
		return fmt.Errorf("read remote session identifiers: %w", err)
	}
	type sessionID struct {
		old, hash, temporary string
	}
	var values []sessionID
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return errors.Join(err, rows.Close())
		}
		if !postgresSessionIDNeedsHash(id) {
			continue
		}
		digest := sha256.Sum256([]byte(id))
		hash := hex.EncodeToString(digest[:])
		values = append(values, sessionID{old: id, hash: hash, temporary: "__casspeed_session_migration__" + hash})
	}
	if err := rows.Err(); err != nil {
		return errors.Join(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, value := range values {
		var count int
		if err := database.QueryRow(`SELECT COUNT(*) FROM sessions WHERE id=?`, value.hash).Scan(&count); err != nil {
			return err
		}
		if count != 0 {
			return fmt.Errorf("session-token migration hash collision; refusing to overwrite session %s", value.hash)
		}
		if err := database.QueryRow(`SELECT COUNT(*) FROM sessions WHERE id=?`, value.temporary).Scan(&count); err != nil {
			return err
		}
		if count != 0 {
			return errors.New("temporary session-token migration identifier collision; preserving existing session")
		}
		if _, err := database.Exec(`UPDATE sessions SET id=? WHERE id=?`, value.temporary, value.old); err != nil {
			return fmt.Errorf("stage remote session-token hash: %w", err)
		}
	}
	for _, value := range values {
		if _, err := database.Exec(`UPDATE sessions SET id=? WHERE id=?`, value.hash, value.temporary); err != nil {
			return fmt.Errorf("hash remote session token: %w", err)
		}
	}
	return nil
}

func migrateRemoteSessionTokenHashesAtomically(database *instrumentedDB) error {
	transaction, err := database.Begin()
	if err != nil {
		return fmt.Errorf("begin remote session-token migration: %w", err)
	}
	defer func() { _ = transaction.Rollback() }()
	if err := migrateRemoteSessionTokenHashes(transaction); err != nil {
		return err
	}
	if err := transaction.Commit(); err != nil {
		return fmt.Errorf("commit remote session-token migration: %w", err)
	}
	return nil
}
