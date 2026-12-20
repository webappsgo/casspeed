package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"testing"
)

func TestRemoteSessionTokenMigrationHashesRawIdentifiersAtomically(t *testing.T) {
	database, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = database.Close() }()
	if _, err := database.Exec(`CREATE TABLE sessions(id TEXT PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Exec(`INSERT INTO sessions(id) VALUES(?),(?)`, "legacy-session-token", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"); err != nil {
		t.Fatal(err)
	}
	store := &instrumentedDB{DB: database, dialect: sqliteQueryDialect{}}
	if err := migrateRemoteSessionTokenHashesAtomically(store); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("legacy-session-token"))
	want := hex.EncodeToString(digest[:])
	var count int
	if err := database.QueryRow(`SELECT COUNT(*) FROM sessions WHERE id=?`, want).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("hashed session count = %d, want 1", count)
	}
	if err := database.QueryRow(`SELECT COUNT(*) FROM sessions WHERE id=?`, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("already-hashed session count = %d, want 1", count)
	}
}
