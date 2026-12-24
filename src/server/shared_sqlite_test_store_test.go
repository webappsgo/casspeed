package server

import (
	"database/sql"
	"testing"

	"github.com/casapps/casspeed/src/server/store"
)

func newSharedSQLiteTestStore(t *testing.T, path string) *store.SQLiteStore {
	t.Helper()
	database, err := store.NewSQLiteStore(path)
	if err != nil {
		t.Fatal(err)
	}
	statements := []string{
		`CREATE TABLE config (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_by TEXT NOT NULL DEFAULT 'admin', updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, revision INTEGER NOT NULL DEFAULT 1)`,
		`CREATE TABLE config_meta (id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER NOT NULL DEFAULT 0, updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
		`INSERT INTO config_meta(id,version) VALUES(1,0)`,
		`CREATE TABLE cluster_nodes (id TEXT PRIMARY KEY, hostname TEXT NOT NULL UNIQUE, ip_address TEXT NOT NULL DEFAULT '', public_url TEXT NOT NULL DEFAULT '', display_name TEXT NOT NULL DEFAULT '', version TEXT NOT NULL DEFAULT '', commit_hash TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'healthy', last_heartbeat TIMESTAMP NOT NULL, joined_at TIMESTAMP NOT NULL, system_info TEXT NOT NULL DEFAULT '{}', installation_secret_version INTEGER NOT NULL DEFAULT 0, server_security_encryption_key_version INTEGER NOT NULL DEFAULT 0, cookie_signing_key_version INTEGER NOT NULL DEFAULT 0, csrf_token_secret_version INTEGER NOT NULL DEFAULT 0, learned_origins_version TIMESTAMP)`,
		`CREATE TABLE cluster_join_tokens (id TEXT PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE, created_by TEXT NOT NULL, hostname TEXT NOT NULL DEFAULT '', label TEXT NOT NULL DEFAULT '', created_at TIMESTAMP NOT NULL, expires_at TIMESTAMP NOT NULL, used_at TIMESTAMP, used_by TEXT, lockout_until TIMESTAMP)`,
		`CREATE UNIQUE INDEX idx_cluster_join_tokens_hostname_active ON cluster_join_tokens(hostname) WHERE used_at IS NULL`,
		`CREATE TABLE cluster_state (key TEXT NOT NULL, value TEXT NOT NULL, node_id TEXT NOT NULL DEFAULT '', updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY(key,node_id))`,
		`CREATE TABLE srv_secrets_meta (id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER NOT NULL DEFAULT 0, updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
		`INSERT INTO srv_secrets_meta(id,version) VALUES(1,0)`,
		`CREATE TABLE srv_secrets (key TEXT PRIMARY KEY, value_enc TEXT NOT NULL, version INTEGER NOT NULL, updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_by TEXT NOT NULL)`,
	}
	for _, statement := range statements {
		if err := database.Write(t.Context(), func(tx *sql.Tx) error { _, err := tx.Exec(statement); return err }); err != nil {
			_ = database.Close()
			t.Fatalf("create shared database test fixture: %v", err)
		}
	}
	t.Cleanup(func() { _ = database.Close() })
	return database
}
