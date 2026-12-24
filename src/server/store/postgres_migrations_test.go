package store

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

func TestPostgresLegacyTokenHash(t *testing.T) {
	raw := "legacy-secret-token"
	hash, prefix, err := postgresLegacyTokenHash(raw)
	if err != nil {
		t.Fatalf("hash legacy token: %v", err)
	}
	digest := sha256.Sum256([]byte(raw))
	if want := hex.EncodeToString(digest[:]); hash != want {
		t.Fatalf("token hash = %q, want %q", hash, want)
	}
	if prefix != raw[:8] {
		t.Fatalf("token prefix = %q, want %q", prefix, raw[:8])
	}
	if _, _, err := postgresLegacyTokenHash(""); err == nil {
		t.Fatal("empty legacy token should be rejected")
	}
}

func TestPostgresSessionIDHashDetection(t *testing.T) {
	if !postgresSessionIDNeedsHash("raw-session-id") {
		t.Fatal("raw session identifier should be hashed")
	}
	if postgresSessionIDNeedsHash("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef") {
		t.Fatal("64-character hexadecimal session identifier should be treated as already hashed")
	}
	if !postgresSessionIDNeedsHash("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdeg") {
		t.Fatal("non-hexadecimal session identifier should be hashed")
	}
}

func TestPostgresHistoricalTablesUseRemotePrefixes(t *testing.T) {
	for _, table := range []string{"users", "sessions", "api_tokens", "email_verifications", "user_data_requests", "user_preferences", "passkeys", "totp_secrets", "reauth_proofs"} {
		if name := postgresRemoteTableName(table); len(name) < 4 || name[:4] != "usr_" {
			t.Errorf("table %q maps to %q, want usr_ prefix", table, name)
		}
	}
	for _, table := range []string{"app_secrets", "scheduler_history", "audit_log"} {
		if name := postgresRemoteTableName(table); len(name) < 4 || name[:4] != "srv_" {
			t.Errorf("table %q maps to %q, want srv_ prefix", table, name)
		}
	}
}

func TestPostgresUserDataClaimColumnsAreAdditive(t *testing.T) {
	want := map[string]bool{"claimed_at": false, "claimed_by": false, "attempts": false}
	for _, migration := range postgresAdditiveColumns {
		if migration.table == "user_data_requests" {
			if _, ok := want[migration.name]; ok {
				want[migration.name] = true
			}
		}
	}
	for column, found := range want {
		if !found {
			t.Errorf("PostgreSQL additive migration omits user_data_requests.%s", column)
		}
	}
}

func TestPostgresUserReferenceMigrationKeepsStoredTextKeyType(t *testing.T) {
	statement := postgresUserReferenceTypeSQL("usr_sessions", "user_id", "text")
	for _, expected := range []string{"ALTER TABLE \"usr_sessions\"", `"user_id" TYPE text`, `USING "user_id"::text`} {
		if !strings.Contains(statement, expected) {
			t.Errorf("reference migration statement %q does not contain %q", statement, expected)
		}
	}
	if strings.Contains(strings.ToLower(statement), "bigint") {
		t.Fatalf("reference migration changed the stored text key type: %q", statement)
	}
}

func TestPostgresSchemaStatementsDeferIndexesUntilAfterAdditiveColumns(t *testing.T) {
	schema := `CREATE UNIQUE INDEX IF NOT EXISTS idx_admin_sessions_idp ON admin_sessions(saml_session_index); CREATE TABLE IF NOT EXISTS admin_sessions(id INTEGER PRIMARY KEY,admin_id INTEGER NOT NULL); CREATE TABLE IF NOT EXISTS admin_api_tokens(id INTEGER PRIMARY KEY,admin_id INTEGER NOT NULL);`
	tables, indexes, other := postgresSchemaStatementsByPhase(schema)
	if len(tables) != 2 || len(indexes) != 1 || len(other) != 0 {
		t.Fatalf("schema phases = tables %d, indexes %d, other %d; want 2, 1, 0", len(tables), len(indexes), len(other))
	}
	if !strings.Contains(tables[0], "admin_sessions") || !strings.Contains(indexes[0], "saml_session_index") {
		t.Fatalf("schema statements were not classified into table and index phases: %#v / %#v", tables, indexes)
	}
	deferred := false
	for _, column := range postgresAdditiveColumns {
		if column.table == "admin_sessions" && column.name == "saml_session_index" {
			deferred = true
		}
	}
	if !deferred {
		t.Fatal("previous-release admin_sessions upgrade does not add saml_session_index before the base index phase")
	}
}

func TestPostgresClusterJoinHostnameColumnsAreAdditive(t *testing.T) {
	want := map[string]bool{"hostname": false, "label": false}
	for _, migration := range postgresAdditiveColumns {
		if migration.table == "cluster_join_tokens" {
			if _, ok := want[migration.name]; ok {
				want[migration.name] = true
			}
		}
	}
	for column, found := range want {
		if !found {
			t.Errorf("PostgreSQL additive migration omits cluster_join_tokens.%s", column)
		}
	}
}
