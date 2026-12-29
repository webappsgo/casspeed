package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/server/model"
)

func TestParseStoredTimestampBoundaries(t *testing.T) {
	t.Parallel()

	fixtures := []struct {
		value string
		epoch int64
	}{
		{value: "2038-01-19T03:14:07Z", epoch: 2147483647},
		{value: "2038-01-19T03:14:08Z", epoch: 2147483648},
		{value: "2040-01-01T00:00:00Z", epoch: 2208988800},
		{value: "9999-12-31T23:59:59Z", epoch: 253402300799},
	}
	for _, fixture := range fixtures {
		fixture := fixture
		t.Run(fixture.value, func(t *testing.T) {
			t.Parallel()
			parsed, err := parseStoredTimestamp(fixture.value)
			if err != nil {
				t.Fatalf("parse timestamp: %v", err)
			}
			if got := parsed.UTC().Unix(); got != fixture.epoch {
				t.Fatalf("parsed Unix seconds = %d, want %d", got, fixture.epoch)
			}
			encoded := parsed.UTC().Format(time.RFC3339)
			if encoded != fixture.value {
				t.Fatalf("RFC 3339 round trip = %q, want %q", encoded, fixture.value)
			}
		})
	}
}

func TestSchemaTextTimestampColumnsRoundTripBoundaries(t *testing.T) {
	t.Parallel()

	fixtures := []struct {
		value string
		epoch int64
	}{
		{value: "2038-01-19T03:14:07Z", epoch: 2147483647},
		{value: "2038-01-19T03:14:08Z", epoch: 2147483648},
		{value: "2040-01-01T00:00:00Z", epoch: 2208988800},
		{value: "9999-12-31T23:59:59Z", epoch: 253402300799},
	}
	ctx := context.Background()
	store := newTestStore(t)
	user := &model.User{Username: "timestamp-owner", Email: "timestamp-owner@example.test", PasswordHash: "hash", Source: "local"}
	if err := store.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	assertTextColumn(t, store.db.DB, "user_consents", "occurred_at")
	assertTextColumn(t, store.server().DB, "app_secrets", "updated_at")
	assertTextColumn(t, store.server().DB, "app_secret_revocations", "revoked_at")
	for _, fixture := range fixtures {
		instant, err := time.Parse(time.RFC3339, fixture.value)
		if err != nil {
			t.Fatal(err)
		}
		record := UserConsentRecord{Category: "preferences", Granted: true, PolicyVersion: "timestamp-test", Source: "account_update", OccurredAt: instant}
		if err := store.AppendUserConsents(ctx, model.UserIDString(user.ID), []UserConsentRecord{record}); err != nil {
			t.Fatal(err)
		}
		records, err := store.ListUserConsents(ctx, model.UserIDString(user.ID))
		if err != nil || len(records) == 0 {
			t.Fatalf("list text timestamp %q: records=%d err=%v", fixture.value, len(records), err)
		}
		got := records[0].OccurredAt.UTC()
		if got.Unix() != fixture.epoch || got.Format(time.RFC3339) != fixture.value {
			t.Fatalf("consent timestamp round trip = %q, want %q", got.Format(time.RFC3339), fixture.value)
		}
		name := "timestamp-test-" + fixture.value
		if _, err := store.server().ExecContext(ctx, `INSERT INTO app_secret_revocations(name,version,node_id,revoked_at) VALUES(?,1,?,?)`, name, name, fixture.value); err != nil {
			t.Fatal(err)
		}
		var revokedAt string
		if err := store.server().QueryRowContext(ctx, `SELECT revoked_at FROM app_secret_revocations WHERE name=?`, name).Scan(&revokedAt); err != nil {
			t.Fatal(err)
		}
		parsedRevocation, err := parseStoredTimestamp(revokedAt)
		if err != nil || parsedRevocation.UTC().Unix() != fixture.epoch {
			t.Fatalf("revocation timestamp round trip = %q, %v", revokedAt, err)
		}
	}

	scheduler, err := NewSchedulerSQLiteStore(filepath.Join(t.TempDir(), "scheduler.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = scheduler.Close() })
	assertTextColumn(t, scheduler.db.DB, "app_secrets", "updated_at")
	for index, fixture := range fixtures {
		if _, err := scheduler.db.ExecContext(ctx, `INSERT INTO app_secrets(name,value,version,updated_at) VALUES(?,?,1,?)`, "timestamp-test-"+fixture.value, "value", fixture.value); err != nil {
			t.Fatal(err)
		}
		var storedAt string
		if err := scheduler.db.QueryRowContext(ctx, `SELECT updated_at FROM app_secrets WHERE name=?`, "timestamp-test-"+fixture.value).Scan(&storedAt); err != nil {
			t.Fatal(err)
		}
		parsed, err := parseStoredTimestamp(storedAt)
		if err != nil || parsed.UTC().Unix() != fixture.epoch {
			t.Fatalf("scheduler secret timestamp %d = %q, %v", index, storedAt, err)
		}
	}

	mirror := openTestRemoteMirror(t)
	assertTextColumn(t, mirror.DB(), "cache_meta", "synced_at")
	assertTextColumn(t, mirror.DB(), "mirror_journal", "base_updated_at")
	assertTextColumn(t, mirror.DB(), "mirror_journal", "written_at")
	for index, fixture := range fixtures {
		instant, err := time.Parse(time.RFC3339, fixture.value)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := mirror.DB().ExecContext(ctx, `INSERT INTO cache_meta(table_name,synced_at) VALUES(?,?) ON CONFLICT(table_name) DO UPDATE SET synced_at=excluded.synced_at`, "devices", fixture.value); err != nil {
			t.Fatal(err)
		}
		meta, ok, err := mirror.Meta(ctx, "devices")
		if err != nil || !ok || meta.SyncedAt.UTC().Unix() != fixture.epoch {
			t.Fatalf("mirror metadata timestamp %q: %#v, %t, %v", fixture.value, meta, ok, err)
		}
		entry := MirrorJournalEntry{
			TableName:     "devices",
			RowKey:        json.RawMessage(`{"id":"timestamp-test"}`),
			Operation:     "insert",
			RowData:       json.RawMessage(`{"id":"timestamp-test"}`),
			BaseUpdatedAt: sql.NullString{String: fixture.value, Valid: true},
			WrittenAt:     instant,
		}
		if err := mirror.WithJournaledWrite(ctx, func(*sql.Tx) error { return nil }, []MirrorJournalEntry{entry}); err != nil {
			t.Fatal(err)
		}
		entries, err := mirror.Journal(ctx, index+1)
		if err != nil || len(entries) != index+1 {
			t.Fatalf("read mirror journal boundary %q: entries=%d err=%v", fixture.value, len(entries), err)
		}
		got := entries[index]
		if got.WrittenAt.UTC().Unix() != fixture.epoch || got.WrittenAt.UTC().Format(time.RFC3339) != fixture.value {
			t.Fatalf("journal timestamp round trip = %q, want %q", got.WrittenAt.UTC().Format(time.RFC3339), fixture.value)
		}
		parsedBase, err := parseStoredTimestamp(got.BaseUpdatedAt.String)
		if !got.BaseUpdatedAt.Valid || err != nil || parsedBase.UTC().Unix() != fixture.epoch {
			t.Fatalf("journal base timestamp round trip = %q, %v", got.BaseUpdatedAt.String, err)
		}
	}
}

func assertTextColumn(t *testing.T, db *sql.DB, table, column string) {
	t.Helper()

	rows, err := db.Query(`PRAGMA table_info("` + table + `")`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var ordinal, notNull, primary int
		var name, declaredType string
		var defaultValue sql.NullString
		if err := rows.Scan(&ordinal, &name, &declaredType, &notNull, &defaultValue, &primary); err != nil {
			t.Fatal(err)
		}
		if name == column {
			if declaredType != "TEXT" {
				t.Fatalf("%s.%s type = %q, want TEXT", table, column, declaredType)
			}
			if defaultValue.Valid {
				t.Fatalf("%s.%s has SQL default %q", table, column, defaultValue.String)
			}
			return
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	t.Fatalf("schema column %s.%s is missing", table, column)
}

func TestEnsureSQLiteAppSecretsTextSchemaPreservesLegacyRows(t *testing.T) {
	database, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	if _, err := database.Exec(`CREATE TABLE app_secrets(name TEXT PRIMARY KEY,value TEXT NOT NULL,version INTEGER NOT NULL DEFAULT 1,updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Exec(`INSERT INTO app_secrets(name,value,version,updated_at) VALUES('legacy','preserved',4,'2040-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	if err := ensureSQLiteAppSecretsTextSchema(&instrumentedDB{DB: database}); err != nil {
		t.Fatal(err)
	}
	assertTextColumn(t, database, "app_secrets", "updated_at")
	var value, updatedAt string
	var version int
	if err := database.QueryRow(`SELECT value,version,updated_at FROM app_secrets WHERE name='legacy'`).Scan(&value, &version, &updatedAt); err != nil {
		t.Fatal(err)
	}
	if value != "preserved" || version != 4 || updatedAt != "2040-01-01T00:00:00Z" {
		t.Fatalf("legacy app secret changed during text schema conversion: %q %d %q", value, version, updatedAt)
	}
}
