package store

import (
	"database/sql"
	"encoding/json"
	"testing"
)

func TestSafeMirrorRowKeyRedactsSensitivePrimaryKey(t *testing.T) {
	table, ok := mirrorTable("partial_sessions")
	if !ok {
		t.Fatal("partial_sessions missing from catalog")
	}
	got := safeMirrorRowKey(table, json.RawMessage(`"secret-token-hash"`))
	if string(got) != `"[redacted]"` {
		t.Fatalf("safe key = %s, want redacted", got)
	}
}

func TestSafeMirrorRowKeyPreservesNonSensitiveKey(t *testing.T) {
	table, ok := mirrorTable("users")
	if !ok {
		t.Fatal("users missing from catalog")
	}
	got := safeMirrorRowKey(table, json.RawMessage(`{"id":42}`))
	if string(got) != `{"id":42}` {
		t.Fatalf("safe key = %s, want original key", got)
	}
}

func TestJournalUpdatedAtUsesCatalogColumn(t *testing.T) {
	table, ok := mirrorTable("users")
	if !ok {
		t.Fatal("users missing from catalog")
	}
	got := journalUpdatedAt(table, MirrorJournalEntry{RowData: json.RawMessage(`{"updated_at":"2025-01-02T03:04:05Z","email":"private"}`)})
	want := sql.NullString{String: "2025-01-02T03:04:05Z", Valid: true}
	if got != want {
		t.Fatalf("journal updated_at = %#v, want %#v", got, want)
	}
}

func TestJournalUpdatedAtIsAbsentForUnversionedTable(t *testing.T) {
	table, ok := mirrorTable("sessions")
	if !ok {
		t.Fatal("sessions missing from catalog")
	}
	got := journalUpdatedAt(table, MirrorJournalEntry{RowData: json.RawMessage(`{"id":"x"}`)})
	if got.Valid {
		t.Fatalf("unversioned table returned updated_at %#v", got)
	}
}
