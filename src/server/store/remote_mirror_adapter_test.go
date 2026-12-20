package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"testing"
)

func TestSQLRemoteMirrorAdapterTableNamesUseCatalogMapping(t *testing.T) {
	adapter := &SQLRemoteMirrorAdapter{driver: "postgres"}
	table, ok := mirrorTable("users")
	if !ok {
		t.Fatal("users missing from mirror catalog")
	}
	got, err := adapter.tableName(table)
	if err != nil {
		t.Fatal(err)
	}
	if got != `"usr_users"` {
		t.Fatalf("table name = %s, want usr_users", got)
	}
}

func TestSQLRemoteMirrorAdapterQuotesAndPlaceholdersByDriver(t *testing.T) {
	cases := []struct{ driver, identifier, placeholder string }{
		{"postgres", `"updated_at"`, "$2"},
		{"mysql", "`updated_at`", "?"},
		{"mssql", `"updated_at"`, "@p2"},
	}
	for _, test := range cases {
		t.Run(test.driver, func(t *testing.T) {
			adapter := &SQLRemoteMirrorAdapter{driver: test.driver}
			if got := adapter.quote("updated_at"); got != test.identifier {
				t.Fatalf("quoted identifier = %s, want %s", got, test.identifier)
			}
			if got := adapter.placeholder(2); got != test.placeholder {
				t.Fatalf("placeholder = %s, want %s", got, test.placeholder)
			}
		})
	}
}

func TestDecodeMirrorObjectPreservesIntegerPrecision(t *testing.T) {
	got, err := decodeMirrorObject(json.RawMessage(`{"id":9007199254740993,"nested":{"ok":true}}`))
	if err != nil {
		t.Fatal(err)
	}
	value := normalizeJournalValue(got["id"])
	if value != int64(9007199254740993) {
		t.Fatalf("id = %#v, want exact int64", value)
	}
	if encoded := normalizeJournalValue(got["nested"]); encoded != `{"ok":true}` {
		t.Fatalf("nested JSON = %#v", encoded)
	}
}

func TestSQLRemoteMirrorAdapterRejectsUnversionedUpdate(t *testing.T) {
	table, ok := mirrorTable("sessions")
	if !ok {
		t.Fatal("sessions missing from mirror catalog")
	}
	adapter := &SQLRemoteMirrorAdapter{}
	_, _, err := adapter.ReplayJournal(context.Background(), table, MirrorJournalEntry{TableName: table.Name, Operation: "update", RowKey: json.RawMessage(`{"id":"s"}`), RowData: json.RawMessage(`{"id":"s"}`), BaseUpdatedAt: sql.NullString{}})
	if err == nil {
		t.Fatal("expected unversioned update to be rejected")
	}
}

func TestSQLRemoteMirrorAdapterLibSQLUsesUnprefixedCatalogName(t *testing.T) {
	adapter := &SQLRemoteMirrorAdapter{driver: "libsql"}
	table, ok := mirrorTable("users")
	if !ok {
		t.Fatal("users missing from mirror catalog")
	}
	got, err := adapter.tableName(table)
	if err != nil {
		t.Fatal(err)
	}
	if got != `"users"` {
		t.Fatalf("table name = %s, want unprefixed users", got)
	}
	if got := adapter.placeholder(2); got != "?" {
		t.Fatalf("placeholder = %s, want ?", got)
	}
}
