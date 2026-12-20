package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRemoteMirrorMetadataAndFreshness(t *testing.T) {
	ctx := context.Background()
	mirror := openTestRemoteMirror(t)
	if _, err := mirror.DB().Exec(`CREATE TABLE users(id TEXT PRIMARY KEY, updated_at TEXT, password_hash TEXT)`); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	if err := mirror.ReplaceSnapshot(ctx, MirrorSnapshot{TableName: "users", SyncedAt: now, Watermark: sql.NullString{String: "2026-12-04T11:59:00Z", Valid: true}, Rows: []MirrorRow{{Columns: []string{"id", "updated_at", "password_hash"}, Values: []any{"u1", "2026-12-04T11:59:00Z", "hash"}}}}); err != nil {
		t.Fatal(err)
	}
	meta, ok, err := mirror.Meta(ctx, "users")
	if err != nil || !ok || !meta.SyncedAt.Equal(now) || !meta.Watermark.Valid {
		t.Fatalf("metadata = %#v, %v, %v", meta, ok, err)
	}
	fresh, err := mirror.Fresh(ctx, "users", now.Add(time.Minute), time.Hour)
	if err != nil || !fresh {
		t.Fatalf("fresh = %v, %v", fresh, err)
	}
	fresh, err = mirror.Fresh(ctx, "users", now.Add(2*time.Hour), time.Hour)
	if err != nil || fresh {
		t.Fatalf("stale fresh = %v, %v", fresh, err)
	}
	if _, ok, err := mirror.Meta(ctx, "devices"); err != nil || ok {
		t.Fatalf("unsynced metadata = %v, %v", ok, err)
	}
}

func TestRemoteMirrorSnapshotReplacementIsAtomic(t *testing.T) {
	ctx := context.Background()
	mirror := openTestRemoteMirror(t)
	if _, err := mirror.DB().Exec(`CREATE TABLE devices(id TEXT PRIMARY KEY, name TEXT)`); err != nil {
		t.Fatal(err)
	}
	first := MirrorSnapshot{TableName: "devices", SyncedAt: time.Now().UTC(), Rows: []MirrorRow{{Columns: []string{"id", "name"}, Values: []any{"old", "old"}}}}
	if err := mirror.ReplaceSnapshot(ctx, first); err != nil {
		t.Fatal(err)
	}
	bad := MirrorSnapshot{TableName: "devices", SyncedAt: time.Now().UTC(), Rows: []MirrorRow{{Columns: []string{"id", "name"}, Values: []any{"new", "new"}}, {Columns: []string{"id"}, Values: []any{"broken"}}}}
	if err := mirror.ReplaceSnapshot(ctx, bad); err == nil {
		t.Fatal("expected invalid batch failure")
	}
	var id string
	if err := mirror.DB().QueryRow(`SELECT id FROM devices`).Scan(&id); err != nil || id != "old" {
		t.Fatalf("snapshot changed after rollback: %q, %v", id, err)
	}
}

func TestRemoteMirrorJournalAtomicityOrderAndAck(t *testing.T) {
	ctx := context.Background()
	mirror := openTestRemoteMirror(t)
	if _, err := mirror.DB().Exec(`CREATE TABLE users(id TEXT PRIMARY KEY, updated_at TEXT)`); err != nil {
		t.Fatal(err)
	}
	key := json.RawMessage(`{"id":"u1"}`)
	data := json.RawMessage(`{"id":"u1","updated_at":"2026-12-04T12:00:00Z"}`)
	write := func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO users(id,updated_at) VALUES(?,?)`, "u1", "2026-12-04T12:00:00Z")
		return err
	}
	entry := MirrorJournalEntry{TableName: "users", RowKey: key, Operation: "insert", RowData: data, WrittenAt: time.Now().UTC()}
	if err := mirror.WithJournaledWrite(ctx, write, []MirrorJournalEntry{entry}); err != nil {
		t.Fatal(err)
	}
	entry.Operation = "update"
	entry.BaseRow = json.RawMessage(`{"id":"u1","updated_at":"2026-12-04T12:00:00Z"}`)
	if err := mirror.WithJournaledWrite(ctx, func(tx *sql.Tx) error { return nil }, []MirrorJournalEntry{entry}); err != nil {
		t.Fatal(err)
	}
	entries, err := mirror.Journal(ctx, 10)
	if err != nil || len(entries) != 2 || entries[0].Seq >= entries[1].Seq {
		t.Fatalf("journal order = %#v, %v", entries, err)
	}
	if err := mirror.AckJournal(ctx, entries[0].Seq); err != nil {
		t.Fatal(err)
	}
	if err := mirror.AckJournal(ctx, entries[0].Seq); err == nil {
		t.Fatal("acknowledging a missing entry succeeded")
	}
	count, err := mirror.JournalCount(ctx)
	if err != nil || count != 1 {
		t.Fatalf("journal count = %d, %v", count, err)
	}
	if err := mirror.WithJournaledWrite(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO users(id,updated_at) VALUES(?,?)`, "u2", "now")
		return err
	}, []MirrorJournalEntry{{TableName: "missing", RowKey: key, Operation: "insert", RowData: data}}); err == nil {
		t.Fatal("invalid table journal unexpectedly succeeded")
	}
	var rows int
	if err := mirror.DB().QueryRow(`SELECT count(*) FROM users WHERE id='u2'`).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("uncommitted row remains: %d, %v", rows, err)
	}
}

func TestRemoteMirrorReplayComparesBaseRowsWithoutUpdatedAt(t *testing.T) {
	ctx := context.Background()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if _, err := db.Exec(`CREATE TABLE devices(id TEXT PRIMARY KEY, name TEXT, active INTEGER)`); err != nil {
		t.Fatal(err)
	}
	adapter := &SQLRemoteMirrorAdapter{db: db, driver: "libsql"}
	table, _ := mirrorTable("devices")
	if _, err := db.Exec(`INSERT INTO devices(id,name,active) VALUES(?,?,?)`, "node-1", "edge", 1); err != nil {
		t.Fatal(err)
	}
	entry := MirrorJournalEntry{
		TableName: "devices", RowKey: json.RawMessage(`{"id":"node-1"}`),
		Operation: "update", RowData: json.RawMessage(`{"id":"node-1","name":"edge-renamed","active":1}`),
		BaseRow: json.RawMessage(`{"id":"node-1","name":"edge","active":1}`),
	}
	applied, _, err := adapter.ReplayJournal(ctx, table, entry)
	if err != nil || !applied {
		t.Fatalf("matching base row replay = %t, %v; want applied", applied, err)
	}
	var name string
	if err := db.QueryRow(`SELECT name FROM devices WHERE id=?`, "node-1").Scan(&name); err != nil || name != "edge-renamed" {
		t.Fatalf("replayed name = %q, %v", name, err)
	}
	entry.BaseRow = json.RawMessage(`{"id":"node-1","name":"old-value","active":1}`)
	entry.RowData = json.RawMessage(`{"id":"node-1","name":"journal-value","active":1}`)
	applied, _, err = adapter.ReplayJournal(ctx, table, entry)
	if err != nil || applied {
		t.Fatalf("conflicting base row replay = %t, %v; want preserved conflict", applied, err)
	}
	if err := db.QueryRow(`SELECT name FROM devices WHERE id=?`, "node-1").Scan(&name); err != nil || name != "edge-renamed" {
		t.Fatalf("conflict overwrote authoritative value: %q, %v", name, err)
	}
	entry.Operation = "delete"
	entry.BaseRow = json.RawMessage(`{"id":"node-1","name":"edge-renamed","active":1}`)
	entry.RowData = json.RawMessage(`{}`)
	applied, _, err = adapter.ReplayJournal(ctx, table, entry)
	if err != nil || !applied {
		t.Fatalf("matching delete replay = %t, %v; want deleted", applied, err)
	}
}

func TestOpenRemoteMirrorUsesPrivatePermissions(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "nested", "cache.db")
	mirror, err := OpenRemoteMirror(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mirror.Close() }()
	file, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if file.Mode().Perm() != 0600 {
		t.Fatalf("mirror file mode = %o", file.Mode().Perm())
	}
	dir, err := os.Stat(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if dir.Mode().Perm() != 0700 {
		t.Fatalf("mirror directory mode = %o", dir.Mode().Perm())
	}
	if _, err := OpenRemoteMirror(context.Background(), filepath.Join(root, "link.db")); err != nil {
		t.Fatal(err)
	}
}

func openTestRemoteMirror(t *testing.T) *RemoteMirror {
	t.Helper()
	path := filepath.Join(t.TempDir(), "cache.db")
	mirror, err := OpenRemoteMirror(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mirror.Close() })
	return mirror
}
