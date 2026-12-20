package store

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestServerMetadataTablesAndBackupLifecycle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.db")
	store, err := NewSchedulerSQLiteStore(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	ctx := context.Background()

	audit := AuditMirrorEntry{AuditID: "01JGFJJZ00C3W5VZVTEV2XAX4J", Timestamp: time.Unix(1_765_000_000, 0).UTC(), Level: "security", Category: "auth", Action: "admin.login", ActorType: "admin", ActorID: "7", ActorIP: "192.0.2.4", Details: map[string]any{"method": "password"}, Success: true}
	if err := store.InsertAuditMirror(ctx, audit); err != nil {
		t.Fatalf("insert audit mirror: %v", err)
	}
	var count int
	var details string
	if err := store.db.QueryRowContext(ctx, `SELECT COUNT(*), MAX(details) FROM audit_log WHERE category=? AND action=? AND actor_id=?`, audit.Category, audit.Action, audit.ActorID).Scan(&count, &details); err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal([]byte(details), &fields); err != nil || fields["audit_id"] != audit.AuditID || fields["method"] != "password" || count != 1 {
		t.Fatalf("audit mirror = count %d fields %#v err %v", count, fields, err)
	}

	filename := "casspeed_backup_2026-12-02.tar.gz"
	backupPath := filepath.Join(t.TempDir(), filename)
	if err := os.WriteFile(backupPath, []byte("verified archive bytes"), 0600); err != nil {
		t.Fatal(err)
	}
	metadata := BackupMetadata{Filename: filename, Filepath: backupPath, SizeBytes: int64(len("verified archive bytes")), Type: "manual", CreatedAt: time.Unix(1_765_000_100, 0), Checksum: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", Notes: "operator requested"}
	if err := store.SaveBackupMetadata(ctx, metadata); err != nil {
		t.Fatalf("save backup metadata: %v", err)
	}
	records, err := store.ListBackupMetadata(ctx, 10)
	if err != nil || len(records) != 1 || records[0].Filename != filename || records[0].Filepath != backupPath || records[0].Checksum != metadata.Checksum || records[0].Type != "manual" {
		t.Fatalf("listed backup metadata = %#v, err %v", records, err)
	}
	metadata.Type = "auto"
	if err := store.SaveBackupMetadata(ctx, metadata); err != nil {
		t.Fatalf("update backup metadata: %v", err)
	}
	records, err = store.ListBackupMetadata(ctx, 10)
	if err != nil || len(records) != 1 || records[0].Type != "auto" {
		t.Fatalf("upserted backup metadata = %#v, err %v", records, err)
	}
	if err := store.DeleteBackupMetadata(ctx, filename); err != nil {
		t.Fatalf("delete backup metadata: %v", err)
	}
	records, err = store.ListBackupMetadata(ctx, 10)
	if err != nil || len(records) != 0 {
		t.Fatalf("backup metadata after delete = %#v, err %v", records, err)
	}
}

func TestServerMetadataRejectsInvalidBackupRecords(t *testing.T) {
	store, err := NewSchedulerSQLiteStore(filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	ctx := context.Background()
	for _, record := range []BackupMetadata{
		{Filename: "../backup.tar.gz", Filepath: "/tmp/backup.tar.gz", Type: "manual"},
		{Filename: "backup.tar.gz", Filepath: "relative/backup.tar.gz", Type: "manual"},
		{Filename: "backup.tar.gz", Filepath: "/tmp/backup.tar.gz", Type: "other"},
		{Filename: "backup.tar.gz", Filepath: "/tmp/backup.tar.gz", Type: "manual", Checksum: "not-a-checksum"},
	} {
		if err := store.SaveBackupMetadata(ctx, record); err == nil {
			t.Errorf("invalid backup metadata accepted: %#v", record)
		}
	}
	if err := store.DeleteBackupMetadata(ctx, "../backup.tar.gz"); err == nil {
		t.Fatal("path traversal backup filename was accepted")
	}
	if _, err := store.ListBackupMetadata(ctx, 0); err == nil {
		t.Fatal("invalid backup metadata limit was accepted")
	}
}
