package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/casapps/casspeed/src/server/store"
)

func TestSaveBackupMetadataPersistsVerifiedFileState(t *testing.T) {
	directory := t.TempDir()
	filename := "casspeed_backup_2026-12-02.tar.gz"
	content := []byte("archive content")
	path := filepath.Join(directory, filename)
	if err := os.WriteFile(path, content, 0600); err != nil {
		t.Fatal(err)
	}
	metadataStore, err := store.NewSchedulerSQLiteStore(filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = metadataStore.Close() })
	server := minimalServer()
	server.Config.Runtime.BackupDir = directory
	server.SchedulerStore = metadataStore
	if err := server.saveBackupMetadata(filename, "manual"); err != nil {
		t.Fatalf("save backup metadata: %v", err)
	}
	records, err := metadataStore.ListBackupMetadata(context.Background(), 10)
	wantHash := sha256.Sum256(content)
	if err != nil || len(records) != 1 || records[0].Filename != filename || records[0].Filepath != path || records[0].SizeBytes != int64(len(content)) || records[0].Checksum != hex.EncodeToString(wantHash[:]) || records[0].Type != "manual" {
		t.Fatalf("backup metadata = %#v, err %v", records, err)
	}
	if err := server.removeBackupMetadata(filename); err != nil {
		t.Fatalf("remove backup metadata: %v", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
}

func TestReconcileBackupMetadataImportsAndRemovesStaleRows(t *testing.T) {
	directory := t.TempDir()
	filename := "casspeed_backup_2026-12-02.tar.gz"
	path := filepath.Join(directory, filename)
	if err := os.WriteFile(path, []byte("archive"), 0600); err != nil {
		t.Fatal(err)
	}
	metadataStore, err := store.NewSchedulerSQLiteStore(filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = metadataStore.Close() })
	server := minimalServer()
	server.Config.Runtime.BackupDir = directory
	server.SchedulerStore = metadataStore
	if err := metadataStore.SaveBackupMetadata(context.Background(), store.BackupMetadata{
		Filename: "removed.tar.gz", Filepath: filepath.Join(directory, "removed.tar.gz"), SizeBytes: 1,
	}); err != nil {
		t.Fatal(err)
	}
	if err := server.reconcileBackupMetadata(); err != nil {
		t.Fatalf("reconcile backup metadata: %v", err)
	}
	rows, err := metadataStore.ListBackupMetadata(context.Background(), 10)
	if err != nil || len(rows) != 1 || rows[0].Filename != filename || rows[0].Checksum == "" {
		t.Fatalf("reconciled metadata = %#v, err %v", rows, err)
	}
}
