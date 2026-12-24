package server

import (
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/logging"
	"github.com/casapps/casspeed/src/server/store"
)

func TestRotateEncryptionKeyMigratesDNSAndBackupSecrets(t *testing.T) {
	configDir := t.TempDir()
	databaseDir := t.TempDir()
	dataDir := t.TempDir()
	secretsPath := filepath.Join(configDir, "secrets.yml")
	oldKey := []byte("0123456789abcdef0123456789abcdef")
	secrets := []byte("security:\n  encryption_key: " + base64.StdEncoding.EncodeToString(oldKey) + "\n  encryption_key_version: 7\n")
	if err := os.WriteFile(secretsPath, secrets, 0600); err != nil {
		t.Fatal(err)
	}
	credentials, err := encryptACMEDNSCredentials(oldKey, map[string]string{"CF_DNS_API_TOKEN": "rotation-test-token"})
	if err != nil {
		t.Fatal(err)
	}
	if err := config.SaveEncryptedACMEDNSCredentials(secretsPath, oldKey, credentials); err != nil {
		t.Fatal(err)
	}
	if err := config.SaveBackupEncryptionPassword(secretsPath, oldKey, "scheduled-backup-password"); err != nil {
		t.Fatal(err)
	}
	database, err := store.NewSQLiteStore(filepath.Join(databaseDir, "users.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	logger, err := logging.New(filepath.Join(configDir, "logs"))
	if err != nil {
		t.Fatal(err)
	}
	if err := RotateEncryptionKey(context.Background(), database, secretsPath, dataDir, "cli:root", "local", "scheduled key lifecycle", logger); err != nil {
		t.Fatal(err)
	}
	active, err := config.LoadOrCreateSecrets(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	if active.EncryptionKeyVersion != 8 || string(active.EncryptionKey) == string(oldKey) {
		t.Fatalf("active key version/value = %d/%x; want version 8 and a new key", active.EncryptionKeyVersion, active.EncryptionKey)
	}
	activeFile, err := readEncryptionKeyFile(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	if rotatedAt, ok := activeFile.security["encryption_key_rotated_at"].(string); !ok || rotatedAt == "" {
		t.Fatalf("active encryption key has no rotation timestamp: %#v", activeFile.security["encryption_key_rotated_at"])
	}
	storedCredentials, err := config.LoadEncryptedACMEDNSCredentials(secretsPath, active.EncryptionKey)
	if err != nil {
		t.Fatal(err)
	}
	if value, err := decryptACMEDNSCredential(active.EncryptionKey, storedCredentials["CF_DNS_API_TOKEN"]); err != nil || value != "rotation-test-token" {
		t.Fatalf("DNS credential after rotation = %q, err=%v", value, err)
	}
	if active.BackupPasswordUnreadable || active.BackupEncryptionPassword != "scheduled-backup-password" {
		t.Fatalf("scheduled backup password after rotation unreadable=%t value=%q", active.BackupPasswordUnreadable, active.BackupEncryptionPassword)
	}
	wrapped, until, found, err := database.GetEncryptionKeyRotation(context.Background())
	if err != nil || !found || !until.After(time.Now()) {
		t.Fatalf("previous key rotation state found=%t until=%s err=%v", found, until, err)
	}
	intent, intentFound, err := database.GetEncryptionKeyRotationAuditIntent(context.Background())
	if err != nil || intentFound {
		t.Fatalf("completed rotation audit intent found=%t err=%v", intentFound, err)
	}
	if intent.Actor != "" {
		t.Fatalf("cleared rotation intent was returned: %#v", intent)
	}
	auditLog, err := os.ReadFile(filepath.Join(configDir, "logs", "audit.log"))
	if err != nil || !strings.Contains(string(auditLog), "security.encryption_key_rotated") || !strings.Contains(string(auditLog), "scheduled key lifecycle") {
		t.Fatalf("rotation audit event missing: %s err=%v", auditLog, err)
	}
	previous, err := unwrapPreviousEncryptionKey(wrapped, active.EncryptionKey)
	if err != nil || string(previous) != string(oldKey) {
		t.Fatalf("wrapped previous key = %x, err=%v", previous, err)
	}
	if err := RotateEncryptionKey(context.Background(), database, secretsPath, dataDir, "cli:root", "local", "second rotation refused", nil); err == nil {
		t.Fatal("second rotation inside grace period was accepted")
	}
}

func TestRecoverStagedEncryptionKeyRotation(t *testing.T) {
	configDir := t.TempDir()
	databaseDir := t.TempDir()
	dataDir := t.TempDir()
	secretsPath := filepath.Join(configDir, "secrets.yml")
	oldKey := []byte("0123456789abcdef0123456789abcdef")
	newKey := []byte("abcdef0123456789abcdef0123456789")
	if err := os.WriteFile(secretsPath, []byte("security:\n  encryption_key: "+base64.StdEncoding.EncodeToString(oldKey)+"\n  encryption_key_version: 1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := stageEncryptionKey(secretsPath, oldKey, newKey, 2); err != nil {
		t.Fatal(err)
	}
	database, err := store.NewSQLiteStore(filepath.Join(databaseDir, "users.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	logger, err := logging.New(filepath.Join(configDir, "logs"))
	if err != nil {
		t.Fatal(err)
	}
	previous, until, err := recoverEncryptionKeyRotation(context.Background(), secretsPath, dataDir, database, logger)
	if err != nil || string(previous) != string(oldKey) || !until.After(time.Now()) {
		t.Fatalf("staged recovery previous=%x until=%s err=%v", previous, until, err)
	}
	active, err := readEncryptionKeyFile(secretsPath)
	if err != nil || string(active.key) != string(newKey) || active.version != 2 {
		t.Fatalf("recovered active key=%x version=%d err=%v", active.key, active.version, err)
	}
	if rotatedAt, ok := active.security["encryption_key_rotated_at"].(string); !ok || rotatedAt == "" {
		t.Fatalf("recovered key has no rotation timestamp: %#v", active.security["encryption_key_rotated_at"])
	}
	if _, found, err := database.GetEncryptionKeyRotationAuditIntent(context.Background()); err != nil || found {
		t.Fatalf("recovered audit intent found=%t err=%v", found, err)
	}
	auditLog, err := os.ReadFile(filepath.Join(configDir, "logs", "audit.log"))
	if err != nil || !strings.Contains(string(auditLog), `"recovered":true`) {
		t.Fatalf("recovered rotation audit event missing recovery marker: %s err=%v", auditLog, err)
	}
	if _, err := os.Stat(secretsPath + ".new"); !os.IsNotExist(err) {
		t.Fatalf("staged file remains after recovery: %v", err)
	}
}
