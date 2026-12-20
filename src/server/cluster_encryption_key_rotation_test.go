package server

import (
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/server/store"
)

type sharedEncryptionRotationTestStore struct {
	*store.SQLiteStore
}

func (sharedEncryptionRotationTestStore) IsSharedClusterStore() bool { return true }

func TestSharedEncryptionKeyRotationConvergesAndRetriesIdempotently(t *testing.T) {
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	ctx := context.Background()
	st := sharedEncryptionRotationTestStore{SQLiteStore: database}
	now := time.Now().UTC().Truncate(time.Second)
	if err := database.UpsertClusterNode(ctx, store.ClusterNode{ID: "node-1", Hostname: "node-1.example.test", Status: "healthy", LastHeartbeat: now, JoinedAt: now}); err != nil {
		t.Fatal(err)
	}
	oldKey := make([]byte, 32)
	newKey := make([]byte, 32)
	for index := range oldKey {
		oldKey[index] = byte(index + 1)
		newKey[index] = byte(255 - index)
	}
	installationSecret, err := database.GetOrCreateAppSecret(ctx, "installation_secret")
	if err != nil {
		t.Fatal(err)
	}
	wrappedCurrent, err := wrapPreviousEncryptionKey(newKey, installationSecret)
	if err != nil {
		t.Fatal(err)
	}
	wrappedPrevious, err := wrapPreviousEncryptionKey(oldKey, newKey)
	if err != nil {
		t.Fatal(err)
	}
	until := now.Add(encryptionKeyGracePeriod)
	if err := database.PublishClusterEncryptionKeyRotation(ctx, store.ClusterEncryptionKeyRotation{
		WrappedCurrentKey: wrappedCurrent, CurrentVersion: 2,
		WrappedPreviousKey: wrappedPrevious, PreviousUntil: until,
	}, now); err != nil {
		t.Fatal(err)
	}
	configDir := t.TempDir()
	secretsPath := filepath.Join(configDir, "secrets.yml")
	contents := "security:\n  encryption_key: " + base64.StdEncoding.EncodeToString(oldKey) + "\n  encryption_key_version: 1\n"
	if err := os.WriteFile(secretsPath, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	dataDir := filepath.Join(configDir, "data")
	previous, previousUntil, err := convergeSharedEncryptionKeyRotation(ctx, st, secretsPath, dataDir)
	if err != nil {
		t.Fatalf("first convergence: %v", err)
	}
	if !equalBytes(previous, oldKey) || !previousUntil.Equal(until) {
		t.Fatalf("previous key/deadline = %x / %s", previous, previousUntil)
	}
	active, err := readEncryptionKeyFile(secretsPath)
	if err != nil || active.version != 2 || !equalBytes(active.key, newKey) {
		t.Fatalf("active key version/value = %d / %x, err=%v", active.version, active.key, err)
	}
	if _, _, err := convergeSharedEncryptionKeyRotation(ctx, st, secretsPath, dataDir); err != nil {
		t.Fatalf("retry convergence after restart: %v", err)
	}
}
