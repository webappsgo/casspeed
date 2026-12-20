package server

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/server/store"
)

type sharedClusterSecretsTestStore struct {
	*store.SQLiteStore
}

func (sharedClusterSecretsTestStore) IsSharedClusterStore() bool { return true }

func TestClusterSecretsSeedLocalChangesAndApplyConflictWinner(t *testing.T) {
	ctx := context.Background()
	database, err := store.NewSQLiteStore(filepath.Join(t.TempDir(), "users.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	shared := sharedClusterSecretsTestStore{SQLiteStore: database}
	secretsPath := filepath.Join(t.TempDir(), "secrets.yml")
	initial := "# keep this comment\nserver:\n  security:\n    encryption_key: node-local\n  mail:\n    password: initial\n"
	if err := os.WriteFile(secretsPath, []byte(initial), 0600); err != nil {
		t.Fatal(err)
	}
	key := []byte("0123456789abcdef0123456789abcdef")
	snapshot, changed, err := initializeClusterSecrets(ctx, shared, secretsPath, "node:test", key)
	if err != nil || changed || snapshot == nil {
		t.Fatalf("initializeClusterSecrets() = (%v, %t, %v)", snapshot, changed, err)
	}
	entries, _, err := shared.ListClusterSecrets(ctx)
	if err != nil || len(entries) != 1 {
		t.Fatalf("seeded shared rows = %d, %v", len(entries), err)
	}
	if entries[0].Key != "server.mail.password" || entries[0].ValueEnc == "initial" {
		t.Fatalf("seeded shared secret = %+v", entries[0])
	}
	if _, exists := snapshot.values["server.security.encryption_key"]; exists {
		t.Fatal("local encryption key was included in the cluster snapshot")
	}

	if err := os.WriteFile(secretsPath, []byte("server:\n  security:\n    encryption_key: node-local\n  mail:\n    password: local-edit\n"), 0600); err != nil {
		t.Fatal(err)
	}
	server := &Server{
		Config: config.Default(), Store: shared, SecretsPath: secretsPath,
		encryptionKey: key, clusterSecretsInitialized: true,
		clusterSecretValues: snapshot.values, clusterSecretVersions: snapshot.versions,
		clusterSecretsVersion: snapshot.version,
	}
	server.Config.Server.Cluster.NodeID = "node-test"
	if _, err := server.reconcileClusterSecrets(ctx); err != nil {
		t.Fatalf("reconcile local secret edit: %v", err)
	}
	entry, found, err := shared.GetClusterSecret(ctx, "server.mail.password")
	if err != nil || !found || entry.UpdatedBy != "node-test" {
		t.Fatalf("shared row after local edit = %+v, %t, %v", entry, found, err)
	}
	if value, err := config.DecryptClusterSecret(key, entry.ValueEnc); err != nil || value != "local-edit" {
		t.Fatalf("shared local edit decrypts to %q, %v", value, err)
	}

	remoteValue, err := config.EncryptClusterSecret(key, "remote-winner\n")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := shared.CompareAndSwapClusterSecret(ctx, entry.Key, remoteValue, entry.Version, "node:remote"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secretsPath, []byte("server:\n  security:\n    encryption_key: node-local\n  mail:\n    password: stale-local-edit\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := server.reconcileClusterSecrets(ctx); err != nil {
		t.Fatalf("reconcile stale local conflict: %v", err)
	}
	values, err := config.ReadClusterSecretValues(secretsPath)
	if err != nil || values["server.mail.password"] != "remote-winner" {
		t.Fatalf("secrets.yml after conflict = %#v, %v", values, err)
	}
}

func TestReencryptClusterSecretRowsIsIdempotentAcrossCurrentAndPreviousKeys(t *testing.T) {
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	previousKey := []byte("0123456789abcdef0123456789abcdef")
	currentKey := []byte("abcdef0123456789abcdef0123456789")
	oldValue, err := config.EncryptClusterSecret(previousKey, "unchanged\n")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.SeedClusterSecrets(context.Background(), map[string]string{"server.mail.password": oldValue}, "node:test"); err != nil {
		t.Fatal(err)
	}
	if err := reencryptClusterSecretRows(context.Background(), database, previousKey, currentKey); err != nil {
		t.Fatal(err)
	}
	entry, found, err := database.GetClusterSecret(context.Background(), "server.mail.password")
	if err != nil || !found {
		t.Fatalf("rotated shared row = %+v, %t, %v", entry, found, err)
	}
	if value, err := config.DecryptClusterSecret(currentKey, entry.ValueEnc); err != nil || value != "unchanged\n" {
		t.Fatalf("rotated row decrypts to %q, %v", value, err)
	}
	version := entry.Version
	if err := reencryptClusterSecretRows(context.Background(), database, previousKey, currentKey); err != nil {
		t.Fatal(err)
	}
	entry, _, err = database.GetClusterSecret(context.Background(), "server.mail.password")
	if err != nil || entry.Version != version {
		t.Fatalf("idempotent rotation changed row version: %+v, %v", entry, err)
	}
}
