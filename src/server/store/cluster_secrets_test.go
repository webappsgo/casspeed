package store

import (
	"context"
	"errors"
	"testing"
)

func TestClusterSecretSeedCASAndDelete(t *testing.T) {
	store := newSharedTestStore(t)
	ctx := context.Background()
	seeded, err := store.SeedClusterSecrets(ctx, map[string]string{"server.mail.password": "enc:v1:first", "server.webhook.secret": "enc:v1:second"}, "node-a")
	if err != nil || !seeded {
		t.Fatalf("SeedClusterSecrets() = %t, %v", seeded, err)
	}
	entries, version, err := store.ListClusterSecrets(ctx)
	if err != nil || len(entries) != 2 || version != 1 {
		t.Fatalf("ListClusterSecrets() = %d entries, version %d, %v", len(entries), version, err)
	}
	if entries[0].ValueEnc != "enc:v1:first" || entries[0].Version != 1 || entries[0].UpdatedBy != "node-a" {
		t.Fatalf("seeded entry = %+v", entries[0])
	}
	if seeded, err := store.SeedClusterSecrets(ctx, map[string]string{"other": "enc:v1:ignored"}, "node-b"); err != nil || seeded {
		t.Fatalf("second seed = %t, %v", seeded, err)
	}
	next, err := store.CompareAndSwapClusterSecret(ctx, entries[0].Key, "enc:v1:updated", entries[0].Version, "node-b")
	if err != nil || next != 2 {
		t.Fatalf("CompareAndSwapClusterSecret() = %d, %v", next, err)
	}
	if _, err := store.CompareAndSwapClusterSecret(ctx, entries[0].Key, "enc:v1:stale", entries[0].Version, "node-c"); !errors.Is(err, ErrClusterSecretConflict) {
		t.Fatalf("stale write error = %v", err)
	}
	entry, found, err := store.GetClusterSecret(ctx, entries[0].Key)
	if err != nil || !found || entry.ValueEnc != "enc:v1:updated" || entry.Version != 2 {
		t.Fatalf("GetClusterSecret() = %+v, %t, %v", entry, found, err)
	}
	deletedVersion, err := store.DeleteClusterSecret(ctx, entry.Key, entry.Version)
	if err != nil || deletedVersion != 3 {
		t.Fatalf("DeleteClusterSecret() = %d, %v", deletedVersion, err)
	}
	entries, version, err = store.ListClusterSecrets(ctx)
	if err != nil || len(entries) != 1 || version != 3 {
		t.Fatalf("post-delete ListClusterSecrets() = %d entries, version %d, %v", len(entries), version, err)
	}
}

func TestClusterSecretRejectsPlaintextAndEncryptionKey(t *testing.T) {
	store := newSharedTestStore(t)
	ctx := context.Background()
	for key, value := range map[string]string{"secret": "plaintext", "server.security.encryption_key": "enc:v1:blocked"} {
		if _, err := store.CompareAndSwapClusterSecret(ctx, key, value, 0, "node-a"); err == nil {
			t.Errorf("CompareAndSwapClusterSecret(%q) accepted prohibited value", key)
		}
	}
	if _, err := store.SeedClusterSecrets(ctx, map[string]string{"server.security.encryption_key": "enc:v1:blocked"}, "node-a"); err == nil {
		t.Fatal("SeedClusterSecrets accepted the cluster encryption key")
	}
}
