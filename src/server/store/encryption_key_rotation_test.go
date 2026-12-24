package store

import (
	"context"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/server/model"
)

func TestEncryptionKeyRotationStateIsAtomicAndExpiresTogether(t *testing.T) {
	database := newTestStore(t)
	ctx := context.Background()
	until := time.Now().UTC().Add(time.Hour)
	if err := database.BeginEncryptionKeyRotation(ctx, "enc:v1:wrapped-value", until); err != nil {
		t.Fatal(err)
	}
	wrapped, storedUntil, found, err := database.GetEncryptionKeyRotation(ctx)
	if err != nil || !found || wrapped != "enc:v1:wrapped-value" || !storedUntil.Equal(until) {
		t.Fatalf("rotation state wrapped=%q until=%s found=%t err=%v", wrapped, storedUntil, found, err)
	}
	if err := database.BeginEncryptionKeyRotation(ctx, "enc:v1:another-value", until.Add(time.Hour)); err == nil {
		t.Fatal("second rotation replaced a retained previous key")
	}
	if removed, err := database.CleanupEncryptionKeyRotation(ctx, until.Add(-time.Second)); err != nil || removed {
		t.Fatalf("early cleanup removed=%t err=%v", removed, err)
	}
	if removed, err := database.CleanupEncryptionKeyRotation(ctx, until); err != nil || !removed {
		t.Fatalf("expired cleanup removed=%t err=%v", removed, err)
	}
	if _, _, found, err := database.GetEncryptionKeyRotation(ctx); err != nil || found {
		t.Fatalf("rotation rows remain after cleanup found=%t err=%v", found, err)
	}
}

func TestEncryptionKeyRotationAuditIntentPersistsUntilCleared(t *testing.T) {
	database, err := NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	ctx := context.Background()
	want := EncryptionKeyRotationAuditIntent{Actor: "cli:root", Reason: "scheduled key lifecycle", SourceIP: "local", StartedAt: time.Now().UTC().Truncate(time.Nanosecond)}
	if err := database.BeginEncryptionKeyRotationAuditIntent(ctx, want); err != nil {
		t.Fatal(err)
	}
	got, found, err := database.GetEncryptionKeyRotationAuditIntent(ctx)
	if err != nil || !found || got.Actor != want.Actor || got.Reason != want.Reason || got.SourceIP != want.SourceIP || !got.StartedAt.Equal(want.StartedAt) {
		t.Fatalf("audit intent = %#v found=%t err=%v", got, found, err)
	}
	if err := database.BeginEncryptionKeyRotationAuditIntent(ctx, want); err == nil {
		t.Fatal("second rotation audit intent replaced the in-flight intent")
	}
	if err := database.ClearEncryptionKeyRotationAuditIntent(ctx); err != nil {
		t.Fatal(err)
	}
	if _, found, err := database.GetEncryptionKeyRotationAuditIntent(ctx); err != nil || found {
		t.Fatalf("cleared audit intent found=%t err=%v", found, err)
	}
}

func TestEncryptionKeyRotationTransformsOutsideWriteTransaction(t *testing.T) {
	database, err := NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	ctx := context.Background()
	user := &model.User{Username: "rotation-owner", Email: "rotation-owner@example.test", PasswordHash: "hash", CreatedAt: time.Now().UTC()}
	if err := database.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	if _, err := database.db.ExecContext(ctx, `INSERT INTO totp_secrets(user_type,user_id,secret,state) VALUES('user',?,?, 'active')`, user.ID, "old-secret"); err != nil {
		t.Fatal(err)
	}
	if _, err := database.db.ExecContext(ctx, `CREATE TABLE rotation_callback_probe(id INTEGER PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	transform := func(table, id, field string, value []byte) ([]byte, error) {
		if table != "totp_secrets" || field != "secret" {
			return value, nil
		}
		if _, err := database.db.ExecContext(ctx, `INSERT INTO rotation_callback_probe DEFAULT VALUES`); err != nil {
			return nil, err
		}
		return []byte("new-secret"), nil
	}
	if err := database.ReencryptEncryptionKeyRows(ctx, transform); err != nil {
		t.Fatal(err)
	}
	var stored string
	if err := database.db.QueryRowContext(ctx, `SELECT secret FROM totp_secrets WHERE user_type='user' AND user_id=?`, user.ID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != "new-secret" {
		t.Fatalf("rotated secret = %q", stored)
	}
	var callbacks int
	if err := database.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM rotation_callback_probe`).Scan(&callbacks); err != nil {
		t.Fatal(err)
	}
	if callbacks != 1 {
		t.Fatalf("transform side effect count = %d, want 1", callbacks)
	}
}

func TestClusterEncryptionKeyRotationPublishesAtomicallyAndRequiresQuorum(t *testing.T) {
	database := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	rotation := ClusterEncryptionKeyRotation{
		WrappedCurrentKey: "enc:v1:current", CurrentVersion: 2,
		WrappedPreviousKey: "enc:v1:previous", PreviousUntil: now.Add(30 * 24 * time.Hour),
	}
	if err := database.UpsertClusterNode(ctx, ClusterNode{ID: "node-1", Hostname: "node-1.example.test", Status: "healthy", LastHeartbeat: now, JoinedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := database.PublishClusterEncryptionKeyRotation(ctx, rotation, now); err != nil {
		t.Fatalf("publish single-node cluster rotation: %v", err)
	}
	loaded, err := database.GetClusterEncryptionKeyRotation(ctx)
	if err != nil || loaded == nil || *loaded != rotation {
		t.Fatalf("loaded cluster rotation=%#v err=%v", loaded, err)
	}
	if err := database.UpsertClusterNode(ctx, ClusterNode{ID: "node-2", Hostname: "node-2.example.test", Status: "offline", LastHeartbeat: now.Add(-time.Hour), JoinedAt: now}); err != nil {
		t.Fatal(err)
	}
	if removed, err := database.CleanupEncryptionKeyRotation(ctx, rotation.PreviousUntil); err != nil || !removed {
		t.Fatalf("expired local rotation cleanup removed=%t err=%v", removed, err)
	}
	rotation.CurrentVersion = 3
	rotation.PreviousUntil = rotation.PreviousUntil.Add(30 * 24 * time.Hour)
	if err := database.PublishClusterEncryptionKeyRotation(ctx, rotation, now); err == nil {
		t.Fatal("rotation without majority of all cluster nodes succeeded")
	}
	loaded, err = database.GetClusterEncryptionKeyRotation(ctx)
	if err != nil || loaded == nil || loaded.CurrentVersion != 2 {
		t.Fatalf("failed quorum changed shared rotation: %#v err=%v", loaded, err)
	}
}
