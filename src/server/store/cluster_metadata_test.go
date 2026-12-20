package store

import (
	"context"
	"testing"
	"time"
)

func TestAppSecretVersionReadsPersistedVersion(t *testing.T) {
	database := newTestStore(t)
	if _, err := database.db.ExecContext(context.Background(), `INSERT INTO app_secrets(name,value,version,updated_at) VALUES(?,?,?,?)`, "installation_secret", "c2VjcmV0", 7, "2026-01-01T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	version, err := database.AppSecretVersion(context.Background(), "installation_secret")
	if err != nil || version != 7 {
		t.Fatalf("AppSecretVersion() = %d, %v; want 7, nil", version, err)
	}
}

func TestLearnedOriginsPersistVersionAndApplyRetention(t *testing.T) {
	database := newTestStore(t)
	now := time.Date(2026, time.January, 2, 12, 0, 0, 0, time.UTC)
	if err := database.ObserveLearnedOrigin(context.Background(), "proxy.example.test", now); err != nil {
		t.Fatal(err)
	}
	version, err := database.LatestLearnedOriginsVersion(context.Background())
	if err != nil || !version.Equal(now) {
		t.Fatalf("LatestLearnedOriginsVersion() = %v, %v; want %v, nil", version, err, now)
	}
	origins, err := database.ListLearnedOrigins(context.Background())
	if err != nil || len(origins) != 1 || origins[0] != "proxy.example.test" {
		t.Fatalf("ListLearnedOrigins() = %#v, %v", origins, err)
	}
	if err := database.DeleteExpiredLearnedOrigins(context.Background(), now.AddDate(0, 0, 31)); err != nil {
		t.Fatal(err)
	}
	origins, err = database.ListLearnedOrigins(context.Background())
	if err != nil || len(origins) != 0 {
		t.Fatalf("expired origins = %#v, %v; want empty", origins, err)
	}
}

func TestAppSecretVersionMissingAndUnsupported(t *testing.T) {
	database := newTestStore(t)
	version, err := database.AppSecretVersion(context.Background(), "cookie_signing_key")
	if err != nil || version != 0 {
		t.Fatalf("missing secret version = %d, %v; want 0, nil", version, err)
	}
	if _, err := database.AppSecretVersion(context.Background(), "server.token"); err == nil {
		t.Fatal("AppSecretVersion accepted an unsupported secret name")
	}
}
