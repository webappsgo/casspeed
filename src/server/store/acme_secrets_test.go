package store

import (
	"context"
	"testing"
	"time"
)

func TestACMEDNSValidationTimestampLifecycle(t *testing.T) {
	database, err := NewSchedulerSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })

	validatedAt := time.Date(2026, time.November, 27, 12, 30, 0, 0, time.UTC)
	if err := database.SetACMEDNSValidatedAt(context.Background(), validatedAt); err != nil {
		t.Fatal(err)
	}
	loaded, err := database.GetACMEDNSValidatedAt(context.Background())
	if err != nil || loaded == nil || !loaded.Equal(validatedAt) {
		t.Fatalf("GetACMEDNSValidatedAt() = %v, %v; want %v", loaded, err, validatedAt)
	}
	var value string
	if err := database.db.QueryRow("SELECT value FROM app_secrets WHERE name='dns_validated_at'").Scan(&value); err != nil {
		t.Fatal(err)
	}
	if value != validatedAt.Format(time.RFC3339) {
		t.Fatalf("stored validation timestamp = %q; want %q", value, validatedAt.Format(time.RFC3339))
	}
	if err := database.ClearACMEDNSValidatedAt(context.Background()); err != nil {
		t.Fatal(err)
	}
	loaded, err = database.GetACMEDNSValidatedAt(context.Background())
	if err != nil || loaded != nil {
		t.Fatalf("GetACMEDNSValidatedAt() after clear = %v, %v; want nil", loaded, err)
	}
	var count int
	if err := database.db.QueryRow("SELECT COUNT(*) FROM app_secrets WHERE name='dns_validated_at'").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("validation timestamp rows = %d; want 0", count)
	}
}

func TestACMECertificateAttemptMetadataLifecycle(t *testing.T) {
	database, err := NewSchedulerSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })

	attemptedAt := time.Date(2026, time.December, 3, 15, 45, 0, 0, time.FixedZone("offset", -5*60*60))
	if err := database.SetACMECertificateAttempt(context.Background(), attemptedAt, "provider"); err != nil {
		t.Fatal(err)
	}
	loadedAt, code, err := database.GetACMECertificateAttempt(context.Background())
	if err != nil || loadedAt == nil || !loadedAt.Equal(attemptedAt) || code != "provider" {
		t.Fatalf("attempt metadata = %v, %q, %v", loadedAt, code, err)
	}
	if err := database.SetACMECertificateAttempt(context.Background(), attemptedAt.Add(time.Minute), ""); err != nil {
		t.Fatal(err)
	}
	loadedAt, code, err = database.GetACMECertificateAttempt(context.Background())
	if err != nil || loadedAt == nil || !loadedAt.Equal(attemptedAt.Add(time.Minute)) || code != "" {
		t.Fatalf("successful attempt metadata = %v, %q, %v; expected cleared error", loadedAt, code, err)
	}
	if err := database.SetACMECertificateAttempt(context.Background(), attemptedAt, "provider secret value"); err == nil {
		t.Fatal("raw error detail was accepted as a persisted error class")
	}
}
