package store

import (
	"context"
	"encoding/base64"
	"testing"
	"time"
)

func TestCookieSigningKeyRotationUses90DayAgeAndSevenDayOverlap(t *testing.T) {
	database := newTestStore(t)
	ctx := context.Background()
	now := time.Date(2026, time.December, 28, 8, 0, 0, 0, time.UTC)
	created, err := database.RotateCookieSigningKeyIfDue(ctx, now)
	if err != nil || !created.Created || created.Rotated {
		t.Fatalf("initial key creation = %#v, %v", created, err)
	}
	var original string
	if err := database.db.QueryRowContext(ctx, `SELECT value FROM app_secrets WHERE name='cookie_signing_key'`).Scan(&original); err != nil {
		t.Fatal(err)
	}
	if _, err := database.db.ExecContext(ctx, `UPDATE app_secrets SET updated_at=? WHERE name='cookie_signing_key'`, now.Add(-90*24*time.Hour).Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}

	rotated, err := database.RotateCookieSigningKeyIfDue(ctx, now)
	if err != nil || !rotated.Rotated || rotated.PreviousExists {
		t.Fatalf("due key rotation = %#v, %v", rotated, err)
	}
	var current, previous, previousUntil, updatedAt string
	var version int
	if err := database.db.QueryRowContext(ctx, `SELECT value,version,updated_at FROM app_secrets WHERE name='cookie_signing_key'`).Scan(&current, &version, &updatedAt); err != nil {
		t.Fatal(err)
	}
	if err := database.db.QueryRowContext(ctx, `SELECT value FROM app_secrets WHERE name='cookie_signing_key_previous'`).Scan(&previous); err != nil {
		t.Fatal(err)
	}
	if err := database.db.QueryRowContext(ctx, `SELECT value FROM app_secrets WHERE name='cookie_signing_key_previous_until'`).Scan(&previousUntil); err != nil {
		t.Fatal(err)
	}
	decoded, decodeErr := base64.StdEncoding.DecodeString(current)
	if decodeErr != nil || len(decoded) != 32 || current == original || version != 2 {
		t.Fatalf("rotated key = version %d, bytes %d, changed %t, decode error %v", version, len(decoded), current != original, decodeErr)
	}
	if previous != original || previousUntil != now.Add(7*24*time.Hour).Format(time.RFC3339) || updatedAt != now.Format(time.RFC3339) {
		t.Fatalf("rotation overlap = previous %t, until %q, updated_at %q", previous == original, previousUntil, updatedAt)
	}
	intent, found, err := database.GetCookieSigningKeyRotationAuditIntent(ctx)
	if err != nil || !found || intent.Actor != "scheduler" || intent.Reason != "scheduled 90-day rotation" || intent.SourceIP != "local" || !intent.StartedAt.Equal(now) {
		t.Fatalf("rotation audit intent = %#v, found %t, err %v", intent, found, err)
	}

	if _, err := database.db.ExecContext(ctx, `UPDATE app_secrets SET updated_at=? WHERE name='cookie_signing_key'`, now.Add(-100*24*time.Hour).Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	blocked, err := database.RotateCookieSigningKeyIfDue(ctx, now.Add(24*time.Hour))
	if err != nil || !blocked.PreviousExists || blocked.Rotated {
		t.Fatalf("rotation with previous key = %#v, %v", blocked, err)
	}
}

func TestCookieSigningKeyRotationTreatsUnparseableTimestampAsDue(t *testing.T) {
	database := newTestStore(t)
	ctx := context.Background()
	now := time.Date(2026, time.December, 28, 8, 0, 0, 0, time.UTC)
	if result, err := database.RotateCookieSigningKeyIfDue(ctx, now); err != nil || !result.Created {
		t.Fatalf("initial key creation = %#v, %v", result, err)
	}
	if _, err := database.db.ExecContext(ctx, `UPDATE app_secrets SET updated_at='unparseable' WHERE name='cookie_signing_key'`); err != nil {
		t.Fatal(err)
	}
	result, err := database.RotateCookieSigningKeyIfDue(ctx, now)
	if err != nil || !result.Rotated || !result.InvalidUpdatedAt || result.UpdatedAtValue != "unparseable" {
		t.Fatalf("unparseable timestamp rotation = %#v, %v", result, err)
	}
}
