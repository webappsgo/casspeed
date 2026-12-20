package store

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestWebhookOutboxEnqueueClaimRetryAndComplete(t *testing.T) {
	state, err := NewSchedulerSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = state.Close() }()
	ctx := context.Background()
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	entry := WebhookOutboxEntry{ID: "019b3540-0c00-7000-8000-000000000001", Role: "admin", Transport: "generic", Event: "backup_failed", Payload: `{"subject":"Backup failed"}`, NextAttempt: now, CreatedAt: now}
	if err := state.EnqueueWebhookDelivery(ctx, entry); err != nil {
		t.Fatal(err)
	}
	if err := state.EnqueueWebhookDelivery(ctx, entry); err != nil {
		t.Fatalf("idempotent enqueue: %v", err)
	}
	claimed, err := state.ClaimDueWebhookDeliveries(ctx, now, 10)
	if err != nil || len(claimed) != 1 || claimed[0].Attempts != 0 || claimed[0].ID != entry.ID {
		t.Fatalf("claimed=%#v err=%v", claimed, err)
	}
	if claimed, err = state.ClaimDueWebhookDeliveries(ctx, now, 10); err != nil || len(claimed) != 0 {
		t.Fatalf("duplicate claim=%#v err=%v", claimed, err)
	}
	next := now.Add(time.Minute)
	if err := state.RetryWebhookDelivery(ctx, entry.ID, 1, next, "http_503", now); err != nil {
		t.Fatal(err)
	}
	if claimed, err = state.ClaimDueWebhookDeliveries(ctx, now, 10); err != nil || len(claimed) != 0 {
		t.Fatalf("early retry claim=%#v err=%v", claimed, err)
	}
	claimed, err = state.ClaimDueWebhookDeliveries(ctx, next, 10)
	if err != nil || len(claimed) != 1 || claimed[0].Attempts != 1 {
		t.Fatalf("retry claim=%#v err=%v", claimed, err)
	}
	if err := state.CompleteWebhookDelivery(ctx, entry.ID, next); err != nil {
		t.Fatal(err)
	}
	if err := state.CompleteWebhookDelivery(ctx, entry.ID, next.Add(time.Second)); err == nil {
		t.Fatal("completed delivery allowed duplicate state transition")
	}
}

func TestWebhookOutboxFailureAndRetention(t *testing.T) {
	state, err := NewSchedulerSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = state.Close() }()
	ctx := context.Background()
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	entry := WebhookOutboxEntry{ID: "019b3540-0c00-7000-8000-000000000002", Role: "security", Transport: "generic", Event: "security.report_received", Payload: `{"tracking_id":"abc"}`, CreatedAt: now}
	if err := state.EnqueueWebhookDelivery(ctx, entry); err != nil {
		t.Fatal(err)
	}
	if err := state.FailWebhookDelivery(ctx, entry.ID, "http_400", now); err != nil {
		t.Fatal(err)
	}
	removed, err := state.CleanupWebhookDeliveries(ctx, now.Add(31*24*time.Hour))
	if err != nil || removed != 1 {
		t.Fatalf("cleanup removed=%d err=%v", removed, err)
	}
}

func TestWebhookOutboxRejectsUnsafeOrUnboundedEntries(t *testing.T) {
	state, err := NewSchedulerSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = state.Close() }()
	for _, entry := range []WebhookOutboxEntry{
		{ID: "not-an-id", Role: "admin", Transport: "generic", Event: "test", Payload: `{}`},
		{ID: "019b3540-0c00-7000-8000-000000000003", Role: "unknown", Transport: "generic", Event: "test", Payload: `{}`},
		{ID: "019b3540-0c00-7000-8000-000000000004", Role: "admin", Transport: "generic", Event: "test", Payload: string(make([]byte, 16385))},
	} {
		if err := state.EnqueueWebhookDelivery(context.Background(), entry); err == nil {
			t.Errorf("accepted invalid delivery %#v", entry)
		}
	}
}

func TestSSLCertificateReminderAndWebhookAreAtomic(t *testing.T) {
	state, err := NewSchedulerSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = state.Close() }()
	ctx := context.Background()
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	fingerprint := strings.Repeat("c", 64)
	invalid := WebhookOutboxEntry{ID: "invalid", Role: "admin", Transport: "generic", Event: "ssl_expiring", Payload: `{}`}
	if _, err := state.MarkSSLCertificateReminderWithWebhook(ctx, fingerprint, 7, now, []WebhookOutboxEntry{invalid}); err == nil {
		t.Fatal("atomic SSL reminder accepted invalid outbox entry")
	}
	if marked, err := state.MarkSSLCertificateReminder(ctx, fingerprint, 7, now); err != nil || !marked {
		t.Fatalf("failed transaction left reminder marked: (%t, %v)", marked, err)
	}
	newFingerprint := strings.Repeat("d", 64)
	entry := WebhookOutboxEntry{ID: "019b3540-0c00-7000-8000-000000000005", Role: "admin", Transport: "generic", Event: "ssl_expiring", Payload: `{"subject":"SSL certificate expiry reminder"}`, CreatedAt: now, NextAttempt: now}
	marked, err := state.MarkSSLCertificateReminderWithWebhook(ctx, newFingerprint, 7, now, []WebhookOutboxEntry{entry})
	if err != nil || !marked {
		t.Fatalf("atomic mark=(%t,%v)", marked, err)
	}
	claimed, err := state.ClaimDueWebhookDeliveries(ctx, now, 10)
	if err != nil || len(claimed) != 1 || claimed[0].ID != entry.ID {
		t.Fatalf("atomic outbox rows=%#v err=%v", claimed, err)
	}
}
