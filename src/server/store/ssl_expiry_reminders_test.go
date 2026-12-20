package store

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestSSLCertificateReminderStateIsUniquePerFingerprintAndRung(t *testing.T) {
	state, err := NewSchedulerSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = state.Close() }()
	ctx := context.Background()
	fingerprint := strings.Repeat("a", 64)
	created := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

	first, err := state.MarkSSLCertificateReminder(ctx, fingerprint, 14, created)
	if err != nil || !first {
		t.Fatalf("first reminder mark = (%t, %v), want (true, nil)", first, err)
	}
	duplicate, err := state.MarkSSLCertificateReminder(ctx, fingerprint, 14, created.Add(time.Hour))
	if err != nil || duplicate {
		t.Fatalf("duplicate reminder mark = (%t, %v), want (false, nil)", duplicate, err)
	}
	otherRung, err := state.MarkSSLCertificateReminder(ctx, fingerprint, 7, created)
	if err != nil || !otherRung {
		t.Fatalf("other rung mark = (%t, %v), want (true, nil)", otherRung, err)
	}
	newCertificate := strings.Repeat("b", 64)
	newFingerprint, err := state.MarkSSLCertificateReminder(ctx, newCertificate, 14, created)
	if err != nil || !newFingerprint {
		t.Fatalf("new certificate mark = (%t, %v), want (true, nil)", newFingerprint, err)
	}
	if err := state.ClearSSLCertificateReminders(ctx, fingerprint); err != nil {
		t.Fatal(err)
	}
	rearmed, err := state.MarkSSLCertificateReminder(ctx, fingerprint, 14, created.Add(24*time.Hour))
	if err != nil || !rearmed {
		t.Fatalf("rearmed reminder mark = (%t, %v), want (true, nil)", rearmed, err)
	}
}

func TestMarkSSLCertificateReminderRejectsInvalidIdentity(t *testing.T) {
	state, err := NewSchedulerSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = state.Close() }()
	for _, test := range []struct {
		fingerprint string
		days        int
		at          time.Time
	}{
		{fingerprint: "invalid", days: 14, at: time.Now()},
		{fingerprint: strings.Repeat("a", 64), days: 10, at: time.Now()},
		{fingerprint: strings.Repeat("a", 64), days: 14},
	} {
		if _, err := state.MarkSSLCertificateReminder(context.Background(), test.fingerprint, test.days, test.at); err == nil {
			t.Errorf("MarkSSLCertificateReminder(%q,%d,%v) succeeded", test.fingerprint, test.days, test.at)
		}
	}
}

func TestPruneSSLCertificateRemindersKeepsDiscoveredAndRemovesStaleState(t *testing.T) {
	state, err := NewSchedulerSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = state.Close() }()
	ctx := context.Background()
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	active := strings.Repeat("a", 64)
	stale := strings.Repeat("b", 64)
	for _, fingerprint := range []string{active, stale} {
		if _, err := state.MarkSSLCertificateReminder(ctx, fingerprint, 14, now); err != nil {
			t.Fatal(err)
		}
	}
	if err := state.PruneSSLCertificateReminders(ctx, []string{active}); err != nil {
		t.Fatal(err)
	}
	if marked, err := state.MarkSSLCertificateReminder(ctx, active, 14, now.Add(time.Hour)); err != nil || marked {
		t.Fatalf("active reminder mark = (%t, %v), want (false, nil)", marked, err)
	}
	if marked, err := state.MarkSSLCertificateReminder(ctx, stale, 14, now.Add(time.Hour)); err != nil || !marked {
		t.Fatalf("stale reminder mark = (%t, %v), want (true, nil)", marked, err)
	}
	if err := state.PruneSSLCertificateReminders(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if marked, err := state.MarkSSLCertificateReminder(ctx, active, 14, now.Add(2*time.Hour)); err != nil || !marked {
		t.Fatalf("empty discovery cleanup mark = (%t, %v), want (true, nil)", marked, err)
	}
}

func TestPruneSSLCertificateRemindersDeletesStaleRowsInBatches(t *testing.T) {
	state, err := NewSchedulerSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = state.Close() }()
	ctx := context.Background()
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	active := strings.Repeat("f", 64)
	for index := 0; index < 501; index++ {
		fingerprint := fmt.Sprintf("%064x", index+1)
		if _, err := state.MarkSSLCertificateReminder(ctx, fingerprint, 14, now); err != nil {
			t.Fatalf("mark stale reminder %d: %v", index, err)
		}
	}
	if _, err := state.MarkSSLCertificateReminder(ctx, active, 14, now); err != nil {
		t.Fatal(err)
	}
	if err := state.PruneSSLCertificateReminders(ctx, []string{active}); err != nil {
		t.Fatal(err)
	}
	var staleCount, activeCount int
	if err := state.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM ssl_certificate_reminders WHERE certificate_fingerprint<>?`, active).Scan(&staleCount); err != nil {
		t.Fatal(err)
	}
	if err := state.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM ssl_certificate_reminders WHERE certificate_fingerprint=?`, active).Scan(&activeCount); err != nil {
		t.Fatal(err)
	}
	if staleCount != 0 || activeCount != 1 {
		t.Fatalf("reminder counts after batched prune = stale %d, active %d; want stale 0 and active 1", staleCount, activeCount)
	}
}

func TestPruneSSLCertificateRemindersRejectsInvalidFingerprint(t *testing.T) {
	state, err := NewSchedulerSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = state.Close() }()
	if err := state.PruneSSLCertificateReminders(context.Background(), []string{"invalid"}); err == nil {
		t.Fatal("PruneSSLCertificateReminders accepted an invalid fingerprint")
	}
}
