package store

import (
	"context"
	"testing"
	"time"
)

func TestTrackAPILoginFingerprintDetectsChangesWithoutRepeating(t *testing.T) {
	st, err := NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})

	now := time.Date(2026, time.December, 1, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		ip, device string
		at         time.Time
		wantNew    bool
	}{
		{"ip-a", "device-a", now, true},
		{"ip-a", "device-a", now, false},
		{"ip-b", "device-a", now, true},
		{"ip-b", "device-b", now, true},
		{"ip-b", "device-b", now, false},
		{"ip-a", "device-a", now.Add(91 * 24 * time.Hour), true},
	} {
		got, err := st.TrackAPILoginFingerprint(context.Background(), "user-1", tc.ip, tc.device, tc.at)
		if err != nil {
			t.Fatal(err)
		}
		if got != tc.wantNew {
			t.Fatalf("TrackAPILoginFingerprint(%q, %q) = %v, want %v", tc.ip, tc.device, got, tc.wantNew)
		}
	}
}

func TestDeleteExpiredSessionsAlsoExpiresAPILoginFingerprints(t *testing.T) {
	st, err := NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})

	if _, err := st.TrackAPILoginFingerprint(context.Background(), "user-1", "ip-hash", "device-hash", time.Now().UTC().Add(-91*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteExpiredSessions(context.Background()); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := st.db.QueryRow(`SELECT COUNT(*) FROM api_login_fingerprints`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("expired API login fingerprints remaining = %d, want 0", count)
	}
}
