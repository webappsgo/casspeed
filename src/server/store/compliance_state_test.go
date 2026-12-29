package store

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func TestComplianceDatabaseTablesBelongToServerAndUseRemotePrefix(t *testing.T) {
	for _, name := range []string{"compliance_breaches", "compliance_breach_events", "compliance_reports", "compliance_state_meta"} {
		if _, ok := serverOwnedSQLiteTables[name]; !ok {
			t.Errorf("%s is not registered as server-owned", name)
		}
		if _, ok := mirrorTable(name); !ok {
			t.Errorf("%s is missing from remote mirror catalog", name)
		}
	}
	for _, name := range []string{"compliance_breaches", "compliance_breach_events", "compliance_reports"} {
		if got := postgresRemoteTableName(name); got != "srv_"+name {
			t.Errorf("remote table name for %s = %q, want %q", name, got, "srv_"+name)
		}
	}
}

func TestComplianceDatabaseSchemaExistsInServerDatabase(t *testing.T) {
	database, err := NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	for table, columns := range map[string][]string{
		"compliance_breaches":      {"id", "status", "detected_by", "affected_data", "notify_deadline", "created_at", "updated_at"},
		"compliance_breach_events": {"id", "breach_id", "at", "event", "actor", "details"},
		"compliance_reports":       {"id", "standard", "state", "requested_by", "created_at", "started_at", "ready_at", "expires_at", "snapshot", "sha256", "error"},
	} {
		var count int
		if err := database.server().QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&count); err != nil {
			t.Fatalf("query server schema for %s: %v", table, err)
		}
		if count != 1 {
			t.Fatalf("%s table not found in server database", table)
		}
		rows, err := database.server().Query(`PRAGMA table_info("` + table + `")`)
		if err != nil {
			t.Fatalf("read %s columns: %v", table, err)
		}
		got := make(map[string]bool)
		for rows.Next() {
			var ordinal, notNull, primaryKey int
			var name, dataType string
			var defaultValue any
			if err := rows.Scan(&ordinal, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
				_ = rows.Close()
				t.Fatalf("scan %s columns: %v", table, err)
			}
			got[name] = true
		}
		if err := rows.Close(); err != nil {
			t.Fatalf("close %s columns: %v", table, err)
		}
		for _, column := range columns {
			if !got[column] {
				t.Errorf("%s is missing required column %s", table, column)
			}
		}
	}
}

func TestComplianceDatabaseStateRoundTripAndConcurrentCAS(t *testing.T) {
	database, err := NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })

	ctx := context.Background()
	store := ComplianceDatabaseStore(database)
	now := time.Now().UTC().Truncate(time.Second)
	initial := ComplianceDatabaseState{
		Breaches: []ComplianceDatabaseBreach{{
			ID: "br_storage", Status: "detected", Severity: "high", Type: "data_exposure",
			Summary: "summary", Description: "description", OccurredAt: now.Add(-time.Minute),
			DiscoveredAt: now, DetectedBy: "7", DetectionMethod: "manual", AffectedDataJSON: `["email"]`,
			AffectedCount: 3, ComplianceJSON: `["gdpr"]`, NotifyDeadline: now.Add(time.Hour),
			MetadataJSON: json.RawMessage(`{"pending_audit_events":[{"event":"created"}]}`),
			Events:       []ComplianceDatabaseEvent{{At: now, Actor: "7", Action: "detected", Details: `{"status":"detected"}`}},
		}},
		Reports: []ComplianceDatabaseReport{{
			ID: "cr_storage", Standard: "gdpr", State: "queued", RequestedBy: "7", CreatedAt: now,
			Snapshot: json.RawMessage(`{"id":"cr_storage"}`),
		}},
	}
	revision, err := store.SaveComplianceDatabaseState(ctx, initial)
	if err != nil {
		t.Fatalf("save initial compliance state: %v", err)
	}
	first, err := store.LoadComplianceDatabaseState(ctx)
	if err != nil {
		t.Fatalf("load compliance state: %v", err)
	}
	second, err := store.LoadComplianceDatabaseState(ctx)
	if err != nil {
		t.Fatalf("load competing compliance state: %v", err)
	}
	if first.Revision != revision || len(first.Breaches) != 1 || len(first.Breaches[0].Events) != 1 || len(first.Reports) != 1 {
		t.Fatalf("round-trip state = %#v", first)
	}
	if first.Reports[0].State != "queued" || string(first.Reports[0].Snapshot) != `{"id":"cr_storage"}` {
		t.Fatalf("report round-trip = %#v", first.Reports[0])
	}

	first.Breaches[0].Status = "investigating"
	first.Breaches[0].Events = append(first.Breaches[0].Events, ComplianceDatabaseEvent{At: now.Add(time.Second), Actor: "8", Action: "status_changed", Details: `{"from":"detected","to":"investigating"}`})
	if _, err := store.SaveComplianceDatabaseState(ctx, first); err != nil {
		t.Fatalf("save first writer: %v", err)
	}
	second.Breaches[0].Status = "resolved"
	second.Breaches[0].Events = append(second.Breaches[0].Events, ComplianceDatabaseEvent{At: now.Add(2 * time.Second), Actor: "9", Action: "resolved", Details: `{}`})
	if _, err := store.SaveComplianceDatabaseState(ctx, second); !errors.Is(err, ErrComplianceStateConflict) {
		t.Fatalf("competing writer error = %v, want ErrComplianceStateConflict", err)
	}

	after, err := store.LoadComplianceDatabaseState(ctx)
	if err != nil {
		t.Fatalf("reload state after competing writers: %v", err)
	}
	if after.Breaches[0].Status != "investigating" || len(after.Breaches[0].Events) != 2 {
		t.Fatalf("winning state was overwritten or lost its event: %#v", after.Breaches[0])
	}
}

func TestCleanupExpiredComplianceReports(t *testing.T) {
	database, err := NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	stateStore := ComplianceDatabaseStore(database)
	now := time.Now().UTC().Truncate(time.Second)
	_, err = stateStore.SaveComplianceDatabaseState(context.Background(), ComplianceDatabaseState{
		Reports: []ComplianceDatabaseReport{
			{ID: "cr_expired", State: "ready", RequestedBy: "7", CreatedAt: now.Add(-48 * time.Hour), ExpiresAt: timePointer(now.Add(-time.Second)), Snapshot: json.RawMessage(`{}`)},
			{ID: "cr_live", State: "ready", RequestedBy: "7", CreatedAt: now, ExpiresAt: timePointer(now.Add(time.Hour)), Snapshot: json.RawMessage(`{}`)},
		},
	})
	if err != nil {
		t.Fatalf("insert reports: %v", err)
	}
	removed, err := database.CleanupExpiredComplianceReports(context.Background(), now)
	if err != nil || removed != 1 {
		t.Fatalf("cleanup removed %d reports, error = %v", removed, err)
	}
	state, err := stateStore.LoadComplianceDatabaseState(context.Background())
	if err != nil {
		t.Fatalf("load reports after cleanup: %v", err)
	}
	if len(state.Reports) != 1 || state.Reports[0].ID != "cr_live" {
		t.Fatalf("reports after cleanup = %#v", state.Reports)
	}
}

func timePointer(value time.Time) *time.Time { return &value }
