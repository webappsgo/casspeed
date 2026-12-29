package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/server/store"
	"github.com/go-chi/chi/v5"
)

func TestLegacyComplianceFileImportsBreachTimelineAuditAndReports(t *testing.T) {
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	s := &Server{Config: &config.Config{}, ConfigPath: filepath.Join(t.TempDir(), "server.yml"), Store: database, encryptionKey: []byte("0123456789abcdef0123456789abcdef")}
	now := time.Now().UTC().Truncate(time.Second)
	legacy := adminBreachStore{
		Breaches: []adminBreach{{
			ID: "br_legacy_import", Status: "investigating", Severity: "high", Type: "data_exposure",
			Summary: "legacy summary", Description: "legacy description", OccurredAt: now.Add(-time.Hour),
			DiscoveredAt: now, DetectedBy: "7", DetectionMethod: "manual", AffectedData: []string{"email"},
			AffectedUsers: 4, NotifyDeadline: now.Add(time.Hour),
			Timeline:           []adminBreachEvent{{At: now, Actor: "7", Action: "detected", Details: "legacy event", SourceIP: "192.0.2.4", UserAgent: "legacy-agent"}},
			PendingAuditEvents: []adminBreachAuditEvent{{Event: "compliance.breach.created", Data: map[string]interface{}{"breach_id": "br_legacy_import"}}},
			NotificationCounts: `{"queued":2}`, NotificationCountsAudited: true,
		}},
		Reports: []adminComplianceReport{{ID: "cr_legacy_import", GeneratedAt: now, Status: "ready", Snapshot: map[string]any{"id": "cr_legacy_import", "legacy": true}}},
	}
	if err := s.saveLegacyAdminBreaches(legacy); err != nil {
		t.Fatalf("write legacy encrypted data: %v", err)
	}
	legacyPath := s.adminBreachPath()
	if _, err := os.Stat(legacyPath); err != nil {
		t.Fatalf("legacy encrypted file missing before import: %v", err)
	}
	data, err := s.loadAdminBreaches()
	if err != nil {
		t.Fatalf("import legacy compliance state: %v", err)
	}
	if _, err := os.Stat(legacyPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("legacy file remains after successful import, stat error = %v", err)
	}
	if len(data.Breaches) != 1 || len(data.Reports) != 1 {
		t.Fatalf("imported records = breaches:%d reports:%d", len(data.Breaches), len(data.Reports))
	}
	breach := data.Breaches[0]
	if breach.ID != "br_legacy_import" || len(breach.Timeline) != 1 || breach.Timeline[0].SourceIP != "192.0.2.4" || breach.Timeline[0].UserAgent != "legacy-agent" {
		t.Fatalf("imported timeline = %#v", breach.Timeline)
	}
	if len(breach.PendingAuditEvents) != 1 || !breach.NotificationCountsAudited || breach.NotificationCounts != `{"queued":2}` {
		t.Fatalf("imported pending audit/notification metadata = %#v", breach)
	}
	if data.Reports[0].ID != "cr_legacy_import" || data.Reports[0].Status != "ready" || data.Reports[0].Snapshot["legacy"] != true {
		t.Fatalf("imported report = %#v", data.Reports[0])
	}
}

func TestComplianceReportDatabaseLifecycleAndStaleRecovery(t *testing.T) {
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	s := &Server{Config: &config.Config{}, ConfigPath: filepath.Join(t.TempDir(), "server.yml"), Store: database}
	read := func(id string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/compliance/report/"+id, nil)
		ctx := chi.NewRouteContext()
		ctx.URLParams.Add("reportID", id)
		r = r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, ctx))
		w := httptest.NewRecorder()
		s.handleAdminComplianceReportRead(w, r)
		return w
	}
	setReport := func(id, status string, startedAt, expiresAt *time.Time, message string) {
		t.Helper()
		data, loadErr := s.loadAdminBreaches()
		if loadErr != nil {
			t.Fatalf("load reports: %v", loadErr)
		}
		for index := range data.Reports {
			if data.Reports[index].ID == id {
				data.Reports[index].Status = status
				data.Reports[index].StartedAt = startedAt
				data.Reports[index].ExpiresAt = expiresAt
				data.Reports[index].Error = message
				returnErr := s.saveAdminBreaches(data)
				if returnErr != nil {
					t.Fatalf("save report state %s: %v", status, returnErr)
				}
				return
			}
		}
		t.Fatalf("report %q not found", id)
	}

	queued, err := s.createAdminComplianceReportFor("gdpr", "7")
	if err != nil {
		t.Fatalf("create queued report: %v", err)
	}
	if response := read(queued); response.Code != http.StatusAccepted {
		t.Fatalf("queued report response = %d %s", response.Code, response.Body)
	}

	now := time.Now().UTC()
	running, err := s.createAdminComplianceReportFor("gdpr", "7")
	if err != nil {
		t.Fatalf("create running report: %v", err)
	}
	setReport(running, "running", &now, nil, "")
	if response := read(running); response.Code != http.StatusAccepted {
		t.Fatalf("running report response = %d %s", response.Code, response.Body)
	}

	s.generateAdminComplianceReport(queued, "gdpr")
	if response := read(queued); response.Code != http.StatusOK {
		t.Fatalf("ready report response = %d %s", response.Code, response.Body)
	}

	failed, err := s.createAdminComplianceReportFor("gdpr", "7")
	if err != nil {
		t.Fatalf("create failed report: %v", err)
	}
	setReport(failed, "running", &now, nil, "")
	s.markAdminComplianceReportFailed(failed, "REPORT_GENERATION_FAILED")
	if response := read(failed); response.Code != http.StatusInternalServerError || !strings.Contains(response.Body.String(), `"code":"REPORT_FAILED"`) {
		t.Fatalf("failed report response = %d %s", response.Code, response.Body)
	}
	failedState, err := s.loadAdminBreaches()
	if err != nil {
		t.Fatalf("load failed report state: %v", err)
	}
	var failedReport *adminComplianceReport
	for index := range failedState.Reports {
		if failedState.Reports[index].ID == failed {
			failedReport = &failedState.Reports[index]
			break
		}
	}
	if failedReport == nil || failedReport.Status != "failed" || failedReport.Error != "REPORT_GENERATION_FAILED" {
		t.Fatalf("failed report state = %#v", failedReport)
	}

	expired, err := s.createAdminComplianceReportFor("gdpr", "7")
	if err != nil {
		t.Fatalf("create expired report: %v", err)
	}
	expiry := now.Add(-time.Second)
	setReport(expired, "ready", nil, &expiry, "")
	if response := read(expired); response.Code != http.StatusNotFound {
		t.Fatalf("expired report response = %d %s", response.Code, response.Body)
	}

	stale, err := s.createAdminComplianceReportFor("gdpr", "7")
	if err != nil {
		t.Fatalf("create stale report: %v", err)
	}
	oldStart := now.Add(-11 * time.Minute)
	setReport(stale, "running", &oldStart, nil, "")
	data, err := s.loadAdminBreaches()
	if err != nil {
		t.Fatalf("recover stale running report: %v", err)
	}
	for _, report := range data.Reports {
		if report.ID == stale {
			if report.Status != "queued" || report.StartedAt != nil {
				t.Fatalf("stale report after recovery = %#v", report)
			}
			return
		}
	}
	t.Fatalf("stale report %q disappeared", stale)
}

func TestComplianceReportWorkerClaimsQueuedAndExpiresReadySnapshot(t *testing.T) {
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	s := &Server{Config: &config.Config{}, ConfigPath: filepath.Join(t.TempDir(), "server.yml"), Store: database}
	id, err := s.createAdminComplianceReportFor("gdpr", "7")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.processComplianceReportQueue(context.Background()); err != nil {
		t.Fatalf("process report queue: %v", err)
	}
	data, err := s.loadAdminBreaches()
	if err != nil {
		t.Fatal(err)
	}
	for _, report := range data.Reports {
		if report.ID == id {
			if report.Status != "ready" || report.StartedAt == nil || report.ReadyAt == nil || report.ExpiresAt == nil || report.SHA256 == "" {
				t.Fatalf("ready report lifecycle fields = %#v", report)
			}
			if report.ExpiresAt.Sub(*report.ReadyAt) != 7*24*time.Hour {
				t.Fatalf("report expiry interval = %s", report.ExpiresAt.Sub(*report.ReadyAt))
			}
			return
		}
	}
	t.Fatalf("processed report %q not found", id)
}
