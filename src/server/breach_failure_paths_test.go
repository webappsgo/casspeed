package server

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/logging"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
	"github.com/go-chi/chi/v5"
)

func withBreachAdminIdentity(request *http.Request) *http.Request {
	return request.WithContext(context.WithValue(request.Context(), apiTokenContextKey{}, apiTokenIdentity{Admin: true, Owner: "admin:42"}))
}

func TestBreachCreateAndAuthorityReportStorageFailures(t *testing.T) {
	t.Run("create reports persistence failure", func(t *testing.T) {
		s := &Server{Config: &config.Config{}, ConfigPath: filepath.Join(t.TempDir(), "server.yml")}
		body := `{"occurred_at":"2026-12-01T12:00:00Z","discovered_at":"2026-12-01T12:30:00Z","severity":"high","type":"data exposure","summary":"Customer records exposed","description":"Investigation started","detection_method":"manual","affected_data":["email"],"affected_count":1,"containment":"initial containment"}`
		r := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/compliance/breaches", strings.NewReader(body))
		r = withBreachAdminIdentity(r)
		w := httptest.NewRecorder()
		s.handleAdminBreachesAPI(w, r)
		if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), localizedHTTPMessage(r, w.Code)) {
			t.Fatalf("create failure response = %d: %s", w.Code, w.Body.String())
		}
	})

	t.Run("update reports a failed save without advancing the lifecycle", func(t *testing.T) {
		s := &Server{Config: &config.Config{}, ConfigPath: filepath.Join(t.TempDir(), "server.yml"), encryptionKey: []byte("0123456789abcdef0123456789abcdef")}
		breach := adminBreach{ID: "br_update_write_failure", Status: "detected", DiscoveredAt: time.Now().UTC()}
		if err := s.saveAdminBreaches(adminBreachStore{Breaches: []adminBreach{breach}}); err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/compliance/breaches/"+breach.ID, nil)
		r.Body = io.NopCloser(&onFirstRead{reader: strings.NewReader(`{"status":"investigating"}`), action: func() { s.setEncryptionKeys(nil, nil, time.Time{}) }})
		route := chi.NewRouteContext()
		route.URLParams.Add("breach_id", breach.ID)
		r = r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, route))
		r = withBreachAdminIdentity(r)
		w := httptest.NewRecorder()
		s.handleAdminBreachesAPI(w, r)
		if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), localizedHTTPMessage(r, w.Code)) {
			t.Fatalf("update persistence failure response = %d: %s", w.Code, w.Body.String())
		}
		s.setEncryptionKeys([]byte("0123456789abcdef0123456789abcdef"), nil, time.Time{})
		data, err := s.loadAdminBreaches()
		if err != nil || len(data.Breaches) != 1 || data.Breaches[0].Status != "detected" {
			t.Fatalf("breach after failed update = %#v, %v", data.Breaches, err)
		}
	})

	t.Run("report returns an error when aggregate status cannot be read", func(t *testing.T) {
		database, err := store.NewSQLiteStore(":memory:")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = database.Close() })
		s := &Server{Config: &config.Config{}, ConfigPath: filepath.Join(t.TempDir(), "server.yml"), encryptionKey: []byte("0123456789abcdef0123456789abcdef")}
		s.Store = breachCountFailureStore{Store: database, BreachNotificationStore: database}
		s.Config.Server.Compliance = map[string]bool{"gdpr": true}
		breach := adminBreach{ID: "br_report_store_failure", Status: "detected", DiscoveredAt: time.Now().UTC()}
		if err := s.saveAdminBreaches(adminBreachStore{Breaches: []adminBreach{breach}}); err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/compliance/breaches/"+breach.ID+"/report?authority=gdpr", nil)
		route := chi.NewRouteContext()
		route.URLParams.Add("breach_id", breach.ID)
		r = r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, route))
		r = withBreachAdminIdentity(r)
		w := httptest.NewRecorder()
		s.handleAdminBreachesAPI(w, r)
		if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), localizedHTTPMessage(r, w.Code)) {
			t.Fatalf("report failure response = %d: %s", w.Code, w.Body.String())
		}
	})
}

type onFirstRead struct {
	reader io.Reader
	action func()
	done   bool
}

func (r *onFirstRead) Read(buffer []byte) (int, error) {
	if !r.done {
		r.done = true
		r.action()
	}
	return r.reader.Read(buffer)
}

func TestBreachNotificationAggregateReconciliationRetriesWithoutRedelivery(t *testing.T) {
	ctx := context.Background()
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	user := &model.User{Username: "breach-recipient", Email: "recipient@example.test", PasswordHash: "hash", Approved: true, EmailVerified: true}
	if err := database.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	breachID := "br_aggregate_retry"
	if _, err := database.QueueBreachNotifications(ctx, breachID, []string{model.UserIDString(user.ID)}, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	s := minimalServer()
	s.ConfigPath = filepath.Join(t.TempDir(), "server.yml")
	s.encryptionKey = []byte("0123456789abcdef0123456789abcdef")
	logger, err := logging.New(filepath.Join(t.TempDir(), "logs"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logger.Close(ctx) })
	s.Logger = logger
	s.Store = &breachCountFailOnceStore{Store: database, BreachNotificationStore: database}
	if err := s.saveAdminBreaches(adminBreachStore{Breaches: []adminBreach{{ID: breachID, Status: "notifying", DiscoveredAt: time.Now().UTC(), NotificationSnapshotAudited: true}}}); err != nil {
		t.Fatal(err)
	}
	if err := s.processBreachNotifications(ctx); err == nil {
		t.Fatal("worker succeeded despite an aggregate-count read failure")
	}
	counts, err := database.CountBreachNotifications(ctx, breachID)
	if err != nil || counts["queued"] != 0 || counts["failed"] != 1 {
		t.Fatalf("delivery state after aggregate-count failure = %#v, %v", counts, err)
	}
	if err := s.processBreachNotifications(ctx); err != nil {
		t.Fatalf("worker aggregate reconciliation retry: %v", err)
	}
	counts, err = database.CountBreachNotifications(ctx, breachID)
	if err != nil || counts["queued"] != 0 || counts["failed"] != 1 {
		t.Fatalf("delivery state after aggregate reconciliation = %#v, %v", counts, err)
	}
	data, err := s.loadAdminBreaches()
	if err != nil || len(data.Breaches) != 1 || !data.Breaches[0].NotificationCountsAudited || data.Breaches[0].NotificationCounts != "queued=0 sent=0 failed=1" {
		t.Fatalf("persisted aggregate reconciliation = %#v, %v", data.Breaches, err)
	}
}

func TestBreachCreateSurfacesAuditAppendFailureAfterSavingRecord(t *testing.T) {
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	logDir := filepath.Join(t.TempDir(), "logs")
	logger, err := logging.New(logDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logger.Close(context.Background()) })
	if err := logger.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	makeAuditLogUnavailable(t, logDir)
	s := &Server{Config: &config.Config{}, ConfigPath: filepath.Join(t.TempDir(), "server.yml"), encryptionKey: []byte("0123456789abcdef0123456789abcdef"), Logger: logger, Store: database}
	body := `{"occurred_at":"2026-12-01T12:00:00Z","discovered_at":"2026-12-01T12:30:00Z","severity":"high","type":"data exposure","summary":"Customer records exposed","description":"Investigation started","detection_method":"manual","affected_data":["email"],"affected_count":1,"containment":"initial containment"}`
	r := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/compliance/breaches", strings.NewReader(body))
	r = withBreachAdminIdentity(r)
	w := httptest.NewRecorder()
	s.handleAdminBreachesAPI(w, r)
	if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), localizedHTTPMessage(r, w.Code)) {
		t.Fatalf("create audit failure response = %d: %s", w.Code, w.Body.String())
	}
	data, err := s.loadAdminBreaches()
	if err != nil || len(data.Breaches) != 1 || len(data.Breaches[0].PendingAuditEvents) != 1 {
		t.Fatalf("saved breach after audit failure = %#v, %v", data.Breaches, err)
	}
	restoreAuditLog(t, logger, logDir)
	if err := s.processBreachNotifications(context.Background()); err != nil {
		t.Fatalf("worker audit recovery: %v", err)
	}
	data, err = s.loadAdminBreaches()
	if err != nil || len(data.Breaches) != 1 || len(data.Breaches[0].PendingAuditEvents) != 0 {
		t.Fatalf("pending audit after retry = %#v, %v", data.Breaches, err)
	}
}

func TestBreachWorkerWaitsForSnapshotAuditAndRecoversWithoutResending(t *testing.T) {
	ctx := context.Background()
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	user := &model.User{Username: "breach-recipient", Email: "recipient@example.test", PasswordHash: "hash", Approved: true, EmailVerified: true}
	if err := database.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	breachID := "br_snapshot_audit_retry"
	if _, err := database.QueueBreachNotifications(ctx, breachID, []string{model.UserIDString(user.ID)}, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	logDir := filepath.Join(t.TempDir(), "logs")
	logger, err := logging.New(logDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logger.Close(ctx) })
	s := minimalServer()
	s.ConfigPath = filepath.Join(t.TempDir(), "server.yml")
	s.encryptionKey = []byte("0123456789abcdef0123456789abcdef")
	s.Logger = logger
	s.Store = database
	if err := s.saveAdminBreaches(adminBreachStore{Breaches: []adminBreach{{ID: breachID, Status: "notifying", DiscoveredAt: time.Now().UTC(), Timeline: []adminBreachEvent{{Actor: "admin", Action: "notification_queued", Details: "snapshot_size=1 queued=1 sent=0 failed=0"}}}}}); err != nil {
		t.Fatal(err)
	}
	if err := logger.Close(ctx); err != nil {
		t.Fatal(err)
	}
	makeAuditLogUnavailable(t, logDir)
	if err := s.processBreachNotifications(ctx); err == nil {
		t.Fatal("worker delivered a notification before the snapshot audit append succeeded")
	}
	counts, err := database.CountBreachNotifications(ctx, breachID)
	if err != nil || counts["queued"] != 1 || counts["failed"] != 0 {
		t.Fatalf("queue after snapshot audit failure = %#v, %v", counts, err)
	}
	restoreAuditLog(t, logger, logDir)
	if err := s.processBreachNotifications(ctx); err != nil {
		t.Fatalf("worker after audit recovery: %v", err)
	}
	counts, err = database.CountBreachNotifications(ctx, breachID)
	if err != nil || counts["queued"] != 0 || counts["failed"] != 1 {
		t.Fatalf("queue after audit recovery = %#v, %v", counts, err)
	}
	data, err := s.loadAdminBreaches()
	if err != nil || len(data.Breaches) != 1 || !data.Breaches[0].NotificationSnapshotAudited {
		t.Fatalf("snapshot audit marker after retry = %#v, %v", data.Breaches, err)
	}
}

func TestBreachQueueAndListStoreFailuresAreReturned(t *testing.T) {
	ctx := context.Background()
	t.Run("notify reports queue failure", func(t *testing.T) {
		database, err := store.NewSQLiteStore(":memory:")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = database.Close() })
		user := &model.User{Username: "breach-recipient", Email: "recipient@example.test", PasswordHash: "hash", Approved: true, EmailVerified: true}
		if err := database.CreateUser(ctx, user); err != nil {
			t.Fatal(err)
		}
		breach := adminBreach{ID: "br_queue_failure", Status: "contained", DiscoveredAt: time.Now().UTC()}
		s := &Server{Config: &config.Config{}, ConfigPath: filepath.Join(t.TempDir(), "server.yml"), encryptionKey: []byte("0123456789abcdef0123456789abcdef")}
		s.Store = breachQueueFailureStore{Store: database, UserLifecycleStore: database, BreachNotificationStore: database}
		if err := s.saveAdminBreaches(adminBreachStore{Breaches: []adminBreach{breach}}); err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/compliance/breaches/"+breach.ID+"/notify", strings.NewReader("{}"))
		route := chi.NewRouteContext()
		route.URLParams.Add("breach_id", breach.ID)
		r = r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, route))
		r = withBreachAdminIdentity(r)
		w := httptest.NewRecorder()
		s.handleAdminBreachesAPI(w, r)
		if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), localizedHTTPMessage(r, w.Code)) {
			t.Fatalf("notify queue failure response = %d: %s", w.Code, w.Body.String())
		}
	})

	t.Run("worker returns queued-list failure", func(t *testing.T) {
		database, err := store.NewSQLiteStore(":memory:")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = database.Close() })
		s := minimalServer()
		s.ConfigPath = filepath.Join(t.TempDir(), "server.yml")
		s.Store = breachListFailureStore{Store: database, BreachNotificationStore: database}
		if err := s.processBreachNotifications(ctx); err == nil {
			t.Fatal("worker succeeded despite a queued-notification list failure")
		}
	})
}

func TestBreachUpdateAndReportSurfaceAuditAppendFailures(t *testing.T) {
	ctx := context.Background()
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	logDir := filepath.Join(t.TempDir(), "logs")
	logger, err := logging.New(logDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logger.Close(ctx) })
	s := &Server{Config: &config.Config{}, ConfigPath: filepath.Join(t.TempDir(), "server.yml"), encryptionKey: []byte("0123456789abcdef0123456789abcdef"), Logger: logger, Store: database}
	s.Config.Server.Compliance = map[string]bool{"gdpr": true}
	breach := adminBreach{ID: "br_audit_write_failure", Status: "detected", DiscoveredAt: time.Now().UTC()}
	if err := s.saveAdminBreaches(adminBreachStore{Breaches: []adminBreach{breach}}); err != nil {
		t.Fatal(err)
	}
	if err := logger.Close(ctx); err != nil {
		t.Fatal(err)
	}
	makeAuditLogUnavailable(t, logDir)
	update := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/compliance/breaches/"+breach.ID, strings.NewReader(`{"status":"investigating"}`))
	updateRoute := chi.NewRouteContext()
	updateRoute.URLParams.Add("breach_id", breach.ID)
	update = update.WithContext(context.WithValue(update.Context(), chi.RouteCtxKey, updateRoute))
	update = withBreachAdminIdentity(update)
	updateResponse := httptest.NewRecorder()
	s.handleAdminBreachesAPI(updateResponse, update)
	if updateResponse.Code != http.StatusInternalServerError || !strings.Contains(updateResponse.Body.String(), localizedHTTPMessage(update, updateResponse.Code)) {
		t.Fatalf("update audit failure response = %d: %s", updateResponse.Code, updateResponse.Body.String())
	}
	report := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/compliance/breaches/"+breach.ID+"/report?authority=gdpr", nil)
	reportRoute := chi.NewRouteContext()
	reportRoute.URLParams.Add("breach_id", breach.ID)
	report = report.WithContext(context.WithValue(report.Context(), chi.RouteCtxKey, reportRoute))
	report = withBreachAdminIdentity(report)
	reportResponse := httptest.NewRecorder()
	s.handleAdminBreachesAPI(reportResponse, report)
	if reportResponse.Code != http.StatusServiceUnavailable || !strings.Contains(reportResponse.Body.String(), localizedHTTPMessage(report, reportResponse.Code)) {
		t.Fatalf("report audit failure response = %d: %s", reportResponse.Code, reportResponse.Body.String())
	}
}

func makeAuditLogUnavailable(t *testing.T, logDir string) {
	t.Helper()
	path := filepath.Join(logDir, "audit.log")
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
}

func restoreAuditLog(t *testing.T, logger *logging.Logger, logDir string) {
	t.Helper()
	if err := os.Remove(filepath.Join(logDir, "audit.log")); err != nil {
		t.Fatal(err)
	}
	if err := logger.Reopen(); err != nil {
		t.Fatal(err)
	}
}

type breachCountFailureStore struct {
	store.Store
	store.BreachNotificationStore
}

func (breachCountFailureStore) CountBreachNotifications(context.Context, string) (map[string]int, error) {
	return nil, errors.New("injected aggregate count failure")
}

type breachCountFailOnceStore struct {
	store.Store
	store.BreachNotificationStore
	failed bool
}

type breachQueueFailureStore struct {
	store.Store
	store.UserLifecycleStore
	store.BreachNotificationStore
}

func (breachQueueFailureStore) QueueBreachNotifications(context.Context, string, []string, time.Time) (int, error) {
	return 0, errors.New("injected queue failure")
}

type breachListFailureStore struct {
	store.Store
	store.BreachNotificationStore
}

func (breachListFailureStore) ListQueuedBreachNotifications(context.Context, string, int) ([]store.BreachNotification, error) {
	return nil, errors.New("injected list failure")
}

func (s *breachCountFailOnceStore) CountBreachNotifications(ctx context.Context, breachID string) (map[string]int, error) {
	if !s.failed {
		s.failed = true
		return nil, errors.New("injected aggregate count read failure")
	}
	return s.BreachNotificationStore.CountBreachNotifications(ctx, breachID)
}
