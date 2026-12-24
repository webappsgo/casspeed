package server

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/logging"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
)

func TestFailedLoginDetectionWindowsAndUniqueAccounts(t *testing.T) {
	now := time.Date(2026, time.December, 23, 12, 0, 0, 0, time.UTC)
	events := make([]failedLoginEvent, 0, bruteForceThreshold+1)
	for index := 0; index < bruteForceThreshold; index++ {
		events = appendRecentLoginFailure(events, failedLoginEvent{at: now.Add(time.Duration(index) * time.Second), accountID: "account-one"}, bruteForceWindow)
	}
	if got := countLoginEvents(events, bruteForceWindow, now.Add(10*time.Second)); got != bruteForceThreshold {
		t.Fatalf("failed logins in brute-force window = %d", got)
	}
	if got := countDistinctLoginAccounts(events, credentialStuffWindow, now.Add(10*time.Second)); got != 1 {
		t.Fatalf("distinct accounts for one-account guessing = %d, want 1", got)
	}
	events = appendRecentLoginFailure(events, failedLoginEvent{at: now.Add(11 * time.Minute), accountID: "account-two"}, credentialStuffWindow)
	if got := countLoginEvents(events, credentialStuffWindow, now.Add(11*time.Minute)); got != 1 {
		t.Fatalf("stale failed logins retained after window: %d", got)
	}
}

func TestAutomatedBreachPersistsAndQueuesEveryAdminAlert(t *testing.T) {
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = database.Close() }()
	ctx := context.Background()
	adminIDs := make([]int, 0, 2)
	for _, username := range []string{"security-one", "security-two"} {
		account := &model.Admin{Username: username, Password: "test-hash", Email: username + "@example.test", EmailVerified: true, Role: "server_admin", Enabled: true}
		if err := database.CreateAdmin(ctx, account); err != nil {
			t.Fatal(err)
		}
		adminIDs = append(adminIDs, account.ID)
	}
	logger, err := logging.New(filepath.Join(t.TempDir(), "logs"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logger.Close(context.Background()) })
	server := &Server{
		Config: &config.Config{}, ConfigPath: filepath.Join(t.TempDir(), "server.yml"), Store: database,
		encryptionKey: []byte("0123456789abcdef0123456789abcdef"), Logger: logger,
	}
	if err := server.recordAutomatedBreach(ctx, "brute_force", "medium", "unauthorized_access", "Brute-force detection", "Repeated failed login attempts.", "192.0.2.9", "source_ip:192.0.2.9", "block_ip", 0); err != nil {
		t.Fatalf("record automated breach: %v", err)
	}
	data, err := server.loadAdminBreaches()
	if err != nil {
		t.Fatal(err)
	}
	if len(data.Breaches) != 1 {
		t.Fatalf("persisted breach count = %d, want 1", len(data.Breaches))
	}
	breach := data.Breaches[0]
	if breach.DetectionMethod != "automated" || breach.Status != "detected" || breach.DetectedBy != "system" {
		t.Fatalf("persisted automated breach = %#v", breach)
	}
	for _, adminID := range adminIDs {
		items, err := database.GetAdminNotifications(ctx, adminID, 100, false)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, item := range items {
			if item.Link == "/server/administration/compliance/breaches/"+breach.ID && strings.Contains(item.Message, "trigger=brute_force") {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("admin %d has no queued breach alert for %s", adminID, breach.ID)
		}
	}
	if err := server.recordAutomatedBreach(ctx, "brute_force", "medium", "unauthorized_access", "Brute-force detection", "Repeated failed login attempts.", "192.0.2.9", "source_ip:192.0.2.9", "block_ip", 0); err != nil {
		t.Fatal(err)
	}
	data, err = server.loadAdminBreaches()
	if err != nil || len(data.Breaches) != 1 {
		t.Fatalf("deduplicated breach records = %d, %v; want 1", len(data.Breaches), err)
	}
}

func TestLoginAttemptIdentifierRestoresRequestBody(t *testing.T) {
	for _, body := range []string{`{"identifier":"person@example.test","password":"secret"}`, "username=person&password=secret"} {
		request, err := http.NewRequest(http.MethodPost, "/api/v2/users/login", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		got := loginAttemptIdentifier(request)
		if got != "person@example.test" && got != "person" {
			t.Fatalf("login identifier for %q = %q", body, got)
		}
		restored, err := io.ReadAll(request.Body)
		if err != nil || string(restored) != body {
			t.Fatalf("request body was not restored: %q, %v", restored, err)
		}
	}
}

func TestBruteForceAndCredentialStuffingThresholdsStayFixed(t *testing.T) {
	if bruteForceThreshold != 10 || bruteForceWindow != 5*time.Minute {
		t.Fatalf("brute-force threshold/window = %d/%s", bruteForceThreshold, bruteForceWindow)
	}
	if credentialStuffCount != 50 || credentialStuffWindow != 10*time.Minute {
		t.Fatalf("credential-stuffing threshold/window = %d/%s", credentialStuffCount, credentialStuffWindow)
	}
}

func TestSecurityDetectorPrunesHighCardinalityState(t *testing.T) {
	now := time.Now().UTC()
	detector := securityBreachDetector{
		byIP:      make(map[string][]failedLoginEvent, securityDetectorMaxKeys+1),
		triggered: make(map[string]time.Time, securityDetectorMaxKeys+1),
		throttle:  make(map[string]time.Time, securityDetectorMaxKeys+1),
	}
	observations := make(map[string]sessionSecurityObservation, securityDetectorMaxKeys+1)
	for index := 0; index <= securityDetectorMaxKeys; index++ {
		key := fmt.Sprintf("key-%d", index)
		detector.byIP[key] = []failedLoginEvent{{at: now}}
		detector.triggered[key] = now
		detector.throttle[key] = now.Add(time.Hour)
		observations[key] = sessionSecurityObservation{seenAt: now}
	}
	detector.pruneLoginState(now)
	pruneSessionObservations(observations, now)
	if len(detector.byIP) > securityDetectorMaxKeys || len(detector.triggered) > securityDetectorMaxKeys || len(detector.throttle) > securityDetectorMaxKeys || len(observations) > securityDetectorMaxKeys {
		t.Fatalf("high-cardinality detector state was not bounded: by_ip=%d triggered=%d throttle=%d sessions=%d", len(detector.byIP), len(detector.triggered), len(detector.throttle), len(observations))
	}
}

func TestFileAccessAnomalyIsRateLimitedPerSourceAndAccount(t *testing.T) {
	server := &Server{}
	request := httptest.NewRequest(http.MethodGet, "/users/data/export/missing", nil)
	request.RemoteAddr = "192.0.2.20:4321"
	server.recordFileAccessAnomaly(request, "user-7", "missing-one")
	server.recordFileAccessAnomaly(request, "user-7", "missing-two")
	if got := len(server.securityBreaches.triggered); got != 1 {
		t.Fatalf("file access anomaly events = %d, want one deduplicated event", got)
	}
}

func TestSensitiveSecurityActionRequiresMutation(t *testing.T) {
	for _, test := range []struct {
		method string
		path   string
		want   bool
	}{
		{method: http.MethodGet, path: "/users/export", want: false},
		{method: http.MethodPost, path: "/users/export", want: true},
		{method: http.MethodPatch, path: "/users/security/2fa/disable", want: true},
		{method: http.MethodPost, path: "/users/profile", want: false},
	} {
		request, err := http.NewRequest(test.method, test.path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := isSensitiveSecurityAction(request); got != test.want {
			t.Errorf("isSensitiveSecurityAction(%s %s) = %t, want %t", test.method, test.path, got, test.want)
		}
	}
}

func TestMFAEnrollmentRoutesRemainAvailableDuringStepUp(t *testing.T) {
	for _, test := range []struct {
		method string
		path   string
		want   bool
	}{
		{method: http.MethodGet, path: "/users/security/2fa", want: true},
		{method: http.MethodPost, path: "/users/security/2fa/start", want: true},
		{method: http.MethodPost, path: "/users/security/2fa/verify", want: true},
		{method: http.MethodGet, path: "/users/security", want: false},
		{method: http.MethodPost, path: "/users/security/2fa/disable", want: false},
	} {
		request, err := http.NewRequest(test.method, test.path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := isUserMFAEnrollmentRoute(request); got != test.want {
			t.Errorf("isUserMFAEnrollmentRoute(%s %s) = %t, want %t", test.method, test.path, got, test.want)
		}
	}
}
