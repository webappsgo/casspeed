package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/common/i18n"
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

func TestSecurityBreachNotificationMessagesHaveTranslations(t *testing.T) {
	keys := []string{
		"notifications.security_failed_logins",
		"notifications.security_brute_force_blocked",
		"notifications.security_unusual_access_paused",
		"notifications.security_unusual_access_enrollment",
		"notifications.security_database_anomaly_title",
		"notifications.security_database_anomaly_message",
		"notifications.security_file_access_anomaly_title",
		"notifications.security_file_access_anomaly_message",
		"notifications.security_session_ended",
		"notifications.security_api_credential_revoked",
		"notifications.security_enable_2fa_before_sensitive",
		"notifications.security_api_2fa_required",
		"notifications.security_sensitive_action_2fa_required",
		"notifications.security_api_abuse_throttled",
		"notifications.security_mass_export_limited",
		"notifications.security_privilege_escalation_attempt",
		"notifications.security_privilege_escalation_revoked",
	}
	languages := []string{"en", "es", "fr", "de", "it", "ar"}
	english, err := i18n.Resolve("en")
	if err != nil {
		t.Fatalf("load English locale: %v", err)
	}
	for _, language := range languages {
		catalog, err := i18n.Resolve(language)
		if err != nil {
			t.Fatalf("load %s locale: %v", language, err)
		}
		for _, key := range keys {
			translated := catalog.T(key, nil)
			if translated == key || translated == "" {
				t.Errorf("%s locale has no translation for %s", language, key)
			}
			if language != "en" && translated == english.T(key, nil) {
				t.Errorf("%s locale fell back to English for %s", language, key)
			}
		}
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

func TestLoginDetectionsApplyActionsAndPersistBreachRecords(t *testing.T) {
	newServer := func(t *testing.T) *Server {
		t.Helper()
		database, err := store.NewSQLiteStore(":memory:")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = database.Close() })
		server := &Server{
			Config: config.Default(), Store: database,
			ConfigPath: filepath.Join(t.TempDir(), "server.yml"),
			DataDir: filepath.Join(t.TempDir(), "data"),
		}
		server.setEncryptionKeys([]byte("0123456789abcdef0123456789abcdef"), nil, time.Time{})
		return server
	}
	newRequest := func() *http.Request {
		request := httptest.NewRequest(http.MethodPost, "/server/auth/login", nil)
		request.RemoteAddr = "192.0.2.44:54321"
		return request
	}
	assertBreach := func(t *testing.T, server *Server, trigger string) {
		t.Helper()
		data, err := server.loadAdminBreaches()
		if err != nil {
			t.Fatal(err)
		}
		for _, breach := range data.Breaches {
			if breach.DetectionMethod == "automated" && breach.Status == "detected" && len(breach.Timeline) > 0 && breach.Timeline[0].Details == "trigger="+trigger {
				return
			}
		}
		t.Fatalf("no detected automated breach record for %s", trigger)
	}

	bruteForceServer := newServer(t)
	for range bruteForceThreshold {
		bruteForceServer.recordFailedLogin(newRequest(), "same-account")
	}
	blocks, err := bruteForceServer.loadAdminNetworkSecurityState()
	if err != nil || len(blocks.Blocks) != 1 || blocks.Blocks[0].IP != "192.0.2.44" {
		t.Fatalf("brute-force IP block state = %#v, %v", blocks.Blocks, err)
	}
	assertBreach(t, bruteForceServer, "brute_force")

	credentialStuffingServer := newServer(t)
	for index := range credentialStuffCount {
		credentialStuffingServer.recordFailedLogin(newRequest(), fmt.Sprintf("account-%d", index))
	}
	if retry := credentialStuffingServer.loginThreatThrottleRetry("192.0.2.44", time.Now().UTC()); retry < 1 || retry > int(time.Hour.Seconds()) {
		t.Fatalf("credential-stuffing IP throttle = %d seconds, want 1..3600", retry)
	}
	assertBreach(t, credentialStuffingServer, "credential_stuffing")
}

func TestUserSessionAnomalyInvalidatesSessionAndNotifiesAccount(t *testing.T) {
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	user := &model.User{Username: "session-anomaly", Email: "session-anomaly@example.test", PasswordHash: "test-hash", Approved: true, EmailVerified: true}
	if err := database.CreateUser(t.Context(), user); err != nil {
		t.Fatal(err)
	}
	const sessionID = "session-anomaly-session"
	if err := database.CreateSession(t.Context(), &model.Session{ID: sessionID, UserID: model.UserIDString(user.ID), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	server := &Server{Config: config.Default(), Store: database, ConfigPath: filepath.Join(t.TempDir(), "server.yml")}
	server.setEncryptionKeys([]byte("0123456789abcdef0123456789abcdef"), nil, time.Time{})
	key := hashSecurityIdentifier(sessionID)
	server.securityBreaches.sessions = map[string]sessionSecurityObservation{
		key: {ip: "192.0.2.10", seenAt: time.Now().UTC()},
	}
	request := httptest.NewRequest(http.MethodGet, "/users/settings", nil)
	request.RemoteAddr = "192.0.2.11:54321"
	request.AddCookie(&http.Cookie{Name: "user_session", Value: sessionID})
	if !server.observeUserSession(request) {
		t.Fatal("session location change was not detected")
	}
	if stored, err := database.GetSession(t.Context(), sessionID); err != nil || stored != nil {
		t.Fatalf("anomalous session lookup = %#v, %v; want deleted session", stored, err)
	}
	notifications, err := database.GetUserNotifications(t.Context(), model.UserIDString(user.ID), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(notifications) != 1 || notifications[0].Message != "notifications.security_session_ended" {
		t.Fatalf("session anomaly notifications = %#v", notifications)
	}
	data, err := server.loadAdminBreaches()
	if err != nil {
		t.Fatal(err)
	}
	if len(data.Breaches) != 1 || data.Breaches[0].DetectionMethod != "automated" || data.Breaches[0].Status != "detected" || data.Breaches[0].Timeline[0].Details != "trigger=session_anomaly" {
		t.Fatalf("session anomaly breach record = %#v", data.Breaches)
	}
}

func TestAPIAbuseThrottleIsPerTokenAndEndpointClass(t *testing.T) {
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	user := &model.User{Username: "api-abuse-user", Email: "api-abuse@example.test", PasswordHash: "test-hash", Approved: true, EmailVerified: true}
	if err := database.CreateUser(t.Context(), user); err != nil {
		t.Fatal(err)
	}
	createToken := func(id, secret string) {
		digest := sha256.Sum256([]byte(secret))
		if err := database.CreateAPIToken(t.Context(), &model.APIToken{
			ID: id, UserID: model.UserIDString(user.ID), Token: hex.EncodeToString(digest[:]),
			TokenPrefix: secret[:8], Name: id, Scope: "global", CreatedAt: time.Now().UTC(),
		}); err != nil {
			t.Fatalf("create API token %s: %v", id, err)
		}
	}
	firstSecret := "usr_" + strings.Repeat("a", 32)
	secondSecret := "usr_" + strings.Repeat("b", 32)
	createToken("api-abuse-first", firstSecret)
	createToken("api-abuse-second", secondSecret)
	configuration := config.Default()
	configuration.Server.RateLimit.Read = config.RateWindowLimit{Requests: 1, Window: 60}
	configuration.Server.RateLimit.Write = config.RateWindowLimit{Requests: 1, Window: 60}
	server := &Server{
		Config: configuration, Store: database, ConfigPath: filepath.Join(t.TempDir(), "server.yml"),
		encryptionKey: []byte(strings.Repeat("k", 32)),
	}
	makeRequest := func(method, secret string) *http.Request {
		request := httptest.NewRequest(method, "/api/v1/users/settings", nil)
		request.RemoteAddr = "192.0.2.90:54321"
		request.Header.Set("Authorization", "Bearer "+secret)
		return request
	}
	for index := 0; index < 5; index++ {
		server.recordAPIRateAbuse(makeRequest(http.MethodGet, firstSecret))
		server.recordAPIRateAbuse(makeRequest(http.MethodPost, firstSecret))
	}
	firstTokenDigest := sha256.Sum256([]byte(firstSecret))
	firstTokenHash := hex.EncodeToString(firstTokenDigest[:])
	if retry := server.apiThreatThrottleRetry(firstTokenHash, time.Now().UTC()); retry != 0 {
		t.Fatalf("combined read/write requests triggered token throttle: %d seconds", retry)
	}
	for index := 0; index < 5; index++ {
		server.recordAPIRateAbuse(makeRequest(http.MethodGet, firstSecret))
	}
	if retry := server.apiThreatThrottleRetry(firstTokenHash, time.Now().UTC()); retry < 1 || retry > 15*60 {
		t.Fatalf("first token throttle duration = %d seconds, want 1..900", retry)
	}
	secondTokenDigest := sha256.Sum256([]byte(secondSecret))
	if retry := server.apiThreatThrottleRetry(hex.EncodeToString(secondTokenDigest[:]), time.Now().UTC()); retry != 0 {
		t.Fatalf("second token sharing the IP was throttled for %d seconds", retry)
	}
	if retry := server.apiThreatThrottleRetry("192.0.2.90", time.Now().UTC()); retry != 0 {
		t.Fatalf("shared source IP was throttled for %d seconds", retry)
	}
	for index := 0; index < 10; index++ {
		server.recordAPIRateAbuse(makeRequest(http.MethodGet, firstSecret))
	}
	breaches, err := server.loadAdminBreaches()
	if err != nil {
		t.Fatalf("load API-abuse breach: %v", err)
	}
	if len(breaches.Breaches) != 1 || breaches.Breaches[0].DetectionMethod != "automated" {
		t.Fatalf("API-abuse events were not deduplicated for the token: %#v", breaches.Breaches)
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
