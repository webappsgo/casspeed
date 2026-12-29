package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/cache"
	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/mode"
	"github.com/casapps/casspeed/src/server/model"
)

func TestAccessLogSuppressesSuccessfulHealthAndKeepsFailures(t *testing.T) {
	var output bytes.Buffer
	accessLog := log.New(&output, "", 0)
	handler := accessLogMiddleware(accessLog)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/server/healthz" {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))

	for _, path := range []string{"/server/healthz", "/api/v1/server/healthz", "/api/healthz"} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
	}
	if output.Len() == 0 || strings.Count(output.String(), "/api/v1/server/healthz") != 1 {
		t.Fatalf("access log = %q, want only the failing health request", output.String())
	}
	if strings.Contains(output.String(), "GET /server/healthz ") || strings.Contains(output.String(), "GET /api/healthz ") {
		t.Fatalf("successful health requests were logged: %q", output.String())
	}
}

func TestAccessLogUsesRedactedRequestURI(t *testing.T) {
	var output bytes.Buffer
	accessLog := log.New(&output, "", 0)
	handler := redactOneTimeTokenInAccessLog(accessLogMiddleware(accessLog)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})))
	request := httptest.NewRequest(http.MethodGet, "/server/auth/verify/?token=private-value", nil)
	handler.ServeHTTP(httptest.NewRecorder(), request)

	if strings.Contains(output.String(), "private-value") {
		t.Fatalf("access log leaked a one-time token: %q", output.String())
	}
	if !strings.Contains(output.String(), "token=%5BREDACTED%5D") {
		t.Fatalf("access log did not use the redacted request URI: %q", output.String())
	}
}

func TestAccessLogFormatsApacheNginxJSONAndCustom(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "http://casspeed.example/speed?token=xxxxx&page=2", nil)
	request.RemoteAddr = "192.0.2.8:43120"
	request.Header.Set("User-Agent", "test-agent")
	request.Header.Set("Referer", "https://referrer.example/page")
	for _, test := range []struct {
		format string
		custom string
		check  func(string) bool
	}{
		{"apache", "", func(line string) bool {
			return strings.Contains(line, `"GET /speed?token=xxxxx&page=2 HTTP/1.1" 200 17`) && strings.Contains(line, `"test-agent"`) && strings.Contains(line, `request_id="request-1"`)
		}},
		{"nginx", "", func(line string) bool {
			return strings.Contains(line, `"GET /speed?token=xxxxx&page=2 HTTP/1.1" 200 17`) && !strings.Contains(line, "test-agent") && strings.Contains(line, "request_id=request-1")
		}},
		{"json", "", func(line string) bool {
			var entry map[string]any
			return json.Unmarshal([]byte(line), &entry) == nil && entry["ip"] == "192.0.2.8" && entry["method"] == "GET" && entry["path"] == "/speed" && entry["status"] == float64(200) && entry["size"] == float64(17) && entry["ua"] == "test-agent" && entry["request_id"] == "request-1"
		}},
		{"custom", "{remote_ip} {method} {path} {query} {request_id} {tls_version}", func(line string) bool { return line == "192.0.2.8 GET /speed token=xxxxx&page=2 request-1 " }},
	} {
		line := formatAccessLog(test.format, test.custom, request, "request-1", "/speed?token=xxxxx&page=2", http.StatusOK, 17, time.Millisecond)
		if !test.check(line) {
			t.Errorf("%s access log format = %q", test.format, line)
		}
	}
}

func TestHealthReportsDatabaseDiskAndSchedulerState(t *testing.T) {
	server := newRouteDriftServer(t)
	health := server.buildHealthResponse()
	if health.Checks.Database != "ok" {
		t.Fatalf("database health = %q, want ok", health.Checks.Database)
	}
	if health.Checks.Disk != "ok" && health.Checks.Disk != "error" {
		t.Fatalf("disk health = %q, want ok or error", health.Checks.Disk)
	}
	if health.Checks.Scheduler != "error" {
		t.Fatalf("scheduler health = %q, want error before scheduler start", health.Checks.Scheduler)
	}

	dataDir := server.DataDir
	server.DataDir = filepath.Join(t.TempDir(), "missing")
	if health = server.buildHealthResponse(); health.Checks.Disk != "error" || health.Status != "maintenance" || health.Maintenance == nil || health.Maintenance.Reason != "filesystem_failure" {
		t.Fatalf("missing data path health = %#v, want filesystem maintenance", health)
	}
	server.DataDir = dataDir

	if err := server.Store.Close(); err != nil {
		t.Fatalf("close database for health failure check: %v", err)
	}
	server.refreshHealthSnapshot()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil)
	response := httptest.NewRecorder()
	server.handleHealth(response, request)
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("health status = %d, want %d", response.Code, http.StatusServiceUnavailable)
	}
	if response.Header().Get("Retry-After") != "30" || response.Header().Get("X-Maintenance-Mode") != "true" || response.Header().Get("X-Maintenance-Reason") != "database_connection" {
		t.Fatalf("maintenance health headers = %#v", response.Header())
	}
	health = server.buildHealthResponse()
	if health.Status != "maintenance" || health.Checks.Database != "error" {
		t.Fatalf("database failure health = %#v", health)
	}
	if health.Maintenance == nil || health.Maintenance.Reason != "database_connection" || !health.Maintenance.SelfHealing.Enabled || health.Maintenance.Since == "" {
		t.Fatalf("maintenance diagnostics = %#v", health.Maintenance)
	}
}

func TestHealthReportsDegradedLegacyConfiguration(t *testing.T) {
	server := newRouteDriftServer(t)
	server.Config.Runtime.ConfigDegraded = true
	health := server.buildHealthResponse()
	if health.Checks.Dynamic["config"] != "degraded" {
		t.Fatalf("configuration health check = %q, want degraded", health.Checks.Dynamic["config"])
	}
	if health.Status != "degraded" {
		t.Fatalf("overall health status = %q, want degraded", health.Status)
	}
}

func TestHealthEndpointReadsCachedProbeResults(t *testing.T) {
	server := newRouteDriftServer(t)
	if err := server.Store.Close(); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil)
	request.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()
	server.handleHealth(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"database": "ok"`) {
		t.Fatalf("health response performed a probe instead of using the snapshot: %d %s", response.Code, response.Body.String())
	}

	server.refreshHealthSnapshot()
	refreshed := httptest.NewRecorder()
	server.handleHealth(refreshed, request)
	if refreshed.Code != http.StatusServiceUnavailable || !strings.Contains(refreshed.Body.String(), `"database": "error"`) {
		t.Fatalf("refreshed health response = %d %s, want cached database failure", refreshed.Code, refreshed.Body.String())
	}
}

func TestMaintenanceWritesReturnCanonical503(t *testing.T) {
	server := newRouteDriftServer(t)
	if err := server.Store.Close(); err != nil {
		t.Fatal(err)
	}
	server.observeMaintenance("database_connection")
	called := false
	handler := server.maintenanceWriteMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		called = true
	}))
	request := httptest.NewRequest(http.MethodPost, "/api/v1/users/profile", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if called || response.Code != http.StatusServiceUnavailable {
		t.Fatalf("maintenance write called downstream=%t status=%d", called, response.Code)
	}
	if response.Header().Get("Retry-After") != "30" || response.Header().Get("X-Maintenance-Mode") != "true" || response.Header().Get("X-Maintenance-Reason") != "database_connection" {
		t.Fatalf("maintenance headers = %#v", response.Header())
	}
	var body struct {
		OK      bool           `json:"ok"`
		Error   string         `json:"error"`
		Message string         `json:"message"`
		Details map[string]any `json:"details"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.OK || body.Error != "MAINTENANCE" || body.Message == "" || body.Details["reason"] != "database_connection" {
		t.Fatalf("maintenance error body = %#v", body)
	}
}

func TestDatabaseOutageBlocksReadsOutsideHealthAndMaintenanceShell(t *testing.T) {
	server := newRouteDriftServer(t)
	if err := server.Store.Close(); err != nil {
		t.Fatal(err)
	}
	server.observeMaintenance("database_connection")
	called := false
	handler := server.maintenanceWriteMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		called = true
	}))
	blocked := httptest.NewRecorder()
	handler.ServeHTTP(blocked, httptest.NewRequest(http.MethodGet, "/speed-tests/example", nil))
	if called || blocked.Code != http.StatusServiceUnavailable || blocked.Header().Get("X-Maintenance-Reason") != "database_connection" {
		t.Fatalf("database outage read called downstream=%t status=%d headers=%v", called, blocked.Code, blocked.Header())
	}
	cacheClient, err := cache.New(config.CacheConfig{Type: "memory"}, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := cacheClient.Close(); err != nil {
			t.Errorf("close cache client: %v", err)
		}
	})
	server.Cache = cacheClient
	called = false
	withHealthyCache := httptest.NewRecorder()
	handler.ServeHTTP(withHealthyCache, httptest.NewRequest(http.MethodGet, "/speed-tests/example", nil))
	if called || withHealthyCache.Code != http.StatusServiceUnavailable {
		t.Fatalf("healthy key-value cache incorrectly served database read: downstream=%t status=%d", called, withHealthyCache.Code)
	}
	for _, path := range []string{"/server/healthz", "/server/administration/maintenance", "/static/css/app.css"} {
		called = false
		allowed := httptest.NewRecorder()
		handler.ServeHTTP(allowed, httptest.NewRequest(http.MethodGet, path, nil))
		if !called {
			t.Errorf("database outage blocked allowed maintenance route %q: status=%d", path, allowed.Code)
		}
	}
}

func TestRestoreMaintenanceBlocksRequestsAndKeepsHealthVisible(t *testing.T) {
	server := newRouteDriftServer(t)
	server.restoreInProgress.Store(true)
	blocked := httptest.NewRecorder()
	server.serveCurrentRouter(blocked, httptest.NewRequest(http.MethodGet, "/", nil))
	if blocked.Code != http.StatusServiceUnavailable || blocked.Header().Get("X-Maintenance-Reason") != "backup_restore" {
		t.Fatalf("request during restore = %d headers=%v", blocked.Code, blocked.Header())
	}
	health := httptest.NewRecorder()
	server.serveCurrentRouter(health, httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil))
	var healthBody map[string]any
	if err := json.Unmarshal(health.Body.Bytes(), &healthBody); err != nil {
		t.Fatalf("health during restore is not JSON: %v: %s", err, health.Body.String())
	}
	if health.Code != http.StatusServiceUnavailable || healthBody["status"] != "maintenance" || health.Header().Get("X-Maintenance-Reason") != "backup_restore" {
		t.Fatalf("health during restore = %d %s", health.Code, health.Body.String())
	}
}

func TestMaintenancePageIsReadOnlyWhenSessionStoreIsUnavailable(t *testing.T) {
	server := newRouteDriftServer(t)
	if err := server.Store.Close(); err != nil {
		t.Fatal(err)
	}
	server.refreshHealthSnapshot()
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/server/administration/maintenance", nil)
	request.RemoteAddr = "127.0.0.1:12345"
	server.Router.ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable || !strings.Contains(response.Body.String(), "database_connection") {
		t.Fatalf("maintenance page response = %d: %s", response.Code, response.Body.String())
	}
	for _, element := range []string{`class="admin-topbar"`, `class="admin-footer"`, `href="#main-content"`} {
		if !strings.Contains(response.Body.String(), element) {
			t.Errorf("maintenance page is missing admin chrome element %q", element)
		}
	}
	if strings.Contains(response.Body.String(), `<nav`) || strings.Contains(response.Body.String(), `href="#navigation"`) || strings.Count(response.Body.String(), `class="skip-link"`) != 1 {
		t.Error("sessionless maintenance page exposed navigation or more than its main-content skip link")
	}
	for _, forbidden := range []string{"server.token", "encryption_key", "audit.log", server.ConfigPath, server.DataDir} {
		if strings.Contains(response.Body.String(), forbidden) {
			t.Errorf("maintenance page exposed %q", forbidden)
		}
	}
}

func TestMaintenancePageStillRequiresAuthenticationWhenDatabaseWorks(t *testing.T) {
	server := newRouteDriftServer(t)
	server.DataDir = filepath.Join(t.TempDir(), "missing-data")
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/server/administration/maintenance", nil)
	server.Router.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/auth/login" {
		t.Fatalf("maintenance page with a usable session store returned %d %q, want authenticated redirect", response.Code, response.Header().Get("Location"))
	}
}

func TestMaintenanceWritesRejectRequiredFilesystemFailure(t *testing.T) {
	server := newRouteDriftServer(t)
	server.DataDir = filepath.Join(t.TempDir(), "missing-data")
	called := false
	handler := server.maintenanceWriteMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		called = true
	}))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/api/v1/users/profile", nil))
	if called || response.Code != http.StatusServiceUnavailable || response.Header().Get("X-Maintenance-Reason") != "filesystem_failure" {
		t.Fatalf("filesystem maintenance write called downstream=%t status=%d headers=%v", called, response.Code, response.Header())
	}
}

func TestDatabaseStartupFailureServesMaintenanceHealthAndGuidance(t *testing.T) {
	root := t.TempDir()
	configDir, dataDir, logDir := filepath.Join(root, "config"), filepath.Join(root, "data"), filepath.Join(root, "logs")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "db"), []byte("not a directory"), 0600); err != nil {
		t.Fatal(err)
	}
	server, err := New(config.Default(), &mode.State{Mode: mode.AppModeProduction}, configDir, dataDir, logDir, "1.2.3", "abcdef0", "2026-01-01")
	if err != nil {
		t.Fatalf("database startup failure should serve maintenance: %v", err)
	}
	if !server.maintenanceOnly {
		t.Fatal("server did not enter restricted startup maintenance mode")
	}
	startupLog, err := os.ReadFile(filepath.Join(logDir, "error.log"))
	if err != nil {
		t.Fatalf("read startup error log: %v", err)
	}
	if !strings.Contains(string(startupLog), "database initialization failed; serving cached public content read-only") || !strings.Contains(string(startupLog), filepath.Join(dataDir, "db")) {
		t.Fatalf("startup log omitted the database failure detail: %s", startupLog)
	}
	healthRecorder := httptest.NewRecorder()
	healthRequest := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	healthRequest.Header.Set("Accept", "application/json")
	server.Router.ServeHTTP(healthRecorder, healthRequest)
	var healthBody healthResponse
	if err := json.Unmarshal(healthRecorder.Body.Bytes(), &healthBody); err != nil {
		t.Fatal(err)
	}
	if healthRecorder.Code != http.StatusServiceUnavailable || healthBody.Status != "maintenance" {
		t.Fatalf("startup health response = %d: %s", healthRecorder.Code, healthRecorder.Body.String())
	}
	pageResponse := httptest.NewRecorder()
	server.Router.ServeHTTP(pageResponse, httptest.NewRequest(http.MethodGet, "/server/administration/maintenance", nil))
	if pageResponse.Code != http.StatusServiceUnavailable || !strings.Contains(pageResponse.Body.String(), "database_connection") {
		t.Fatalf("startup maintenance page response = %d: %s", pageResponse.Code, pageResponse.Body.String())
	}
	for _, element := range []string{`class="admin-topbar"`, `class="admin-footer"`, `href="#main-content"`} {
		if !strings.Contains(pageResponse.Body.String(), element) {
			t.Errorf("startup maintenance page is missing admin chrome element %q", element)
		}
	}
	if strings.Contains(pageResponse.Body.String(), `<nav`) || strings.Count(pageResponse.Body.String(), `class="skip-link"`) != 1 {
		t.Error("startup sessionless maintenance page exposed navigation or more than its main-content skip link")
	}
	for _, test := range []struct {
		method string
		path   string
		want   int
	}{
		{http.MethodGet, "/", http.StatusOK},
		{http.MethodGet, "/server/about", http.StatusOK},
		{http.MethodGet, "/api/v1/server/about", http.StatusOK},
		{http.MethodGet, "/static/css/swagger-ui-theme.css", http.StatusOK},
		{http.MethodGet, "/speed-tests/example", http.StatusServiceUnavailable},
		{http.MethodGet, "/server/administration/branding", http.StatusServiceUnavailable},
		{http.MethodPost, "/server/consent", http.StatusServiceUnavailable},
		{http.MethodPatch, "/api/v1/server/administration/branding", http.StatusServiceUnavailable},
	} {
		request := httptest.NewRequest(test.method, test.path, nil)
		request.AddCookie(&http.Cookie{Name: "user_session", Value: "stale"})
		request.Header.Set("Authorization", "Bearer stale")
		response := httptest.NewRecorder()
		server.Router.ServeHTTP(response, request)
		if response.Code != test.want {
			t.Errorf("fallback %s %s status = %d, want %d: %s", test.method, test.path, response.Code, test.want, response.Body.String())
		}
	}
	_ = server.Shutdown()
}

func TestSafeDatabaseInitializationErrorRedactsConfiguredCredentials(t *testing.T) {
	databaseURL := "postgres://" + "dbuser" + ":" + "db-password" + "@db.example.test/casspeed?token=url-token"
	err := errors.New(`creating table schema for tokens with statement "CREATE TABLE tokens" failed for dbuser at ` + databaseURL)
	got := safeDatabaseInitializationError(err, config.Database{URL: databaseURL, Password: "db-password", Token: "config-token"})
	for _, secret := range []string{"db-password", "url-token", "config-token"} {
		if strings.Contains(got, secret) {
			t.Errorf("database initialization log contains secret %q: %s", secret, got)
		}
	}
	for _, detail := range []string{"tokens", "CREATE TABLE tokens", "dbuser", "[redacted]"} {
		if !strings.Contains(got, detail) {
			t.Errorf("database initialization log lost useful detail %q: %s", detail, got)
		}
	}
}

func TestServerStartsDegradedWhenSecretsFileIsUnreadable(t *testing.T) {
	root := t.TempDir()
	configDir, dataDir, logDir := filepath.Join(root, "config"), filepath.Join(root, "data"), filepath.Join(root, "logs")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	secretsPath := filepath.Join(configDir, "secrets.yml")
	original := []byte("server:\n  token: [broken\n")
	if err := os.WriteFile(secretsPath, original, 0600); err != nil {
		t.Fatal(err)
	}
	server, err := New(config.Default(), &mode.State{Mode: mode.AppModeProduction}, configDir, dataDir, logDir, "1.2.3", "abcdef0", "2026-01-01")
	if err != nil {
		t.Fatalf("unreadable secrets prevented startup: %v", err)
	}
	defer func() {
		if err := server.Shutdown(); err != nil {
			t.Errorf("shutdown server: %v", err)
		}
	}()
	if server.validOperatorToken("adm_0123456789abcdefghijklmnopqrstuv") {
		t.Fatal("operator token authentication remained available")
	}
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	request.Header.Set("Accept", "application/json")
	server.Router.ServeHTTP(response, request)
	var health model.HealthResponse
	if err := json.Unmarshal(response.Body.Bytes(), &health); err != nil {
		t.Fatalf("decode health response: %v", err)
	}
	if health.Status != "degraded" || !slices.Contains(health.DegradedReasons, "secrets_unreadable") {
		t.Fatalf("health status/reasons = %q/%v", health.Status, health.DegradedReasons)
	}
	got, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, original) {
		t.Fatalf("unreadable secrets file changed: %q", got)
	}
}

func TestApplyConfigReloadCarriesSecretsUnreadableState(t *testing.T) {
	server := &Server{Config: config.Default()}
	invalid := config.Default()
	invalid.Runtime.SecretsUnreadable = true
	if _, err := server.ApplyConfigReload(invalid); err != nil {
		t.Fatalf("apply invalid-secrets state: %v", err)
	}
	if !server.Config.Runtime.SecretsUnreadable {
		t.Fatal("invalid secrets state was lost during config reload")
	}
	repaired := config.Default()
	if _, err := server.ApplyConfigReload(repaired); err != nil {
		t.Fatalf("apply repaired-secrets state: %v", err)
	}
	if server.Config.Runtime.SecretsUnreadable {
		t.Fatal("repaired secrets state remained degraded")
	}
}

func TestApplyConfigReloadInvalidatesHealthSnapshot(t *testing.T) {
	server := &Server{Config: config.Default(), healthSnapshotAt: time.Now().UTC()}
	next := config.Default()
	next.Runtime.SecretsUnreadable = true
	if _, err := server.ApplyConfigReload(next); err != nil {
		t.Fatalf("apply unreadable-secrets state: %v", err)
	}
	if !server.healthSnapshotAt.IsZero() {
		t.Fatal("configuration reload left a stale health snapshot active")
	}
}

func TestApplyConfigReloadLoadsRepairedSecretsWithoutGeneratingMissingToken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secrets.yml")
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	token := "adm_0123456789abcdefghijklmnopqrstuv"
	content := []byte("server:\n  token: " + token + "\n  security:\n    encryption_key: " + key + "\n")
	if err := os.WriteFile(path, content, 0600); err != nil {
		t.Fatal(err)
	}
	server := &Server{Config: config.Default(), SecretsPath: path, operatorTokenInvalid: true, metricsTokenHashes: make(map[string][32]byte)}
	next := config.Default()
	if _, err := server.ApplyConfigReload(next); err != nil {
		t.Fatalf("apply repaired secrets: %v", err)
	}
	if !server.validOperatorToken(token) || len(server.currentEncryptionKey()) != 32 {
		t.Fatal("repaired operator or encryption key was not loaded")
	}
	withoutToken := []byte("server:\n  security:\n    encryption_key: " + key + "\n")
	if err := os.WriteFile(path, withoutToken, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := server.ApplyConfigReload(config.Default()); err != nil {
		t.Fatalf("apply secrets without token: %v", err)
	}
	if !server.validOperatorToken(token) {
		t.Fatal("reload rotated the stable operator token when it was omitted")
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, withoutToken) {
		t.Fatalf("reload rewrote secrets without a token: %q", got)
	}
}

func TestRejectedDatabaseURLStartsInMaintenanceWithoutSQLiteFallback(t *testing.T) {
	root := t.TempDir()
	cfg := config.Default()
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.URL = "://invalid"
	server, err := New(cfg, &mode.State{Mode: mode.AppModeProduction}, filepath.Join(root, "config"), filepath.Join(root, "data"), filepath.Join(root, "logs"), "1.2.3", "abcdef0", "2026-01-01")
	if err != nil {
		t.Fatalf("rejected database URL prevented startup: %v", err)
	}
	if !server.maintenanceOnly {
		t.Fatal("rejected database URL did not enter maintenance mode")
	}
	if _, err := os.Stat(filepath.Join(root, "data", "db", "users.db")); !os.IsNotExist(err) {
		t.Fatalf("rejected database URL created a SQLite fallback database: stat error = %v", err)
	}
}
