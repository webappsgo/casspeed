package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/admin"
	"github.com/casapps/casspeed/src/logging"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
)

func TestAdminServerStatusReportsRestartChangesAndHealth(t *testing.T) {
	server := minimalServer()
	server.Config.Server.I2P.Enabled = false
	server.Config.Server.Security.Blocklists.Enabled = false
	server.restartBaseline = restartRequiredSettings(server.Config)
	server.Config.Server.Port = 8443
	server.Config.Server.Address = "127.0.0.2"

	response := httptest.NewRecorder()
	server.handleAdminServerStatus(response, httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/status", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("status response = %d: %s", response.Code, response.Body.String())
	}
	var body struct {
		Running        bool            `json:"running"`
		PendingRestart bool            `json:"pending_restart"`
		RestartReason  []string        `json:"restart_reason"`
		Status         json.RawMessage `json:"status"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Running || !body.PendingRestart || len(body.Status) == 0 {
		t.Fatalf("status response fields = %#v", body)
	}
	if len(body.RestartReason) != 2 || body.RestartReason[0] != "server.address" || body.RestartReason[1] != "server.port" {
		t.Fatalf("restart reasons = %#v", body.RestartReason)
	}
	var health struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(body.Status, &health); err != nil {
		t.Fatal(err)
	}
	if health.Status != "maintenance" {
		t.Fatalf("embedded health status = %q", health.Status)
	}
}

func TestAdminServerRestartRequiresConfirmationAndSupervisor(t *testing.T) {
	previousSupervisorCheck := hasRestartSupervisor
	t.Cleanup(func() { hasRestartSupervisor = previousSupervisorCheck })
	server := minimalServer()
	server.restartDone = make(chan struct{})
	shutdownCalled := make(chan struct{})
	server.shutdownServer = func() error {
		close(shutdownCalled)
		return nil
	}
	hasRestartSupervisor = func() bool { return false }

	for _, body := range []string{"", `{}`, `{"confirm":"restart"}`, `{"confirm":"RESTART","extra":true}`, `{"confirm":"RESTART"} {}`} {
		response := httptest.NewRecorder()
		server.handleAdminServerRestart(response, httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/restart", strings.NewReader(body)))
		if response.Code != http.StatusUnprocessableEntity {
			t.Errorf("invalid confirmation %q status = %d, want 422", body, response.Code)
		}
	}

	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/restart", strings.NewReader(`{"confirm":"RESTART"}`))
	request.RemoteAddr = "192.0.2.18:4567"
	response := httptest.NewRecorder()
	server.handleAdminServerRestart(response, request)
	if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), `"error":"NO_SUPERVISOR"`) {
		t.Fatalf("unsupervised restart response = %d %s", response.Code, response.Body.String())
	}
	if server.restartStarted.Load() {
		t.Fatal("unsupervised restart marked the process for shutdown")
	}
}

func TestAdminServerRestartAuditsAndRequestsSupervisorExit(t *testing.T) {
	previousSupervisorCheck := hasRestartSupervisor
	t.Cleanup(func() { hasRestartSupervisor = previousSupervisorCheck })
	hasRestartSupervisor = func() bool { return true }
	logDir := t.TempDir()
	logger, err := logging.New(logDir)
	if err != nil {
		t.Fatal(err)
	}
	server := minimalServer()
	server.Logger = logger
	server.restartDone = make(chan struct{})
	shutdownCalled := make(chan struct{})
	server.shutdownServer = func() error {
		close(shutdownCalled)
		return nil
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/restart", strings.NewReader(`{"confirm":"RESTART"}`))
	request.RemoteAddr = "192.0.2.18:4567"
	request = request.WithContext(context.WithValue(request.Context(), apiTokenContextKey{}, apiTokenIdentity{ID: "admin-42", Admin: true}))
	response := httptest.NewRecorder()
	server.handleAdminServerRestart(response, request)
	if response.Code != http.StatusAccepted {
		t.Fatalf("restart response = %d: %s", response.Code, response.Body.String())
	}
	var body struct {
		OK   bool `json:"ok"`
		Data struct {
			Restarting bool `json:"restarting"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || !body.OK || !body.Data.Restarting {
		t.Fatalf("restart response body = %s, err = %v", response.Body.String(), err)
	}
	select {
	case <-shutdownCalled:
	case <-time.After(2 * time.Second):
		t.Fatal("supervisor restart did not request graceful shutdown")
	}
	if err := logger.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	audit, err := os.ReadFile(filepath.Join(logDir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{`"event":"server.restart_requested"`, `"admin_id":42`, `"ip":"192.0.2.18"`} {
		if !strings.Contains(string(audit), expected) {
			t.Errorf("audit log does not contain %s: %s", expected, audit)
		}
	}
}

func TestAdminServerStatsExposeOnlyAggregates(t *testing.T) {
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = database.Close() }()
	server := minimalServer()
	server.Store = database
	server.startTime = time.Now().Add(-2 * time.Minute)

	response := httptest.NewRecorder()
	server.handleAdminServerStats(response, httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/stats", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("stats response = %d: %s", response.Code, response.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"requests_total", "requests_24h", "active_connections", "uptime", "speed_tests_total", "users_total"} {
		if _, ok := body[key]; !ok {
			t.Errorf("stats response is missing %q: %#v", key, body)
		}
	}
	if body["speed_tests_total"] != float64(0) || body["users_total"] != float64(0) || body["uptime"] == "" {
		t.Fatalf("aggregate stats = %#v", body)
	}
	for _, privateField := range []string{"username", "email", "user_id", "accounts", "users"} {
		if _, exists := body[privateField]; exists {
			t.Errorf("stats response exposed private field %q", privateField)
		}
	}
}

func TestAdminCountAPIReturnsOnlyTheCount(t *testing.T) {
	server := minimalServer()
	withoutStore := httptest.NewRecorder()
	server.handleAdminCount(withoutStore, httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/admins/count", nil))
	if withoutStore.Code != http.StatusServiceUnavailable {
		t.Fatalf("count status without store = %d: %s", withoutStore.Code, withoutStore.Body.String())
	}

	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = database.Close() }()
	if err := database.CreateAdmin(context.Background(), &model.Admin{Username: "private-admin-name", Password: admin.HashPassword("correct horse battery"), Role: "admin", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	server.Store = database
	response := httptest.NewRecorder()
	server.handleAdminCount(response, httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/admins/count", nil))
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "private-admin-name") || strings.Contains(response.Body.String(), "username") {
		t.Fatalf("admin count response = %d: %s", response.Code, response.Body.String())
	}
	var body struct {
		Count int `json:"count"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Count != 1 {
		t.Fatalf("admin count = %d, want 1", body.Count)
	}
}
