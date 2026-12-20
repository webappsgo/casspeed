package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/logging"
)

func TestAdminServerRestartFormUsesCSRFAndPostRedirectGet(t *testing.T) {
	previousSupervisorCheck := hasRestartSupervisor
	t.Cleanup(func() { hasRestartSupervisor = previousSupervisorCheck })
	hasRestartSupervisor = func() bool { return true }
	logger, err := logging.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	server := minimalServer()
	server.Config.Server.AdminPath = "admin"
	server.Logger = logger
	server.restartDone = make(chan struct{})
	shutdownCalled := make(chan struct{})
	server.shutdownServer = func() error {
		close(shutdownCalled)
		return nil
	}
	form := url.Values{"confirm": {"RESTART"}, "csrf_token": {"session-csrf"}}
	request := httptest.NewRequest(http.MethodPost, "https://example.test/server/admin/restart", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "https://example.test")
	request.AddCookie(&http.Cookie{Name: "admin_session", Value: "session-csrf"})
	request = request.WithContext(context.WithValue(request.Context(), apiTokenContextKey{}, apiTokenIdentity{ID: "admin-42", Admin: true}))
	response := httptest.NewRecorder()
	server.handleAdminServerRestartForm(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("restart form response = %d: %s", response.Code, response.Body.String())
	}
	if got := response.Header().Get("Location"); got != "/server/admin/?restart=requested" {
		t.Fatalf("restart form redirect = %q", got)
	}
	select {
	case <-shutdownCalled:
	case <-time.After(2 * time.Second):
		t.Fatal("valid no-JavaScript form did not request graceful shutdown")
	}
	if err := logger.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestAdminServerRestartFormRejectsBadConfirmationAndCSRF(t *testing.T) {
	previousSupervisorCheck := hasRestartSupervisor
	t.Cleanup(func() { hasRestartSupervisor = previousSupervisorCheck })
	hasRestartSupervisor = func() bool { return true }
	server := minimalServer()
	for _, test := range []struct {
		name       string
		body       url.Values
		origin     string
		csrfCookie string
		status     int
	}{
		{name: "wrong confirmation", body: url.Values{"confirm": {"restart"}, "csrf_token": {"session-csrf"}}, origin: "https://example.test", csrfCookie: "session-csrf", status: http.StatusUnprocessableEntity},
		{name: "missing origin", body: url.Values{"confirm": {"RESTART"}, "csrf_token": {"session-csrf"}}, csrfCookie: "session-csrf", status: http.StatusForbidden},
		{name: "wrong csrf", body: url.Values{"confirm": {"RESTART"}, "csrf_token": {"wrong"}}, origin: "https://example.test", csrfCookie: "session-csrf", status: http.StatusForbidden},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "https://example.test/server/admin/restart", strings.NewReader(test.body.Encode()))
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if test.origin != "" {
				request.Header.Set("Origin", test.origin)
			}
			request.AddCookie(&http.Cookie{Name: "admin_session", Value: test.csrfCookie})
			response := httptest.NewRecorder()
			server.handleAdminServerRestartForm(response, request)
			if response.Code != test.status {
				t.Fatalf("restart form status = %d, want %d: %s", response.Code, test.status, response.Body.String())
			}
			if server.restartStarted.Load() {
				t.Fatal("invalid form started a restart")
			}
		})
	}
}
