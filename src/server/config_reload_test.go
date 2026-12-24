package server

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/casapps/casspeed/src/config"
)

func TestApplyConfigReloadAppliesHotSettingsAndReportsRestartSettings(t *testing.T) {
	current := config.Default()
	current.Runtime.ConfigDir = "/etc/casspeed"
	current.Server.Port = 8080
	current.Web.CORS = "https://old.example"
	next := config.Default()
	next.Server.Port = 9090
	next.Server.AdminPath = "control"
	next.Server.APIVersion = "v2"
	next.Web.CORS = "https://new.example"
	next.Server.SSL.LetsEncrypt.Email = "ops@example.test"

	server := &Server{Config: current, restartBaseline: restartRequiredSettings(current)}
	restart, err := server.ApplyConfigReload(next)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(restart, []string{"server.port"}) {
		t.Fatalf("restart settings = %#v, want only [server.port]", restart)
	}
	if current.Server.AdminPath != "control" || current.Server.APIVersion != "v2" {
		t.Fatalf("graceful route settings = admin_path:%q api_version:%q", current.Server.AdminPath, current.Server.APIVersion)
	}
	if current.Server.Port != 8080 {
		t.Fatalf("port = %v, want retained listener port 8080", current.Server.Port)
	}
	if current.Web.CORS != "https://new.example" {
		t.Fatalf("CORS = %q, want hot-reloaded origin", current.Web.CORS)
	}
	if current.Server.SSL.LetsEncrypt.Email != "ops@example.test" {
		t.Fatalf("Let's Encrypt email = %q, want hot-reloaded email", current.Server.SSL.LetsEncrypt.Email)
	}
	if current.Runtime.ConfigDir != "/etc/casspeed" {
		t.Fatalf("runtime config dir = %q, want preserved runtime path", current.Runtime.ConfigDir)
	}
	if pending, reasons := server.pendingRestartLocked(); !pending || !reflect.DeepEqual(reasons, []string{"server.port"}) {
		t.Fatalf("pending restart = %t, reasons %#v; want port notification", pending, reasons)
	}

	reverted := config.Default()
	reverted.Server.Port = 8080
	if _, err := server.ApplyConfigReload(reverted); err != nil {
		t.Fatal(err)
	}
	if pending, reasons := server.pendingRestartLocked(); pending || len(reasons) != 0 {
		t.Fatalf("reverted config still reports restart pending: %#v", reasons)
	}
}

func TestApplyConfigReloadGracefullyReplacesAdminAndAPIRoutes(t *testing.T) {
	server := newRouteDriftServer(t)
	server.Config.Server.Security.Blocklists.Enabled = false
	previousAdminPath := server.Config.Server.AdminPath
	next := *server.Config
	next.Server.AdminPath = "control"
	next.Server.APIVersion = "v2"
	restart, err := server.ApplyConfigReload(&next)
	if err != nil {
		t.Fatal(err)
	}
	if len(restart) != 0 {
		t.Fatalf("graceful route changes require restart: %#v", restart)
	}
	request := httptest.NewRequest(http.MethodGet, "/server/control/settings", nil)
	response := httptest.NewRecorder()
	server.serveCurrentRouter(response, request)
	if response.Code != http.StatusFound && response.Code != http.StatusSeeOther {
		t.Fatalf("new admin route status = %d, want unauthenticated redirect", response.Code)
	}
	request = httptest.NewRequest(http.MethodGet, "/server/"+previousAdminPath+"/settings", nil)
	response = httptest.NewRecorder()
	server.serveCurrentRouter(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("old admin route status = %d, want 404", response.Code)
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v2/server/healthz", nil)
	request.Header.Set("Accept", "application/json")
	response = httptest.NewRecorder()
	server.serveCurrentRouter(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("new API version response = %d %q %q", response.Code, response.Header().Get("Content-Type"), response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil)
	request.Header.Set("Accept", "application/json")
	response = httptest.NewRecorder()
	server.serveCurrentRouter(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("old API version status = %d, want 404", response.Code)
	}
}

func TestApplyConfigReloadMountsExternalAuthRoutesOnlyWhenEnabled(t *testing.T) {
	server := newRouteDriftServer(t)
	disabled := *server.Config
	disabled.Server.Auth.OIDC.Enabled = false
	disabled.Server.Auth.OIDC.Providers = nil
	if _, err := server.ApplyConfigReload(&disabled); err != nil {
		t.Fatal(err)
	}
	if _, ok := server.matchRegisteredRoute(http.MethodGet, "/server/auth/oidc/{provider}"); ok {
		t.Fatal("OIDC route is registered while the provider family is disabled")
	}
	next := *server.Config
	next.Server.Auth.OIDC.Enabled = true
	next.Server.Auth.OIDC.Providers = []config.OIDCProviderConfig{{Name: "workforce", Enabled: true}}
	if _, err := server.ApplyConfigReload(&next); err != nil {
		t.Fatal(err)
	}
	if _, ok := server.matchRegisteredRoute(http.MethodGet, "/server/auth/oidc/{provider}"); !ok {
		t.Fatal("OIDC route was not mounted after enabling a provider")
	}
	if _, ok := server.matchRegisteredRoute(http.MethodPost, "/api/v1/server/auth/external/username"); !ok {
		t.Fatal("external username API route was not mounted after enabling a provider")
	}
	next = *server.Config
	next.Server.Auth.OIDC.Enabled = false
	if _, err := server.ApplyConfigReload(&next); err != nil {
		t.Fatal(err)
	}
	if _, ok := server.matchRegisteredRoute(http.MethodGet, "/server/auth/oidc/{provider}"); ok {
		t.Fatal("OIDC route remained registered after disabling the provider family")
	}
}

func TestApplyConfigReloadReconfiguresEmailDelivery(t *testing.T) {
	current := config.Default()
	server := &Server{Config: current}
	next := config.Default()
	next.Server.Notifications.Email.SMTP.Host = "mail.example.test"
	next.Server.Notifications.Email.From.Email = "noreply@example.test"
	if _, err := server.ApplyConfigReload(next); err != nil {
		t.Fatal(err)
	}
	if server.EmailService == nil || server.EmailService.Available() {
		t.Fatal("unprobed SMTP configuration must remain unavailable until its handshake succeeds")
	}
	if _, err := server.ApplyConfigReload(config.Default()); err != nil {
		t.Fatal(err)
	}
	if server.EmailService == nil || server.EmailService.Available() {
		t.Fatal("SMTP autodetection service must exist but remain unavailable before transport probing")
	}
}
