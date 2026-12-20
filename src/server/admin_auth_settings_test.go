package server

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/casapps/casspeed/src/config"
)

func TestAdminAuthSettingsAPIPatchesPolicyAndRejectsInconsistentMFA(t *testing.T) {
	s := &Server{Config: config.Default(), ConfigPath: filepath.Join(t.TempDir(), "server.yml")}
	patch := httptest.NewRequest(http.MethodPatch, "/", bytes.NewBufferString(`{"password_min_length":14,"password_require_number":true,"oidc_enabled":true,"ldap_enabled":false,"session":{"timeout":"4h","extend_on_activity":false}}`))
	response := httptest.NewRecorder()
	s.handleAdminAuthSettingsAPI(response, patch)
	if response.Code != http.StatusOK {
		t.Fatalf("valid PATCH = %d %s", response.Code, response.Body.String())
	}
	if s.Config.Server.Users.Auth.PasswordMinLength != 14 || !s.Config.Server.Users.Auth.PasswordRequireNumber {
		t.Fatalf("updated auth settings = %+v", s.Config.Server.Users.Auth)
	}
	if !s.Config.Server.Auth.OIDC.Enabled || s.Config.Server.Auth.LDAP.Enabled || s.Config.Server.Auth.SAML.Enabled {
		t.Fatalf("updated external auth settings = %+v", s.Config.Server.Auth)
	}
	if s.Config.Server.Session.Admin.IdleTimeout != "4h" || s.Config.Server.Session.User.IdleTimeout != "4h" || s.Config.Server.Session.ExtendOnActivity {
		t.Fatalf("updated session settings = %+v", s.Config.Server.Session)
	}
	invalidSession := httptest.NewRequest(http.MethodPatch, "/", bytes.NewBufferString(`{"session":{"timeout":"0s"}}`))
	rejectedSession := httptest.NewRecorder()
	s.handleAdminAuthSettingsAPI(rejectedSession, invalidSession)
	if rejectedSession.Code != http.StatusBadRequest {
		t.Fatalf("invalid session PATCH = %d %s", rejectedSession.Code, rejectedSession.Body.String())
	}
	if s.Config.Server.Session.User.IdleTimeout != "4h" {
		t.Fatalf("rejected PATCH changed session settings: %+v", s.Config.Server.Session)
	}
	invalid := httptest.NewRequest(http.MethodPatch, "/", bytes.NewBufferString(`{"require_2fa":true,"allow_2fa":false}`))
	rejected := httptest.NewRecorder()
	s.handleAdminAuthSettingsAPI(rejected, invalid)
	if rejected.Code != http.StatusBadRequest {
		t.Fatalf("inconsistent MFA PATCH = %d %s", rejected.Code, rejected.Body.String())
	}
	if s.Config.Server.Users.Auth.Require2FA || !s.Config.Server.Users.Auth.Allow2FA {
		t.Fatalf("rejected PATCH changed auth settings: %+v", s.Config.Server.Users.Auth)
	}
	if !s.Config.Server.Auth.OIDC.Enabled {
		t.Fatalf("rejected PATCH changed external auth settings: %+v", s.Config.Server.Auth)
	}
}
