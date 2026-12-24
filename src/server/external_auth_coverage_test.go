package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/server/store"
)

func TestExternalAuthExchangeRejectsMalformedRequests(t *testing.T) {
	server := &Server{}
	tests := []struct {
		name   string
		method string
		body   string
		status int
		allow  string
	}{
		{name: "method", method: http.MethodGet, body: `{}`, status: http.StatusMethodNotAllowed, allow: http.MethodPost},
		{name: "malformed JSON", method: http.MethodPost, body: `{`, status: http.StatusBadRequest},
		{name: "missing request ID", method: http.MethodPost, body: `{"code":"valid-code"}`, status: http.StatusBadRequest},
		{name: "invalid request ID", method: http.MethodPost, body: `{"request_id":"bad/id"}`, status: http.StatusBadRequest},
		{name: "invalid code", method: http.MethodPost, body: `{"request_id":"valid-request","code":"bad/code"}`, status: http.StatusBadRequest},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(test.method, "/server/auth/oidc/example/exchange", strings.NewReader(test.body))
			response := httptest.NewRecorder()
			server.handleExternalAuthExchange(response, request, "oidc", "example")
			if response.Code != test.status {
				t.Fatalf("status = %d, want %d; body=%s", response.Code, test.status, response.Body.String())
			}
			if response.Header().Get("Allow") != test.allow {
				t.Fatalf("Allow = %q, want %q", response.Header().Get("Allow"), test.allow)
			}
			if test.status == http.StatusBadRequest && !strings.Contains(response.Body.String(), `"error":"INVALID_REQUEST"`) {
				t.Fatalf("error response = %s, want INVALID_REQUEST", response.Body.String())
			}
		})
	}
}

func TestExternalAuthExchangeReportsUnavailableTransactionStore(t *testing.T) {
	server := &Server{}
	request := httptest.NewRequest(http.MethodPost, "/server/auth/oidc/example/exchange", strings.NewReader(`{"request_id":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}`))
	response := httptest.NewRecorder()
	server.handleExternalAuthExchange(response, request, "oidc", "example")
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want %d; body=%s", response.Code, http.StatusServiceUnavailable, response.Body.String())
	}
	if !strings.Contains(response.Body.String(), localizedHTTPMessage(request, response.Code)) {
		t.Fatalf("error response = %s, want unavailable-store error", response.Body.String())
	}
}

func TestResolveExternalOIDCIdentityBuildsAdminPreAuthFallback(t *testing.T) {
	identityStore, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = identityStore.Close() })
	server := &Server{Config: &config.Config{}, Store: identityStore}
	provider := config.OIDCProviderConfig{
		Name:         "company",
		AutoRegister: true,
		AdminGroups:  []string{"platform-admins"},
		RoleMapping: map[string][]string{
			"moderator": {"support"},
			"user":      {"employees"},
		},
	}
	identity := &externalOIDCIdentity{
		ExternalID:    "subject-42",
		Username:      "  @",
		Email:         "  @alice@example.test ",
		EmailVerified: true,
		DisplayName:   "Alice Example",
		Groups:        []string{"platform-admins", "support"},
	}
	result, err := server.resolveExternalOIDCIdentity(context.Background(), provider, identity)
	if err != nil {
		t.Fatalf("resolveExternalOIDCIdentity: %v", err)
	}
	if result.Status != "preauth" || result.PreAuth == nil {
		t.Fatalf("result = %+v, want preauth candidate", result)
	}
	preauth := result.PreAuth
	if preauth.Username != "alice" || preauth.Email != identity.Email || !preauth.EmailValid || preauth.Name != identity.DisplayName {
		t.Fatalf("pre-auth profile = %+v, want email-derived username and verified profile", preauth)
	}
	if preauth.Source != "oidc:company" || preauth.ExternalID != identity.ExternalID || !preauth.Admin || preauth.Role != "moderator" {
		t.Fatalf("pre-auth identity mapping = %+v, want source, subject, admin access, and mapped role", preauth)
	}
	if len(preauth.Groups) != len(identity.Groups) || preauth.Groups[0] != identity.Groups[0] || preauth.Groups[1] != identity.Groups[1] {
		t.Fatalf("pre-auth groups = %v, want %v", preauth.Groups, identity.Groups)
	}
}

func TestResolveExternalOIDCIdentityRequiresProvisioningPolicy(t *testing.T) {
	identityStore, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = identityStore.Close() })
	provider := config.OIDCProviderConfig{Name: "company"}
	server := &Server{Config: &config.Config{}, Store: identityStore}
	identity := &externalOIDCIdentity{ExternalID: "new-subject", Username: "alice"}
	if _, err := server.resolveExternalOIDCIdentity(context.Background(), provider, identity); err == nil || err.Error() != "external account is not provisioned" {
		t.Fatalf("unprovisioned account error = %v, want explicit provisioning rejection", err)
	}
	provider.AutoRegister = true
	if _, err := server.resolveExternalOIDCIdentity(context.Background(), provider, identity); err == nil || err.Error() != "regular user sign-in is disabled" {
		t.Fatalf("disabled user sign-in error = %v, want regular-user policy rejection", err)
	}
}
