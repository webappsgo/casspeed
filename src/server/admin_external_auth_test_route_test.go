package server

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/casapps/casspeed/src/config"
)

func TestDecodeExternalAuthProviderTestRequest(t *testing.T) {
	request := httptest.NewRequest("POST", "/", strings.NewReader(`{"username":"test-user","password":"sample-password"}`))
	value, err := decodeExternalAuthProviderTestRequest(request)
	if err != nil {
		t.Fatalf("decode test-user credentials: %v", err)
	}
	if value.Username != "test-user" || value.Password != "sample-password" {
		t.Fatalf("decoded test credentials = %#v", value)
	}
}

func TestDecodeExternalAuthProviderTestRequestRejectsUnsafeInput(t *testing.T) {
	for _, body := range []string{
		`{"username":"user"}`,
		`{"username":"user","password":"secret","extra":"value"}`,
		`{"username":"","password":"secret"}`,
		`{"username":"user","password":"` + strings.Repeat("x", 2049) + `"}`,
	} {
		request := httptest.NewRequest("POST", "/", strings.NewReader(body))
		if _, err := decodeExternalAuthProviderTestRequest(request); err == nil {
			preview := body
			if len(preview) > 80 {
				preview = preview[:80]
			}
			t.Errorf("expected test request to be rejected: %s", preview)
		}
	}
}

func TestOIDCProviderTestUsesSafeDiagnostics(t *testing.T) {
	result := testOIDCProvider(context.Background(), config.OIDCProviderConfig{
		Name: "example", ClientID: "client", ClientSecret: "private-client-secret",
	})
	if result.Passed || result.Message != "configuration_invalid" {
		t.Fatalf("unexpected failed OIDC test result: %#v", result)
	}
	if strings.Contains(result.Message, "private-client-secret") {
		t.Fatal("OIDC diagnostics exposed the configured client secret")
	}
}
