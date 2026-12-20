package server

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/casapps/casspeed/src/config"
	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

func TestExternalOIDCCompletionUsesSharedPublicShell(t *testing.T) {
	server := minimalServer()
	server.Config.Server.Privacy.Consent.ShowUntilAcknowledged = true
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/server/auth/oidc/example/callback", nil)
	server.renderExternalOIDCCompletePage(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("completion page status = %d: %s", response.Code, response.Body.String())
	}
	body := response.Body.String()
	for _, element := range []string{`class="site-header"`, `<nav id="navigation"`, `<main id="main-content" class="site-main`, `class="site-footer"`, `href="#navigation"`, `role="status"`, `class="consent-banner`, `<h1 class="page-title">`, `class="section-card"`} {
		if !strings.Contains(body, element) {
			t.Errorf("OIDC completion page is missing shared-shell element %q", element)
		}
	}
	if strings.Count(body, `<h1 `) != 1 || strings.Count(body, `class="skip-link"`) != 2 {
		t.Errorf("completion page heading or skip-link count is invalid: h1=%d skip-links=%d", strings.Count(body, `<h1 `), strings.Count(body, `class="skip-link"`))
	}
	mainSkip := strings.Index(body, `href="#main-content"`)
	navigationSkip := strings.Index(body, `href="#navigation"`)
	header := strings.Index(body, `class="site-header"`)
	if mainSkip < 0 || navigationSkip <= mainSkip || header <= navigationSkip {
		t.Error("completion page does not place both skip links before the public header")
	}
	if !strings.Contains(response.Header().Get("Cache-Control"), "no-store") || response.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("completion page has unsafe cache/referrer policy: %#v", response.Header())
	}
}

func TestValidateOIDCProviderRequiresSecureRequiredSettings(t *testing.T) {
	provider := config.OIDCProviderConfig{
		Name: "example", Issuer: "https://idp.example.test/tenant", ClientID: "client", ClientSecret: "secret",
		PKCE: true, UseState: true, UseNonce: true,
	}
	if err := validateOIDCProvider(provider); err != nil {
		t.Fatalf("valid provider: %v", err)
	}
	for _, mutate := range []func(*config.OIDCProviderConfig){
		func(value *config.OIDCProviderConfig) { value.Issuer = "http://idp.example.test" },
		func(value *config.OIDCProviderConfig) {
			value.DiscoveryURL = "https://user:password@idp.example.test/.well-known" // trufflehog:ignore -- synthetic invalid credential fixture
		},
		func(value *config.OIDCProviderConfig) { value.PKCE = false },
		func(value *config.OIDCProviderConfig) { value.UseState = false },
		func(value *config.OIDCProviderConfig) { value.UseNonce = false },
	} {
		invalid := provider
		mutate(&invalid)
		if err := validateOIDCProvider(invalid); err == nil {
			t.Errorf("validateOIDCProvider(%+v) unexpectedly succeeded", invalid)
		}
	}
}

func TestValidateOIDCURLRejectsNonHTTPSAndCredentials(t *testing.T) {
	for _, value := range []string{
		"http://idp.example.test/issuer",
		"https://user:password@idp.example.test/issuer",
		"https://idp.example.test/issuer#fragment",
		"/relative/issuer",
	} {
		if err := validateOIDCURL(value); err == nil {
			t.Errorf("validateOIDCURL(%q) unexpectedly succeeded", value)
		}
	}
}

func TestExternalOIDCStartIncludesStateNonceAndPKCES256(t *testing.T) {
	secrets, err := newExternalOIDCTransactionSecrets()
	if err != nil {
		t.Fatalf("newExternalOIDCTransactionSecrets(): %v", err)
	}
	if len(secrets.State) != 43 || len(secrets.Nonce) != 43 || len(secrets.CodeVerifier) != 43 {
		t.Fatalf("generated OIDC secret lengths = %d/%d/%d", len(secrets.State), len(secrets.Nonce), len(secrets.CodeVerifier))
	}
	client := &externalOIDCClient{oauth: oauth2.Config{
		ClientID: "client", RedirectURL: "https://app.example.test/callback", Scopes: []string{oidc.ScopeOpenID},
		Endpoint: oauth2.Endpoint{AuthURL: "https://idp.example.test/authorize"},
	}}
	redirect, err := client.begin(secrets.State, secrets.Nonce, secrets.CodeVerifier)
	if err != nil {
		t.Fatalf("begin(): %v", err)
	}
	parsed, err := url.Parse(redirect)
	if err != nil {
		t.Fatalf("parse authorization URL: %v", err)
	}
	query := parsed.Query()
	if query.Get("state") != secrets.State || query.Get("nonce") != secrets.Nonce || query.Get("code_challenge_method") != "S256" {
		t.Fatalf("authorization parameters are incomplete: %v", query)
	}
	hash := sha256.Sum256([]byte(secrets.CodeVerifier))
	wantChallenge := base64.RawURLEncoding.EncodeToString(hash[:])
	if query.Get("code_challenge") != wantChallenge {
		t.Fatalf("code challenge = %q, want %q", query.Get("code_challenge"), wantChallenge)
	}
	if _, err := client.begin("short", secrets.Nonce, secrets.CodeVerifier); err == nil {
		t.Fatal("begin() accepted short state")
	}
}

func TestOIDCGroupValuesPreserveExactUniqueStrings(t *testing.T) {
	got := oidcGroupValues([]any{"admins", "users", "admins", " admins "})
	want := []string{" admins ", "admins", "users"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("oidcGroupValues() = %#v, want %#v", got, want)
	}
	if got := oidcGroupValues("operators"); !reflect.DeepEqual(got, []string{"operators"}) {
		t.Fatalf("single group = %#v", got)
	}
}
