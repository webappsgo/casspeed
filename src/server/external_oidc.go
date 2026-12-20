package server

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/casapps/casspeed/src/config"
	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const (
	defaultOIDCDiscoveryTTL = time.Hour
	maxOIDCDiscoveryBytes   = 1 << 20
)

type externalOIDCIdentity struct {
	Subject       string
	ExternalID    string
	Username      string
	Email         string
	EmailVerified bool
	DisplayName   string
	Groups        []string
	Claims        map[string]any
	OAuthToken    *oauth2.Token
}

type externalOIDCTransactionSecrets struct {
	State        string
	Nonce        string
	CodeVerifier string
}

type externalOIDCClient struct {
	provider *oidc.Provider
	oauth    oauth2.Config
	config   config.OIDCProviderConfig
	client   *http.Client
}

type externalOIDCMetadata struct {
	provider   *oidc.Provider
	client     *http.Client
	jwksURL    string
	algorithms []string
	expiresAt  time.Time
}

var externalOIDCMetadataCache = struct {
	sync.Mutex
	entries map[string]externalOIDCMetadata
}{entries: make(map[string]externalOIDCMetadata)}

func newExternalOIDCClient(ctx context.Context, provider config.OIDCProviderConfig, redirectURI string) (*externalOIDCClient, error) {
	if err := validateOIDCProvider(provider); err != nil {
		return nil, err
	}
	if err := validateOIDCURL(redirectURI); err != nil {
		return nil, fmt.Errorf("invalid OIDC redirect URI: %w", err)
	}
	metadata, err := loadExternalOIDCMetadata(ctx, provider)
	if err != nil {
		return nil, err
	}
	scopes := append([]string(nil), provider.Scopes...)
	if len(scopes) == 0 {
		scopes = []string{oidc.ScopeOpenID, "profile", "email"}
	}
	if !containsOIDCString(scopes, oidc.ScopeOpenID) {
		return nil, errors.New("OIDC scopes must include openid")
	}
	return &externalOIDCClient{
		provider: metadata.provider,
		client:   metadata.client,
		config:   provider,
		oauth: oauth2.Config{
			ClientID:     provider.ClientID,
			ClientSecret: provider.ClientSecret,
			Endpoint:     metadata.provider.Endpoint(),
			RedirectURL:  redirectURI,
			Scopes:       scopes,
		},
	}, nil
}

func validateOIDCProvider(provider config.OIDCProviderConfig) error {
	if strings.TrimSpace(provider.Name) == "" || strings.TrimSpace(provider.ClientID) == "" || strings.TrimSpace(provider.ClientSecret) == "" {
		return errors.New("OIDC provider name, client ID, and client secret are required")
	}
	if err := validateOIDCURL(provider.Issuer); err != nil {
		return fmt.Errorf("invalid OIDC issuer: %w", err)
	}
	if provider.DiscoveryURL != "" {
		if err := validateOIDCURL(provider.DiscoveryURL); err != nil {
			return fmt.Errorf("invalid OIDC discovery URL: %w", err)
		}
	}
	if !provider.PKCE || !provider.UseState || !provider.UseNonce {
		return errors.New("OIDC PKCE, state, and nonce are required")
	}
	return nil
}

func validateOIDCURL(raw string) error {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Opaque != "" || !strings.EqualFold(parsed.Scheme, "https") || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" {
		return errors.New("URL must be an absolute HTTPS URL without user information or a fragment")
	}
	return nil
}

func loadExternalOIDCMetadata(ctx context.Context, provider config.OIDCProviderConfig) (externalOIDCMetadata, error) {
	cacheTTL := defaultOIDCDiscoveryTTL
	if strings.TrimSpace(provider.DiscoveryCacheTTL) != "" {
		parsed, err := time.ParseDuration(provider.DiscoveryCacheTTL)
		if err != nil || parsed <= 0 {
			return externalOIDCMetadata{}, errors.New("OIDC discovery cache TTL must be a positive duration")
		}
		cacheTTL = parsed
	}
	discoveryURL := strings.TrimSpace(provider.DiscoveryURL)
	if discoveryURL == "" {
		discoveryURL = strings.TrimSuffix(provider.Issuer, "/") + "/.well-known/openid-configuration"
	}
	cacheKey := provider.Issuer + "\x00" + discoveryURL
	now := time.Now()
	externalOIDCMetadataCache.Lock()
	if cached, ok := externalOIDCMetadataCache.entries[cacheKey]; ok && now.Before(cached.expiresAt) {
		externalOIDCMetadataCache.Unlock()
		return cached, nil
	}
	externalOIDCMetadataCache.Unlock()

	client := oidcHTTPClient()
	requestContext, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(requestContext, http.MethodGet, discoveryURL, nil)
	if err != nil {
		return externalOIDCMetadata{}, fmt.Errorf("create OIDC discovery request: %w", err)
	}
	response, err := client.Do(request)
	if err != nil {
		return externalOIDCMetadata{}, fmt.Errorf("fetch OIDC discovery metadata: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return externalOIDCMetadata{}, fmt.Errorf("OIDC discovery returned HTTP %d", response.StatusCode)
	}
	if response.ContentLength > maxOIDCDiscoveryBytes {
		return externalOIDCMetadata{}, errors.New("OIDC discovery document exceeds 1 MiB")
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxOIDCDiscoveryBytes+1))
	if err != nil {
		return externalOIDCMetadata{}, fmt.Errorf("read OIDC discovery metadata: %w", err)
	}
	if len(body) > maxOIDCDiscoveryBytes {
		return externalOIDCMetadata{}, errors.New("OIDC discovery document exceeds 1 MiB")
	}
	var document oidc.ProviderConfig
	if err := json.Unmarshal(body, &document); err != nil {
		return externalOIDCMetadata{}, fmt.Errorf("decode OIDC discovery metadata: %w", err)
	}
	if document.IssuerURL != provider.Issuer {
		return externalOIDCMetadata{}, errors.New("OIDC discovery issuer does not exactly match the configured issuer")
	}
	for name, endpoint := range map[string]string{
		"authorization": document.AuthURL,
		"token":         document.TokenURL,
		"JWKS":          document.JWKSURL,
	} {
		if err := validateOIDCURL(endpoint); err != nil {
			return externalOIDCMetadata{}, fmt.Errorf("invalid OIDC %s endpoint: %w", name, err)
		}
	}
	if document.UserInfoURL != "" {
		if err := validateOIDCURL(document.UserInfoURL); err != nil {
			return externalOIDCMetadata{}, fmt.Errorf("invalid OIDC userinfo endpoint: %w", err)
		}
	}
	keySetContext := oidc.ClientContext(context.Background(), client)
	metadata := externalOIDCMetadata{provider: document.NewProvider(keySetContext), client: client, jwksURL: document.JWKSURL, algorithms: append([]string(nil), document.Algorithms...), expiresAt: now.Add(cacheTTL)}
	externalOIDCMetadataCache.Lock()
	externalOIDCMetadataCache.entries[cacheKey] = metadata
	externalOIDCMetadataCache.Unlock()
	return metadata, nil
}

func oidcHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(request *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many OIDC redirects")
			}
			if !strings.EqualFold(request.URL.Scheme, "https") {
				return errors.New("OIDC requests may not redirect away from HTTPS")
			}
			return nil
		},
	}
}

func (client *externalOIDCClient) begin(state, nonce, codeVerifier string) (string, error) {
	if err := validateOIDCTransactionSecrets(externalOIDCTransactionSecrets{State: state, Nonce: nonce, CodeVerifier: codeVerifier}); err != nil {
		return "", err
	}
	return client.oauth.AuthCodeURL(
		state,
		oauth2.SetAuthURLParam("nonce", nonce),
		oauth2.S256ChallengeOption(codeVerifier),
	), nil
}

func newExternalOIDCTransactionSecrets() (externalOIDCTransactionSecrets, error) {
	state, err := randomOIDCSecret()
	if err != nil {
		return externalOIDCTransactionSecrets{}, err
	}
	nonce, err := randomOIDCSecret()
	if err != nil {
		return externalOIDCTransactionSecrets{}, err
	}
	verifier, err := randomOIDCSecret()
	if err != nil {
		return externalOIDCTransactionSecrets{}, err
	}
	return externalOIDCTransactionSecrets{State: state, Nonce: nonce, CodeVerifier: verifier}, nil
}

func randomOIDCSecret() (string, error) {
	bytes := make([]byte, 32)
	if _, err := rand.Read(bytes); err != nil {
		return "", fmt.Errorf("generate OIDC transaction secret: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(bytes), nil
}

func validateOIDCTransactionSecrets(secrets externalOIDCTransactionSecrets) error {
	if !validOIDCSecret(secrets.State) || !validOIDCSecret(secrets.Nonce) || len(secrets.CodeVerifier) < 43 || len(secrets.CodeVerifier) > 128 {
		return errors.New("OIDC state, nonce, and PKCE verifier are invalid")
	}
	for _, character := range secrets.CodeVerifier {
		if !strings.ContainsRune("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~", character) {
			return errors.New("OIDC PKCE verifier contains an invalid character")
		}
	}
	return nil
}

func validOIDCSecret(value string) bool {
	if len(value) != 43 {
		return false
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(value)
	return err == nil && len(decoded) == 32 && base64.RawURLEncoding.EncodeToString(decoded) == value
}

func (client *externalOIDCClient) exchange(ctx context.Context, code string, secrets externalOIDCTransactionSecrets) (*externalOIDCIdentity, error) {
	if err := validateOIDCTransactionSecrets(secrets); err != nil {
		return nil, err
	}
	code = strings.TrimSpace(code)
	if code == "" {
		return nil, errors.New("OIDC authorization code is required")
	}
	requestContext, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	requestContext = oidc.ClientContext(requestContext, client.client)
	token, err := client.oauth.Exchange(requestContext, code, oauth2.VerifierOption(secrets.CodeVerifier))
	if err != nil {
		return nil, fmt.Errorf("exchange OIDC authorization code: %w", err)
	}
	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		return nil, errors.New("OIDC token response did not include an ID token")
	}
	clockSkew := 2 * time.Minute
	if strings.TrimSpace(client.config.ClockSkew) != "" {
		parsed, parseErr := time.ParseDuration(client.config.ClockSkew)
		if parseErr != nil || parsed < 0 || parsed > 10*time.Minute {
			return nil, errors.New("OIDC clock skew must be between 0 and 10 minutes")
		}
		clockSkew = parsed
	}
	verifier := client.provider.VerifierContext(requestContext, &oidc.Config{
		ClientID: client.config.ClientID,
		Now:      func() time.Time { return time.Now().Add(-clockSkew) },
	})
	idToken, err := verifier.Verify(requestContext, rawIDToken)
	if err != nil {
		return nil, fmt.Errorf("verify OIDC ID token: %w", err)
	}
	if len(secrets.Nonce) != len(idToken.Nonce) || subtle.ConstantTimeCompare([]byte(secrets.Nonce), []byte(idToken.Nonce)) != 1 {
		return nil, errors.New("OIDC ID token nonce did not match the login transaction")
	}
	claims := make(map[string]any)
	if err := idToken.Claims(&claims); err != nil {
		return nil, fmt.Errorf("decode OIDC ID token claims: %w", err)
	}
	now := time.Now()
	if idToken.IssuedAt.IsZero() || idToken.IssuedAt.After(now.Add(clockSkew)) {
		return nil, errors.New("OIDC ID token issued-at time is invalid")
	}
	if idToken.Expiry.IsZero() || idToken.Expiry.Before(now.Add(-clockSkew)) {
		return nil, errors.New("OIDC ID token is expired")
	}
	if notBefore, exists := claims["nbf"]; exists {
		notBeforeTime, ok := oidcNumericDate(notBefore)
		if !ok || now.Add(clockSkew).Before(notBeforeTime) {
			return nil, errors.New("OIDC ID token not-before time is invalid")
		}
	}
	if value, exists := claims["azp"]; exists {
		authorizedParty, ok := value.(string)
		if !ok || authorizedParty != client.config.ClientID {
			return nil, errors.New("OIDC ID token authorized party does not match the client")
		}
	}
	if len(idToken.Audience) > 1 {
		authorizedParty, _ := claims["azp"].(string)
		if authorizedParty != client.config.ClientID {
			return nil, errors.New("OIDC ID token with multiple audiences requires the matching authorized party")
		}
	}
	subject, _ := claims["sub"].(string)
	if strings.TrimSpace(subject) == "" {
		return nil, errors.New("OIDC ID token subject is missing")
	}
	lookup := func(field, fallback string) any {
		claim := strings.TrimSpace(client.config.ClaimsMapping[field])
		if claim == "" {
			claim = fallback
		}
		return claims[claim]
	}
	username, _ := lookup("username", "preferred_username").(string)
	email, _ := lookup("email", "email").(string)
	displayName, _ := lookup("name", "name").(string)
	verified, _ := lookup("email_verified", "email_verified").(bool)
	externalID, _ := lookup("external_id", "sub").(string)
	groups := oidcGroupValues(lookup("groups", "groups"))
	return &externalOIDCIdentity{
		Subject: subject, ExternalID: strings.TrimSpace(externalID), Username: strings.TrimSpace(username),
		Email: strings.TrimSpace(email), EmailVerified: verified, DisplayName: strings.TrimSpace(displayName),
		Groups: groups, Claims: claims, OAuthToken: token,
	}, nil
}

func oidcGroupValues(value any) []string {
	var values []string
	switch groups := value.(type) {
	case string:
		values = append(values, groups)
	case []any:
		for _, group := range groups {
			if text, ok := group.(string); ok {
				values = append(values, text)
			}
		}
	case []string:
		values = append(values, groups...)
	}
	return uniqueSorted(values)
}

func containsOIDCString(values []string, search string) bool {
	for _, value := range values {
		if value == search {
			return true
		}
	}
	return false
}

func oidcNumericDate(value any) (time.Time, bool) {
	seconds, ok := value.(float64)
	if !ok || math.IsNaN(seconds) || math.IsInf(seconds, 0) || seconds < -62135596800 || seconds > 253402300799 {
		return time.Time{}, false
	}
	return time.Unix(int64(seconds), int64((seconds-float64(int64(seconds)))*float64(time.Second))).UTC(), true
}
