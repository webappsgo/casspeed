package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/config"
)

const maxExternalAuthTestBodyBytes = 8 << 10

type externalAuthProviderTestRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type externalAuthProviderTestResult struct {
	Kind         string   `json:"kind"`
	Provider     string   `json:"provider"`
	Passed       bool     `json:"passed"`
	Message      string   `json:"message"`
	TLSMode      string   `json:"tls_mode,omitempty"`
	BindResult   string   `json:"bind_result,omitempty"`
	SampleGroups []string `json:"sample_groups,omitempty"`
	Checks       []string `json:"checks,omitempty"`
}

func (s *Server) handleAdminExternalAuthProviderTest(w http.ResponseWriter, r *http.Request, kind, name string) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusMethodNotAllowed)})
		return
	}
	if !externalProviderNamePattern.MatchString(name) {
		writeUserJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusNotFound)})
		return
	}
	body, bodyErr := io.ReadAll(io.LimitReader(r.Body, maxExternalAuthTestBodyBytes+1))
	if bodyErr != nil || len(body) > maxExternalAuthTestBodyBytes {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
		return
	}
	provider, err := s.savedExternalAuthProvider(kind, name)
	if err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	if provider == nil {
		writeUserJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusNotFound)})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	var result externalAuthProviderTestResult
	switch value := provider.(type) {
	case config.OIDCProviderConfig:
		if !validEmptyExternalAuthTestRequest(body) {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
			return
		}
		result = testOIDCProvider(ctx, value)
	case config.LDAPProviderConfig:
		testRequest, decodeErr := decodeExternalAuthProviderTestRequest(httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body)))
		if decodeErr != nil {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
			return
		}
		result = testLDAPProvider(ctx, value, testRequest)
	case config.SAMLProviderConfig:
		if !validEmptyExternalAuthTestRequest(body) {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
			return
		}
		result = testSAMLProvider(ctx, value)
	default:
		writeUserJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusNotFound)})
		return
	}
	writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": result})
}

func (s *Server) savedExternalAuthProvider(kind, name string) (any, error) {
	s.configMu.RLock()
	defer s.configMu.RUnlock()
	for _, value := range providerValues(s.Config, kind) {
		if providerName(kind, value) != name {
			continue
		}
		switch provider := value.(type) {
		case config.OIDCProviderConfig:
			copy := provider
			if err := s.hydrateExternalProviderSecret(kind, &copy); err != nil {
				return nil, err
			}
			return copy, nil
		case config.LDAPProviderConfig:
			copy := provider
			if err := s.hydrateExternalProviderSecret(kind, &copy); err != nil {
				return nil, err
			}
			return copy, nil
		case config.SAMLProviderConfig:
			copy := provider
			if err := s.hydrateExternalProviderSecret(kind, &copy); err != nil {
				return nil, err
			}
			return copy, nil
		}
	}
	return nil, nil
}

func validEmptyExternalAuthTestRequest(body []byte) bool {
	if len(bytes.TrimSpace(body)) == 0 {
		return true
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var value struct{}
	return decoder.Decode(&value) == nil && decoder.Decode(&struct{}{}) == io.EOF
}

func decodeExternalAuthProviderTestRequest(r *http.Request) (externalAuthProviderTestRequest, error) {
	var value externalAuthProviderTestRequest
	body, err := io.ReadAll(io.LimitReader(r.Body, maxExternalAuthTestBodyBytes+1))
	if err != nil || len(body) > maxExternalAuthTestBodyBytes {
		return value, errors.New("test request is invalid")
	}
	decoder := json.NewDecoder(strings.NewReader(string(body)))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&value) != nil || decoder.Decode(&struct{}{}) != io.EOF || strings.TrimSpace(value.Username) == "" || value.Password == "" || len(value.Username) > 256 || len(value.Password) > 2048 {
		return externalAuthProviderTestRequest{}, errors.New("test-user credentials are invalid")
	}
	return value, nil
}

func testOIDCProvider(ctx context.Context, provider config.OIDCProviderConfig) externalAuthProviderTestResult {
	result := externalAuthProviderTestResult{Kind: "oidc", Provider: provider.Name, Checks: []string{"configuration", "discovery", "client"}}
	if err := validateOIDCProvider(provider); err != nil {
		result.Message = "configuration_invalid"
		return result
	}
	discoveryURL := strings.TrimSpace(provider.DiscoveryURL)
	if discoveryURL == "" {
		discoveryURL = strings.TrimSuffix(provider.Issuer, "/") + "/.well-known/openid-configuration"
	}
	cacheKey := provider.Issuer + "\x00" + discoveryURL
	externalOIDCMetadataCache.Lock()
	delete(externalOIDCMetadataCache.entries, cacheKey)
	externalOIDCMetadataCache.Unlock()
	if _, err := loadExternalOIDCMetadata(ctx, provider); err != nil {
		result.Message = "discovery_failed"
		return result
	}
	if strings.TrimSpace(provider.ClientID) == "" || strings.TrimSpace(provider.ClientSecret) == "" {
		result.Message = "client_configuration_invalid"
		return result
	}
	result.Passed = true
	result.Message = "oidc_test_passed"
	return result
}

func testLDAPProvider(ctx context.Context, provider config.LDAPProviderConfig, credentials externalAuthProviderTestRequest) externalAuthProviderTestResult {
	tlsMode := provider.TLSMode
	if tlsMode != "ldaps" && tlsMode != "starttls" && tlsMode != "none" {
		tlsMode = ""
	}
	result := externalAuthProviderTestResult{
		Kind: "ldap", Provider: provider.Name, TLSMode: tlsMode,
		BindResult: "failed", Message: "ldap_test_failed", Checks: []string{"tls", "service_bind", "user_bind", "groups"},
	}
	identity, err := authenticateLDAPWithPool(ctx, provider, credentials.Username, credentials.Password, nil)
	if err != nil {
		return result
	}
	result.Passed = true
	result.BindResult = "passed"
	result.Message = "ldap_test_passed"
	for _, group := range identity.Groups {
		group = strings.TrimSpace(group)
		if group == "" {
			continue
		}
		if len(group) > 256 {
			group = group[:256]
		}
		result.SampleGroups = append(result.SampleGroups, group)
		if len(result.SampleGroups) == 10 {
			break
		}
	}
	return result
}

func testSAMLProvider(ctx context.Context, provider config.SAMLProviderConfig) externalAuthProviderTestResult {
	result := externalAuthProviderTestResult{Kind: "saml", Provider: provider.Name, Checks: []string{"metadata", "sp_certificate", "authn_request"}, Message: "saml_test_failed"}
	var certificatePEM []byte
	if provider.AutoGenerateCert {
		var privateKeyPEM []byte
		var err error
		certificatePEM, privateKeyPEM, err = generateExternalSAMLKeypair(time.Now(), 365*24*time.Hour)
		provider.SPCertPath = ""
		provider.SPKeyPath = ""
		if err != nil {
			return result
		}
		provider.SPPrivateKeyPEM = string(privateKeyPEM)
	} else if provider.SPCertPath != "" && provider.SPKeyPath != "" {
		// The configured certificate and key are validated by the SP constructor.
	} else {
		result.Message = "sp_certificate_missing"
		return result
	}
	serviceProvider, err := newExternalSAMLServiceProvider(ctx, provider, certificatePEM, nil)
	if err != nil {
		result.Message = "saml_configuration_invalid"
		return result
	}
	if _, err := serviceProvider.metadataXML(); err != nil {
		result.Message = "sp_certificate_invalid"
		return result
	}
	if _, _, err := serviceProvider.begin("provider-test"); err != nil {
		result.Message = "authn_request_failed"
		return result
	}
	result.Passed = true
	result.Message = "saml_test_passed"
	return result
}
