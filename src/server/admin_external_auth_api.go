package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/config"
)

var externalProviderNamePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)

// handleAdminExternalAuthAPI manages provider CRUD under the security/auth API.
func (s *Server) handleAdminExternalAuthAPI(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.Trim(path.Clean(r.URL.Path), "/"), "/")
	i := -1
	for n := range parts {
		if parts[n] == "auth" && n+2 < len(parts) && parts[n+2] == "providers" {
			i = n
			break
		}
	}
	if i < 0 {
		writeUserJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusNotFound)})
		return
	}
	kind := parts[i+1]
	if kind != "oidc" && kind != "ldap" && kind != "saml" {
		writeUserJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusNotFound)})
		return
	}
	remaining := parts[i+3:]
	if len(remaining) == 2 && remaining[1] == "test" && r.Method == http.MethodPost {
		s.handleAdminExternalAuthProviderTest(w, r, kind, remaining[0])
		return
	}
	if kind == "saml" && len(remaining) == 2 && remaining[1] == "metadata" && r.Method == http.MethodGet {
		s.handleAdminSAMLProviderMetadata(w, r, remaining[0])
		return
	}
	if kind == "saml" && len(remaining) == 2 && remaining[1] == "certificate" && r.Method == http.MethodPost {
		s.handleAdminSAMLProviderCertificate(w, r, remaining[0])
		return
	}
	if len(remaining) > 1 || len(remaining) == 1 && (remaining[0] == "test" || remaining[0] == "metadata" || remaining[0] == "certificate") {
		writeUserJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusNotFound)})
		return
	}
	switch {
	case len(remaining) == 0 && r.Method == http.MethodGet:
		providers, err := s.externalAuthProviders(kind)
		if err != nil {
			writeUserJSON(w, 500, map[string]any{"ok": false, "error": localizedHTTPMessage(r, 500)})
			return
		}
		writeUserJSON(w, 200, map[string]any{"ok": true, "data": providers})
	case len(remaining) == 0 && r.Method == http.MethodPost:
		s.createExternalAuthProvider(w, r, kind)
	case len(remaining) == 1 && r.Method == http.MethodGet:
		provider, err := s.externalAuthProvider(kind, remaining[0])
		if err != nil {
			writeUserJSON(w, 500, map[string]any{"ok": false, "error": localizedHTTPMessage(r, 500)})
			return
		}
		if provider == nil {
			writeUserJSON(w, 404, map[string]any{"ok": false, "error": localizedHTTPMessage(r, 404)})
			return
		}
		writeUserJSON(w, 200, map[string]any{"ok": true, "data": provider})
	case len(remaining) == 1 && r.Method == http.MethodPatch:
		s.patchExternalAuthProvider(w, r, kind, remaining[0])
	case len(remaining) == 1 && r.Method == http.MethodDelete:
		s.deleteExternalAuthProvider(w, r, kind, remaining[0])
	default:
		writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusMethodNotAllowed)})
	}
}

func (s *Server) externalAuthProviders(kind string) ([]any, error) {
	s.configMu.RLock()
	defer s.configMu.RUnlock()
	providers := providerValues(s.Config, kind)
	result := make([]any, 0, len(providers))
	for _, provider := range providers {
		if err := s.hydrateExternalProviderSecret(kind, provider); err != nil {
			return nil, err
		}
		result = append(result, maskExternalProvider(kind, provider))
	}
	return result, nil
}

func (s *Server) externalAuthProvider(kind, name string) (any, error) {
	s.configMu.RLock()
	defer s.configMu.RUnlock()
	for _, provider := range providerValues(s.Config, kind) {
		if providerName(kind, provider) == name {
			if err := s.hydrateExternalProviderSecret(kind, provider); err != nil {
				return nil, err
			}
			return maskExternalProvider(kind, provider), nil
		}
	}
	return nil, nil
}

func (s *Server) createExternalAuthProvider(w http.ResponseWriter, r *http.Request, kind string) {
	provider, secret, err := decodeExternalProvider(r, kind)
	if err == nil {
		err = validateExternalProvider(kind, provider)
	}
	if err != nil {
		writeUserJSON(w, 400, map[string]any{"ok": false, "error": localizedHTTPMessage(r, 400)})
		return
	}
	s.configMu.Lock()
	defer s.configMu.Unlock()
	providers := providerValues(s.Config, kind)
	name := providerName(kind, provider)
	for _, current := range providers {
		if providerName(kind, current) == name {
			writeUserJSON(w, 409, map[string]any{"ok": false, "error": localizedHTTPMessage(r, 409)})
			return
		}
	}
	generatedCertificatePath := ""
	if kind == "saml" {
		samlProvider, ok := provider.(*config.SAMLProviderConfig)
		if !ok {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
			return
		}
		var generatedSecret string
		var prepareErr error
		generatedCertificatePath, generatedSecret, prepareErr = s.prepareSAMLProviderKeypair(samlProvider)
		if prepareErr != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		if generatedSecret != "" {
			secret = generatedSecret
		}
	}
	oldSecret, err := config.ReadExternalAuthSecretsWithFallback(config.ExternalAuthSecretsPath(s.ConfigPath), s.currentEncryptionKey(), s.previousEncryptionKeyForRead(), kind, name, providerSecretField(kind))
	if err != nil {
		removeSAMLManagedCertificate(generatedCertificatePath)
		writeUserJSON(w, 500, map[string]any{"ok": false, "error": localizedHTTPMessage(r, 500)})
		return
	}
	providers = append(providers, provider)
	setProviderSecret(provider, kind, secret)
	setProviderValues(s.Config, kind, providers)
	if secret != "" {
		if err = config.UpdateExternalAuthSecrets(config.ExternalAuthSecretsPath(s.ConfigPath), s.currentEncryptionKey(), kind, name, providerSecretField(kind), secret); err != nil {
			providers = providers[:len(providers)-1]
			setProviderValues(s.Config, kind, providers)
			removeSAMLManagedCertificate(generatedCertificatePath)
			writeUserJSON(w, 500, map[string]any{"ok": false, "error": localizedHTTPMessage(r, 500)})
			return
		}
	}
	if err = config.Save(s.Config, s.ConfigPath); err != nil {
		providers = providers[:len(providers)-1]
		setProviderValues(s.Config, kind, providers)
		_ = config.UpdateExternalAuthSecrets(config.ExternalAuthSecretsPath(s.ConfigPath), s.currentEncryptionKey(), kind, name, providerSecretField(kind), oldSecret)
		removeSAMLManagedCertificate(generatedCertificatePath)
		writeUserJSON(w, 500, map[string]any{"ok": false, "error": localizedHTTPMessage(r, 500)})
		return
	}
	if kind == "saml" {
		s.invalidateSAMLServiceProvider(name)
	}
	s.auditNetworkSecurity(r, "config."+kind+"_provider_added", map[string]any{"provider": name, "added_by": s.adminNetworkActor(r)})
	writeUserJSON(w, 201, map[string]any{"ok": true, "data": maskExternalProvider(kind, provider)})
}

func (s *Server) prepareSAMLProviderKeypair(provider *config.SAMLProviderConfig) (string, string, error) {
	if provider == nil {
		return "", "", fmt.Errorf("SAML provider is unavailable")
	}
	if !provider.Enabled || provider.SPPrivateKeyPEM != "" || provider.SPCertPath != "" || provider.SPKeyPath != "" {
		return "", "", nil
	}
	if s.ConfigPath == "" || len(s.currentEncryptionKey()) != 32 {
		return "", "", fmt.Errorf("encrypted SAML key storage is unavailable")
	}
	certificatePEM, privateKeyPEM, err := generateExternalSAMLKeypair(time.Now().UTC(), samlCertificateValidity(provider.CertExpiryDays))
	if err != nil {
		return "", "", fmt.Errorf("generate SAML service-provider keypair: %w", err)
	}
	provider.SPPrivateKeyPEM = string(privateKeyPEM)
	provider.SPCertificatePEM = string(certificatePEM)
	provider.AutoGenerateCert = true
	provider.CertExpiryDays = samlCertificateDays(provider.CertExpiryDays)
	provider.SPCertPath = s.samlManagedCertificatePath(provider.Name)
	provider.SPKeyPath = ""
	if _, _, err := loadExternalSAMLKeypair(*provider, certificatePEM); err != nil {
		return "", "", fmt.Errorf("validate generated SAML service-provider keypair: %w", err)
	}
	if err := writeSAMLManagedCertificate(provider.SPCertPath, certificatePEM); err != nil {
		return "", "", fmt.Errorf("persist SAML service-provider certificate: %w", err)
	}
	return provider.SPCertPath, string(privateKeyPEM), nil
}

func (s *Server) handleAdminSAMLProviderMetadata(w http.ResponseWriter, r *http.Request, name string) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusMethodNotAllowed)})
		return
	}
	if !externalProviderNamePattern.MatchString(name) {
		http.NotFound(w, r)
		return
	}
	value, err := s.savedExternalAuthProvider("saml", name)
	if err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	provider, ok := value.(config.SAMLProviderConfig)
	if !ok {
		writeUserJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusNotFound)})
		return
	}
	s.writeSAMLProviderMetadata(w, r, provider)
}

func (s *Server) handlePublicSAMLProviderMetadata(w http.ResponseWriter, r *http.Request, name string) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeLocalizedHTTPError(w, r, http.StatusMethodNotAllowed)
		return
	}
	s.configMu.RLock()
	if s.Config == nil || !s.Config.Server.Auth.SAML.Enabled {
		s.configMu.RUnlock()
		http.NotFound(w, r)
		return
	}
	var provider *config.SAMLProviderConfig
	for i := range s.Config.Server.Auth.SAML.Providers {
		candidate := &s.Config.Server.Auth.SAML.Providers[i]
		if candidate.Name == name && candidate.Enabled {
			copy := *candidate
			provider = &copy
			break
		}
	}
	s.configMu.RUnlock()
	if provider == nil {
		http.NotFound(w, r)
		return
	}
	if err := s.hydrateExternalProviderSecret("saml", provider); err != nil {
		writeLocalizedHTTPError(w, r, http.StatusServiceUnavailable)
		return
	}
	s.writeSAMLProviderMetadata(w, r, *provider)
}

func (s *Server) writeSAMLProviderMetadata(w http.ResponseWriter, r *http.Request, provider config.SAMLProviderConfig) {
	serviceProvider, err := s.newSAMLServiceProvider(r.Context(), provider)
	if err != nil {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	metadata, err := serviceProvider.metadataXML()
	if err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	w.Header().Set("Content-Type", "application/samlmetadata+xml; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+provider.Name+`-metadata.xml"`)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(metadata)
}

type samlProviderCertificateRequest struct {
	Action         string `json:"action"`
	CertificatePEM string `json:"certificate_pem,omitempty"`
	PrivateKeyPEM  string `json:"private_key_pem,omitempty"`
}

func (s *Server) handleAdminSAMLProviderCertificate(w http.ResponseWriter, r *http.Request, name string) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusMethodNotAllowed)})
		return
	}
	if !externalProviderNamePattern.MatchString(name) {
		http.NotFound(w, r)
		return
	}
	var input samlProviderCertificateRequest
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&input) != nil || decoder.Decode(&struct{}{}) != io.EOF {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
		return
	}
	var certificatePEM, privateKeyPEM []byte
	autoGenerated := false
	switch input.Action {
	case "regenerate":
		value, err := s.savedExternalAuthProvider("saml", name)
		if err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		provider, ok := value.(config.SAMLProviderConfig)
		if !ok || !provider.AutoGenerateCert {
			writeUserJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusConflict)})
			return
		}
		certificatePEM, privateKeyPEM, err = generateExternalSAMLKeypair(time.Now().UTC(), samlCertificateValidity(provider.CertExpiryDays))
		if err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		autoGenerated = true
	case "upload":
		if len(input.CertificatePEM) == 0 || len(input.CertificatePEM) > 1<<20 || len(input.PrivateKeyPEM) == 0 || len(input.PrivateKeyPEM) > 1<<20 {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
			return
		}
		certificatePEM = []byte(input.CertificatePEM)
		privateKeyPEM = []byte(input.PrivateKeyPEM)
	default:
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
		return
	}
	provider, err := s.persistSAMLProviderKeypair(r.Context(), name, certificatePEM, privateKeyPEM, autoGenerated)
	if err != nil {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
		return
	}
	certificate, _, err := loadExternalSAMLKeypair(*provider, certificatePEM)
	if err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	action := "security.saml_certificate_uploaded"
	status := "uploaded"
	if autoGenerated {
		action = "security.saml_certificate_regenerated"
		status = "regenerated"
	}
	s.auditNetworkSecurity(r, action, map[string]any{"provider": name, "fingerprint": samlCertificateFingerprint(certificate.Raw)})
	writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"status": status, "fingerprint": samlCertificateFingerprint(certificate.Raw), "expires_at": certificate.NotAfter.UTC()}})
}

func (s *Server) persistSAMLProviderKeypair(ctx context.Context, name string, certificatePEM, privateKeyPEM []byte, autoGenerated bool) (*config.SAMLProviderConfig, error) {
	if len(s.currentEncryptionKey()) != 32 || s.ConfigPath == "" || !externalProviderNamePattern.MatchString(name) {
		return nil, fmt.Errorf("SAML key storage is unavailable")
	}
	if len(certificatePEM) == 0 || len(certificatePEM) > 1<<20 || len(privateKeyPEM) == 0 || len(privateKeyPEM) > 1<<20 {
		return nil, fmt.Errorf("SAML keypair exceeds its bounds")
	}
	s.configMu.Lock()
	defer s.configMu.Unlock()
	if s.Config == nil {
		return nil, fmt.Errorf("server configuration is unavailable")
	}
	index := -1
	for i := range s.Config.Server.Auth.SAML.Providers {
		if s.Config.Server.Auth.SAML.Providers[i].Name == name {
			index = i
			break
		}
	}
	if index < 0 {
		return nil, fmt.Errorf("SAML provider not found")
	}
	previous := s.Config.Server.Auth.SAML.Providers[index]
	updated := previous
	updated.SPPrivateKeyPEM = string(privateKeyPEM)
	updated.SPCertificatePEM = string(certificatePEM)
	updated.SPPrivateKeyPEMNext = ""
	updated.SPCertificatePEMNext = ""
	updated.SPPromoteAt = ""
	updated.SPCertPath = s.samlManagedCertificatePath(name)
	updated.SPKeyPath = ""
	updated.AutoGenerateCert = autoGenerated
	if autoGenerated {
		updated.CertExpiryDays = samlCertificateDays(updated.CertExpiryDays)
	}
	if _, _, err := loadExternalSAMLKeypair(updated, certificatePEM); err != nil {
		return nil, err
	}
	certificatePath := updated.SPCertPath
	previousCertificate, readErr := os.ReadFile(certificatePath)
	certificateExisted := readErr == nil
	if readErr != nil && !os.IsNotExist(readErr) {
		return nil, fmt.Errorf("read existing SAML certificate: %w", readErr)
	}
	oldSecret, err := config.ReadExternalAuthSecretsWithFallback(config.ExternalAuthSecretsPath(s.ConfigPath), s.currentEncryptionKey(), s.previousEncryptionKeyForRead(), "saml", name, providerSecretField("saml"))
	if err != nil {
		return nil, err
	}
	oldStagedSecret, err := config.ReadExternalAuthSecretsWithFallback(config.ExternalAuthSecretsPath(s.ConfigPath), s.currentEncryptionKey(), s.previousEncryptionKeyForRead(), "saml", name, "sp_private_key_pem_next")
	if err != nil {
		return nil, err
	}
	if err := writeSAMLManagedCertificate(certificatePath, certificatePEM); err != nil {
		return nil, err
	}
	s.Config.Server.Auth.SAML.Providers[index] = updated
	rollback := func() {
		s.Config.Server.Auth.SAML.Providers[index] = previous
		_ = config.UpdateExternalAuthSecrets(config.ExternalAuthSecretsPath(s.ConfigPath), s.currentEncryptionKey(), "saml", name, providerSecretField("saml"), oldSecret)
		_ = config.UpdateExternalAuthSecrets(config.ExternalAuthSecretsPath(s.ConfigPath), s.currentEncryptionKey(), "saml", name, "sp_private_key_pem_next", oldStagedSecret)
		if certificateExisted {
			_ = writeSAMLManagedCertificate(certificatePath, previousCertificate)
		} else {
			removeSAMLManagedCertificate(certificatePath)
		}
	}
	if err := config.UpdateExternalAuthSecrets(config.ExternalAuthSecretsPath(s.ConfigPath), s.currentEncryptionKey(), "saml", name, providerSecretField("saml"), string(privateKeyPEM)); err != nil {
		rollback()
		return nil, err
	}
	if err := config.UpdateExternalAuthSecrets(config.ExternalAuthSecretsPath(s.ConfigPath), s.currentEncryptionKey(), "saml", name, "sp_private_key_pem_next", ""); err != nil {
		rollback()
		return nil, err
	}
	if err := config.Save(s.Config, s.ConfigPath); err != nil {
		rollback()
		return nil, err
	}
	s.invalidateSAMLServiceProvider(name)
	return &updated, nil
}

func (s *Server) samlManagedCertificatePath(name string) string {
	return filepath.Join(filepath.Dir(s.ConfigPath), "saml", name+".crt")
}

func writeSAMLManagedCertificate(path string, certificatePEM []byte) error {
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0700); err != nil {
		return err
	}
	if err := os.Chmod(directory, 0700); err != nil {
		return err
	}
	temporary, err := os.CreateTemp(directory, ".saml-cert-*")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := temporary.Write(certificatePEM); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		if removeErr := os.Remove(path); removeErr != nil && !os.IsNotExist(removeErr) {
			return err
		}
		if retryErr := os.Rename(temporaryPath, path); retryErr != nil {
			return retryErr
		}
	}
	return nil
}

func removeSAMLManagedCertificate(path string) {
	if path != "" {
		_ = os.Remove(path)
	}
}

func samlCertificateDays(days int) int {
	if days <= 0 {
		return 365
	}
	return days
}

func samlCertificateValidity(days int) time.Duration {
	return time.Duration(samlCertificateDays(days)) * 24 * time.Hour
}

func samlCertificateFingerprint(certificateDER []byte) string {
	return fmt.Sprintf("%x", sha256.Sum256(certificateDER))
}

func (s *Server) patchExternalAuthProvider(w http.ResponseWriter, r *http.Request, kind, name string) {
	s.configMu.Lock()
	defer s.configMu.Unlock()
	providers := providerValues(s.Config, kind)
	index := -1
	for i, current := range providers {
		if providerName(kind, current) == name {
			index = i
			break
		}
	}
	if index < 0 {
		writeUserJSON(w, 404, map[string]any{"ok": false, "error": localizedHTTPMessage(r, 404)})
		return
	}
	current := providers[index]
	if err := s.hydrateExternalProviderSecret(kind, current); err != nil {
		writeUserJSON(w, 500, map[string]any{"ok": false, "error": localizedHTTPMessage(r, 500)})
		return
	}
	updated, secret, err := patchExternalProvider(r, kind, current)
	if err == nil {
		err = validateExternalProvider(kind, updated)
	}
	if err != nil {
		writeUserJSON(w, 400, map[string]any{"ok": false, "error": localizedHTTPMessage(r, 400)})
		return
	}
	if providerName(kind, updated) != name {
		writeUserJSON(w, 400, map[string]any{"ok": false, "error": localizedHTTPMessage(r, 400)})
		return
	}
	generatedCertificatePath := ""
	if kind == "saml" {
		samlProvider, ok := updated.(*config.SAMLProviderConfig)
		if !ok {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
			return
		}
		var generatedSecret string
		var prepareErr error
		generatedCertificatePath, generatedSecret, prepareErr = s.prepareSAMLProviderKeypair(samlProvider)
		if prepareErr != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		if generatedSecret != "" {
			secret = generatedSecret
		}
	}
	field := providerSecretField(kind)
	oldSecret, err := config.ReadExternalAuthSecretsWithFallback(config.ExternalAuthSecretsPath(s.ConfigPath), s.currentEncryptionKey(), s.previousEncryptionKeyForRead(), kind, name, field)
	if err != nil {
		removeSAMLManagedCertificate(generatedCertificatePath)
		writeUserJSON(w, 500, map[string]any{"ok": false, "error": localizedHTTPMessage(r, 500)})
		return
	}
	providers[index] = updated
	setProviderValues(s.Config, kind, providers)
	if secret != "" {
		if err = config.UpdateExternalAuthSecrets(config.ExternalAuthSecretsPath(s.ConfigPath), s.currentEncryptionKey(), kind, name, field, secret); err != nil {
			providers[index] = current
			setProviderValues(s.Config, kind, providers)
			removeSAMLManagedCertificate(generatedCertificatePath)
			writeUserJSON(w, 500, map[string]any{"ok": false, "error": localizedHTTPMessage(r, 500)})
			return
		}
	}
	if err = config.Save(s.Config, s.ConfigPath); err != nil {
		providers[index] = current
		setProviderValues(s.Config, kind, providers)
		if secret != "" {
			_ = config.UpdateExternalAuthSecrets(config.ExternalAuthSecretsPath(s.ConfigPath), s.currentEncryptionKey(), kind, name, field, oldSecret)
		}
		removeSAMLManagedCertificate(generatedCertificatePath)
		writeUserJSON(w, 500, map[string]any{"ok": false, "error": localizedHTTPMessage(r, 500)})
		return
	}
	if kind == "saml" {
		s.invalidateSAMLServiceProvider(name)
	}
	s.auditNetworkSecurity(r, "config."+kind+"_provider_updated", map[string]any{"provider": name, "changed_by": s.adminNetworkActor(r)})
	writeUserJSON(w, 200, map[string]any{"ok": true, "data": maskExternalProvider(kind, updated)})
}

func (s *Server) deleteExternalAuthProvider(w http.ResponseWriter, r *http.Request, kind, name string) {
	s.configMu.Lock()
	defer s.configMu.Unlock()
	providers := providerValues(s.Config, kind)
	index := -1
	for i, provider := range providers {
		if providerName(kind, provider) == name {
			index = i
			break
		}
	}
	if index < 0 {
		writeUserJSON(w, 404, map[string]any{"ok": false, "error": localizedHTTPMessage(r, 404)})
		return
	}
	field := providerSecretField(kind)
	oldSecret, err := config.ReadExternalAuthSecretsWithFallback(config.ExternalAuthSecretsPath(s.ConfigPath), s.currentEncryptionKey(), s.previousEncryptionKeyForRead(), kind, name, field)
	if err != nil {
		writeUserJSON(w, 500, map[string]any{"ok": false, "error": localizedHTTPMessage(r, 500)})
		return
	}
	oldStagedSecret := ""
	if kind == "saml" {
		oldStagedSecret, err = config.ReadExternalAuthSecretsWithFallback(config.ExternalAuthSecretsPath(s.ConfigPath), s.currentEncryptionKey(), s.previousEncryptionKeyForRead(), kind, name, "sp_private_key_pem_next")
		if err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
	}
	removed := providers[index]
	managedCertificatePath := ""
	var managedCertificate []byte
	if kind == "saml" {
		var provider *config.SAMLProviderConfig
		switch value := removed.(type) {
		case config.SAMLProviderConfig:
			provider = &value
		case *config.SAMLProviderConfig:
			provider = value
		}
		if provider != nil && provider.SPCertPath == s.samlManagedCertificatePath(name) {
			managedCertificatePath = provider.SPCertPath
			managedCertificate, err = os.ReadFile(managedCertificatePath)
			if err != nil && !os.IsNotExist(err) {
				writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
				return
			}
			if os.IsNotExist(err) {
				managedCertificate = nil
			}
			if err := os.Remove(managedCertificatePath); err != nil && !os.IsNotExist(err) {
				writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
				return
			}
		}
	}
	providers = append(providers[:index], providers[index+1:]...)
	setProviderValues(s.Config, kind, providers)
	if err = config.UpdateExternalAuthSecrets(config.ExternalAuthSecretsPath(s.ConfigPath), s.currentEncryptionKey(), kind, name, field, ""); err != nil {
		providers = append(providers, removed)
		setProviderValues(s.Config, kind, providers)
		if len(managedCertificate) > 0 {
			_ = writeSAMLManagedCertificate(managedCertificatePath, managedCertificate)
		}
		writeUserJSON(w, 500, map[string]any{"ok": false, "error": localizedHTTPMessage(r, 500)})
		return
	}
	if kind == "saml" {
		if err = config.UpdateExternalAuthSecrets(config.ExternalAuthSecretsPath(s.ConfigPath), s.currentEncryptionKey(), kind, name, "sp_private_key_pem_next", ""); err != nil {
			if oldSecret != "" {
				_ = config.UpdateExternalAuthSecrets(config.ExternalAuthSecretsPath(s.ConfigPath), s.currentEncryptionKey(), kind, name, field, oldSecret)
			}
			if oldStagedSecret != "" {
				_ = config.UpdateExternalAuthSecrets(config.ExternalAuthSecretsPath(s.ConfigPath), s.currentEncryptionKey(), kind, name, "sp_private_key_pem_next", oldStagedSecret)
			}
			providers = append(providers, removed)
			setProviderValues(s.Config, kind, providers)
			if len(managedCertificate) > 0 {
				_ = writeSAMLManagedCertificate(managedCertificatePath, managedCertificate)
			}
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
	}
	if err = config.Save(s.Config, s.ConfigPath); err != nil {
		providers = append(providers, removed)
		setProviderValues(s.Config, kind, providers)
		if oldSecret != "" {
			_ = config.UpdateExternalAuthSecrets(config.ExternalAuthSecretsPath(s.ConfigPath), s.currentEncryptionKey(), kind, name, field, oldSecret)
		}
		if oldStagedSecret != "" {
			_ = config.UpdateExternalAuthSecrets(config.ExternalAuthSecretsPath(s.ConfigPath), s.currentEncryptionKey(), kind, name, "sp_private_key_pem_next", oldStagedSecret)
		}
		if len(managedCertificate) > 0 {
			_ = writeSAMLManagedCertificate(managedCertificatePath, managedCertificate)
		}
		writeUserJSON(w, 500, map[string]any{"ok": false, "error": localizedHTTPMessage(r, 500)})
		return
	}
	if kind == "ldap" && s.ldapPools != nil {
		if err := s.ldapPools.Invalidate(name); err != nil && s.Logger != nil && s.Logger.Error != nil {
			s.Logger.Error.Printf("close removed LDAP provider pool %s: %v", name, err)
		}
	}
	if kind == "saml" {
		s.invalidateSAMLServiceProvider(name)
	}
	s.auditNetworkSecurity(r, "config."+kind+"_provider_removed", map[string]any{"provider": name, "removed_by": s.adminNetworkActor(r)})
	writeUserJSON(w, 200, map[string]any{"ok": true})
}

func decodeExternalProvider(r *http.Request, kind string) (any, string, error) {
	body, err := io.ReadAll(io.LimitReader(r.Body, (64<<10)+1))
	if err != nil || len(body) > 64<<10 {
		return nil, "", fmt.Errorf("invalid provider request")
	}
	var provider any
	switch kind {
	case "oidc":
		provider = &config.OIDCProviderConfig{}
	case "ldap":
		provider = &config.LDAPProviderConfig{}
	case "saml":
		provider = &config.SAMLProviderConfig{}
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if decoder.Decode(provider) != nil || decoder.Decode(&struct{}{}) != io.EOF {
		return nil, "", fmt.Errorf("invalid provider request")
	}
	return provider, providerSecret(provider, kind), nil
}

func patchExternalProvider(r *http.Request, kind string, current any) (any, string, error) {
	body, err := io.ReadAll(io.LimitReader(r.Body, (64<<10)+1))
	if err != nil || len(body) > 64<<10 {
		return nil, "", fmt.Errorf("invalid provider request")
	}
	var base map[string]any
	data, _ := json.Marshal(current)
	_ = json.Unmarshal(data, &base)
	var patch map[string]json.RawMessage
	decoder := json.NewDecoder(bytes.NewReader(body))
	if decoder.Decode(&patch) != nil || patch == nil || decoder.Decode(&struct{}{}) != io.EOF {
		return nil, "", fmt.Errorf("invalid provider request")
	}
	secret := ""
	secretField := providerSecretField(kind)
	for key, value := range patch {
		if key == secretField {
			if json.Unmarshal(value, &secret) != nil {
				return nil, "", fmt.Errorf("invalid provider secret")
			}
			continue
		}
		if _, ok := base[key]; !ok {
			return nil, "", fmt.Errorf("unknown provider field: %s", key)
		}
		var decoded any
		if json.Unmarshal(value, &decoded) != nil {
			return nil, "", fmt.Errorf("invalid provider field: %s", key)
		}
		base[key] = decoded
	}
	merged, _ := json.Marshal(base)
	var updated any
	switch kind {
	case "oidc":
		updated = &config.OIDCProviderConfig{}
	case "ldap":
		updated = &config.LDAPProviderConfig{}
	case "saml":
		updated = &config.SAMLProviderConfig{}
	}
	strict := json.NewDecoder(bytes.NewReader(merged))
	strict.DisallowUnknownFields()
	if strict.Decode(updated) != nil {
		return nil, "", fmt.Errorf("invalid provider request")
	}
	return updated, secret, nil
}

func validateExternalProvider(kind string, value any) error {
	name := providerName(kind, value)
	if !externalProviderNamePattern.MatchString(name) {
		return fmt.Errorf("provider name must be 1-64 letters, numbers, underscores, or hyphens")
	}
	var display, primary string
	switch p := value.(type) {
	case *config.OIDCProviderConfig:
		display, primary = p.DisplayName, p.Issuer
		if p.ClientID == "" || len(p.ClientID) > 512 {
			return fmt.Errorf("client_id is required and must not exceed 512 characters")
		}
		if p.DiscoveryURL != "" && !validHTTPSURL(p.DiscoveryURL) || p.RedirectURI != "" && !validHTTPSURL(p.RedirectURI) {
			return fmt.Errorf("OIDC discovery and redirect URLs must be HTTPS URLs")
		}
		for _, d := range []struct {
			v         string
			allowZero bool
		}{{p.DiscoveryCacheTTL, false}, {p.ClockSkew, true}, {p.TokenRefreshInterval, true}} {
			if d.v != "" {
				t, e := time.ParseDuration(d.v)
				if e != nil || t < 0 || !d.allowZero && t == 0 {
					return fmt.Errorf("invalid OIDC duration")
				}
			}
		}
		if !p.PKCE || !p.UseState || !p.UseNonce {
			return fmt.Errorf("OIDC PKCE, state, and nonce are required")
		}
		if err := validateUsernameResolution(p.UsernameResolution); err != nil {
			return err
		}
	case *config.LDAPProviderConfig:
		display, primary = p.DisplayName, p.Server
		u, e := url.Parse(primary)
		if e != nil || u.Host == "" || u.User != nil || (u.Scheme != "ldap" && u.Scheme != "ldaps") {
			return fmt.Errorf("LDAP server must be an ldap:// or ldaps:// URL")
		}
		if p.TLSMode != "ldaps" && p.TLSMode != "starttls" && p.TLSMode != "none" {
			return fmt.Errorf("invalid LDAP tls_mode")
		}
		if p.TLSMode == "none" && (u.Scheme != "ldap" || !isLoopbackHost(u.Hostname())) {
			return fmt.Errorf("plaintext LDAP is only permitted for loopback hosts")
		}
		if p.TLSMode == "ldaps" && u.Scheme != "ldaps" || p.TLSMode == "starttls" && u.Scheme != "ldap" {
			return fmt.Errorf("LDAP server scheme does not match tls_mode")
		}
		if p.BaseDN == "" || p.UserFilter == "" {
			return fmt.Errorf("LDAP base_dn and user_filter are required")
		}
		if p.PageSize < 0 || p.PageSize > 10000 || p.Pool.MaxConns < 0 || p.Pool.MaxIdle < 0 || p.Pool.MaxIdle > p.Pool.MaxConns {
			return fmt.Errorf("invalid LDAP page size or connection pool")
		}
		for _, d := range []string{p.ConnectTimeout, p.RequestTimeout, p.BindFailureBackoff} {
			if d != "" {
				t, e := time.ParseDuration(d)
				if e != nil || t < 0 {
					return fmt.Errorf("invalid LDAP duration")
				}
			}
		}
		for _, endpoint := range p.FailoverServers {
			u, e := url.Parse(endpoint)
			if e != nil || u.Host == "" || u.User != nil || (u.Scheme != "ldap" && u.Scheme != "ldaps") {
				return fmt.Errorf("invalid LDAP failover server URL")
			}
		}
		if err := validateUsernameResolution(p.UsernameResolution); err != nil {
			return err
		}
	case *config.SAMLProviderConfig:
		display = p.DisplayName
		primary = p.IDPMetadataURL
		if p.IDPMetadataXML == "" && !validHTTPSURL(primary) {
			return fmt.Errorf("SAML requires an HTTPS metadata URL or inline metadata XML")
		}
		if p.IDPMetadataURL != "" && !validHTTPSURL(p.IDPMetadataURL) {
			return fmt.Errorf("SAML metadata URL must be HTTPS")
		}
		if len(p.IDPMetadataXML) > 1<<20 {
			return fmt.Errorf("SAML metadata XML exceeds 1 MiB")
		}
		if !validHTTPSURL(p.SPEntityID) || !validHTTPSURL(p.ACSURL) {
			return fmt.Errorf("SAML SP entity ID and ACS URL must be HTTPS URLs")
		}
		if p.CertExpiryDays < 0 || p.CertExpiryDays > 36500 {
			return fmt.Errorf("invalid SAML certificate expiry")
		}
		if p.ClockSkew != "" {
			t, e := time.ParseDuration(p.ClockSkew)
			if e != nil || t < 0 {
				return fmt.Errorf("invalid SAML clock_skew")
			}
		}
		managedGeneratedKeypair := p.AutoGenerateCert && p.SPKeyPath == "" && p.SPPrivateKeyPEM != ""
		if (p.SPCertPath == "") != (p.SPKeyPath == "") && !managedGeneratedKeypair {
			return fmt.Errorf("SAML SP certificate and key paths must be supplied together")
		}
		if err := validateUsernameResolution(p.UsernameResolution); err != nil {
			return err
		}
	}
	if strings.TrimSpace(display) == "" || len(display) > 128 {
		return fmt.Errorf("display_name is required and must not exceed 128 characters")
	}
	if kind == "oidc" && !validHTTPSURL(primary) {
		return fmt.Errorf("OIDC issuer must be an HTTPS URL")
	}
	return nil
}

func validHTTPSURL(raw string) bool {
	u, e := url.ParseRequestURI(raw)
	return e == nil && u.Scheme == "https" && u.Host != "" && u.User == nil
}
func validateUsernameResolution(value config.UsernameResolutionConfig) error {
	if value.Mode != "" && value.Mode != "prompt_on_first_login" && value.Mode != "reject_if_conflict" {
		return fmt.Errorf("invalid username_resolution.mode")
	}
	return nil
}
func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
func providerSecretField(kind string) string {
	if kind == "oidc" {
		return "client_secret"
	}
	if kind == "ldap" {
		return "bind_password"
	}
	return "sp_private_key_pem"
}
func providerSecret(provider any, kind string) string {
	switch p := provider.(type) {
	case *config.OIDCProviderConfig:
		return p.ClientSecret
	case *config.LDAPProviderConfig:
		return p.BindPassword
	case *config.SAMLProviderConfig:
		return p.SPPrivateKeyPEM
	}
	return ""
}
func setProviderSecret(provider any, kind, secret string) {
	switch p := provider.(type) {
	case config.OIDCProviderConfig:
		p.ClientSecret = secret
	case *config.OIDCProviderConfig:
		p.ClientSecret = secret
	case config.LDAPProviderConfig:
		p.BindPassword = secret
	case *config.LDAPProviderConfig:
		p.BindPassword = secret
	case config.SAMLProviderConfig:
		p.SPPrivateKeyPEM = secret
	case *config.SAMLProviderConfig:
		p.SPPrivateKeyPEM = secret
	}
}
func (s *Server) hydrateExternalProviderSecret(kind string, provider any) error {
	name := providerName(kind, provider)
	field := providerSecretField(kind)
	secret, err := config.ReadExternalAuthSecretsWithFallback(config.ExternalAuthSecretsPath(s.ConfigPath), s.currentEncryptionKey(), s.previousEncryptionKeyForRead(), kind, name, field)
	if err != nil {
		return err
	}
	if secret != "" {
		setProviderSecret(provider, kind, secret)
	}
	if kind == "saml" {
		staged, err := config.ReadExternalAuthSecretsWithFallback(config.ExternalAuthSecretsPath(s.ConfigPath), s.currentEncryptionKey(), s.previousEncryptionKeyForRead(), kind, name, "sp_private_key_pem_next")
		if err != nil {
			return err
		}
		switch value := provider.(type) {
		case *config.SAMLProviderConfig:
			value.SPPrivateKeyPEMNext = staged
		case config.SAMLProviderConfig:
			value.SPPrivateKeyPEMNext = staged
		}
	}
	return nil
}
func providerName(kind string, provider any) string {
	switch p := provider.(type) {
	case config.OIDCProviderConfig:
		return p.Name
	case *config.OIDCProviderConfig:
		return p.Name
	case config.LDAPProviderConfig:
		return p.Name
	case *config.LDAPProviderConfig:
		return p.Name
	case config.SAMLProviderConfig:
		return p.Name
	case *config.SAMLProviderConfig:
		return p.Name
	}
	return ""
}
func providerValues(cfg *config.Config, kind string) []any {
	if cfg == nil {
		return nil
	}
	switch kind {
	case "oidc":
		out := make([]any, 0, len(cfg.Server.Auth.OIDC.Providers))
		for i := range cfg.Server.Auth.OIDC.Providers {
			out = append(out, cfg.Server.Auth.OIDC.Providers[i])
		}
		return out
	case "ldap":
		out := make([]any, 0, len(cfg.Server.Auth.LDAP.Providers))
		for i := range cfg.Server.Auth.LDAP.Providers {
			out = append(out, cfg.Server.Auth.LDAP.Providers[i])
		}
		return out
	default:
		out := make([]any, 0, len(cfg.Server.Auth.SAML.Providers))
		for i := range cfg.Server.Auth.SAML.Providers {
			out = append(out, cfg.Server.Auth.SAML.Providers[i])
		}
		return out
	}
}
func setProviderValues(cfg *config.Config, kind string, values []any) {
	switch kind {
	case "oidc":
		result := make([]config.OIDCProviderConfig, 0, len(values))
		for _, v := range values {
			switch p := v.(type) {
			case config.OIDCProviderConfig:
				result = append(result, p)
			case *config.OIDCProviderConfig:
				result = append(result, *p)
			}
		}
		cfg.Server.Auth.OIDC.Providers = result
	case "ldap":
		result := make([]config.LDAPProviderConfig, 0, len(values))
		for _, v := range values {
			switch p := v.(type) {
			case config.LDAPProviderConfig:
				result = append(result, p)
			case *config.LDAPProviderConfig:
				result = append(result, *p)
			}
		}
		cfg.Server.Auth.LDAP.Providers = result
	case "saml":
		result := make([]config.SAMLProviderConfig, 0, len(values))
		for _, v := range values {
			switch p := v.(type) {
			case config.SAMLProviderConfig:
				result = append(result, p)
			case *config.SAMLProviderConfig:
				result = append(result, *p)
			}
		}
		cfg.Server.Auth.SAML.Providers = result
	}
}
func maskExternalProvider(kind string, value any) any {
	data, _ := json.Marshal(value)
	var result map[string]any
	_ = json.Unmarshal(data, &result)
	field := providerSecretField(kind)
	secret, _ := result[field].(string)
	delete(result, field)
	result[field+"_configured"] = secret != ""
	return result
}
