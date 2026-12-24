package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/casapps/casspeed/src/admin"
	"github.com/casapps/casspeed/src/common/i18n"
	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/server/model"
)

var dnsCredentialNamePattern = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)

type dnsCredentialVariable struct {
	Name string `json:"name"`
	Set  bool   `json:"set"`
}

func (s *Server) handleAdminSSLDNSCredentialsAPI(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		status, err := s.dnsCredentialStatus(r.Context())
		if err != nil {
			writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
			return
		}
		writeUserJSON(w, http.StatusOK, status)
	case http.MethodPatch:
		var input struct {
			Credentials     map[string]*string `json:"credentials"`
			Clear           bool               `json:"clear"`
			CurrentPassword string             `json:"current_password"`
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&input) != nil || decoder.Decode(&struct{}{}) != io.EOF {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
			return
		}
		if input.CurrentPassword == "" || !s.verifyAdminCurrentPassword(r, input.CurrentPassword) {
			writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnauthorized)})
			return
		}
		updated, warnings, changedNames, statusCode, err := s.saveDNSCredentials(r.Context(), input.Credentials, input.Clear)
		if err != nil {
			writeUserJSON(w, statusCode, map[string]any{"ok": false, "error": localizedHTTPMessage(r, statusCode)})
			return
		}
		if err := s.auditDNSCredentialChange(r, changedNames); err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		writeUserJSON(w, http.StatusOK, map[string]any{"saved": true, "variables": dnsCredentialVariableList(updated.DNSProvider, updated.DNSCredentials), "warnings": warnings})
	default:
		w.Header().Set("Allow", "GET, PATCH")
		writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusMethodNotAllowed)})
	}
}

func (s *Server) handleAdminSSLDNSCredentialsPage(w http.ResponseWriter, r *http.Request) {
	language, _ := requestLanguage(r)
	catalog, err := i18n.Resolve(language)
	if err != nil {
		http.Error(w, serverAdminCatalog(r).T("errors.http_500_message", nil), http.StatusInternalServerError)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if r.Method != http.MethodPost || !sameOriginPageRequest(r) || r.ParseForm() != nil || !validPreferenceCSRF(r) {
		http.Error(w, catalog.T("errors.http_403_message", nil), http.StatusForbidden)
		return
	}
	if r.FormValue("current_password") == "" || !s.verifyAdminCurrentPassword(r, r.FormValue("current_password")) {
		s.renderAdminSSLPage(w, r, "", catalog.T("admin.ssl_page.password_invalid", nil), nil)
		return
	}
	credentials := make(map[string]*string)
	var submittedNames []string
	for index := 0; index <= len(r.Form); index++ {
		name := strings.TrimSpace(r.FormValue(fmt.Sprintf("dns_name_%d", index)))
		if name == "" {
			continue
		}
		submittedNames = append(submittedNames, name)
		value := r.FormValue(fmt.Sprintf("dns_value_%d", index))
		if value != "" {
			valueCopy := value
			credentials[name] = &valueCopy
		}
	}
	updated, warnings, changedNames, statusCode, err := s.saveDNSCredentials(r.Context(), credentials, r.FormValue("clear") == "on")
	if err != nil {
		s.renderAdminSSLPage(w, r, "", catalog.T("admin.ssl_page.credential_save_failed", nil), submittedNames)
		return
	}
	if err := s.auditDNSCredentialChange(r, changedNames); err != nil {
		s.renderAdminSSLPage(w, r, "", catalog.T("admin.ssl_page.credential_save_failed", nil), submittedNames)
		return
	}
	message := catalog.T("admin.ssl_page.credentials_saved", nil)
	if len(warnings) > 0 {
		message = catalog.T("admin.ssl_page.dns_warning", nil) + " " + strings.Join(warnings, ", ")
	}
	_ = updated
	_ = statusCode
	s.renderAdminSSLPage(w, r, message, "", nil)
}

func (s *Server) verifyAdminCurrentPassword(r *http.Request, password string) bool {
	adminID, ok := adminIDFromRequest(r)
	if !ok || adminID < 1 || s.Store == nil {
		return false
	}
	accounts, ok := s.Store.(interface {
		GetAdminByID(context.Context, int) (*model.Admin, error)
	})
	if !ok {
		return false
	}
	account, err := accounts.GetAdminByID(r.Context(), adminID)
	return err == nil && account != nil && account.Enabled && admin.VerifyPassword(password, account.Password)
}

func (s *Server) dnsCredentialStatus(ctx context.Context) (map[string]any, error) {
	s.configMu.RLock()
	settings := s.Config.Server.SSL.LetsEncrypt
	s.configMu.RUnlock()
	var validatedAt any
	if s.SchedulerStore != nil {
		value, err := s.SchedulerStore.GetACMEDNSValidatedAt(ctx)
		if err != nil {
			return nil, err
		}
		if value != nil {
			validatedAt = value.UTC().Format(time.RFC3339)
		}
	}
	return map[string]any{"provider": settings.DNSProvider, "variables": dnsCredentialVariableList(settings.DNSProvider, settings.DNSCredentials), "validated_at": validatedAt}, nil
}

func dnsCredentialVariableList(provider string, credentials map[string]string) []dnsCredentialVariable {
	variables := make(map[string]bool, len(credentials))
	for name, value := range credentials {
		variables[name] = value != ""
	}
	for _, name := range commonDNSCredentialNames[strings.ToLower(strings.TrimSpace(provider))] {
		if _, exists := variables[name]; !exists {
			variables[name] = false
		}
	}
	names := make([]string, 0, len(variables))
	for name := range variables {
		names = append(names, name)
	}
	sort.Strings(names)
	result := make([]dnsCredentialVariable, 0, len(names))
	for _, name := range names {
		result = append(result, dnsCredentialVariable{Name: name, Set: variables[name]})
	}
	return result
}

func (s *Server) saveDNSCredentials(ctx context.Context, submitted map[string]*string, clear bool) (updatedSettings config.LetsEncryptConfig, warnings, changedNames []string, statusCode int, err error) {
	s.configMu.Lock()
	defer s.configMu.Unlock()
	previous := s.Config.Server.SSL.LetsEncrypt
	if strings.TrimSpace(previous.DNSProvider) == "" {
		return config.LetsEncryptConfig{}, nil, nil, http.StatusUnprocessableEntity, errors.New("DNS provider is required")
	}
	if !supportedLegoDNSProvider(previous.DNSProvider) {
		return config.LetsEncryptConfig{}, nil, nil, http.StatusUnprocessableEntity, errors.New("DNS provider is not supported")
	}
	plain, err := plainACMEDNSCredentials(s.currentEncryptionKey(), previous.DNSCredentials, s.previousEncryptionKeyForRead())
	if err != nil {
		return config.LetsEncryptConfig{}, nil, nil, http.StatusInternalServerError, errors.New("saved DNS credentials cannot be decrypted")
	}
	merged := make(map[string]string)
	if !clear {
		for name, value := range plain {
			merged[name] = value
		}
	}
	if !clear {
		for name, value := range submitted {
			if !dnsCredentialNamePattern.MatchString(name) {
				return config.LetsEncryptConfig{}, nil, nil, http.StatusUnprocessableEntity, errors.New("DNS credential variable name is invalid")
			}
			if value == nil {
				delete(merged, name)
				continue
			}
			if utf8.RuneCountInString(*value) > 4096 {
				return config.LetsEncryptConfig{}, nil, nil, http.StatusUnprocessableEntity, errors.New("DNS credential value exceeds 4096 characters")
			}
			merged[name] = *value
		}
	}
	for name := range merged {
		if !dnsCredentialNamePattern.MatchString(name) {
			return config.LetsEncryptConfig{}, nil, nil, http.StatusUnprocessableEntity, errors.New("DNS credential variable name is invalid")
		}
	}
	key := s.currentEncryptionKey()
	encrypted, err := encryptACMEDNSCredentials(key, merged)
	if err != nil {
		return config.LetsEncryptConfig{}, nil, nil, http.StatusInternalServerError, errors.New("DNS credentials cannot be encrypted")
	}
	updated := previous
	updated.DNSCredentials = encrypted
	if err := s.clearACMEDNSValidationIfChanged(ctx, previous, updated); err != nil {
		return config.LetsEncryptConfig{}, nil, nil, http.StatusInternalServerError, errors.New("unable to update DNS validation status")
	}
	changedNames = changedDNSCredentialNames(plain, merged)
	oldSettings := s.Config.Server.SSL
	s.Config.Server.SSL.LetsEncrypt = updated
	if err := persistACMEDNSCredentials(s.Config, s.ConfigPath, key); err != nil {
		s.Config.Server.SSL = oldSettings
		return config.LetsEncryptConfig{}, nil, nil, http.StatusInternalServerError, errors.New("unable to save DNS credentials")
	}
	if clear {
		warnings = append([]string(nil), changedNames...)
	} else {
		warnings = dnsCredentialWarnings(updated.DNSProvider, merged)
	}
	return updated, warnings, changedNames, http.StatusOK, nil
}

func supportedLegoDNSProvider(name string) bool {
	for _, provider := range legoDNSProviders() {
		if name == provider {
			return true
		}
	}
	return false
}

func changedDNSCredentialNames(previous, updated map[string]string) []string {
	changed := make(map[string]struct{})
	for name, value := range previous {
		if next, exists := updated[name]; !exists || next != value {
			changed[name] = struct{}{}
		}
	}
	for name, value := range updated {
		if previous[name] != value {
			changed[name] = struct{}{}
		}
	}
	names := make([]string, 0, len(changed))
	for name := range changed {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func dnsCredentialWarnings(provider string, credentials map[string]string) []string {
	err := validateLegoDNSProvider(provider, credentials)
	if err == nil {
		return []string{}
	}
	_, name, found := strings.Cut(err.Error(), "requires ")
	if !found {
		return []string{}
	}
	name = strings.TrimSpace(name)
	if name == "" || !dnsCredentialNamePattern.MatchString(name) {
		return []string{}
	}
	return []string{name}
}

func (s *Server) auditDNSCredentialChange(r *http.Request, names []string) error {
	if len(names) == 0 || s.Logger == nil || s.Logger.Audit == nil {
		return nil
	}
	return s.Logger.AuditLogError("config.updated", map[string]interface{}{"section": "ssl.dns_credentials", "variables": names, "updated_by": s.adminNetworkActor(r)})
}
