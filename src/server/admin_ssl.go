package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/common/i18n"
	"github.com/casapps/casspeed/src/config"
)

type adminSSLDNSCredentialRow struct {
	Name string
	Set  bool
}

var commonDNSCredentialNames = map[string][]string{
	"cloudflare":   {"CF_DNS_API_TOKEN", "CF_API_EMAIL", "CF_API_KEY"},
	"route53":      {"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_REGION"},
	"digitalocean": {"DO_AUTH_TOKEN"},
	"godaddy":      {"GODADDY_API_KEY", "GODADDY_API_SECRET"},
	"namecheap":    {"NAMECHEAP_API_USER", "NAMECHEAP_API_KEY"},
	"rfc2136":      {"DNSUPDATE_NAMESERVER", "DNSUPDATE_TSIG_KEY", "DNSUPDATE_TSIG_SECRET", "DNSUPDATE_TSIG_ALGORITHM"},
	"dnsupdate":    {"DNSUPDATE_NAMESERVER", "DNSUPDATE_TSIG_KEY", "DNSUPDATE_TSIG_SECRET", "DNSUPDATE_TSIG_ALGORITHM"},
}

type adminSSLPageData struct {
	Path, CSRF, Status, Error, KeyValue, DNSValidatedAt                     string
	DomainsText, CertificateSource, ExpiresAt, LastAttemptAt, LastErrorCode string
	SSL                                                                     config.SSLConfig
	DNSProviders                                                            []string
	DNSRows                                                                 []adminSSLDNSCredentialRow
	Labels                                                                  map[string]string
}

func (data adminSSLPageData) T(key string) string { return data.Labels[key] }

var adminSSLTemplate = template.Must(template.New("admin-ssl").Parse(`<form class="stack" method="post" action="{{.Path}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><fieldset><legend>{{.T "tls_certificate"}}</legend><label class="check"><input type="checkbox" name="enabled" {{if .SSL.Enabled}}checked{{end}}> {{.T "enable_https"}}</label><label for="ssl-cert">{{.T "certificate_path"}}</label><input class="input" id="ssl-cert" name="cert" value="{{.SSL.Cert}}"><label for="ssl-key">{{.T "private_key_path"}}</label><input class="input" id="ssl-key" name="key" value="{{.KeyValue}}" autocomplete="off"></fieldset><fieldset><legend>{{.T "letsencrypt"}}</legend><label class="check"><input type="checkbox" name="letsencrypt_enabled" {{if .SSL.LetsEncrypt.Enabled}}checked{{end}}> {{.T "enable_letsencrypt"}}</label><label for="le-email">{{.T "contact_email"}}</label><input class="input" id="le-email" name="email" type="email" value="{{.SSL.LetsEncrypt.Email}}"><label for="le-challenge">{{.T "challenge_type"}}</label><select class="input" id="le-challenge" name="challenge"><option value="http-01" {{if eq .SSL.LetsEncrypt.Challenge "http-01"}}selected{{end}}>HTTP-01</option><option value="tls-alpn-01" {{if eq .SSL.LetsEncrypt.Challenge "tls-alpn-01"}}selected{{end}}>TLS-ALPN-01</option><option value="dns-01" {{if eq .SSL.LetsEncrypt.Challenge "dns-01"}}selected{{end}}>DNS-01</option></select><label for="dns-provider">{{.T "dns_provider"}}</label><select class="input" id="dns-provider" name="dns_provider"><option value="">{{.T "select_provider"}}</option>{{range .DNSProviders}}<option value="{{.}}" {{if eq $.SSL.LetsEncrypt.DNSProvider .}}selected{{end}}>{{.}}</option>{{end}}</select><label class="check"><input type="checkbox" name="staging" {{if .SSL.LetsEncrypt.Staging}}checked{{end}}> {{.T "staging"}}</label><label for="ssl-domains">{{.T "domains"}}</label><textarea class="input" id="ssl-domains" name="domains" rows="5">{{.DomainsText}}</textarea><p>{{.T "domains_help"}}</p></fieldset><button class="btn btn-primary" type="submit" data-loading-text="{{.T "loading"}}">{{.T "save"}}</button></form><dl><dt>{{.T "certificate_source"}}</dt><dd>{{.CertificateSource}}</dd><dt>{{.T "expires_at"}}</dt><dd>{{.ExpiresAt}}</dd><dt>{{.T "last_attempt_at"}}</dt><dd>{{.LastAttemptAt}}</dd><dt>{{.T "last_error_code"}}</dt><dd>{{.LastErrorCode}}</dd></dl><section class="section-card" aria-labelledby="dns-credentials-heading"><h2 id="dns-credentials-heading">{{.T "dns_credentials"}}</h2><p>{{.T "dns_validated_at"}}: {{.DNSValidatedAt}}</p><form class="stack" method="post" action="{{.Path}}/dns-credentials"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><fieldset><legend>{{.T "dns_credentials"}}</legend>{{range $i, $row := .DNSRows}}<div><label for="dns-name-{{$i}}">{{$.T "variable"}} ({{if $row.Set}}{{$.T "configured"}}{{else}}{{$.T "not_configured"}}{{end}})</label><input class="input" id="dns-name-{{$i}}" name="dns_name_{{$i}}" value="{{$row.Name}}"><label for="dns-value-{{$i}}">{{$.T "value"}}</label><input class="input" id="dns-value-{{$i}}" name="dns_value_{{$i}}" type="password" value="" autocomplete="new-password"></div>{{end}}</fieldset><label class="check"><input type="checkbox" name="clear"> {{.T "clear_credentials"}}</label><label for="dns-current-password">{{.T "current_password"}}</label><input class="input" id="dns-current-password" name="current_password" type="password" autocomplete="current-password" required><button class="btn btn-primary" type="submit" data-loading-text="{{.T "loading"}}">{{.T "credential_save"}}</button></form></section><form class="stack" method="post" action="{{.Path}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><button class="btn btn-primary" type="submit" name="renew" value="1" data-loading-text="{{.T "loading"}}">{{.T "renew_now"}}</button></form><p>{{.T "renewal_info"}}</p>{{if .Status}}<p role="status">{{.Status}}</p>{{end}}{{if .Error}}<p role="alert">{{.Error}}</p>{{end}}`))

func validateSSLSettings(settings config.SSLConfig) error {
	settings.MinVersion = strings.ReplaceAll(settings.MinVersion, " ", "")
	if settings.MinVersion != "TLS1.2" && settings.MinVersion != "TLS1.3" {
		return fmt.Errorf("minimum TLS version must be TLS 1.2 or TLS 1.3")
	}
	if (strings.TrimSpace(settings.Cert) == "") != (strings.TrimSpace(settings.Key) == "") {
		return fmt.Errorf("certificate and private key paths must be set together")
	}
	if settings.LetsEncrypt.Enabled && strings.TrimSpace(settings.LetsEncrypt.Email) == "" {
		return fmt.Errorf("let's encrypt contact email is required")
	}
	if len(settings.LetsEncrypt.Domains) > 100 {
		return errors.New("at most 100 ACME domains may be configured")
	}
	seenDomains := make(map[string]struct{}, len(settings.LetsEncrypt.Domains))
	for index, domain := range settings.LetsEncrypt.Domains {
		normalized := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
		if normalized == "" {
			return errors.New("ACME domains must not contain empty names")
		}
		if _, exists := seenDomains[normalized]; exists {
			return errors.New("ACME domains must be unique")
		}
		if err := validatePublicACMEDomain(normalized); err != nil {
			return fmt.Errorf("invalid ACME domain at position %d", index+1)
		}
		if strings.HasPrefix(normalized, "*.") && settings.LetsEncrypt.Challenge != "dns-01" {
			return errors.New("wildcard certificates require a DNS-01 challenge")
		}
		seenDomains[normalized] = struct{}{}
		settings.LetsEncrypt.Domains[index] = normalized
	}
	if challenge := strings.TrimSpace(settings.LetsEncrypt.Challenge); challenge != "" && challenge != "http-01" && challenge != "tls-alpn-01" && challenge != "dns-01" {
		return fmt.Errorf("let's encrypt challenge must be http-01, tls-alpn-01, or dns-01")
	}
	if settings.LetsEncrypt.Challenge == "dns-01" {
		provider := strings.TrimSpace(settings.LetsEncrypt.DNSProvider)
		if provider == "" {
			return errors.New("DNS-01 requires a provider")
		}
		if !supportedLegoDNSProvider(provider) {
			return errors.New("DNS-01 provider is not supported")
		}
	}
	return nil
}

func (s *Server) handleAdminSSLAPI(w http.ResponseWriter, r *http.Request) {
	if strings.HasSuffix(strings.TrimSuffix(r.URL.Path, "/"), "/renew") {
		if r.Method != http.MethodPost {
			methodNotAllowed(w, r, http.MethodPost)
			return
		}
		s.configMu.RLock()
		settings := s.Config.Server.SSL
		s.configMu.RUnlock()
		certificateStatus := s.sslCertificateStatus(r.Context(), settings)
		source, _ := certificateStatus["certificate_source"].(string)
		if source == "system" || source == "user" {
			writeUserJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": "CERTIFICATE_NOT_APP_MANAGED", "message": localizedHTTPMessage(r, http.StatusConflict), "certificate_source": source})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
		defer cancel()
		cert, err := s.runSSLRenewal(ctx, true)
		if err != nil {
			writeUserJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": "RENEWAL_FAILED", "message": localizedHTTPMessage(r, http.StatusBadGateway), "error_code": classifyACMEError(err)})
			return
		}
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "renewed": true, "expires_at": cert.NotAfter.UTC()})
		return
	}
	switch r.Method {
	case http.MethodGet:
		s.configMu.RLock()
		settings := s.Config.Server.SSL
		s.configMu.RUnlock()
		response := sslSettingsResponse(settings)
		for name, value := range s.sslCertificateStatus(r.Context(), settings) {
			response[name] = value
		}
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "settings": response})
	case http.MethodPatch:
		var patch map[string]json.RawMessage
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
		if decoder.Decode(&patch) != nil || patch == nil || decoder.Decode(&struct{}{}) != io.EOF {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
			return
		}
		for key := range patch {
			if key != "enabled" && key != "letsencrypt" {
				writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
				return
			}
		}
		if err := validateSSLAPIPatchTypes(patch); err != nil {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
			return
		}
		s.configMu.Lock()
		previous := s.Config.Server.SSL
		encoded, _ := json.Marshal(previous)
		var merged map[string]json.RawMessage
		_ = json.Unmarshal(encoded, &merged)
		for key, value := range patch {
			if key == "letsencrypt" {
				var currentLE, patchLE map[string]json.RawMessage
				if json.Unmarshal(merged[key], &currentLE) != nil || json.Unmarshal(value, &patchLE) != nil || patchLE == nil {
					s.configMu.Unlock()
					writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
					return
				}
				if _, included := patchLE["dns_credentials"]; included {
					s.configMu.Unlock()
					writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
					return
				}
				for field, fieldValue := range patchLE {
					if field != "enabled" && field != "email" && field != "challenge" && field != "dns_provider" && field != "domains" {
						s.configMu.Unlock()
						writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
						return
					}
					currentLE[field] = fieldValue
				}
				value, _ = json.Marshal(currentLE)
			}
			merged[key] = value
		}
		encoded, _ = json.Marshal(merged)
		var updated config.SSLConfig
		strict := json.NewDecoder(bytes.NewReader(encoded))
		strict.DisallowUnknownFields()
		if strict.Decode(&updated) != nil {
			s.configMu.Unlock()
			writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnprocessableEntity)})
			return
		}
		updated.Cert = previous.Cert
		updated.Key = previous.Key
		updated.MinVersion = previous.MinVersion
		updated.LetsEncrypt.DNSCredentials = previous.LetsEncrypt.DNSCredentials
		updated.LetsEncrypt.Staging = previous.LetsEncrypt.Staging
		if err := validateSSLSettings(updated); err != nil {
			s.configMu.Unlock()
			writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnprocessableEntity)})
			return
		}
		if err := s.clearACMEDNSValidationIfChanged(r.Context(), previous.LetsEncrypt, updated.LetsEncrypt); err != nil {
			s.configMu.Unlock()
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		updated.MinVersion = strings.ReplaceAll(updated.MinVersion, " ", "")
		s.Config.Server.SSL = updated
		if err := saveSSLSettingsConfig(s.Config, s.ConfigPath); err != nil {
			s.Config.Server.SSL = previous
			s.configMu.Unlock()
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		s.configMu.Unlock()
		s.auditNetworkSecurity(r, "ssl.settings_updated", map[string]any{"updated_by": s.adminNetworkActor(r)})
		restartRequired := previous.Enabled != updated.Enabled
		status := http.StatusOK
		if restartRequired {
			status = http.StatusAccepted
		}
		response := sslSettingsResponse(updated)
		for name, value := range s.sslCertificateStatus(r.Context(), updated) {
			response[name] = value
		}
		writeUserJSON(w, status, map[string]any{"ok": true, "saved": true, "settings": response, "restart_required": restartRequired})
	default:
		w.Header().Set("Allow", "GET, PATCH")
		writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusMethodNotAllowed)})
	}
}

func sslSettingsResponse(settings config.SSLConfig) map[string]any {
	domains := append([]string{}, settings.LetsEncrypt.Domains...)
	return map[string]any{
		"enabled": settings.Enabled,
		"letsencrypt": map[string]any{
			"enabled":      settings.LetsEncrypt.Enabled,
			"email":        settings.LetsEncrypt.Email,
			"challenge":    settings.LetsEncrypt.Challenge,
			"dns_provider": settings.LetsEncrypt.DNSProvider,
			"domains":      domains,
		},
	}
}

func validateSSLAPIPatchTypes(patch map[string]json.RawMessage) error {
	if raw, exists := patch["enabled"]; exists {
		var value bool
		if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) || json.Unmarshal(raw, &value) != nil {
			return errors.New("enabled must be boolean")
		}
	}
	rawLE, exists := patch["letsencrypt"]
	if !exists {
		return nil
	}
	if bytes.Equal(bytes.TrimSpace(rawLE), []byte("null")) {
		return errors.New("letsencrypt must be an object")
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(rawLE, &fields) != nil || fields == nil {
		return errors.New("letsencrypt must be an object")
	}
	for name, raw := range fields {
		if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			return errors.New("letsencrypt fields cannot be null")
		}
		switch name {
		case "enabled":
			var value bool
			if json.Unmarshal(raw, &value) != nil {
				return errors.New("letsencrypt enabled must be boolean")
			}
		case "email", "challenge", "dns_provider":
			var value string
			if json.Unmarshal(raw, &value) != nil {
				return errors.New("letsencrypt text field must be a string")
			}
		case "domains":
			var value []string
			if json.Unmarshal(raw, &value) != nil || value == nil {
				return errors.New("letsencrypt domains must be a list")
			}
		default:
			return errors.New("unknown letsencrypt field")
		}
	}
	return nil
}

func (s *Server) handleAdminSSLPage(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		s.renderAdminSSLPage(w, r, "", "", nil)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, HEAD, POST")
		writeLocalizedHTTPError(w, r, http.StatusMethodNotAllowed)
		return
	}
	language, _ := requestLanguage(r)
	catalog, catalogErr := i18n.Resolve(language)
	if catalogErr != nil {
		http.Error(w, serverAdminCatalog(r).T("errors.http_500_message", nil), http.StatusInternalServerError)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if !sameOriginPageRequest(r) || r.ParseForm() != nil || !validPreferenceCSRF(r) {
		http.Error(w, catalog.T("errors.http_403_message", nil), http.StatusForbidden)
		return
	}
	if r.FormValue("renew") == "1" {
		s.configMu.RLock()
		settings := s.Config.Server.SSL
		s.configMu.RUnlock()
		certificateStatus := s.sslCertificateStatus(r.Context(), settings)
		source, _ := certificateStatus["certificate_source"].(string)
		if source == "system" || source == "user" {
			s.renderAdminSSLPage(w, r, "", catalog.T("admin.ssl_page.renew_failed", nil), nil)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
		cert, err := s.runSSLRenewal(ctx, true)
		cancel()
		if err != nil {
			s.renderAdminSSLPage(w, r, "", catalog.T("admin.ssl_page.renew_failed", nil), nil)
			return
		}
		s.renderAdminSSLPage(w, r, catalog.T("admin.ssl_page.renewed", nil)+" "+formatRequestTime(r, cert.NotAfter), "", nil)
		return
	}
	s.configMu.RLock()
	previous := s.Config.Server.SSL
	s.configMu.RUnlock()
	key := strings.TrimSpace(r.FormValue("key"))
	if key == "********" || key == "" {
		key = previous.Key
	}
	updated := config.SSLConfig{
		Enabled:    r.FormValue("enabled") == "on",
		Cert:       strings.TrimSpace(r.FormValue("cert")),
		Key:        key,
		MinVersion: strings.ReplaceAll(r.FormValue("min_version"), " ", ""),
		LetsEncrypt: config.LetsEncryptConfig{
			Enabled:        r.FormValue("letsencrypt_enabled") == "on",
			Email:          strings.TrimSpace(r.FormValue("email")),
			Challenge:      r.FormValue("challenge"),
			DNSProvider:    strings.TrimSpace(r.FormValue("dns_provider")),
			DNSCredentials: previous.LetsEncrypt.DNSCredentials,
			Staging:        r.FormValue("staging") == "on",
			Domains:        parseSSLPageDomains(r.FormValue("domains")),
		},
	}
	pageError := ""
	if err := validateSSLSettings(updated); err != nil {
		pageError = catalog.T("admin.ssl_page.save_failed", nil)
	} else if err := s.clearACMEDNSValidationIfChanged(r.Context(), previous.LetsEncrypt, updated.LetsEncrypt); err != nil {
		pageError = catalog.T("admin.ssl_page.save_failed", nil)
	} else {
		s.configMu.Lock()
		s.Config.Server.SSL = updated
		if err := saveSSLSettingsConfig(s.Config, s.ConfigPath); err != nil {
			s.Config.Server.SSL = previous
			pageError = catalog.T("admin.ssl_page.save_failed", nil)
		}
		s.configMu.Unlock()
		if pageError == "" {
			s.auditNetworkSecurity(r, "ssl.settings_updated", map[string]any{"updated_by": s.adminNetworkActor(r)})
			s.renderAdminSSLPage(w, r, catalog.T("admin.ssl_page.saved", nil), "", nil)
			return
		}
	}
	s.renderAdminSSLPage(w, r, "", pageError, nil)
}

func parseSSLPageDomains(value string) []string {
	value = strings.ReplaceAll(value, ",", "\n")
	domains := make([]string, 0)
	for _, domain := range strings.Split(value, "\n") {
		if domain = strings.TrimSpace(domain); domain != "" {
			domains = append(domains, domain)
		}
	}
	return domains
}

func (s *Server) renderAdminSSLPage(w http.ResponseWriter, r *http.Request, status, pageError string, submittedNames []string) {
	path := "/server/" + configuredAdminPath(s.Config) + "/ssl"
	language, _ := requestLanguage(r)
	catalog, err := i18n.Resolve(language)
	if err != nil {
		http.Error(w, serverAdminCatalog(r).T("errors.http_500_message", nil), http.StatusInternalServerError)
		return
	}
	s.configMu.RLock()
	settings := s.Config.Server.SSL
	s.configMu.RUnlock()
	if settings.MinVersion == "TLS1.2" || settings.MinVersion == "TLS1.3" {
		settings.MinVersion = "TLS " + strings.TrimPrefix(settings.MinVersion, "TLS")
	}
	keyValue := ""
	if strings.TrimSpace(settings.Key) != "" {
		keyValue = "********"
	}
	provider := strings.ToLower(strings.TrimSpace(settings.LetsEncrypt.DNSProvider))
	variables := make(map[string]bool, len(settings.LetsEncrypt.DNSCredentials))
	for name, value := range settings.LetsEncrypt.DNSCredentials {
		variables[name] = value != ""
	}
	for _, name := range commonDNSCredentialNames[provider] {
		if _, exists := variables[name]; !exists {
			variables[name] = false
		}
	}
	for _, name := range submittedNames {
		if _, exists := variables[name]; !exists {
			variables[name] = false
		}
	}
	names := make([]string, 0, len(variables))
	for name := range variables {
		names = append(names, name)
	}
	sort.Strings(names)
	rows := make([]adminSSLDNSCredentialRow, 0, len(names))
	for _, name := range names {
		rows = append(rows, adminSSLDNSCredentialRow{Name: name, Set: variables[name]})
	}
	minimumRows := len(rows) + 2
	if minimumRows < 6 {
		minimumRows = 6
	}
	for len(rows) < minimumRows {
		rows = append(rows, adminSSLDNSCredentialRow{})
	}
	validatedAt := "—"
	if s.SchedulerStore != nil {
		if value, getErr := s.SchedulerStore.GetACMEDNSValidatedAt(r.Context()); getErr == nil && value != nil {
			validatedAt = formatRequestTime(r, *value)
		}
	}
	certificateStatus := s.sslCertificateStatus(r.Context(), settings)
	textValue := func(value any) string {
		if value == nil {
			return "—"
		}
		return fmt.Sprint(value)
	}
	labels := map[string]string{}
	for _, key := range []string{"tls_certificate", "enable_https", "certificate_path", "private_key_path", "minimum_tls", "letsencrypt", "enable_letsencrypt", "contact_email", "challenge_type", "dns_provider", "select_provider", "dns_credentials", "variable", "value", "staging", "save", "renew_now", "renewal_info", "saved", "renewed", "renew_failed", "save_failed", "configured", "not_configured", "clear_credentials", "credential_save", "dns_validated_at", "domains", "domains_help", "certificate_source", "expires_at", "last_attempt_at", "last_error_code"} {
		labels[key] = catalog.T("admin.ssl_page."+key, nil)
	}
	labels["current_password"] = catalog.T("auth.current_password", nil)
	labels["loading"] = catalog.T("common.loading", nil)
	data := adminSSLPageData{Path: path, CSRF: s.issuePreferenceCSRF(w, r), Status: status, Error: pageError, KeyValue: keyValue, DNSValidatedAt: validatedAt, DomainsText: strings.Join(settings.LetsEncrypt.Domains, "\n"), CertificateSource: textValue(certificateStatus["certificate_source"]), ExpiresAt: textValue(certificateStatus["expires_at"]), LastAttemptAt: textValue(certificateStatus["last_attempt_at"]), LastErrorCode: textValue(certificateStatus["last_error_code"]), SSL: settings, DNSProviders: legoDNSProviders(), DNSRows: rows, Labels: labels}
	var content bytes.Buffer
	if err := adminSSLTemplate.Execute(&content, data); err != nil {
		http.Error(w, catalog.T("errors.http_500_message", nil), http.StatusInternalServerError)
		return
	}
	s.AdminHandler.RenderContentPage(w, r, catalog.T("admin.ssl_page.title", nil), catalog.T("admin.ssl_page.description", nil), content.String())
}
