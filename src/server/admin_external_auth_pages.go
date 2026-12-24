package server

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/common/i18n"
	"github.com/casapps/casspeed/src/config"
	"github.com/go-chi/chi/v5"
)

var adminExternalAuthPageTemplate = template.Must(template.New("admin-external-auth-structured").Parse(`<nav class="breadcrumb" aria-label="{{index .Labels "nav_label"}}"><a href="{{.OverviewPath}}">{{index .Labels "auth_settings"}}</a> / <a href="{{.ListPath}}">{{index .Labels "providers"}}</a></nav><section class="section-card" aria-labelledby="external-auth-settings-title"><h2 id="external-auth-settings-title">{{if .IsList}}{{index .Labels "providers"}}{{else}}{{index .Labels "provider_settings"}}{{end}}</h2><p>{{.AppliesTo}}</p>{{if .Status}}<p role="status">{{.Status}}</p>{{end}}{{if .Error}}<p role="alert">{{.Error}}</p>{{end}}{{if .IsList}}<p><a class="btn btn-primary" href="{{.NewPath}}">{{index .Labels "add_provider"}}</a></p>{{if .Providers}}<div class="table-wrapper" role="region" aria-label="{{index .Labels "providers"}}" tabindex="0"><table class="data-table"><caption>{{index .Labels "providers"}}</caption><thead><tr><th scope="col">{{index .Labels "name"}}</th><th scope="col">{{index .Labels "display_name"}}</th><th scope="col">{{index .Labels "provider_state"}}</th><th scope="col">{{index .Labels "admin_groups"}}</th><th scope="col">{{index .Labels "actions"}}</th></tr></thead><tbody>{{range .Providers}}<tr><td>{{.Name}}</td><td>{{.DisplayName}}</td><td>{{if .Enabled}}{{index $.Labels "enabled"}}{{else}}{{index $.Labels "disabled"}}{{end}}</td><td>{{.AdminGroups}}</td><td><a href="{{.Path}}">{{index $.Labels "edit"}}</a></td></tr>{{end}}</tbody></table></div>{{else}}<p>{{index .Labels "no_providers"}}</p>{{end}}{{else}}<form class="stack" method="post" action="{{.Path}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><fieldset><legend>{{index .Labels "provider_settings"}}</legend><div class="form-group"><label for="provider-enabled">{{index .Labels "enabled"}}</label><input class="input" id="provider-enabled" name="enabled" type="checkbox" value="true" {{if .ProviderEnabled}}checked{{end}}><small>{{index .Labels "enabled_help"}}</small></div>{{range .Fields}}<div class="form-group"><label for="provider-{{.ID}}">{{.Label}}</label>{{if eq .Type "checkbox"}}<input class="input" id="provider-{{.ID}}" name="{{.Name}}" type="checkbox" value="true" {{if .Help}}aria-describedby="provider-help-{{.ID}}"{{end}} {{if .Checked}}checked{{end}}>{{else if eq .Type "textarea"}}<textarea class="input" id="provider-{{.ID}}" name="{{.Name}}" rows="4" {{if .Help}}aria-describedby="provider-help-{{.ID}}"{{end}} {{if .Required}}required{{end}}>{{.Value}}</textarea>{{else if eq .Type "select"}}<select class="input" id="provider-{{.ID}}" name="{{.Name}}" {{if .Help}}aria-describedby="provider-help-{{.ID}}"{{end}}>{{range .Options}}<option value="{{.Value}}" {{if .Selected}}selected{{end}}>{{.Label}}</option>{{end}}</select>{{else}}<input class="input" id="provider-{{.ID}}" name="{{.Name}}" type="{{.Type}}" value="{{.Value}}" {{if .Help}}aria-describedby="provider-help-{{.ID}}"{{end}} {{if .Required}}required{{end}}>{{end}}{{if .Help}}<small id="provider-help-{{.ID}}">{{.Help}}</small>{{end}}</div>{{end}}</fieldset><fieldset><legend>{{index .Labels "groups_heading"}}</legend><label for="provider-admin-groups">{{index .Labels "groups_label"}}</label><input class="input" id="provider-admin-groups" name="admin_groups" type="text" value="{{.AdminGroupsValue}}" aria-describedby="provider-admin-groups-help"><small id="provider-admin-groups-help">{{index .Labels "groups_help"}}</small></fieldset><fieldset><legend>{{index .Labels "role_mapping"}}</legend><p>{{index .Labels "role_mapping_intro"}}</p><div class="table-wrapper" role="region" aria-label="{{index .Labels "role_mapping"}}" tabindex="0"><table class="data-table"><caption>{{index .Labels "role_mapping"}}</caption><thead><tr><th scope="col">{{index .Labels "application_role"}}</th><th scope="col">{{index .Labels "external_groups"}}</th></tr></thead><tbody>{{range .RoleRows}}<tr><th scope="row">{{.RoleLabel}}</th><td><label class="sr-only" for="role-mapping-{{.Role}}">{{index $.Labels "role_groups_label"}} {{.RoleLabel}}</label><input class="input" id="role-mapping-{{.Role}}" name="role_mapping_{{.Role}}" type="text" value="{{.Groups}}" aria-describedby="role-mapping-help"></td></tr>{{end}}</tbody></table></div><small id="role-mapping-help">{{index .Labels "role_mapping_help"}}</small></fieldset><fieldset><legend>{{.SecretLabel}}</legend><label for="provider-secret">{{.SecretLabel}}</label><input class="input" id="provider-secret" type="password" name="secret" autocomplete="new-password" aria-describedby="provider-secret-help"><small id="provider-secret-help">{{if .SecretConfigured}}{{index .Labels "secret_configured"}}{{else}}{{index .Labels "secret_missing"}}{{end}}</small></fieldset>{{if .TestMessage}}<section class="notice" role="status"><h2>{{index .Labels "test_result"}}</h2><p>{{.TestMessage}}</p>{{if .TestTLSMode}}<p>{{index .Labels "tls_mode"}}: {{.TestTLSMode}}</p>{{end}}{{if .TestBindResult}}<p>{{index .Labels "bind_result"}}: {{.TestBindResult}}</p>{{end}}{{if .TestGroups}}<p>{{index .Labels "sample_groups"}}: {{.TestGroups}}</p>{{end}}</section>{{end}}{{if not .IsNew}}<fieldset><legend>{{index .Labels "test_connection"}}</legend>{{if eq .Kind "ldap"}}<label for="test-username">{{index .Labels "test_username"}}</label><input class="input" id="test-username" name="test_username" type="text" autocomplete="username" maxlength="256"><label for="test-password">{{index .Labels "test_password"}}</label><input class="input" id="test-password" name="test_password" type="password" autocomplete="current-password" maxlength="2048">{{end}}<button class="btn" type="submit" name="action" value="test" formnovalidate data-loading-text="{{index $.Labels "loading"}}">{{index .Labels "test_connection"}}</button></fieldset>{{end}}<button class="btn btn-primary" type="submit" name="action" value="save" data-loading-text="{{index $.Labels "loading"}}">{{if .IsNew}}{{index .Labels "create"}}{{else}}{{index .Labels "save"}}{{end}}</button>{{if not .IsNew}} <button class="btn btn-danger" type="button" popovertarget="remove-provider-confirm">{{index .Labels "remove"}}</button><div id="remove-provider-confirm" popover aria-labelledby="remove-provider-confirm-title"><h3 id="remove-provider-confirm-title">{{index .Labels "remove_confirm_title"}}</h3><p>{{index .Labels "remove_confirm_warning"}}</p><button class="btn btn-secondary" type="button" popovertarget="remove-provider-confirm" popovertargetaction="hide">{{index .Labels "cancel"}}</button><button class="btn btn-danger" type="submit" name="action" value="delete" formnovalidate data-loading-text="{{index $.Labels "loading"}}">{{index .Labels "remove"}}</button></div>{{end}}</form>{{end}}<p><a href="{{.ListPath}}">{{index .Labels "back"}} {{index .Labels "providers"}}</a></p></section>`))

var adminExternalSAMLKeyPanelTemplate = template.Must(template.New("admin-external-saml-key-panel").Parse(`<section class="section-card" aria-labelledby="saml-certificate-panel"><h2 id="saml-certificate-panel">{{index .Labels "certificate_panel"}}</h2><p>{{index .Labels "certificate_fingerprint"}}: {{if .CertificateFingerprint}}<code>{{.CertificateFingerprint}}</code>{{else}}{{index .Labels "certificate_missing"}}{{end}}</p>{{if .CertificateExpiry}}<p>{{index .Labels "certificate_expires"}}: {{.CertificateExpiry}}</p>{{end}}{{if .CertificatePEM}}<details><summary>{{index .Labels "certificate_view"}}</summary><pre><code>{{.CertificatePEM}}</code></pre></details>{{end}}<p><a href="{{.MetadataPath}}">{{index .Labels "download_metadata"}}</a></p>{{if .Status}}<p role="status">{{.Status}}</p>{{end}}{{if .Error}}<p role="alert">{{.Error}}</p>{{end}}{{if .CertificateAutoGenerated}}<form class="stack" method="post" action="{{.Path}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><button class="btn" type="submit" name="action" value="saml_certificate_regenerate" data-loading-text="{{index $.Labels "loading"}}">{{index .Labels "certificate_regenerate"}}</button></form>{{end}}<form class="stack" method="post" action="{{.Path}}" enctype="multipart/form-data"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="action" value="saml_certificate_upload"><label for="saml-certificate-file">{{index .Labels "certificate_file"}}</label><input class="input" id="saml-certificate-file" type="file" name="certificate_file" accept=".pem,.crt,.cer" required><label for="saml-private-key-file">{{index .Labels "private_key_file"}}</label><input class="input" id="saml-private-key-file" type="file" name="private_key_file" accept=".pem,.key" required><button class="btn" type="submit" data-loading-text="{{index $.Labels "loading"}}">{{index .Labels "certificate_upload"}}</button></form></section>`))

type adminExternalAuthProviderRow struct {
	Name, DisplayName, AdminGroups, Path string
	Enabled                              bool
}

type adminExternalAuthFieldOption struct {
	Value, Label string
	Selected     bool
}

type adminExternalAuthField struct {
	ID, Name, Label, Value, Type, Help string
	Checked, Required                  bool
	Options                            []adminExternalAuthFieldOption
}

type adminExternalAuthRoleRow struct {
	Role, RoleLabel, Groups string
}

type adminExternalAuthPageData struct {
	OverviewPath, ListPath, NewPath, Path                                   string
	MetadataPath, CertificateFingerprint, CertificateExpiry, CertificatePEM string
	Title, KindLabel, AppliesTo, SecretLabel                                string
	CSRF, Status, Error, AdminGroupsValue                                   string
	TestMessage, TestTLSMode, TestBindResult, TestGroups                    string
	Providers                                                               []adminExternalAuthProviderRow
	Labels                                                                  map[string]string
	Fields                                                                  []adminExternalAuthField
	RoleRows                                                                []adminExternalAuthRoleRow
	IsList, IsNew, SecretConfigured, ProviderEnabled                        bool
	Kind                                                                    string
	CertificateAutoGenerated                                                bool
}

// handleAdminExternalAuthPage returns the browser handler for one provider family.
func (s *Server) handleAdminExternalAuthPage(kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		catalog := serverAdminCatalog(r)
		if kind != "oidc" && kind != "ldap" && kind != "saml" {
			http.Error(w, catalog.T("admin.external_auth.invalid_kind", nil), http.StatusNotFound)
			return
		}
		base := "/server/" + configuredAdminPath(s.Config) + "/security/auth/" + kind
		providerName := chi.URLParam(r, "provider")
		if providerName == "" {
			providerName = chi.URLParam(r, "name")
		}
		isNew := strings.HasSuffix(strings.TrimRight(r.URL.Path, "/"), "/new")
		isList := providerName == "" && !isNew
		data := adminExternalAuthPageData{
			OverviewPath: "/server/" + configuredAdminPath(s.Config) + "/security/auth",
			ListPath:     base, NewPath: base + "/new", Path: r.URL.Path,
			KindLabel: catalog.T("admin.external_auth.kind."+kind, nil),
			Title:     catalog.T("admin.external_auth.title", map[string]string{"kind": catalog.T("admin.external_auth.kind."+kind, nil)}),
			AppliesTo: catalog.T("admin.external_auth.applies_to", nil),
			IsList:    isList, IsNew: isNew, Kind: kind,
			SecretLabel: catalog.T("admin.external_auth.secret."+kind, nil),
			Labels:      externalAuthPageLabels(catalog),
		}
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			w.Header().Set("Allow", "GET, POST")
			http.Error(w, catalog.T("admin.external_auth.method_not_allowed", nil), http.StatusMethodNotAllowed)
			return
		}
		if r.Method == http.MethodPost {
			r.Body = http.MaxBytesReader(w, r.Body, (2<<20)+(64<<10))
			parseErr := error(nil)
			if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
				parseErr = r.ParseMultipartForm((2 << 20) + (64 << 10))
			} else {
				parseErr = r.ParseForm()
			}
			if !sameOriginPageRequest(r) || parseErr != nil || !validPreferenceCSRF(r) {
				http.Error(w, catalog.T("admin.external_auth.invalid_request", nil), http.StatusForbidden)
				return
			}
			if isList {
				http.Error(w, catalog.T("admin.external_auth.provider_page_required", nil), http.StatusBadRequest)
				return
			}
			switch r.FormValue("action") {
			case "saml_certificate_regenerate":
				if kind != "saml" || isNew {
					data.Error = catalog.T("admin.external_auth.messages.certificate_operation_failed", nil)
				} else {
					data.Status, data.Error = s.regenerateSAMLProviderCertificatePage(r, providerName, catalog)
				}
			case "saml_certificate_upload":
				if kind != "saml" || isNew {
					data.Error = catalog.T("admin.external_auth.messages.certificate_operation_failed", nil)
				} else {
					data.Status, data.Error = s.uploadSAMLProviderCertificatePage(r, providerName, catalog)
				}
			case "test":
				if isNew {
					data.Error = catalog.T("admin.external_auth.messages.test_failed", nil)
					break
				}
				testResult, testErr := s.submitAdminExternalAuthTestPage(r, kind, providerName)
				if testErr != "" {
					data.TestMessage = catalog.T("admin.external_auth.messages."+testErr, nil)
				} else {
					data.TestMessage = catalog.T("admin.external_auth.messages."+testResult.Message, nil)
					data.TestTLSMode = testResult.TLSMode
					if testResult.BindResult != "" {
						data.TestBindResult = catalog.T("admin.external_auth.messages."+testResult.BindResult, nil)
					}
					data.TestGroups = strings.Join(testResult.SampleGroups, ", ")
				}
			default:
				data.Status, data.Error = s.submitAdminExternalAuthPage(r, kind, providerName, isNew, catalog)
				if data.Error == "" {
					http.Redirect(w, r, r.URL.Path, http.StatusSeeOther)
					return
				}
			}
			if !isNew {
				if provider, err := s.externalAuthProvider(kind, providerName); err == nil && provider != nil {
					data.SecretConfigured = externalPageSecretConfigured(provider, kind)
				}
			}
		}
		if isList {
			providers, err := s.externalAuthProviders(kind)
			if err != nil {
				http.Error(w, catalog.T("admin.external_auth.configuration_unavailable", nil), http.StatusInternalServerError)
				return
			}
			for _, provider := range providers {
				row := adminExternalAuthProviderRow{}
				if value, ok := provider.(map[string]any); ok {
					row.Name = externalPageString(value["name"])
					row.DisplayName = externalPageString(value["display_name"])
					row.AdminGroups = externalPageList(value["admin_groups"])
					row.Enabled, _ = value["enabled"].(bool)
				}
				row.Path = base + "/" + url.PathEscape(row.Name)
				data.Providers = append(data.Providers, row)
			}
		} else {
			var source map[string]any
			if !isNew {
				provider, err := s.externalAuthProvider(kind, providerName)
				if err != nil {
					http.Error(w, catalog.T("admin.external_auth.configuration_unavailable", nil), http.StatusInternalServerError)
					return
				}
				if provider == nil {
					http.Error(w, catalog.T("admin.external_auth.provider_not_found", nil), http.StatusNotFound)
					return
				}
				source = externalProviderMap(provider)
				if source == nil {
					http.Error(w, catalog.T("admin.external_auth.configuration_unavailable", nil), http.StatusInternalServerError)
					return
				}
				data.SecretConfigured = externalPageSecretConfigured(provider, kind)
			} else if isNew {
				source = externalProviderExampleMap(kind)
			} else {
				source = map[string]any{}
			}
			if r.Method == http.MethodPost {
				data.Fields, data.AdminGroupsValue, data.RoleRows = externalPageFormValues(kind, source, r.Form, catalog)
				data.ProviderEnabled = r.FormValue("enabled") == "true"
			} else {
				data.Fields, data.AdminGroupsValue, data.RoleRows = externalPageFormValues(kind, source, nil, catalog)
				data.ProviderEnabled, _ = source["enabled"].(bool)
			}
			data.CSRF = s.issuePreferenceCSRF(w, r)
		}
		var content bytes.Buffer
		if err := adminExternalAuthPageTemplate.Execute(&content, data); err != nil {
			http.Error(w, catalog.T("admin.external_auth.page_unavailable", nil), http.StatusInternalServerError)
			return
		}
		if kind == "saml" && !isList && !isNew {
			data.MetadataPath = "/server/auth/saml/" + url.PathEscape(providerName) + "/metadata"
			if provider, err := s.savedExternalAuthProvider(kind, providerName); err == nil {
				if samlProvider, ok := provider.(config.SAMLProviderConfig); ok {
					data.CertificateAutoGenerated = samlProvider.AutoGenerateCert
					data.CertificatePEM, data.CertificateFingerprint, data.CertificateExpiry = samlProviderCertificateSummary(samlProvider, r)
				}
			}
			var panel bytes.Buffer
			panelData := data
			panelData.Status = ""
			panelData.Error = ""
			if err := adminExternalSAMLKeyPanelTemplate.Execute(&panel, panelData); err == nil {
				content.Write(panel.Bytes())
			}
		}
		s.AdminHandler.RenderContentPage(w, r, data.Title, data.AppliesTo, content.String())
	}
}

func (s *Server) submitAdminExternalAuthPage(r *http.Request, kind, providerName string, isNew bool, catalog *i18n.Catalog) (string, string) {
	if r.FormValue("action") == "delete" && !isNew {
		request := httptest.NewRequest(http.MethodDelete, adminExternalProviderAPIPath(s.Config, kind, providerName), nil)
		response := httptest.NewRecorder()
		s.handleAdminExternalAuthAPI(response, request)
		if response.Code < 200 || response.Code >= 300 {
			return "", catalog.T("admin.external_auth.remove_failed", nil)
		}
		return catalog.T("admin.external_auth.removed", nil), ""
	}
	if r.FormValue("action") != "save" {
		return "", catalog.T("admin.external_auth.action_required", nil)
	}
	fields, err := externalPageProviderPayload(kind, r.Form, catalog)
	if err != nil {
		return "", err.Error()
	}
	if secret := strings.TrimSpace(r.FormValue("secret")); secret != "" {
		fields[providerSecretField(kind)] = secret
	}
	body, err := json.Marshal(fields)
	if err != nil {
		return "", catalog.T("admin.external_auth.invalid_provider", nil)
	}
	method, path := http.MethodPost, adminExternalProviderAPICollectionPath(s.Config, kind)
	if !isNew {
		method, path = http.MethodPatch, adminExternalProviderAPIPath(s.Config, kind, providerName)
	}
	request := httptest.NewRequest(method, path, bytes.NewReader(body))
	response := httptest.NewRecorder()
	s.handleAdminExternalAuthAPI(response, request)
	if response.Code < 200 || response.Code >= 300 {
		return "", catalog.T("admin.external_auth.save_failed", nil)
	}
	return catalog.T("admin.external_auth.saved", nil), ""
}

func adminExternalProviderAPICollectionPath(cfg *config.Config, kind string) string {
	return "/api/v1/server/" + configuredAdminPath(cfg) + "/security/auth/" + kind + "/providers"
}

func adminExternalProviderAPIPath(cfg *config.Config, kind, name string) string {
	return adminExternalProviderAPICollectionPath(cfg, kind) + "/" + url.PathEscape(name)
}

func externalAuthPageLabels(catalog *i18n.Catalog) map[string]string {
	keys := []string{
		"nav_label", "auth_settings", "providers", "add_provider", "no_providers", "name", "display_name", "admin_groups", "provider_state", "enabled", "disabled", "enabled_help",
		"actions", "edit", "provider_settings", "groups_heading", "groups_label", "groups_help", "role_mapping",
		"role_mapping_intro", "application_role", "external_groups", "role_groups_label", "role_mapping_help",
		"secret_configured", "secret_missing", "test_connection", "test_result", "test_username", "test_password", "tls_mode", "bind_result", "sample_groups", "create", "save", "remove",
		"back", "invalid_kind", "method_not_allowed", "invalid_request", "provider_page_required",
		"configuration_unavailable", "provider_not_found", "page_unavailable", "remove_failed", "removed",
		"action_required", "invalid_provider", "save_failed", "saved",
		"certificate_panel", "certificate_fingerprint", "certificate_expires", "certificate_view", "certificate_missing",
		"download_metadata", "certificate_regenerate", "certificate_file", "private_key_file", "certificate_upload", "remove_confirm_title", "remove_confirm_warning",
	}
	labels := make(map[string]string, len(keys))
	for _, key := range keys {
		labels[key] = catalog.T("admin.external_auth."+key, nil)
	}
	labels["cancel"] = catalog.T("common.cancel", nil)
	labels["loading"] = catalog.T("common.loading", nil)
	return labels
}

func externalFieldHelp(catalog *i18n.Catalog, name string) string {
	key := map[string]string{
		"name": "provider_name", "display_name": "display_name", "issuer": "https_url",
		"discovery_url": "discovery_url", "client_id": "client_id", "redirect_uri": "redirect_uri",
		"scopes": "list", "claims_mapping": "mapping", "attributes": "mapping", "attribute_mapping": "mapping",
		"username_resolution.mode": "username_resolution", "username_resolution.allow_custom_on_first_login": "custom_username",
		"server": "ldap_server", "bind_dn": "bind_dn", "base_dn": "base_dn", "user_filter": "ldap_filter",
		"group_base_dn": "base_dn", "group_filter": "ldap_filter", "tls_mode": "tls_mode",
		"connect_timeout": "duration", "request_timeout": "duration", "bind_failure_backoff": "duration",
		"discovery_cache_ttl": "duration", "clock_skew": "duration", "token_refresh_interval": "duration",
		"failover_servers": "list", "page_size": "page_size", "pool.max_conns": "pool_limit",
		"pool.max_idle": "pool_limit", "idp_metadata_url": "metadata_url", "idp_metadata_xml": "metadata_xml",
		"sp_entity_id": "entity_id", "acs_url": "acs_url", "nameid_format": "nameid_format",
		"sp_cert_path": "certificate_path", "sp_key_path": "private_key_path", "cert_expiry_days": "certificate_lifetime",
		"idp_slo_url": "slo_url",
	}[name]
	if key == "" {
		return ""
	}
	return catalog.T("admin.external_auth.help."+key, nil)
}

func externalPageSecretConfigured(value any, kind string) bool {
	data, err := json.Marshal(value)
	if err != nil {
		return false
	}
	var fields map[string]any
	if json.Unmarshal(data, &fields) != nil {
		return false
	}
	configured, _ := fields[providerSecretField(kind)+"_configured"].(bool)
	return configured
}

func externalPageString(value any) string {
	switch value := value.(type) {
	case string:
		return value
	case float64:
		return strconv.FormatFloat(value, 'f', -1, 64)
	default:
		return ""
	}
}

func externalPageList(value any) string {
	values, _ := value.([]any)
	parts := make([]string, 0, len(values))
	for _, value := range values {
		if item, ok := value.(string); ok && item != "" {
			parts = append(parts, item)
		}
	}
	return strings.Join(parts, ", ")
}

func externalProviderExample(kind string) string {
	values := map[string]any{
		"oidc": map[string]any{"name": "", "display_name": "", "issuer": "https://", "client_id": "", "scopes": []string{"openid", "profile", "email"}, "auto_register": false, "claims_mapping": map[string]string{}, "username_resolution": map[string]any{"mode": "prompt_on_first_login", "allow_custom_on_first_login": true}, "admin_groups": []string{}, "role_mapping": map[string][]string{}, "pkce": true, "use_state": true, "use_nonce": true, "discovery_cache_ttl": "1h", "clock_skew": "2m", "token_refresh_interval": "15m", "rp_initiated_logout": true, "backchannel_logout": false, "revoke_sessions_on_delete": true},
		"ldap": map[string]any{"name": "", "display_name": "", "server": "ldaps://", "bind_dn": "", "base_dn": "", "user_filter": "(uid={username})", "auto_register": false, "attributes": map[string]string{}, "username_resolution": map[string]any{"mode": "prompt_on_first_login", "allow_custom_on_first_login": true}, "admin_groups": []string{}, "role_mapping": map[string][]string{}, "tls_mode": "ldaps", "tls_verify": true, "connect_timeout": "5s", "request_timeout": "10s"},
		"saml": map[string]any{"name": "", "display_name": "", "idp_metadata_url": "https://", "sp_entity_id": "https://", "acs_url": "https://", "want_assertions_signed": true, "sign_requests": true, "clock_skew": "2m", "auto_register": false, "attribute_mapping": map[string]string{}, "username_resolution": map[string]any{"mode": "prompt_on_first_login", "allow_custom_on_first_login": true}, "admin_groups": []string{}, "role_mapping": map[string][]string{}, "nameid_format": "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent", "auto_generate_cert": true, "cert_expiry_days": 365, "slo_enabled": true, "allow_idp_initiated": false},
	}[kind]
	data, _ := json.MarshalIndent(values, "", "  ")
	return string(data)
}

type externalFieldSpec struct {
	name, label, kind, help string
	required                bool
	options                 []string
}

func externalFieldSpecs(providerKind string) []externalFieldSpec {
	common := []externalFieldSpec{
		{"name", "Provider name", "text", "Stable identifier used in provider routes; use letters, numbers, underscores, or hyphens.", true, nil},
		{"display_name", "Display name", "text", "Name shown on the sign-in page.", true, nil},
		{"username_resolution.mode", "Username resolution", "select", "New external accounts always confirm a username before creation.", true, []string{"prompt_on_first_login", "reject_if_conflict"}},
		{"username_resolution.allow_custom_on_first_login", "Allow a custom username on first login", "checkbox", "", false, nil},
		{"admin_groups", "Admin groups", "list", "", false, nil},
		{"role_mapping", "Role mapping", "mapping", "", false, nil},
	}
	switch providerKind {
	case "oidc":
		fields := []externalFieldSpec{
			common[0], common[1],
			{"issuer", "Issuer URL", "url", "HTTPS issuer URL used to validate identity tokens.", true, nil},
			{"discovery_url", "Discovery URL", "url", "Optional HTTPS OpenID discovery document URL.", false, nil},
			{"client_id", "Client ID", "", "Registered OIDC client identifier.", true, nil},
			{"redirect_uri", "Redirect URI", "url", "Optional exact callback URL registered with the provider.", false, nil},
			{"scopes", "Scopes", "list", "Separate scope names with commas or newlines.", false, nil},
			{"auto_register", "Allow regular-user auto-registration", "checkbox", "", false, nil},
			{"claims_mapping", "Claims mapping", "mapping", "Enter one claim=value pair per line. Use provider-specific claim names.", false, nil},
		}
		fields = append(fields, common[2:4]...)
		fields = append(fields, common[4:6]...)
		fields = append(fields, []externalFieldSpec{
			{"pkce", "Require PKCE (S256)", "checkbox", "", false, nil},
			{"use_state", "Require state validation", "checkbox", "", false, nil},
			{"use_nonce", "Require nonce validation", "checkbox", "", false, nil},
			{"discovery_cache_ttl", "Discovery cache lifetime", "text", "Go duration, for example 1h.", false, nil},
			{"clock_skew", "Allowed token clock skew", "text", "Go duration, for example 2m.", false, nil},
			{"token_refresh_interval", "Token refresh interval", "text", "Go duration; 0 disables external token refresh.", false, nil},
			{"rp_initiated_logout", "Use provider logout when available", "checkbox", "", false, nil},
			{"backchannel_logout", "Enable back-channel logout", "checkbox", "", false, nil},
			{"revoke_sessions_on_delete", "Revoke sessions when provider is removed", "checkbox", "", false, nil},
		}...)
		return fields
	case "ldap":
		return []externalFieldSpec{
			common[0], common[1],
			{"server", "LDAP server URL", "url", "Use ldaps:// or ldap:// with StartTLS. Plain LDAP is limited to loopback hosts.", true, nil},
			{"bind_dn", "Bind distinguished name", "", "Service account used for directory searches.", false, nil},
			{"base_dn", "User search base DN", "", "Base distinguished name for user searches.", true, nil},
			{"user_filter", "User search filter", "", "LDAP filter with {username} placeholder.", true, nil},
			{"group_base_dn", "Group search base DN", "", "", false, nil},
			{"group_filter", "Group search filter", "", "", false, nil},
			{"auto_register", "Allow regular-user auto-registration", "checkbox", "", false, nil},
			{"attributes", "Attribute mapping", "mapping", "Enter one application_field=LDAP attribute pair per line.", false, nil},
			common[2], common[3], common[4], common[5],
			{"tls_mode", "TLS mode", "select", "", true, []string{"ldaps", "starttls", "none"}},
			{"tls_verify", "Verify TLS certificates", "checkbox", "", false, nil},
			{"connect_timeout", "Connect timeout", "text", "Go duration, for example 5s.", false, nil},
			{"request_timeout", "Request timeout", "text", "Go duration, for example 10s.", false, nil},
			{"pool.max_conns", "Maximum pooled connections", "number", "", false, nil},
			{"pool.max_idle", "Maximum idle connections", "number", "", false, nil},
			{"pool.reconnect", "Reconnect pooled connections", "checkbox", "", false, nil},
			{"failover_servers", "Failover server URLs", "list", "Separate LDAP URLs with commas or newlines.", false, nil},
			{"follow_referrals", "Follow LDAP referrals", "checkbox", "", false, nil},
			{"page_size", "Directory page size", "number", "0 disables paged results.", false, nil},
			{"nested_groups", "Resolve nested groups", "checkbox", "", false, nil},
			{"bind_failure_backoff", "Bind failure backoff", "text", "Go duration, for example 30s.", false, nil},
		}
	case "saml":
		return []externalFieldSpec{
			common[0], common[1],
			{"idp_metadata_url", "IdP metadata URL", "url", "HTTPS metadata URL; alternatively provide inline XML below.", false, nil},
			{"idp_metadata_xml", "IdP metadata XML", "textarea", "Optional inline metadata. Keep this document under 1 MiB.", false, nil},
			{"sp_entity_id", "SP entity ID", "url", "HTTPS service-provider entity identifier.", true, nil},
			{"acs_url", "Assertion consumer service URL", "url", "HTTPS ACS endpoint registered with the IdP.", true, nil},
			{"want_assertions_signed", "Require signed assertions", "checkbox", "", false, nil},
			{"sign_requests", "Sign authentication requests", "checkbox", "", false, nil},
			{"clock_skew", "Allowed assertion clock skew", "text", "Go duration, for example 2m.", false, nil},
			{"auto_register", "Allow regular-user auto-registration", "checkbox", "", false, nil},
			{"attribute_mapping", "Attribute mapping", "mapping", "Enter one application_field=SAML attribute pair per line.", false, nil},
			common[2], common[3], common[4], common[5],
			{"nameid_format", "NameID format", "", "Use a persistent identifier or map a documented stable attribute.", false, nil},
			{"auto_generate_cert", "Auto-generate SP certificate", "checkbox", "", false, nil},
			{"sp_cert_path", "SP certificate path", "", "Certificate management is unavailable in this page.", false, nil},
			{"sp_key_path", "SP key path", "", "Private key material belongs in the encrypted secret field below.", false, nil},
			{"cert_expiry_days", "SP certificate lifetime (days)", "number", "", false, nil},
			{"slo_enabled", "Enable single logout", "checkbox", "", false, nil},
			{"idp_slo_url", "IdP single logout URL", "url", "", false, nil},
			{"allow_idp_initiated", "Allow IdP-initiated login", "checkbox", "", false, nil},
		}
	}
	return nil
}

func externalProviderExampleMap(kind string) map[string]any {
	var values map[string]any
	_ = json.Unmarshal([]byte(externalProviderExample(kind)), &values)
	return values
}

func externalProviderMap(provider any) map[string]any {
	data, err := json.Marshal(provider)
	if err != nil {
		return nil
	}
	var result map[string]any
	if json.Unmarshal(data, &result) != nil {
		return nil
	}
	return result
}

func externalPageFormValues(kind string, source map[string]any, form map[string][]string, catalog *i18n.Catalog) ([]adminExternalAuthField, string, []adminExternalAuthRoleRow) {
	fields := make([]adminExternalAuthField, 0)
	for _, spec := range externalFieldSpecs(kind) {
		if spec.name == "admin_groups" || spec.name == "role_mapping" {
			continue
		}
		value := externalPageString(externalNestedValue(source, spec.name))
		fieldKey := strings.NewReplacer(".", "_", "-", "_").Replace(spec.name)
		field := adminExternalAuthField{ID: strings.NewReplacer(".", "-", "_", "-").Replace(spec.name), Name: spec.name, Label: catalog.T("admin.external_auth.fields."+fieldKey, nil), Type: spec.kind, Value: value, Help: externalFieldHelp(catalog, spec.name), Required: spec.required}
		if field.Type == "" {
			field.Type = "text"
		}
		if field.Type == "checkbox" {
			field.Checked, _ = externalNestedValue(source, spec.name).(bool)
		}
		if field.Type == "list" {
			field.Type = "text"
			field.Value = externalPageList(externalNestedValue(source, spec.name))
		}
		if field.Type == "mapping" {
			field.Type = "textarea"
			field.Value = externalPageMapText(externalNestedValue(source, spec.name))
		}
		if field.Type == "select" {
			for _, option := range spec.options {
				field.Options = append(field.Options, adminExternalAuthFieldOption{Value: option, Label: catalog.T("admin.external_auth.options."+option, nil), Selected: option == value})
			}
		}
		if form != nil {
			fieldValues, submitted := form[spec.name]
			if spec.kind == "checkbox" {
				field.Checked = len(fieldValues) > 0
			} else if submitted {
				field.Value = strings.TrimSpace(strings.Join(fieldValues, "\n"))
			}
		}
		fields = append(fields, field)
	}
	adminGroups := externalPageList(externalNestedValue(source, "admin_groups"))
	if form != nil {
		if values, ok := form["admin_groups"]; ok {
			adminGroups = strings.Join(values, "\n")
		}
	}
	roles := []adminExternalAuthRoleRow{}
	roleMapping, _ := externalNestedValue(source, "role_mapping").(map[string]any)
	for _, role := range []string{"admin", "moderator", "user"} {
		row := adminExternalAuthRoleRow{Role: role, RoleLabel: catalog.T("admin.external_auth.roles."+role, nil), Groups: externalPageList(roleMapping[role])}
		if form != nil {
			if values, ok := form["role_mapping_"+role]; ok {
				row.Groups = strings.Join(values, "\n")
			}
		}
		roles = append(roles, row)
	}
	return fields, adminGroups, roles
}

func externalPageProviderPayload(kind string, form map[string][]string, catalog *i18n.Catalog) (map[string]any, error) {
	result := map[string]any{"enabled": len(form["enabled"]) > 0}
	for _, spec := range externalFieldSpecs(kind) {
		if spec.name == "admin_groups" || spec.name == "role_mapping" {
			continue
		}
		values := form[spec.name]
		text := strings.TrimSpace(strings.Join(values, "\n"))
		var value any
		switch spec.kind {
		case "checkbox":
			value = len(values) > 0
		case "list":
			value = externalParseList(text)
		case "mapping":
			parsed, err := externalParseMapping(text)
			if err != nil {
				return nil, fmt.Errorf("%s", catalog.T("admin.external_auth.mapping_format", nil))
			}
			value = parsed
		case "number":
			if text == "" {
				value = 0
			} else {
				number, err := strconv.Atoi(text)
				if err != nil {
					return nil, errors.New(catalog.T("admin.external_auth.number_required", map[string]string{"field": catalog.T("admin.external_auth.fields."+strings.NewReplacer(".", "_", "-", "_").Replace(spec.name), nil)}))
				}
				value = number
			}
		default:
			value = text
		}
		externalSetNestedValue(result, spec.name, value)
	}
	result["admin_groups"] = externalParseList(strings.Join(form["admin_groups"], "\n"))
	roleMapping := map[string][]string{}
	for _, role := range []string{"admin", "moderator", "user"} {
		roleMapping[role] = externalParseList(strings.Join(form["role_mapping_"+role], "\n"))
	}
	result["role_mapping"] = roleMapping
	return result, nil
}

func externalNestedValue(values map[string]any, path string) any {
	var current any = values
	for _, part := range strings.Split(path, ".") {
		object, ok := current.(map[string]any)
		if !ok {
			return nil
		}
		current = object[part]
	}
	return current
}

func externalSetNestedValue(values map[string]any, path string, value any) {
	parts := strings.Split(path, ".")
	current := values
	for _, part := range parts[:len(parts)-1] {
		next, ok := current[part].(map[string]any)
		if !ok {
			next = map[string]any{}
			current[part] = next
		}
		current = next
	}
	current[parts[len(parts)-1]] = value
}

func externalPageMapText(value any) string {
	items, _ := value.(map[string]any)
	keys := make([]string, 0, len(items))
	for key := range items {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	lines := make([]string, 0, len(keys))
	for _, key := range keys {
		lines = append(lines, key+"="+externalPageString(items[key]))
	}
	return strings.Join(lines, "\n")
}

func externalParseList(value string) []string {
	parts := strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == '\n' || r == '\r' })
	result := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part != "" {
			result = append(result, part)
		}
	}
	return result
}

func externalParseMapping(value string) (map[string]string, error) {
	result := map[string]string{}
	for _, line := range strings.Split(value, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		key, value, found := strings.Cut(line, "=")
		if !found || strings.TrimSpace(key) == "" || strings.TrimSpace(value) == "" {
			return nil, fmt.Errorf("mappings must use key=value on each line")
		}
		result[strings.TrimSpace(key)] = strings.TrimSpace(value)
	}
	return result, nil
}

func (s *Server) submitAdminExternalAuthTestPage(r *http.Request, kind, providerName string) (externalAuthProviderTestResult, string) {
	if kind == "ldap" && (strings.TrimSpace(r.FormValue("test_username")) == "" || r.FormValue("test_password") == "") {
		return externalAuthProviderTestResult{}, "test_credentials_required"
	}
	payload := externalAuthProviderTestRequest{Username: r.FormValue("test_username"), Password: r.FormValue("test_password")}
	body, err := json.Marshal(payload)
	if err != nil {
		return externalAuthProviderTestResult{}, "test_failed"
	}
	request := httptest.NewRequest(http.MethodPost, adminExternalProviderAPITestPath(s.Config, kind, providerName), bytes.NewReader(body))
	response := httptest.NewRecorder()
	s.handleAdminExternalAuthProviderTest(response, request, kind, providerName)
	if response.Code != http.StatusOK {
		return externalAuthProviderTestResult{}, "test_failed"
	}
	var envelope struct {
		Data externalAuthProviderTestResult `json:"data"`
	}
	if json.NewDecoder(response.Body).Decode(&envelope) != nil || envelope.Data.Message == "" {
		return externalAuthProviderTestResult{}, "test_failed"
	}
	return envelope.Data, ""
}

func (s *Server) regenerateSAMLProviderCertificatePage(r *http.Request, providerName string, catalog *i18n.Catalog) (string, string) {
	value, err := s.savedExternalAuthProvider("saml", providerName)
	if err != nil {
		return "", catalog.T("admin.external_auth.messages.certificate_operation_failed", nil)
	}
	provider, ok := value.(config.SAMLProviderConfig)
	if !ok || !provider.AutoGenerateCert {
		return "", catalog.T("admin.external_auth.messages.certificate_operation_failed", nil)
	}
	certificatePEM, privateKeyPEM, err := generateExternalSAMLKeypair(time.Now().UTC(), samlCertificateValidity(provider.CertExpiryDays))
	if err != nil {
		return "", catalog.T("admin.external_auth.messages.certificate_operation_failed", nil)
	}
	if _, err := s.persistSAMLProviderKeypair(r.Context(), providerName, certificatePEM, privateKeyPEM, true); err != nil {
		return "", catalog.T("admin.external_auth.messages.certificate_operation_failed", nil)
	}
	s.auditNetworkSecurity(r, "security.saml_certificate_regenerated", map[string]any{"provider": providerName})
	return catalog.T("admin.external_auth.messages.certificate_regenerated", nil), ""
}

func (s *Server) uploadSAMLProviderCertificatePage(r *http.Request, providerName string, catalog *i18n.Catalog) (string, string) {
	certificatePEM, certErr := readSAMLPageUpload(r, "certificate_file")
	privateKeyPEM, keyErr := readSAMLPageUpload(r, "private_key_file")
	if certErr != nil || keyErr != nil {
		return "", catalog.T("admin.external_auth.messages.certificate_invalid", nil)
	}
	if _, err := s.persistSAMLProviderKeypair(r.Context(), providerName, certificatePEM, privateKeyPEM, false); err != nil {
		return "", catalog.T("admin.external_auth.messages.certificate_invalid", nil)
	}
	s.auditNetworkSecurity(r, "security.saml_certificate_uploaded", map[string]any{"provider": providerName})
	return catalog.T("admin.external_auth.messages.certificate_uploaded", nil), ""
}

func readSAMLPageUpload(r *http.Request, field string) ([]byte, error) {
	file, header, err := r.FormFile(field)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	if header.Size <= 0 || header.Size > maxSAMLKeyBytes {
		return nil, fmt.Errorf("SAML PEM file exceeds its size limit")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxSAMLKeyBytes+1))
	if err != nil || len(data) == 0 || len(data) > maxSAMLKeyBytes {
		return nil, fmt.Errorf("SAML PEM file exceeds its size limit")
	}
	return data, nil
}

func samlProviderCertificateSummary(provider config.SAMLProviderConfig, r *http.Request) (string, string, string) {
	data := []byte(provider.SPCertificatePEM)
	if len(data) == 0 {
		if provider.SPCertPath == "" {
			return "", "", ""
		}
		file, err := os.Open(provider.SPCertPath)
		if err != nil {
			return "", "", ""
		}
		defer func() { _ = file.Close() }()
		data, err = io.ReadAll(io.LimitReader(file, maxSAMLKeyBytes+1))
		if err != nil {
			return "", "", ""
		}
	}
	if len(data) > maxSAMLKeyBytes {
		return "", "", ""
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return "", "", ""
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", "", ""
	}
	fingerprint := fmt.Sprintf("%x", sha256.Sum256(certificate.Raw))
	return string(data), fingerprint, formatRequestTime(r, certificate.NotAfter)
}

func adminExternalProviderAPITestPath(cfg *config.Config, kind, name string) string {
	return adminExternalProviderAPIPath(cfg, kind, name) + "/test"
}
