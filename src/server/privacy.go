package server

import (
	"bytes"
	"encoding/json"
	"html/template"
	"net/http"
	"net/mail"
	"net/url"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/common/i18n"
	"github.com/casapps/casspeed/src/config"
)

type privacyPageData struct {
	Loading                                             string
	Updated, CSRF                                       string
	Sold, StoredOnServer, CCPAOptedOut                  bool
	CookieEssential, CookiePreferences, CookieAnalytics string
	OfferPreferences, OfferAnalytics                    bool
	AnalyticsDescription                                string
	DataCollection, DataUsage, DataSecurity             template.HTML
	Sharing                                             []privacySharingView
	Retention                                           string
	ExportAvailable, DeletionAvailable                  bool
	ThirdParty                                          []privacyThirdPartyView
	Extension                                           template.HTML
	ContactName, ContactEmail                           string
	HasContactEmail                                     bool
	ConsentPreferences, ConsentAnalytics                bool
	Labels                                              map[string]string
}

type privacySharingView struct {
	Condition string `json:"condition"`
	When      string `json:"when"`
	Data      string `json:"data"`
}

type privacyThirdPartyView struct {
	Name      string `json:"name"`
	Purpose   string `json:"purpose"`
	DataSent  string `json:"data_sent"`
	PolicyURL string `json:"policy_url"`
}

func privacyConfigForRequest(r *http.Request, privacy config.PrivacyConfig) config.PrivacyConfig {
	if overlayRequestKind(r) != "tor" {
		return privacy
	}
	if isExternalPolicyURL(r, privacy.Consent.Policy.URL) {
		privacy.Consent.Policy.URL = ""
	}
	privacy.ThirdParty.Services = append([]config.PrivacyThirdPartyService(nil), privacy.ThirdParty.Services...)
	for i := range privacy.ThirdParty.Services {
		if isExternalPolicyURL(r, privacy.ThirdParty.Services[i].PolicyURL) {
			privacy.ThirdParty.Services[i].PolicyURL = ""
		}
	}
	return privacy
}

func isExternalPolicyURL(r *http.Request, value string) bool {
	parsed, err := url.Parse(strings.TrimSpace(value))
	if err != nil || !parsed.IsAbs() && parsed.Host == "" {
		return false
	}
	return !strings.EqualFold(parsed.Host, r.Host)
}

func preserveTorPrivacyPolicyURLs(previous, candidate *config.PrivacyConfig) {
	if candidate.Consent.Policy.URL == "" {
		candidate.Consent.Policy.URL = previous.Consent.Policy.URL
	}
	used := make([]bool, len(previous.ThirdParty.Services))
	for i := range candidate.ThirdParty.Services {
		service := &candidate.ThirdParty.Services[i]
		if service.PolicyURL != "" {
			continue
		}
		for j, old := range previous.ThirdParty.Services {
			if !used[j] && old.Name == service.Name && old.Purpose == service.Purpose {
				service.PolicyURL = old.PolicyURL
				used[j] = true
				break
			}
		}
		if service.PolicyURL == "" {
			for j, old := range previous.ThirdParty.Services {
				if !used[j] && old.Name == service.Name {
					service.PolicyURL = old.PolicyURL
					used[j] = true
					break
				}
			}
		}
		if service.PolicyURL == "" && i < len(previous.ThirdParty.Services) && !used[i] {
			service.PolicyURL = previous.ThirdParty.Services[i].PolicyURL
			used[i] = true
		}
	}
}

var privacyPolicyTemplate = template.Must(template.New("privacy-policy").Parse(`<article class="privacy-policy">
<section id="summary" class="section-card" aria-labelledby="privacy-summary-heading"><h2 id="privacy-summary-heading">{{index .Labels "summary"}}</h2><p class="last-updated">{{index .Labels "last_updated"}} {{.Updated}}</p><div class="key-points"><p>{{if .StoredOnServer}}{{index .Labels "stored_on_server"}}{{else}}{{index .Labels "stored_elsewhere"}}{{end}}</p>{{if .Sold}}<p class="alert alert-warning">{{index .Labels "may_be_sold"}} <a href="#ccpa-opt-out">{{index .Labels "opt_out_link"}}</a></p>{{else}}<p>{{index .Labels "never_sold"}}</p>{{end}}<p>{{index .Labels "user_control"}}</p></div></section>
<section id="cookies" class="section-card" aria-labelledby="privacy-cookies-heading"><h2 id="privacy-cookies-heading">{{index .Labels "cookie_policy"}}</h2><div class="form-group"><h3>{{index .Labels "essential_cookies"}}</h3><p>{{.CookieEssential}}</p></div><div class="form-group"><h3>{{index .Labels "preference_cookies"}}</h3><p>{{.CookiePreferences}}</p></div><div class="form-group"><h3>{{index .Labels "analytics_cookies"}}</h3>{{if .AnalyticsDescription}}<p>{{.AnalyticsDescription}}</p>{{else if .CookieAnalytics}}<p>{{.CookieAnalytics}}</p>{{else}}<p>{{index .Labels "no_analytics"}}</p>{{end}}</div><div id="cookie-preferences"><h3>{{index .Labels "manage_cookies"}}</h3><form class="stack" method="post" action="/server/consent"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="choice" value="save"><div class="form-group"><input class="input" id="privacy-cookie-essential" type="checkbox" checked disabled><label for="privacy-cookie-essential">{{index .Labels "essential_always"}}</label></div>{{if .OfferPreferences}}<div class="form-group"><input class="input" id="privacy-cookie-preferences" type="checkbox" name="preferences" value="true" {{if .ConsentPreferences}}checked{{end}}><label for="privacy-cookie-preferences">{{index .Labels "preference_cookies"}}</label></div>{{end}}{{if .OfferAnalytics}}<div class="form-group"><input class="input" id="privacy-cookie-analytics" type="checkbox" name="analytics" value="true" {{if .ConsentAnalytics}}checked{{end}}><label for="privacy-cookie-analytics">{{index .Labels "analytics_cookies"}}</label></div>{{end}}<button class="btn btn-primary" type="submit" data-loading-text="{{$.Loading}}">{{index .Labels "save_cookie_preferences"}}</button></form></div></section>
<section id="data-collection" class="section-card" aria-labelledby="privacy-collection-heading"><h2 id="privacy-collection-heading">{{index .Labels "data_collection"}}</h2>{{.DataCollection}}</section>
<section id="data-usage" class="section-card" aria-labelledby="privacy-usage-heading"><h2 id="privacy-usage-heading">{{index .Labels "data_usage"}}</h2>{{.DataUsage}}</section>
<section id="data-security" class="section-card" aria-labelledby="privacy-security-heading"><h2 id="privacy-security-heading">{{index .Labels "data_security"}}</h2>{{.DataSecurity}}</section>
<section id="data-storage" class="section-card" aria-labelledby="privacy-storage-heading"><h2 id="privacy-storage-heading">{{index .Labels "data_storage"}}</h2>{{if .StoredOnServer}}<p><strong>{{index .Labels "stored_on_server"}}</strong></p>{{else}}<p>{{index .Labels "storage_locations"}}</p>{{end}}<h3>{{index .Labels "when_shared"}}</h3>{{if .Sharing}}<ul>{{range .Sharing}}<li><strong>{{.Condition}}:</strong> {{.When}} — {{.Data}}</li>{{end}}</ul>{{else}}<p class="empty-state">{{index .Labels "no_sharing"}}</p>{{end}}{{if .Sold}}<p>{{index .Labels "sale_disclosure"}} <a href="#ccpa-opt-out">{{index .Labels "ccpa_opt_out"}}</a>.</p>{{else}}<p>{{index .Labels "never_sold"}}</p>{{end}}</section>
<section id="data-retention" class="section-card" aria-labelledby="privacy-retention-heading"><h2 id="privacy-retention-heading">{{index .Labels "data_retention"}}</h2><p>{{.Retention}}</p></section>
<section id="third-parties" class="section-card" aria-labelledby="privacy-third-party-heading"><h2 id="privacy-third-party-heading">{{index .Labels "third_parties"}}</h2>{{if .ThirdParty}}<div class="table-wrapper" tabindex="0"><table class="data-table"><caption>{{index .Labels "third_party_caption"}}</caption><thead><tr><th scope="col">{{index .Labels "service"}}</th><th scope="col">{{index .Labels "purpose"}}</th><th scope="col">{{index .Labels "data_sent"}}</th><th scope="col">{{index .Labels "privacy_policy"}}</th></tr></thead><tbody>{{range .ThirdParty}}<tr><td>{{.Name}}</td><td>{{.Purpose}}</td><td>{{.DataSent}}</td><td>{{if .PolicyURL}}<a href="{{.PolicyURL}}" target="_blank" rel="noopener">{{index $.Labels "view_policy"}}</a>{{else}}{{index $.Labels "not_available"}}{{end}}</td></tr>{{end}}</tbody></table></div>{{else}}<p class="empty-state">{{index .Labels "no_third_parties"}}</p>{{end}}</section>
<section id="your-rights" class="section-card" aria-labelledby="privacy-rights-heading"><h2 id="privacy-rights-heading">{{index .Labels "your_rights"}}</h2><ul><li>{{index .Labels "access_right"}}</li>{{if .ExportAvailable}}<li>{{index .Labels "export_right"}}</li>{{end}}{{if .DeletionAvailable}}<li>{{index .Labels "deletion_right"}}</li>{{end}}<li>{{index .Labels "correction_right"}}</li></ul><p><a class="btn btn-secondary" href="#cookie-preferences">{{index .Labels "manage_preferences"}}</a></p></section>
{{if .Sold}}<section id="ccpa-opt-out" class="section-card" aria-labelledby="privacy-ccpa-heading"><h2 id="privacy-ccpa-heading">{{index .Labels "ccpa_title"}}</h2><p>{{index .Labels "ccpa_description"}}</p><h3>{{index .Labels "do_not_sell"}}</h3>{{if .CCPAOptedOut}}<p class="alert alert-info" role="status">{{index .Labels "opted_out"}}</p><form class="stack" method="post" action="/server/ccpa"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="choice" value="opt-in"><button class="btn btn-secondary" type="submit" data-loading-text="{{$.Loading}}">{{index .Labels "opt_back_in"}}</button></form>{{else}}<form class="stack" method="post" action="/server/ccpa"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="choice" value="opt-out"><button class="btn btn-danger" type="submit" data-loading-text="{{$.Loading}}">{{index .Labels "do_not_sell"}}</button></form>{{end}}<p>{{index .Labels "essential_continue"}}</p></section>{{end}}
{{if .Extension}}<section id="operator-extension" class="section-card" aria-labelledby="privacy-extension-heading"><h2 id="privacy-extension-heading">{{index .Labels "additional_information"}}</h2>{{.Extension}}</section>{{end}}
<section id="contact" class="section-card" aria-labelledby="privacy-contact-heading"><h2 id="privacy-contact-heading">{{index .Labels "contact"}}</h2>{{if .HasContactEmail}}{{if .ContactName}}<p><strong>{{.ContactName}}</strong></p>{{end}}<p>{{index .Labels "dpo_contact"}} <a href="mailto:{{.ContactEmail}}">{{.ContactEmail}}</a>.</p>{{else}}<p>{{index .Labels "contact_fallback"}} <a href="/server/security">{{index .Labels "security_page"}}</a>.</p>{{end}}</section></article>`))

const builtinPrivacyDataUsage = `**Your data is used solely to:**

- **Provide the service:** Account management, authentication, core functionality
- **Improve the experience:** Performance optimization, bug fixes, feature improvements
- **Ensure security:** Prevent abuse, detect fraud, protect your account
- **Communicate:** Service updates, security alerts, and (with consent) product news

**Your data is NEVER:**
- Sold to third parties
- Used for targeted advertising
- Shared without your explicit consent (except as required by law)`

const builtinPrivacyDataUsageIfSold = `**Your data may be used to:**

- **Provide the service:** Account management, authentication, core functionality
- **Improve the experience:** Performance optimization, bug fixes, feature improvements
- **Ensure security:** Prevent abuse, detect fraud, protect your account
- **Communicate:** Service updates, security alerts, and (with consent) product news
- **Third-party sharing:** Your data may be shared with or sold to third parties for analytics, advertising, or other purposes as described below

**Your rights:**
- You can opt out of data sales via your account privacy settings
- You can request deletion of your data at any time
- See "Your Rights" section below for details`

func markdownPrivacy(source string) (template.HTML, error) {
	htmlText, err := renderMarkdown(source)
	if err != nil {
		return "", err
	}
	return template.HTML(htmlText), nil
}

func (s *Server) privacyPageContent(r *http.Request, csrf string) (template.HTML, error) {
	s.configMu.RLock()
	privacyConfig := s.Config.Server.Privacy
	brandingExtension := s.Config.Server.Branding.Content.Privacy
	s.configMu.RUnlock()
	config := privacyConfigForRequest(r, privacyConfig)
	language, _ := requestLanguage(r)
	catalog, err := i18n.Resolve(language)
	if err != nil {
		return "", err
	}
	labels := privacyPageLabels(catalog)
	dataCollection, err := markdownPrivacy(catalog.T("privacy_page.data_collection_copy", nil))
	if err != nil {
		return "", err
	}
	usage := catalog.T("privacy_page.data_usage_copy", nil)
	if config.Data.Sold {
		usage = catalog.T("privacy_page.data_usage_sold_copy", nil)
	}
	dataUsage, err := markdownPrivacy(usage)
	if err != nil {
		return "", err
	}
	securityCopy := catalog.T("privacy_page.data_security_copy", nil)
	if !requestIsHTTPS(r) {
		securityCopy = catalog.T("privacy_page.data_security_without_tls_copy", nil)
	}
	dataSecurity, err := markdownPrivacy(securityCopy)
	if err != nil {
		return "", err
	}
	sharing := make([]privacySharingView, 0, len(config.Data.Sharing))
	for _, item := range config.Data.Sharing {
		sharing = append(sharing, privacySharingView{Condition: item.Condition, When: item.When, Data: item.Data})
	}
	thirdParty := make([]privacyThirdPartyView, 0, len(config.ThirdParty.Services))
	for _, item := range config.ThirdParty.Services {
		thirdParty = append(thirdParty, privacyThirdPartyView{Name: item.Name, Purpose: item.Purpose, DataSent: item.DataSent, PolicyURL: item.PolicyURL})
	}
	analyticsDescription := ""
	if config.Cookies.Analytics.Enabled {
		analyticsDescription = config.Cookies.Analytics.Description
		if config.Data.Sold {
			analyticsDescription += " " + config.Cookies.Analytics.DescriptionSuffixSold
		} else {
			analyticsDescription += " " + config.Cookies.Analytics.DescriptionSuffixNotSold
		}
	}
	retention := config.Retention.Period
	if retention == "" {
		retention = catalog.T("privacy_page.default_retention", nil)
	}
	name, email := s.dpoContact()
	if overlayRequestKind(r) == "tor" {
		s.configMu.RLock()
		name = ""
		email = strings.TrimSpace(s.Config.Server.Tor.ContactEmail)
		s.configMu.RUnlock()
	}
	contactName := name
	contactEmail := ""
	if email != "" {
		if parsed, parseErr := mail.ParseAddress(email); parseErr == nil && parsed.Address == email {
			contactEmail = email
		} else {
			contactName = ""
		}
	} else {
		contactName = ""
	}
	var extension template.HTML
	if content := brandingExtension; strings.TrimSpace(content) != "" {
		extensionText, extensionErr := markdownPrivacy(content)
		if extensionErr != nil {
			return "", extensionErr
		}
		extension = extensionText
	}
	updated := strings.TrimSpace(s.buildDate)
	if updated == "" {
		updated = time.Now().UTC().Format("2006-01-02")
	}
	page := privacyPageData{Loading: catalog.T("common.loading", nil), Updated: updated, CSRF: csrf, Sold: config.Data.Sold, StoredOnServer: config.Data.StoredOnServer, CCPAOptedOut: readCCPAOptOut(r), CookieEssential: config.Cookies.Essential.Description, CookiePreferences: config.Cookies.Preferences.Description, CookieAnalytics: config.Cookies.Analytics.Description, OfferPreferences: config.Cookies.Preferences.Enabled, OfferAnalytics: config.Cookies.Analytics.Enabled, AnalyticsDescription: analyticsDescription, DataCollection: dataCollection, DataUsage: dataUsage, DataSecurity: dataSecurity, Sharing: sharing, Retention: retention, ExportAvailable: config.Retention.ExportAvailable, DeletionAvailable: config.Retention.DeletionAvailable, ThirdParty: thirdParty, Extension: extension, ContactName: contactName, ContactEmail: contactEmail, HasContactEmail: contactEmail != "", ConsentPreferences: readConsent(r).Preferences, ConsentAnalytics: readConsent(r).Analytics, Labels: labels}
	var out bytes.Buffer
	if err := privacyPolicyTemplate.Execute(&out, page); err != nil {
		return "", err
	}
	return template.HTML(out.String()), nil
}

func privacyPageLabels(catalog interface {
	T(string, map[string]string) string
}) map[string]string {
	keys := []string{"page_title", "summary", "last_updated", "stored_on_server", "stored_elsewhere", "may_be_sold", "opt_out_link", "never_sold", "user_control", "cookie_policy", "essential_cookies", "preference_cookies", "analytics_cookies", "no_analytics", "manage_cookies", "essential_always", "save_cookie_preferences", "data_collection", "data_usage", "data_security", "data_storage", "storage_locations", "when_shared", "no_sharing", "sale_disclosure", "ccpa_opt_out", "data_retention", "third_parties", "third_party_caption", "service", "purpose", "data_sent", "privacy_policy", "view_policy", "not_available", "no_third_parties", "your_rights", "access_right", "export_right", "deletion_right", "correction_right", "manage_preferences", "ccpa_title", "ccpa_description", "do_not_sell", "opted_out", "opt_back_in", "essential_continue", "additional_information", "contact", "dpo_contact", "contact_fallback", "security_page", "data_collection_copy", "data_usage_copy", "data_usage_sold_copy", "data_security_copy", "data_security_without_tls_copy", "default_retention"}
	labels := make(map[string]string, len(keys))
	for _, key := range keys {
		labels[key] = catalog.T("privacy_page."+key, nil)
	}
	return labels
}

func (s *Server) handleCCPA(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeLocalizedPageHTTPError(w, r, http.StatusMethodNotAllowed)
		return
	}
	if s.Config == nil || !s.Config.Server.Privacy.Data.Sold {
		http.NotFound(w, r)
		return
	}
	if !sameOriginPageRequest(r) || !validPreferenceCSRF(r) {
		writeLocalizedPageHTTPError(w, r, http.StatusForbidden)
		return
	}
	choice := r.FormValue("choice")
	if choice != "opt-out" && choice != "opt-in" {
		writeLocalizedPageHTTPError(w, r, http.StatusBadRequest)
		return
	}
	value := "false"
	if choice == "opt-out" {
		value = "true"
	}
	http.SetCookie(w, &http.Cookie{Name: "ccpa_opt_out", Value: value, Path: "/", MaxAge: preferenceMaxAge, SameSite: http.SameSiteLaxMode, Secure: requestIsHTTPS(r)})
	s.auditPrivacyEvent("compliance.ccpa_preference_updated", map[string]any{"opted_out": choice == "opt-out"})
	s.redirectNoStore(w, r, "/server/privacy#ccpa-opt-out")
}

func (s *Server) auditPrivacyEvent(event string, fields map[string]any) {
	if s.Logger == nil || s.Logger.Audit == nil {
		return
	}
	entry := map[string]any{"event": event, "timestamp": time.Now().UTC().Format(time.RFC3339Nano)}
	for key, value := range fields {
		entry[key] = value
	}
	if s.Config != nil {
		entry["policy_version"] = s.Config.Server.Privacy.Consent.Policy.Version
	}
	encoded, err := json.Marshal(entry)
	if err == nil {
		s.Logger.Audit.Printf("%s\n", encoded)
	}
}

func (s *Server) privacyPageAPI(r *http.Request) map[string]any {
	s.configMu.RLock()
	p := s.Config.Server.Privacy
	s.configMu.RUnlock()
	p = privacyConfigForRequest(r, p)
	s.configMu.RLock()
	trackingConfig := s.Config.Server.Tracking
	s.configMu.RUnlock()
	tracking := map[string]any{"enabled": trackingConfig.Type != "" && trackingConfig.Type != "none", "type": trackingConfig.Type, "type_name": trackingConfig.Type}
	cookie := func(enabled bool, description string) map[string]any {
		return map[string]any{"enabled": enabled, "description": description}
	}
	analyticsDescription := p.Cookies.Analytics.Description
	if p.Data.Sold {
		analyticsDescription += " " + p.Cookies.Analytics.DescriptionSuffixSold
	} else {
		analyticsDescription += " " + p.Cookies.Analytics.DescriptionSuffixNotSold
	}
	usage := builtinPrivacyDataUsage
	if p.Data.Sold {
		usage = builtinPrivacyDataUsageIfSold
	}
	message := privacyConsentMessage(p.Consent, p.Data.Sold)
	data := map[string]any{"summary": map[string]any{"data_stored_on_server": p.Data.StoredOnServer, "data_sold": p.Data.Sold, "user_control": true}, "cookies": map[string]any{"essential": cookie(true, p.Cookies.Essential.Description), "preferences": cookie(p.Cookies.Preferences.Enabled, p.Cookies.Preferences.Description), "analytics": cookie(p.Cookies.Analytics.Enabled, analyticsDescription)}, "data": map[string]any{"sold": p.Data.Sold, "stored_on_server": p.Data.StoredOnServer, "sharing": p.Data.Sharing}, "tracking": tracking, "retention": map[string]any{"period": p.Retention.Period, "export_available": p.Retention.ExportAvailable, "deletion_available": p.Retention.DeletionAvailable}, "third_party": map[string]any{"services": p.ThirdParty.Services}, "content": map[string]any{"consent_message": message, "data_usage": usage}}
	if p.Data.Sold {
		data["ccpa"] = map[string]any{"applicable": true, "opt_out_url": "/server/privacy#ccpa-opt-out", "user_opted_out": readCCPAOptOut(r)}
	}
	return data
}

func privacyConsentMessage(config config.PrivacyConsentConfig, sold bool) string {
	if sold && config.MessageIfSold != "" {
		return config.MessageIfSold
	}
	return config.Message
}
