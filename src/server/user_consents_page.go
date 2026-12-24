package server

import (
	"encoding/json"
	"html/template"
	"net/http"
	"strconv"

	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
)

var userConsentsPageTemplate = template.Must(template.New("user-consents-page").Parse(`<form class="stack" method="post" action="{{.Path}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><fieldset class="stack"><legend>{{.EssentialLabel}}</legend><label class="check"><input type="checkbox" checked disabled> {{.EssentialLabel}}</label><p>{{.EssentialHelp}}</p></fieldset><fieldset class="stack"><legend>{{.PreferencesLabel}}</legend><label class="check"><input type="checkbox" name="consent_preferences" value="true" {{if .Preferences}}checked{{end}}> {{.PreferencesLabel}}</label><p>{{.PreferencesHelp}}</p></fieldset><fieldset class="stack"><legend>{{.AnalyticsLabel}}</legend><label class="check"><input type="checkbox" name="consent_analytics" value="true" {{if .Analytics}}checked{{end}}> {{.AnalyticsLabel}}</label><p>{{.AnalyticsHelp}}</p></fieldset><button class="btn btn-primary" type="submit" data-loading-text="{{$.Loading}}">{{.Save}}</button></form>{{if .Success}}<p role="status">{{.Success}}</p>{{end}}{{if .History}}<section aria-labelledby="consent-history-title"><h2 id="consent-history-title">{{.HistoryTitle}}</h2><ol>{{range .History}}<li><dl><dt>{{$.CategoryLabel}}</dt><dd>{{.category}}</dd><dt>{{$.GrantedLabel}}</dt><dd>{{.granted}}</dd><dt>{{$.SourceLabel}}</dt><dd>{{.source}}</dd><dt>{{$.PolicyLabel}}</dt><dd>{{.policy_version}}</dd><dt>{{$.DateLabel}}</dt><dd><time datetime="{{.occurred_at}}">{{.occurred_at}}</time></dd></dl></li>{{end}}</ol></section>{{end}}`))

func (s *Server) handleUserConsentsPage(w http.ResponseWriter, r *http.Request) {
	catalog := serverAdminCatalog(r)
	identity, err := s.dataRightsIdentity(r)
	if err != nil || identity == nil || identity.User == nil {
		http.Redirect(w, r, prefixPagePath(requestPathPrefix(r), "/server/auth/login?redirect=%2Fusers%2Fconsents"), http.StatusSeeOther)
		return
	}
	if r.Method == http.MethodPost {
		s.saveUserConsentsPage(w, r, identity.User.ID)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, catalog.T("user_consents_page.method_not_allowed", nil), http.StatusMethodNotAllowed)
		return
	}
	data, err := s.loadUserConsentHistory(r.Context(), model.UserIDString(identity.User.ID))
	if err != nil {
		http.Error(w, catalog.T("user_consents_page.unavailable", nil), http.StatusServiceUnavailable)
		return
	}
	csrf := s.issuePreferenceCSRF(w, r)
	history := make([]map[string]any, 0, len(data.History))
	for _, record := range data.History {
		grantedKey := "denied"
		if record.Granted {
			grantedKey = "granted"
		}
		history = append(history, map[string]any{
			"category":       catalog.T("user_consents_page.category_"+record.Category, nil),
			"granted":        catalog.T("user_consents_page."+grantedKey, nil),
			"policy_version": record.PolicyVersion,
			"source":         catalog.T("user_consents_page.source_"+record.Source, nil),
			"occurred_at":    record.OccurredAt,
		})
	}
	success := ""
	if r.URL.Query().Get("saved") == "1" {
		success = catalog.T("user_consents_page.saved", nil)
	}
	content := executeTemplate(userConsentsPageTemplate, map[string]any{
		"Loading": catalog.T("common.loading", nil),
		"Path":    prefixPagePath(requestPathPrefix(r), "/users/consents"), "CSRF": csrf,
		"EssentialLabel": catalog.T("preferences.essential", nil), "EssentialHelp": catalog.T("user_consents_page.essential_help", nil),
		"PreferencesLabel": catalog.T("preferences.preference_cookies", nil), "PreferencesHelp": catalog.T("user_consents_page.preferences_help", nil),
		"AnalyticsLabel": catalog.T("preferences.analytics_cookies", nil), "AnalyticsHelp": catalog.T("user_consents_page.analytics_help", nil),
		"Preferences": data.Consents["preferences"], "Analytics": data.Consents["analytics"], "Save": catalog.T("common.save", nil),
		"HistoryTitle": catalog.T("user_consents_page.history", nil), "History": history, "Success": success,
		"CategoryLabel": catalog.T("user_consents_page.category", nil), "GrantedLabel": catalog.T("user_consents_page.decision", nil),
		"SourceLabel": catalog.T("user_consents_page.source", nil), "PolicyLabel": catalog.T("user_consents_page.policy_version", nil),
		"DateLabel": catalog.T("user_consents_page.date", nil),
	})
	page := publicPageTemplateData{Title: catalog.T("preferences.privacy", nil), Lead: catalog.T("cookie_consent.message", nil), NoIndex: true, CSRFToken: csrf, Sections: []renderedPageSection{{ID: "user-consents", Title: catalog.T("preferences.privacy", nil), Content: template.HTML(content)}}}
	s.writePrivateUserPage(w, r, &page)
}

func (s *Server) saveUserConsentsPage(w http.ResponseWriter, r *http.Request, userID any) {
	catalog := serverAdminCatalog(r)
	if !sameOriginPageRequest(r) || r.ParseForm() != nil || !validPreferenceCSRF(r) {
		http.Error(w, catalog.T("user_consents_page.invalid_request", nil), http.StatusForbidden)
		return
	}
	for key, values := range r.PostForm {
		if key != "csrf_token" && key != "consent_preferences" && key != "consent_analytics" || len(values) != 1 || key != "csrf_token" && values[0] != "true" {
			http.Error(w, catalog.T("user_consents_page.invalid_update", nil), http.StatusBadRequest)
			return
		}
	}
	consentValues := map[string]json.RawMessage{"preferences": []byte(strconv.FormatBool(r.FormValue("consent_preferences") == "true")), "analytics": []byte(strconv.FormatBool(r.FormValue("consent_analytics") == "true"))}
	records, err := s.userConsentRecords(consentValues, "account_update")
	if err != nil {
		http.Error(w, catalog.T("user_consents_page.invalid_update", nil), http.StatusBadRequest)
		return
	}
	consentStore, ok := s.Store.(store.UserConsentStore)
	if !ok {
		http.Error(w, catalog.T("user_consents_page.unavailable", nil), http.StatusServiceUnavailable)
		return
	}
	if err := consentStore.AppendUserConsents(r.Context(), model.UserIDString(userID), records); err != nil {
		http.Error(w, catalog.T("user_consents_page.unavailable", nil), http.StatusInternalServerError)
		return
	}
	s.auditUserConsentChange(userID, records)
	http.Redirect(w, r, prefixPagePath(requestPathPrefix(r), "/users/consents?saved=1"), http.StatusSeeOther)
}
