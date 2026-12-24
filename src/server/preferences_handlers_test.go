package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
)

func TestPreferencesAPIAppliesValidValuesAndRejectsInvalidRequests(t *testing.T) {
	s := minimalServer()
	request := func(method, body string, consent bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "/api/v1/server/preferences", strings.NewReader(body))
		if strings.Contains(body, "{") {
			r.Header.Set("Content-Type", "application/json")
		}
		if consent {
			r.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(`{"preferences":true,"timestamp":1}`)})
		}
		w := httptest.NewRecorder()
		s.handlePreferencesAPI(w, r)
		return w
	}
	if got := request(http.MethodGet, "", false); got.Code != http.StatusOK || got.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("GET response = %d headers=%v", got.Code, got.Header())
	}
	if got := request(http.MethodDelete, "", false); got.Code != http.StatusMethodNotAllowed {
		t.Fatalf("unsupported method status = %d", got.Code)
	}
	if got := request(http.MethodPost, "{", false); got.Code != http.StatusBadRequest {
		t.Fatalf("malformed JSON status = %d", got.Code)
	}
	if got := request(http.MethodPost, `{"theme":"dark"}`, false); got.Code != http.StatusOK || !strings.Contains(got.Body.String(), `"consent_required":true`) {
		t.Fatalf("consent-gated update = %d: %s", got.Code, got.Body.String())
	}
	if got := request(http.MethodPost, `{"theme":"light","casspeed_pref_map":"wide"}`, true); got.Code != http.StatusOK || !strings.Contains(got.Body.String(), "casspeed_pref_map") {
		t.Fatalf("valid update = %d: %s", got.Code, got.Body.String())
	}
	if got := request(http.MethodPost, `{"unknown":"value"}`, true); got.Code != http.StatusBadRequest {
		t.Fatalf("empty valid update status = %d", got.Code)
	}
}

func TestPreferencesPageErrorsUseLocalizedThemedShell(t *testing.T) {
	s := minimalServer()
	r := httptest.NewRequest(http.MethodDelete, "/server/preferences", nil)
	r = r.WithContext(contextWithLanguage(r, "fr"))
	w := httptest.NewRecorder()
	s.handlePreferences(w, r)
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("unsupported method returned %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), `lang="fr"`) || !strings.Contains(w.Body.String(), `role="alert"`) {
		t.Fatal("page error did not use the localized shared HTML shell")
	}
}

func TestPreferenceSyncHandlersAndConsentFlow(t *testing.T) {
	s := minimalServer()
	s.Config = config.Default()
	s.Config.Server.Privacy.Cookies.Preferences.Enabled = true
	getPlain := httptest.NewRequest(http.MethodGet, "/server/preferences/sync", nil)
	getPlain.Header.Set("Accept", "text/plain")
	plain := httptest.NewRecorder()
	s.handlePreferenceSync(plain, getPlain)
	if plain.Code != http.StatusOK || !strings.Contains(plain.Body.String(), "Code:") {
		t.Fatalf("plain sync response = %d: %s", plain.Code, plain.Body.String())
	}
	getJSON := httptest.NewRequest(http.MethodGet, "/server/preferences/sync", nil)
	getJSON.Header.Set("Accept", "application/json")
	jsonResponse := httptest.NewRecorder()
	s.handlePreferenceSync(jsonResponse, getJSON)
	if jsonResponse.Code != http.StatusOK || !strings.Contains(jsonResponse.Body.String(), "\"code\"") {
		t.Fatalf("JSON sync response = %d: %s", jsonResponse.Code, jsonResponse.Body.String())
	}
	if _, err := decodePreferenceCode("not-valid!"); err == nil {
		t.Fatal("malformed preference code was accepted")
	}
	if values, err := decodePreferenceCode("https://example.test/?theme=light"); err != nil || values.Get("theme") != "light" {
		t.Fatalf("decode preference URL = %v, %v", values, err)
	}
	api := httptest.NewRecorder()
	s.handlePreferenceSyncAPI(api, httptest.NewRequest(http.MethodGet, "/api/v1/server/preferences/sync", nil))
	if api.Code != http.StatusOK {
		t.Fatalf("sync API export status = %d", api.Code)
	}
	importAPI := httptest.NewRecorder()
	s.handlePreferenceSyncAPI(importAPI, httptest.NewRequest(http.MethodGet, "/api/v1/server/preferences/sync/import?theme=dark", nil))
	if importAPI.Code != http.StatusOK {
		t.Fatalf("sync API import status = %d", importAPI.Code)
	}
	badAPI := httptest.NewRecorder()
	s.handlePreferenceSyncAPI(badAPI, httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences/sync", nil))
	if badAPI.Code != http.StatusMethodNotAllowed {
		t.Fatalf("sync API unsupported method = %d", badAPI.Code)
	}
	page := httptest.NewRecorder()
	s.handlePreferences(page, httptest.NewRequest(http.MethodGet, "/server/preferences?consent_required=1", nil))
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `name="theme"`) {
		t.Fatalf("preferences page response = %d", page.Code)
	}
	if !validTheme("dark") || validTheme("orange") || !isPreferenceControl("csrf_token") || isPreferenceControl("username") || first(nil) != "" {
		t.Fatal("preference validation helpers returned unexpected results")
	}
	if name, ok := preferenceName("casspeed_pref_layout"); !ok || name != "layout" {
		t.Fatalf("preferenceName() = %q, %t", name, ok)
	}
	if _, ok := preferenceName("casspeed_pref_BAD"); ok || validPreferenceValue("spaces are invalid") {
		t.Fatal("invalid preference name or value was accepted")
	}
	if got := addQuery("/preferences?theme=dark", "consent_required", "1"); !strings.Contains(got, "consent_required=1") {
		t.Fatalf("addQuery() = %q", got)
	}
	if got := redirectTarget(httptest.NewRequest(http.MethodGet, "/", nil), "/fallback"); got != "/fallback" {
		t.Fatalf("unsafe redirect target = %q", got)
	}
	if values := preferenceInput(url.Values{"theme": {"light"}}, url.Values{"theme": {"dark"}}); values.Get("theme") != "light" {
		t.Fatalf("preference form value did not take precedence: %v", values)
	}
}

func TestPreferenceConsentRejectsBadRequestsAndSetsConsentCookie(t *testing.T) {
	s := minimalServer()
	s.Config.Server.Privacy.Cookies.Preferences.Enabled = true
	call := func(form string, validCSRF bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "http://example.test/server/consent", strings.NewReader(form))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", "http://example.test")
		if validCSRF {
			r.AddCookie(&http.Cookie{Name: preferenceCSRFCookie, Value: "token"})
		}
		w := httptest.NewRecorder()
		s.handleConsent(w, r)
		return w
	}
	if got := call("choice=accept", false); got.Code != http.StatusForbidden {
		t.Fatalf("missing CSRF status = %d", got.Code)
	}
	if got := call("choice=unknown&csrf_token=token", true); got.Code != http.StatusBadRequest {
		t.Fatalf("invalid choice status = %d", got.Code)
	}
	accepted := call("choice=accept&csrf_token=token", true)
	if accepted.Code != http.StatusSeeOther || accepted.Header().Get("Cache-Control") != "no-store" || len(accepted.Result().Cookies()) == 0 {
		t.Fatalf("accept response = %d headers=%v", accepted.Code, accepted.Header())
	}
	if accepted.Header().Get("Clear-Site-Data") != "" {
		t.Fatal("accepting consent unexpectedly cleared site data")
	}
	declined := call("choice=decline&csrf_token=token", true)
	if declined.Code != http.StatusSeeOther || declined.Header().Get("Clear-Site-Data") == "" {
		t.Fatalf("decline response = %d headers=%v", declined.Code, declined.Header())
	}
	if got := hasConsentChoice(httptest.NewRequest(http.MethodGet, "/", nil)); got {
		t.Fatal("missing consent was treated as a choice")
	}
}

func TestUserConsentsAPIIssuesCSRFAndSavesConsent(t *testing.T) {
	s := minimalServer()
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	s.Store = database
	user := &model.User{Username: "consent-user", Email: "consent@example.test", PasswordHash: "hash", Source: "local"}
	if err := database.CreateUser(context.Background(), user); err != nil {
		t.Fatal(err)
	}
	identity := apiTokenIdentity{UserID: model.UserIDString(user.ID)}
	withIdentity := func(request *http.Request) *http.Request {
		return request.WithContext(context.WithValue(request.Context(), apiTokenContextKey{}, identity))
	}
	getRequest := httptest.NewRequest(http.MethodGet, "http://example.test/api/v1/users/consents", nil)
	getResponse := httptest.NewRecorder()
	s.handleUserConsentsAPI(getResponse, withIdentity(getRequest))
	if getResponse.Code != http.StatusOK || !strings.Contains(getResponse.Body.String(), `"consents"`) {
		t.Fatalf("consent API GET = %d body=%s cookies=%v", getResponse.Code, getResponse.Body.String(), getResponse.Result().Cookies())
	}
	var consentResponse model.UserConsentHistoryEnvelope
	if err := json.Unmarshal(getResponse.Body.Bytes(), &consentResponse); err != nil {
		t.Fatalf("decode typed consent API response: %v", err)
	}
	if !consentResponse.OK || !consentResponse.Data.Consents["essential"] || consentResponse.Data.Consents["preferences"] || consentResponse.Data.Consents["analytics"] {
		t.Fatalf("initial typed consent response = %#v", consentResponse)
	}
	body := `{"consents":{"preferences":true,"analytics":false}}`
	patchRequest := httptest.NewRequest(http.MethodPatch, "http://example.test/api/v1/users/consents", strings.NewReader(body))
	patchRequest.Header.Set("Content-Type", "application/json")
	patchResponse := httptest.NewRecorder()
	s.handleUserConsentsAPI(patchResponse, withIdentity(patchRequest))
	if patchResponse.Code != http.StatusOK || !strings.Contains(patchResponse.Body.String(), `"preferences":true`) {
		t.Fatalf("consent API PATCH = %d body=%s headers=%v", patchResponse.Code, patchResponse.Body.String(), patchResponse.Header())
	}
	consentStore := s.Store.(store.UserConsentStore)
	records, err := consentStore.ListUserConsents(context.Background(), model.UserIDString(user.ID))
	if err != nil || len(records) != 2 || records[0].Source != "account_update" {
		t.Fatalf("account consent history = %#v, %v", records, err)
	}
	cookieSnapshot := url.PathEscape(`{"analytics":true,"essential":true,"preferences":false,"timestamp":` + strconv.FormatInt(time.Now().Unix(), 10) + `}`)
	importBody, _ := json.Marshal(map[string]string{"cookie_consent": cookieSnapshot})
	importRequest := httptest.NewRequest(http.MethodPost, "http://example.test/api/v1/users/consents/import", bytes.NewReader(importBody))
	importRequest.Header.Set("Content-Type", "application/json")
	importResponse := httptest.NewRecorder()
	s.handleUserConsentImport(importResponse, withIdentity(importRequest))
	if importResponse.Code != http.StatusOK {
		t.Fatalf("consent import = %d body=%s", importResponse.Code, importResponse.Body.String())
	}
	records, err = consentStore.ListUserConsents(context.Background(), model.UserIDString(user.ID))
	if err != nil || len(records) != 4 || records[0].Source != "user_import" {
		t.Fatalf("imported consent history = %#v, %v", records, err)
	}
	pageIdentity := &pageIdentity{User: user, SessionID: "consent-page-session"}
	pageRequest := httptest.NewRequest(http.MethodGet, "http://example.test/users/consents", nil)
	pageRequest = pageRequest.WithContext(context.WithValue(pageRequest.Context(), pageIdentityContextKey{}, pageIdentity))
	pageResponse := httptest.NewRecorder()
	s.handleUserConsentsPage(pageResponse, pageRequest)
	if pageResponse.Code != http.StatusOK || !strings.Contains(pageResponse.Body.String(), "user-consents") || !strings.Contains(pageResponse.Body.String(), "User import") {
		t.Fatalf("consent history page = %d: %s", pageResponse.Code, pageResponse.Body.String())
	}
	form := httptest.NewRequest(http.MethodPost, "http://example.test/users/consents", strings.NewReader("csrf_token=page-csrf&consent_preferences=true"))
	form.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	form.Header.Set("Origin", "http://example.test")
	form.AddCookie(&http.Cookie{Name: preferenceCSRFCookie, Value: "page-csrf"})
	form = form.WithContext(context.WithValue(form.Context(), pageIdentityContextKey{}, pageIdentity))
	formResponse := httptest.NewRecorder()
	s.handleUserConsentsPage(formResponse, form)
	if formResponse.Code != http.StatusSeeOther || formResponse.Header().Get("Location") != "/users/consents?saved=1" {
		t.Fatalf("consent page POST = %d: %s headers=%v", formResponse.Code, formResponse.Body.String(), formResponse.Header())
	}
}

func TestPreferenceFormSaveAndResetProtectSessionCookies(t *testing.T) {
	s := minimalServer()
	request := func(form string, cookie bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "http://example.test/server/preferences", strings.NewReader(form))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", "http://example.test")
		if cookie {
			r.AddCookie(&http.Cookie{Name: preferenceCSRFCookie, Value: "csrf"})
			r.AddCookie(&http.Cookie{Name: "theme", Value: "light"})
			r.AddCookie(&http.Cookie{Name: "cookie_consent", Value: "consent"})
			r.AddCookie(&http.Cookie{Name: "ccpa_opt_out", Value: "true"})
			r.AddCookie(&http.Cookie{Name: "casspeed_build", Value: "build"})
			r.AddCookie(&http.Cookie{Name: "user_session", Value: "session"})
			r.AddCookie(&http.Cookie{Name: preferenceCSRFCookie, Value: "csrf"})
			r.AddCookie(&http.Cookie{Name: "casspeed_pref_width", Value: "wide"})
			r.AddCookie(&http.Cookie{Name: "dismissed_announcements", Value: "notice-1"})
		}
		w := httptest.NewRecorder()
		s.handlePreferences(w, r)
		return w
	}
	if got := request("csrf_token=bad&theme=dark", false); got.Code != http.StatusForbidden {
		t.Fatalf("invalid form CSRF status = %d", got.Code)
	}
	saved := request("csrf_token=csrf&theme=dark", true)
	if saved.Code != http.StatusSeeOther || saved.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("save response = %d headers=%v", saved.Code, saved.Header())
	}
	reset := request("csrf_token=csrf&action=reset", true)
	if reset.Code != http.StatusSeeOther || reset.Header().Get("Clear-Site-Data") != `"storage"` {
		t.Fatalf("reset response = %d headers=%v", reset.Code, reset.Header())
	}
	cookies := reset.Result().Cookies()
	cleared := map[string]bool{}
	preservedSession, preservedCSRF := false, false
	for _, cookie := range cookies {
		if cookie.MaxAge == 0 {
			cleared[cookie.Name] = true
		}
		if cookie.Name == "user_session" && cookie.MaxAge == 0 {
			preservedSession = true
		}
		if cookie.Name == preferenceCSRFCookie && cookie.MaxAge == 0 {
			preservedCSRF = true
		}
	}
	for _, name := range []string{"theme", "cookie_consent", "ccpa_opt_out", "casspeed_build", "casspeed_pref_width", "dismissed_announcements"} {
		if !cleared[name] {
			t.Errorf("reset did not clear %q: %v", name, cookies)
		}
	}
	if preservedSession || preservedCSRF {
		t.Fatalf("reset cleared a credential cookie: session=%t csrf=%t cookies=%v", preservedSession, preservedCSRF, cookies)
	}
	if got := request("csrf_token=csrf&theme=dark", true); got.Code != http.StatusSeeOther {
		t.Fatalf("form save status = %d", got.Code)
	}
}

func TestPreferenceLanguageAutomaticRequiresPreferenceConsent(t *testing.T) {
	s := minimalServer()
	post := func(accepted bool) *httptest.ResponseRecorder {
		consent := "false"
		if accepted {
			consent = "true"
		}
		form := "csrf_token=csrf&consent_form=1&consent_preferences=" + consent + "&lang=automatic"
		r := httptest.NewRequest(http.MethodPost, "http://example.test/server/preferences", strings.NewReader(form))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", "http://example.test")
		r.AddCookie(&http.Cookie{Name: preferenceCSRFCookie, Value: "csrf"})
		r.AddCookie(&http.Cookie{Name: "lang", Value: "fr"})
		w := httptest.NewRecorder()
		s.handlePreferences(w, r)
		return w
	}
	denied := post(false)
	if denied.Code != http.StatusSeeOther || !strings.Contains(denied.Header().Get("Location"), "consent_required=1") {
		t.Fatalf("unconsented language reset = %d location=%q", denied.Code, denied.Header().Get("Location"))
	}
	for _, cookie := range denied.Result().Cookies() {
		if cookie.Name == "lang" && cookie.MaxAge == 0 {
			t.Fatal("language reset wrote a cookie without preferences consent")
		}
	}
	allowed := post(true)
	cleared := false
	for _, cookie := range allowed.Result().Cookies() {
		if cookie.Name == "lang" && cookie.MaxAge == 0 {
			cleared = true
		}
	}
	if allowed.Code != http.StatusSeeOther || !cleared {
		t.Fatalf("consented language reset = %d cookies=%v", allowed.Code, allowed.Result().Cookies())
	}
}

func TestGuestPreferenceSaveDoesNotWriteAccountSettings(t *testing.T) {
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	user := &model.User{Username: "guest-pref-test", Email: "guest-pref@example.test", PasswordHash: "hash", Source: "local"}
	if err := database.CreateUser(context.Background(), user); err != nil {
		t.Fatal(err)
	}
	s := minimalServer()
	s.Store = database
	form := "csrf_token=csrf&theme=light"
	r := httptest.NewRequest(http.MethodPost, "http://example.test/server/preferences", strings.NewReader(form))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", "http://example.test")
	r.AddCookie(&http.Cookie{Name: preferenceCSRFCookie, Value: "csrf"})
	r.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(`{"preferences":true,"timestamp":1}`)})
	r = r.WithContext(context.WithValue(r.Context(), pageIdentityContextKey{}, &pageIdentity{User: user}))
	w := httptest.NewRecorder()
	s.handlePreferences(w, r)
	settings, err := store.UserSettingsReader(database).GetUserSettings(context.Background(), model.UserIDString(user.ID))
	if err != nil {
		t.Fatal(err)
	}
	if w.Code != http.StatusSeeOther || settings.Theme != "dark" {
		t.Fatalf("guest preference save status=%d account theme=%q", w.Code, settings.Theme)
	}
}

func TestAnnouncementDismissRequiresCSRFAndPreservesCookieIDs(t *testing.T) {
	s := minimalServer()
	request := func(id, csrf string) *httptest.ResponseRecorder {
		form := url.Values{"id": {id}, "csrf_token": {csrf}}
		r := httptest.NewRequest(http.MethodPost, "https://casspeed.test/server/announcements/dismiss", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", "https://casspeed.test")
		r.Header.Set("Referer", "https://casspeed.test/server/privacy")
		r.AddCookie(&http.Cookie{Name: preferenceCSRFCookie, Value: "csrf-value"})
		r.AddCookie(&http.Cookie{Name: "dismissed_announcements", Value: "earlier"})
		w := httptest.NewRecorder()
		s.handleAnnouncementDismiss(w, r)
		return w
	}

	invalidCSRF := request("maintenance-2025-01", "wrong")
	if invalidCSRF.Code != http.StatusForbidden {
		t.Fatalf("invalid CSRF response status = %d, want %d", invalidCSRF.Code, http.StatusForbidden)
	}
	invalidID := request("../outside", "csrf-value")
	if invalidID.Code != http.StatusBadRequest {
		t.Fatalf("invalid announcement ID response status = %d, want %d", invalidID.Code, http.StatusBadRequest)
	}
	response := request("maintenance-2025-01", "csrf-value")
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/privacy" {
		t.Fatalf("dismiss response = %d location=%q", response.Code, response.Header().Get("Location"))
	}
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "dismissed_announcements" {
			if cookie.Value != "earlier,maintenance-2025-01" || cookie.MaxAge <= 0 || cookie.HttpOnly {
				t.Fatalf("dismissal cookie = %#v", cookie)
			}
			return
		}
	}
	t.Fatal("dismissal response did not set dismissed_announcements")
}
