package admin

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestSetupRoutesUseBearerTokenInSameURLFlow(t *testing.T) {
	SetSetupComplete(false)
	t.Cleanup(func() { SetSetupComplete(false) })
	token, err := GenerateSetupToken()
	if err != nil {
		t.Fatal(err)
	}
	h := NewHandler(nil)

	entry := httptest.NewRecorder()
	h.SetupWizardHandler(entry, httptest.NewRequest(http.MethodGet, "/server/admin/setup", nil))
	if entry.Code != http.StatusOK || !strings.Contains(entry.Body.String(), `action="/server/administration/setup"`) || !strings.Contains(entry.Body.String(), `name="setup_token"`) {
		t.Fatalf("setup entry response = %d body=%s", entry.Code, entry.Body.String())
	}
	if strings.Contains(entry.Body.String(), "<script") {
		t.Fatal("setup token entry requires JavaScript")
	}

	form := url.Values{"setup_token": {token}}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/setup", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	exchanged := httptest.NewRecorder()
	h.SetupTokenHandler(exchanged, request)
	if exchanged.Code != http.StatusOK || exchanged.Header().Get("Location") != "" || !strings.Contains(exchanged.Body.String(), "wizard-container") || !strings.Contains(exchanged.Body.String(), `name="setup_token" value="`+token+`"`) {
		t.Fatalf("setup token submission = %d location=%q body=%s", exchanged.Code, exchanged.Header().Get("Location"), exchanged.Body.String())
	}
	if len(exchanged.Result().Cookies()) != 0 || !ValidateSetupToken(token) {
		t.Fatal("setup token flow issued a cookie or consumed the reusable setup credential")
	}
	if !strings.Contains(exchanged.Body.String(), `name="csrf_token" value="`+SetupCSRFToken(token)+`"`) {
		t.Fatal("wizard form omitted its setup CSRF value")
	}
	if !strings.Contains(exchanged.Body.String(), `name="admin_email" autocomplete="email"`) || !strings.Contains(exchanged.Body.String(), `name="admin_email" autocomplete="email" value="" required`) {
		t.Fatal("wizard account step omitted the required administrator email field")
	}
}

func TestSetupWizardUsesSharedStylesAndExternalEnhancement(t *testing.T) {
	SetSetupComplete(false)
	t.Cleanup(func() { SetSetupComplete(false) })
	token, err := GenerateSetupToken()
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"setup_token": {token}}
	request := httptest.NewRequest(http.MethodPost, "https://casspeed.test/server/administration/setup", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	NewHandler(nil).SetupTokenHandler(response, request)
	body := response.Body.String()
	for _, expected := range []string{`class="theme-dark"`, `/static/css/common.css`, `/static/css/admin.css`, `/static/js/setup.js`, `name="csrf_token"`, `id="setup-feedback"`} {
		if !strings.Contains(body, expected) {
			t.Errorf("setup wizard is missing %q", expected)
		}
	}
	for _, forbidden := range []string{"<style", "onclick=", "onchange=", "alert("} {
		if strings.Contains(body, forbidden) {
			t.Errorf("setup wizard contains forbidden inline behavior %q", forbidden)
		}
	}
}

func TestSetupWizardPreservesTokenAcknowledgementWithoutJavaScript(t *testing.T) {
	SetSetupComplete(false)
	t.Cleanup(func() { SetSetupComplete(false) })
	token, err := GenerateSetupToken()
	if err != nil {
		t.Fatal(err)
	}
	handler := NewHandler(nil)
	handler.ConfigureSetupStep(func(w http.ResponseWriter, _ *http.Request, action string, _ []byte) {
		if action != "token" {
			t.Errorf("setup callback action = %q, want token", action)
		}
		_, _ = fmt.Fprint(w, `{"ok":true,"current_step":2,"api_token":"generated-api-token"}`)
	})
	form := url.Values{"setup_token": {token}, "csrf_token": {SetupCSRFToken(token)}, "setup_action": {"token"}, "token_ack": {"1"}, "admin_username": {"steward"}}
	request := httptest.NewRequest(http.MethodPost, "https://casspeed.test/server/administration/setup/token", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "https://casspeed.test")
	response := httptest.NewRecorder()
	handler.SetupStepHandler(response, request)
	for _, expected := range []string{`id="step-3"`, `name="token_ack" value="1"`, `name="api_token" value="generated-api-token"`} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("setup response did not preserve no-JavaScript state %q", expected)
		}
	}
}

func TestSetupWizardReplacesUnacknowledgedTokenWithoutJavaScript(t *testing.T) {
	SetSetupComplete(false)
	t.Cleanup(func() { SetSetupComplete(false) })
	token, err := GenerateSetupToken()
	if err != nil {
		t.Fatal(err)
	}
	handler := NewHandler(nil)
	handler.ConfigureSetupStep(func(w http.ResponseWriter, _ *http.Request, action string, _ []byte) {
		if action != "token" {
			t.Errorf("setup callback action = %q, want token", action)
		}
		_, _ = fmt.Fprint(w, `{"ok":true,"current_step":2,"api_token":"replacement-api-token"}`)
	})
	form := url.Values{"setup_token": {token}, "csrf_token": {SetupCSRFToken(token)}, "setup_action": {"config"}, "api_token": {"lost-api-token"}}
	request := httptest.NewRequest(http.MethodPost, "https://casspeed.test/server/administration/setup/config", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "https://casspeed.test")
	response := httptest.NewRecorder()
	handler.SetupStepHandler(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `name="api_token" value="replacement-api-token"`) || strings.Contains(response.Body.String(), "lost-api-token") {
		t.Fatalf("missing token acknowledgement did not replace the undisclosed token: %d %s", response.Code, response.Body.String())
	}
}

func TestSetupStepHandlerValidatesBearerOriginAndCSRF(t *testing.T) {
	SetSetupComplete(false)
	t.Cleanup(func() { SetSetupComplete(false) })
	token, err := GenerateSetupToken()
	if err != nil {
		t.Fatal(err)
	}
	handler := NewHandler(nil)
	request := func(origin, csrf string) *httptest.ResponseRecorder {
		form := url.Values{"setup_action": {"security"}, "setup_token": {token}, "csrf_token": {csrf}, "enable_2fa": {"false"}}.Encode()
		req := httptest.NewRequest(http.MethodPost, "https://casspeed.test/server/administration/setup/security", strings.NewReader(form))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Host = "casspeed.test"
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		response := httptest.NewRecorder()
		handler.SetupStepHandler(response, req)
		return response
	}
	if response := request("https://elsewhere.test", SetupCSRFToken(token)); response.Code != http.StatusForbidden {
		t.Fatalf("cross-origin setup step = %d", response.Code)
	}
	if response := request("https://casspeed.test", "invalid"); response.Code != http.StatusForbidden {
		t.Fatalf("invalid setup CSRF = %d", response.Code)
	}
	if response := request("https://casspeed.test", SetupCSRFToken(token)); response.Code != http.StatusServiceUnavailable {
		t.Fatalf("setup step without configured service = %d", response.Code)
	}
	var receivedAction string
	var receivedBody map[string]any
	var receivedAuthorization string
	handler.ConfigureSetupStep(func(w http.ResponseWriter, r *http.Request, action string, body []byte) {
		receivedAction = action
		receivedAuthorization = r.Header.Get("Authorization")
		if err := json.Unmarshal(body, &receivedBody); err != nil {
			t.Errorf("decode setup action body: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"ok":true,"current_step":3}`)
	})
	if response := request("https://casspeed.test", SetupCSRFToken(token)); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "wizard-container") {
		t.Fatalf("valid setup step = %d %s", response.Code, response.Body.String())
	}
	if receivedAction != "security" || receivedBody["enable_2fa"] != false || receivedAuthorization != "Bearer "+token {
		t.Fatalf("setup callback = action:%q body:%#v authorization:%q", receivedAction, receivedBody, receivedAuthorization)
	}
}

func TestSetupTOTPWebRouteSelectsScopedAction(t *testing.T) {
	SetSetupComplete(false)
	t.Cleanup(func() { SetSetupComplete(false) })
	token, err := GenerateSetupToken()
	if err != nil {
		t.Fatal(err)
	}
	var action string
	handler := NewHandler(nil)
	handler.ConfigureSetupStep(func(w http.ResponseWriter, _ *http.Request, got string, _ []byte) {
		action = got
		_, _ = fmt.Fprint(w, `{"ok":true,"current_step":3,"data":{}}`)
	})
	form := url.Values{"setup_token": {token}, "csrf_token": {SetupCSRFToken(token)}, "setup_action": {"totp_setup"}, "admin_username": {"root"}}
	request := httptest.NewRequest(http.MethodPost, "https://casspeed.test/server/administration/setup/totp/setup", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "https://casspeed.test")
	request.Host = "casspeed.test"
	response := httptest.NewRecorder()
	handler.SetupStepHandler(response, request)
	if response.Code != http.StatusOK || action != "totp_setup" {
		t.Fatalf("setup TOTP route = %d action=%q body=%s", response.Code, action, response.Body.String())
	}
}

func TestSetupFormOriginValidation(t *testing.T) {
	if setupFormOriginValid(httptest.NewRequest(http.MethodPost, "https://casspeed.test/setup", nil)) {
		t.Fatal("setup origin validation accepted a missing origin and referer")
	}
	referer := httptest.NewRequest(http.MethodPost, "https://casspeed.test/setup", nil)
	referer.Header.Set("Referer", "https://casspeed.test/server/administration/setup")
	if !setupFormOriginValid(referer) {
		t.Fatal("same-origin referer was rejected")
	}
}
