//go:build e2e

package e2e

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"
)

func TestFullBrowserSessionExpiryBlocksAndRestoresDraft(t *testing.T) {
	username := "e2e-session-user-" + strconv.FormatInt(time.Now().UTC().UnixNano()%1_000_000_000, 10)
	password := "E2E-Session-User-Password-9283!"
	tab, issues := newBrowser(t, false)
	if err := chromedp.Run(tab, chromedp.Navigate(browserURL+"/server/auth/register"), chromedp.WaitVisible("#register-username")); err != nil {
		t.Fatal(err)
	}
	if err := chromedp.Run(tab,
		chromedp.SendKeys("#register-username", username),
		chromedp.SendKeys("#register-email", username+"@example.test"),
		chromedp.SendKeys("#register-password", password),
		chromedp.Click("form[action='/server/auth/register'] button[type='submit']"),
		waitForPath("/server/auth/login"),
	); err != nil {
		t.Fatalf("register browser session-expiry user: %v", err)
	}
	if err := loginUserWithBrowser(tab, username, password); err != nil {
		t.Fatalf("login browser session-expiry user: %v", err)
	}
	if err := navigateAndWaitForPath(tab, browserURL+"/users/settings", "/users/settings"); err != nil {
		t.Fatalf("open account settings before session expiry: %v", err)
	}
	var tokenResponse string
	if err := chromedp.Run(tab, chromedp.Evaluate(`(async () => {
const result = await fetch('/api/v1/users/settings', {credentials: 'same-origin', headers: {Accept: 'application/json', Authorization: 'Bearer usr_00000000000000000000000000000000'}});
return result.status + ':' + (result.headers.get('X-Session-Expired') || '');
})()`, &tokenResponse, func(params *runtime.EvaluateParams) *runtime.EvaluateParams {
		return params.WithAwaitPromise(true)
	})); err != nil {
		t.Fatalf("request with an invalid API bearer token: %v", err)
	}
	var tokenTriggeredModal bool
	if err := chromedp.Run(tab, chromedp.Evaluate("Boolean(document.querySelector('#session-expired-dialog').open)", &tokenTriggeredModal)); err != nil {
		t.Fatalf("check session modal after API-token rejection: %v", err)
	}
	if !strings.HasPrefix(tokenResponse, "401:") || tokenTriggeredModal {
		t.Fatalf("API-token rejection = %q, session modal opened=%t; want a token-only 401 without a browser session modal", tokenResponse, tokenTriggeredModal)
	}
	var sessionState struct {
		BodyHasSessionData bool `json:"bodyHasSessionData"`
		DialogProtected    bool `json:"dialogProtected"`
	}
	if err := chromedp.Run(tab, chromedp.Evaluate(`(() => {
const dialog = document.querySelector('#session-expired-dialog');
return {bodyHasSessionData: Array.from(document.body.attributes).some((attribute) => attribute.name.startsWith('data-session-')), dialogProtected: dialog.getAttribute('data-session-protected') === 'true'};
})()`, &sessionState)); err != nil {
		t.Fatalf("inspect session state placement: %v", err)
	}
	if sessionState.BodyHasSessionData || !sessionState.DialogProtected {
		t.Fatalf("session state placement: body_has_session_data=%t dialog_protected=%t", sessionState.BodyHasSessionData, sessionState.DialogProtected)
	}
	const draft = "This unsaved profile draft survives re-login"
	if err := chromedp.Run(tab,
		chromedp.SendKeys("input[name='display_name']", draft),
	); err != nil {
		t.Fatalf("prepare an unsaved profile draft: %v", err)
	}
	usersURL := baseURL + "/api/v1/server/administration/moderation/users?q=" + url.QueryEscape(username)
	usersRequest, err := http.NewRequestWithContext(t.Context(), http.MethodGet, usersURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	usersRequest.Header.Set("Authorization", "Bearer "+operatorToken)
	usersRequest.Header.Set("Accept", "application/json")
	usersResponse, err := http.DefaultClient.Do(usersRequest)
	if err != nil {
		t.Fatalf("find the browser user through the administrator API: %v", err)
	}
	var usersResult struct {
		OK   bool `json:"ok"`
		Data struct {
			Users []struct {
				ID       int64  `json:"id"`
				Username string `json:"username"`
			} `json:"users"`
		} `json:"data"`
	}
	decodeErr := json.NewDecoder(usersResponse.Body).Decode(&usersResult)
	_ = usersResponse.Body.Close()
	if usersResponse.StatusCode != http.StatusOK || decodeErr != nil || !usersResult.OK {
		t.Fatalf("administrator user lookup failed: status=%d err=%v", usersResponse.StatusCode, decodeErr)
	}
	var userID int64
	for _, user := range usersResult.Data.Users {
		if user.Username == username {
			userID = user.ID
			break
		}
	}
	if userID == 0 {
		t.Fatalf("administrator user lookup did not return %q", username)
	}
	revokeURL := baseURL + "/api/v1/server/administration/moderation/users/" + strconv.FormatInt(userID, 10) + "/sessions/revoke"
	revokeRequest, err := http.NewRequestWithContext(t.Context(), http.MethodPost, revokeURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	revokeRequest.Header.Set("Authorization", "Bearer "+operatorToken)
	revokeRequest.Header.Set("Accept", "application/json")
	revokeResponse, err := http.DefaultClient.Do(revokeRequest)
	if err != nil {
		t.Fatalf("revoke the browser session through the administrator API: %v", err)
	}
	_ = revokeResponse.Body.Close()
	if revokeResponse.StatusCode != http.StatusOK {
		t.Fatalf("administrator session revocation returned %d", revokeResponse.StatusCode)
	}
	var response string
	if err := chromedp.Run(tab, chromedp.Evaluate(`(async () => {
const result = await fetch('/users/notifications?limit=5', {credentials: 'same-origin', headers: {Accept: 'application/json'}});
return result.status + ':' + result.headers.get('X-Session-Expired');
})()`, &response, func(params *runtime.EvaluateParams) *runtime.EvaluateParams {
		return params.WithAwaitPromise(true)
	})); err != nil {
		t.Fatalf("request after browser session expiry: %v", err)
	}
	if response != "401:true" {
		t.Fatalf("expired browser-session response = %q, want 401:true", response)
	}
	if err := chromedp.Run(tab, chromedp.WaitVisible("#session-expired-dialog[open]")); err != nil {
		t.Fatalf("session expiry did not open a blocking dialog: %v", err)
	}
	var savedDraft bool
	if err := chromedp.Run(tab, chromedp.Evaluate(`(() => {
const draft = JSON.parse(sessionStorage.getItem('casspeed.session-draft.v1') || 'null');
return Boolean(draft && draft.forms.some((form) => form.controls.some((control) => control.value === 'This unsaved profile draft survives re-login')));
})()`, &savedDraft)); err != nil {
		t.Fatalf("inspect the saved session draft: %v", err)
	}
	if !savedDraft {
		t.Fatal("session expiry did not save the unsaved profile draft")
	}
	var blocked, focused bool
	if err := chromedp.Run(tab,
		chromedp.Evaluate("document.querySelector('#session-expired-dialog').matches(':modal')", &blocked),
		chromedp.Evaluate("document.activeElement.matches('[data-session-expired-action]')", &focused),
	); err != nil {
		t.Fatalf("inspect the blocking session-expiry dialog: %v", err)
	}
	if !blocked || !focused {
		t.Fatalf("expiry dialog state: modal=%t actionFocused=%t", blocked, focused)
	}
	var noJSState struct {
		Notice             string `json:"notice"`
		DialogOpen         bool   `json:"dialogOpen"`
		LoginPresent       bool   `json:"loginPresent"`
		BodyHasSessionData bool   `json:"bodyHasSessionData"`
	}
	if err := chromedp.Run(tab,
		emulation.SetScriptExecutionDisabled(true),
		chromedp.Navigate(browserURL+"/users/settings"),
		waitForPath("/server/auth/login"),
		chromedp.WaitVisible("#session-expired-dialog[open] #session-expired-message"),
		chromedp.Evaluate(`(() => ({notice: document.querySelector('#session-expired-message').innerText.trim(), dialogOpen: document.querySelector('#session-expired-dialog').open, loginPresent: Boolean(document.querySelector('#username')), bodyHasSessionData: Array.from(document.body.attributes).some((attribute) => attribute.name.startsWith('data-session-'))}))()`, &noJSState),
	); err != nil {
		t.Fatalf("full-page expiry navigation without JavaScript: %v", err)
	}
	if noJSState.Notice == "" || !noJSState.DialogOpen || !noJSState.LoginPresent || noJSState.BodyHasSessionData {
		t.Fatalf("no-JavaScript expiry page state: notice=%q dialogOpen=%t loginPresent=%t bodyHasSessionData=%t", noJSState.Notice, noJSState.DialogOpen, noJSState.LoginPresent, noJSState.BodyHasSessionData)
	}
	if err := chromedp.Run(tab,
		emulation.SetScriptExecutionDisabled(false),
		chromedp.Reload(),
		waitForPath("/server/auth/login"),
		chromedp.WaitVisible("#session-expired-dialog[open]"),
	); err != nil {
		t.Fatalf("restore JavaScript and open the login-page expiry dialog: %v", err)
	}
	var loginMarker bool
	var expiryAction struct {
		Href string `json:"href"`
		URL  string `json:"url"`
	}
	if err := chromedp.Run(tab,
		chromedp.Evaluate("new URLSearchParams(location.search).get('session_expired') === '1'", &loginMarker),
		chromedp.WaitVisible("#session-expired-dialog[open]"),
		chromedp.Evaluate(`(() => { const dialog = document.querySelector('#session-expired-dialog'); const action = dialog.querySelector('[data-session-expired-action]'); return {href: action.getAttribute('href'), url: dialog.getAttribute('data-session-expired-url')}; })()`, &expiryAction),
		chromedp.Click("#session-expired-dialog [data-session-expired-action]"),
		chromedp.Evaluate("!document.querySelector('#session-expired-dialog').open && document.activeElement.id === 'username'", &focused),
	); err != nil {
		t.Fatalf("resolve expiry dialog on the login page: %v", err)
	}
	if !loginMarker || expiryAction.Href != expiryAction.URL || !focused {
		t.Fatalf("login expiry state: marker=%t action=%q expired_url=%q usernameFocused=%t", loginMarker, expiryAction.Href, expiryAction.URL, focused)
	}
	var restored struct {
		Value     string `json:"value"`
		Path      string `json:"path"`
		DraftPath string `json:"draft_path"`
		Confirmed bool   `json:"confirmed"`
	}
	if err := chromedp.Run(tab,
		chromedp.SendKeys("#username", username),
		chromedp.SendKeys("#password", password),
		chromedp.Click("form[action='/server/auth/login']:first-of-type button[type='submit']"),
		waitForPath("/users/settings"),
		chromedp.Poll("document.querySelector('input[name=display_name]') && document.querySelector('input[name=display_name]').value === "+strconv.Quote(draft), nil, chromedp.WithPollingInterval(50)),
		chromedp.Evaluate(`(() => {
const draft = JSON.parse(sessionStorage.getItem('casspeed.session-draft.v1') || 'null');
return {value: document.querySelector('input[name=display_name]').value, path: location.pathname + location.search, draft_path: draft && draft.path, confirmed: Boolean(draft && draft.confirmed)};
	})()`, &restored),
	); err != nil {
		t.Fatalf("re-login and restore the profile draft: %v", err)
	}
	if restored.Value != draft {
		t.Fatalf("restored profile draft = %q at %q (saved path=%q, confirmed=%t), want %q", restored.Value, restored.Path, restored.DraftPath, restored.Confirmed, draft)
	}
	if browserIssues := issues.snapshot(); len(browserIssues) != 0 {
		t.Fatalf("session-expiry browser errors: %s", strings.Join(browserIssues, "; "))
	}
}
