//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/chromedp"
)

func TestNoJSSetupWizard(t *testing.T) {
	if setupCompleted {
		t.Skip("the no-JavaScript setup wizard requires a fresh E2E server; run this test alone")
	}
	tab, _ := newBrowser(t, true)
	if err := chromedp.Run(tab,
		emulation.SetScriptExecutionDisabled(true),
		chromedp.Navigate(browserURL+"/server/administration/setup"),
		chromedp.WaitVisible("#setup-token-form"),
		chromedp.SendKeys("#setup-token", setupToken),
		chromedp.Click("#setup-token-form button[type='submit']"),
		chromedp.WaitVisible("#admin_username"),
	); err != nil {
		t.Fatalf("open the no-JavaScript setup wizard: %v", err)
	}
	if err := chromedp.Run(tab,
		chromedp.SendKeys("#admin_username", "e2e-setup-admin"),
		chromedp.SendKeys("#admin_email", "e2e-setup-admin@example.test"),
		chromedp.SendKeys("#admin_password", "E2E-Setup-Password-9283!"),
		chromedp.SendKeys("#admin_password_confirm", "E2E-Setup-Password-9283!"),
		chromedp.Click("#setup-step-form button[name='setup_action'][value='account']"),
		chromedp.WaitVisible("#step-indicator-2[aria-current='step']"),
	); err != nil {
		t.Fatalf("submit the first setup step without JavaScript: %v", err)
	}
	if err := chromedp.Run(tab,
		chromedp.Click("#setup-step-form button[name='setup_action'][value='token']"),
		chromedp.WaitVisible("#step-indicator-2[aria-current='step']"),
		chromedp.WaitVisible("#api-token"),
		chromedp.Click("#token-saved"),
		chromedp.Click("#setup-step-form button[name='setup_action'][value='token_ack']"),
		chromedp.WaitVisible("#step-indicator-3[aria-current='step']"),
	); err != nil {
		t.Fatalf("submit the no-JavaScript setup token step: %v", err)
	}
	var formState struct {
		Valid   bool     `json:"valid"`
		Invalid []string `json:"invalid"`
	}
	if err := chromedp.Run(tab, chromedp.Evaluate(`(() => {
const form = document.querySelector("#setup-step-form");
return {
  valid: form.checkValidity(),
  invalid: Array.from(form.elements).filter((element) => !element.checkValidity()).map((element) => element.name || element.id || element.tagName)
};
})()`, &formState)); err != nil {
		t.Fatalf("inspect setup config form validity: %v", err)
	}
	if !formState.Valid {
		t.Fatalf("setup config form is invalid without JavaScript: controls=%v", formState.Invalid)
	}
	if err := chromedp.Run(tab,
		chromedp.Click("#setup-step-form button[name='setup_action'][value='config']"),
		chromedp.WaitVisible("#step-indicator-4[aria-current='step']"),
	); err != nil {
		t.Fatalf("submit the no-JavaScript setup config step: %v", err)
	}
	if err := chromedp.Run(tab,
		chromedp.Click("#setup-step-form button[name='setup_action'][value='security']"),
		chromedp.WaitVisible("#step-indicator-5[aria-current='step']"),
	); err != nil {
		t.Fatalf("submit the no-JavaScript setup security step: %v", err)
	}
	if err := chromedp.Run(tab,
		chromedp.Click("#setup-step-form button[name='setup_action'][value='services']"),
		chromedp.WaitVisible("#step-indicator-6[aria-current='step']"),
	); err != nil {
		t.Fatalf("submit the no-JavaScript setup services step: %v", err)
	}
	if err := chromedp.Run(tab,
		chromedp.Click("#setup-step-form button[name='setup_action'][value='complete']"),
		waitForPath("/server/auth/login"),
	); err != nil {
		t.Fatalf("complete the no-JavaScript setup wizard: %v", err)
	}
	var location, pageText string
	if err := chromedp.Run(tab, chromedp.Location(&location), chromedp.Evaluate("document.body.innerText", &pageText)); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(location, "/server/auth/login") || !strings.Contains(strings.ToLower(pageText), "login") {
		t.Fatalf("no-JavaScript setup did not complete: location=%q", location)
	}
}

func TestNoJSSpeedTestUploadAndResult(t *testing.T) {
	tab, _ := newBrowser(t, true)
	artifactDir := os.Getenv("CASSPEED_E2E_ARTIFACT_DIR")
	if artifactDir == "" {
		t.Fatal("CASSPEED_E2E_ARTIFACT_DIR must point into the project-scoped E2E run directory")
	}
	if err := os.MkdirAll(artifactDir, 0700); err != nil {
		t.Fatal(err)
	}
	file, err := os.CreateTemp(artifactDir, "casspeed-e2e-upload-*.bin")
	if err != nil {
		t.Fatal(err)
	}
	filePath := file.Name()
	t.Cleanup(func() { _ = os.Remove(filePath) })
	if _, err := file.Write([]byte(strings.Repeat("casspeed-nojs-measurement", 4096))); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if err := chromedp.Run(tab, chromedp.Navigate(browserURL+"/"), chromedp.WaitVisible("#speed-test-upload")); err != nil {
		t.Fatalf("open no-JavaScript upload form: %v", err)
	}
	var homeText string
	if err := chromedp.Run(tab, chromedp.Evaluate("document.body.innerText", &homeText)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.ToLower(homeText), "upload-only test below") {
		t.Fatalf("no-JavaScript homepage does not explain its upload fallback: %q", homeText)
	}
	if err := chromedp.Run(tab,
		chromedp.Click("form[action='/server/consent'] button[name='choice'][value='accept']"),
		waitForPath("/"),
		chromedp.WaitVisible("#speed-test-upload"),
	); err != nil {
		t.Fatalf("accept required preferences before the no-JavaScript upload: %v", err)
	}
	if err := chromedp.Run(tab, chromedp.SetUploadFiles("#speed-test-upload", []string{filePath})); err != nil {
		t.Fatalf("select no-JavaScript upload fixture: %v", err)
	}
	if err := chromedp.Run(tab, chromedp.Click("form[action='/speed-tests'] button[type='submit']")); err != nil {
		t.Fatalf("submit no-JavaScript upload form: %v", err)
	}
	if err := chromedp.Run(tab, waitForSpeedTestResult()); err != nil {
		var location string
		_ = chromedp.Run(tab, chromedp.Location(&location))
		t.Fatalf("no-JavaScript upload did not reach its result page (%s): %v", location, err)
	}
	var location string
	var bodyText string
	if err := chromedp.Run(tab, chromedp.Location(&location), chromedp.Evaluate("document.body.innerText", &bodyText)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(location, "/speed-tests/") || !strings.Contains(strings.ToLower(bodyText), "upload") || !strings.Contains(strings.ToLower(bodyText), "measured upload speed") {
		t.Fatalf("no-JS flow did not render the uploaded result: %q", location)
	}
}

func TestNoJSAdminLoginAndProtectedDashboard(t *testing.T) {
	tab, _ := newBrowser(t, true)
	if err := loginWithBrowser(tab, adminUser, adminPassword); err != nil {
		t.Fatal(err)
	}
	if err := navigateAndWaitForPath(tab, browserURL+"/server/administration", "/server/administration"); err != nil {
		t.Fatalf("open protected admin dashboard: %v", err)
	}
	var location, pageText string
	if err := chromedp.Run(tab, chromedp.Location(&location), chromedp.Evaluate("document.body.innerText", &pageText)); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(location, "/server/auth/login") || !strings.Contains(strings.ToLower(pageText), "dashboard") {
		t.Fatalf("admin login did not establish a dashboard session: %q", location)
	}
}

func TestNoJSAgentAdminAndUserPages(t *testing.T) {
	adminTab, _ := newBrowser(t, true)
	if err := loginWithBrowser(adminTab, adminUser, adminPassword); err != nil {
		t.Fatal(err)
	}
	if err := navigateAndWaitForPath(adminTab, browserURL+"/server/administration/agents", "/server/administration/agents"); err != nil {
		t.Fatalf("open the admin agent dashboard: %v", err)
	}
	var adminText string
	if err := chromedp.Run(adminTab, chromedp.Evaluate("document.body.innerText", &adminText)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.ToLower(adminText), "agents") || !strings.Contains(strings.ToLower(adminText), "add machine") {
		t.Fatalf("admin agent dashboard is missing its heading or enrollment link: %q", adminText)
	}
	if err := chromedp.Run(adminTab, chromedp.WaitVisible("a[href='/server/administration/agents/add']")); err != nil {
		t.Fatalf("admin agent dashboard enrollment link is unavailable: %v", err)
	}
	if err := navigateAndWaitForPath(adminTab, browserURL+"/server/administration/agents/add", "/server/administration/agents/add"); err != nil {
		t.Fatalf("open the admin agent enrollment form: %v", err)
	}
	if err := chromedp.Run(adminTab, chromedp.WaitVisible("#agent-name")); err != nil {
		t.Fatalf("admin agent enrollment form is unavailable: %v", err)
	}
	if err := chromedp.Run(adminTab,
		chromedp.SendKeys("#agent-name", "e2e-admin-agent"),
		chromedp.Click("form[action='/server/administration/agents/add'] button[type='submit']"),
		chromedp.WaitVisible("pre code"),
	); err != nil {
		t.Fatalf("submit admin agent enrollment: %v", err)
	}
	var adminEnrollment string
	if err := chromedp.Run(adminTab, chromedp.Evaluate("document.body.innerText", &adminEnrollment)); err != nil {
		t.Fatal(err)
	}
	adminToken := agentEnrollmentToken.FindString(adminEnrollment)
	if adminToken == "" {
		t.Fatal("admin enrollment did not render its one-time agent credential")
	}
	adminAgentID := registerE2EAgent(t, adminToken, "/api/v1/server/administration/agents/register", "e2e-admin-agent")
	adminDetailPath := "/server/administration/agents/" + adminAgentID
	if err := navigateAndWaitForPath(adminTab, browserURL+adminDetailPath, adminDetailPath); err != nil {
		t.Fatalf("open the admin agent detail page: %v", err)
	}
	if err := chromedp.Run(adminTab, chromedp.WaitVisible("#agent-rotate-confirm")); err != nil {
		t.Fatalf("admin agent detail actions are unavailable: %v", err)
	}

	username := "e2ea-" + strconv.FormatInt(time.Now().UTC().UnixNano(), 10)
	password := "E2E-Agent-User-Password-9283!"
	userTab, _ := newBrowser(t, true)
	if err := chromedp.Run(userTab, chromedp.Navigate(browserURL+"/server/auth/register"), chromedp.WaitVisible("#register-username")); err != nil {
		t.Fatalf("open user registration for the agent page flow: %v", err)
	}
	if err := chromedp.Run(userTab,
		chromedp.SendKeys("#register-username", username),
		chromedp.SendKeys("#register-email", username+"@example.test"),
		chromedp.SendKeys("#register-password", password),
		chromedp.Click("form[action='/server/auth/register'] button[type='submit']"),
		waitForPath("/server/auth/login"),
	); err != nil {
		t.Fatalf("register the user for the agent page flow: %v", err)
	}
	if err := loginUserWithBrowser(userTab, username, password); err != nil {
		t.Fatal(err)
	}
	if err := navigateAndWaitForPath(userTab, browserURL+"/users/agents", "/users/agents"); err != nil {
		t.Fatalf("open the user agent dashboard: %v", err)
	}
	if err := chromedp.Run(userTab, chromedp.WaitVisible("#agent-name")); err != nil {
		t.Fatalf("user agent enrollment form is unavailable: %v", err)
	}
	var csrfField string
	csrfCookieCount := 0
	csrfCookieMatches := false
	if err := chromedp.Run(userTab, chromedp.Evaluate("document.querySelector('form[action=\\'/users/agents\\'] [name=csrf_token]').value", &csrfField), chromedp.ActionFunc(func(ctx context.Context) error {
		cookies, err := network.GetCookies().WithURLs([]string{browserURL + "/users/agents"}).Do(ctx)
		if err != nil {
			return err
		}
		for _, cookie := range cookies {
			if cookie.Name == "casspeed_preferences_csrf" {
				csrfCookieCount++
				csrfCookieMatches = csrfCookieMatches || cookie.Value == csrfField
			}
		}
		return nil
	})); err != nil {
		t.Fatalf("inspect the user agent enrollment CSRF state: %v", err)
	}
	if csrfField == "" || csrfCookieCount == 0 || !csrfCookieMatches {
		t.Fatalf("user agent enrollment CSRF field has no matching cookie (field length %d, cookie count %d)", len(csrfField), csrfCookieCount)
	}
	if err := chromedp.Run(userTab,
		chromedp.SendKeys("#agent-name", "e2e-user-agent"),
		chromedp.SendKeys("#agent-tags", "e2e, browser"),
		chromedp.Click("form[action='/users/agents'] button[type='submit']"),
		chromedp.WaitVisible("pre code"),
		chromedp.Poll("document.readyState === 'complete'", nil),
	); err != nil {
		t.Fatalf("submit user agent enrollment: %v", err)
	}
	var resultText string
	var responseStatus int
	if err := chromedp.Run(userTab,
		chromedp.Evaluate("document.body.innerText", &resultText),
		chromedp.Evaluate("performance.getEntriesByType('navigation').slice(-1)[0].responseStatus", &responseStatus),
	); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.ToLower(resultText), "credential") || !strings.Contains(resultText, "casspeed-agent") {
		t.Fatalf("user enrollment did not show the one-time agent setup command (HTTP %d): %q", responseStatus, resultText)
	}
	userToken := agentEnrollmentToken.FindString(resultText)
	if userToken == "" {
		t.Fatal("user enrollment did not render its one-time agent credential")
	}
	userAgentID := registerE2EAgent(t, userToken, "/api/v1/users/agents/register", "e2e-user-agent")
	userDetailPath := "/users/agents/" + userAgentID
	if err := navigateAndWaitForPath(userTab, browserURL+userDetailPath, userDetailPath); err != nil {
		t.Fatalf("open the user agent detail page: %v", err)
	}
	if err := chromedp.Run(userTab, chromedp.WaitVisible("#agent-rotate-confirm")); err != nil {
		t.Fatalf("user agent detail actions are unavailable: %v", err)
	}
}

var agentEnrollmentToken = regexp.MustCompile(`\b(?:adm|usr)_[A-Za-z0-9_-]{32}\b`)

func registerE2EAgent(t *testing.T, token, route, name string) string {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"hostname": "e2e-host", "os": "linux", "arch": "amd64", "version": "e2e",
		"tags": []string{"browser"}, "interval_seconds": 30, "display_name": name,
	})
	if err != nil {
		t.Fatal(err)
	}
	request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, baseURL+route, bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatalf("register enrolled agent: %v", err)
	}
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("agent registration status = %d", response.StatusCode)
	}
	var result struct {
		Data struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		t.Fatal(err)
	}
	if result.Data.ID == "" {
		t.Fatal("agent registration omitted its ID")
	}
	return result.Data.ID
}

func TestNoJSInvalidAdminLoginUsesGenericError(t *testing.T) {
	tab, _ := newBrowser(t, true)
	if err := chromedp.Run(tab, chromedp.Navigate(browserURL+"/server/auth/login"), chromedp.WaitVisible("#username")); err != nil {
		t.Fatal(err)
	}
	loadEvents := make(chan struct{}, 1)
	chromedp.ListenTarget(tab, func(event any) {
		if _, ok := event.(*page.EventLoadEventFired); ok {
			select {
			case loadEvents <- struct{}{}:
			default:
			}
		}
	})
	if err := chromedp.Run(tab,
		chromedp.SendKeys("#username", "missing-e2e-admin"),
		chromedp.SendKeys("#password", "incorrect-password"),
		chromedp.Click("form[action='/server/auth/login']:first-of-type button[type='submit']"),
		chromedp.ActionFunc(func(ctx context.Context) error {
			select {
			case <-loadEvents:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}),
	); err != nil {
		t.Fatalf("invalid login flow: %v", err)
	}
	var pageText string
	if err := chromedp.Run(tab, chromedp.Evaluate("document.body.innerText", &pageText)); err != nil {
		t.Fatal(err)
	}
	var alertText string
	if err := chromedp.Run(tab, chromedp.Evaluate(`(() => { const alert = document.querySelector('[role="alert"]'); return alert ? alert.innerText : ''; })()`, &alertText)); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(alertText) == "" {
		t.Fatalf("invalid login response omitted its visible error alert: %q", pageText)
	}
	for _, forbidden := range []string{"user does not exist", "username not found", "account not found"} {
		if strings.Contains(strings.ToLower(pageText), forbidden) {
			t.Fatalf("invalid login disclosed account existence with %q", forbidden)
		}
	}
}

func TestNoJSRegistrationAndUserLogin(t *testing.T) {
	username := "e2e-user-" + strconv.FormatInt(time.Now().UTC().UnixNano(), 10)
	password := "E2E-User-Password-9283!"
	tab, _ := newBrowser(t, true)
	if err := chromedp.Run(tab, chromedp.Navigate(browserURL+"/server/auth/register"), chromedp.WaitVisible("#register-username")); err != nil {
		t.Fatalf("open user registration form: %v", err)
	}
	if err := chromedp.Run(tab,
		chromedp.SendKeys("#register-username", username),
		chromedp.SendKeys("#register-email", username+"@example.test"),
		chromedp.SendKeys("#register-password", password),
		chromedp.Click("form[action='/server/auth/register'] button[type='submit']"),
	); err != nil {
		t.Fatalf("submit registration form: %v", err)
	}
	var location string
	if err := chromedp.Run(tab, waitForPath("/server/auth/login"), chromedp.Location(&location)); err != nil {
		t.Fatalf("registration did not return to login: %v", err)
	}
	if err := chromedp.Run(tab, chromedp.Navigate(browserURL+"/server/auth/login"), chromedp.WaitVisible("#username")); err != nil {
		t.Fatal(err)
	}
	if err := loginUserWithBrowser(tab, username, password); err != nil {
		t.Fatal(err)
	}
	if err := navigateAndWaitForPath(tab, browserURL+"/users/data/export", "/users/data/export"); err != nil {
		t.Fatalf("open the user data request page: %v", err)
	}
	if err := chromedp.Run(tab,
		chromedp.SendKeys("#export-password", password),
		chromedp.Click("form[action='/users/data/export'] button[type='submit']"),
		waitForPath("/users/data/requests/"),
		chromedp.Poll("document.readyState === 'complete'", nil),
	); err != nil {
		t.Fatalf("submit no-JavaScript personal data export request: %v", err)
	}
	var requestPath, requestPage string
	if err := chromedp.Run(tab, chromedp.Evaluate("location.pathname", &requestPath), chromedp.Evaluate("document.body.innerText", &requestPage)); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(requestPath, "/users/data/requests/") || !strings.Contains(strings.ToLower(requestPage), "request status") || !strings.Contains(strings.ToLower(requestPage), "request id") {
		t.Fatalf("export request did not reach its owner status page: path=%q body=%q", requestPath, requestPage)
	}
	if err := navigateAndWaitForPath(tab, browserURL+"/history", "/history"); err != nil {
		t.Fatalf("open authenticated history: %v", err)
	}
	var pageText string
	if err := chromedp.Run(tab, chromedp.Evaluate("document.body.innerText", &pageText)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.ToLower(pageText), "history") {
		t.Fatal("authenticated history page did not render its domain content")
	}
	if err := navigateAndWaitForPath(tab, browserURL+"/users", "/users"); err != nil {
		t.Fatalf("open authenticated profile page: %v", err)
	}
	if err := chromedp.Run(tab,
		chromedp.Click("details.profile-menu > summary"),
		chromedp.WaitVisible("form[action='/server/auth/logout'] button[type='submit']"),
		chromedp.Click("form[action='/server/auth/logout'] button[type='submit']"),
		waitForPath("/server/auth/login"),
	); err != nil {
		t.Fatalf("user logout did not return to login: %v", err)
	}
	if err := navigateAndWaitForPath(tab, browserURL+"/history", "/server/auth/login"); err != nil {
		t.Fatalf("logged-out user retained access to history: %v", err)
	}
}

func loginWithBrowser(tab context.Context, username, password string) error {
	return loginBrowserAndWaitFor(tab, username, password, "/server/administration")
}

func loginUserWithBrowser(tab context.Context, username, password string) error {
	return loginBrowserAndWaitFor(tab, username, password, "/users")
}

func loginBrowserAndWaitFor(tab context.Context, username, password, path string) error {
	loginContext, cancel := context.WithTimeout(tab, 45*time.Second)
	defer cancel()
	if err := chromedp.Run(loginContext, chromedp.Navigate(browserURL+"/server/auth/login"), chromedp.WaitVisible("#username")); err != nil {
		var state struct {
			Path          string  `json:"path"`
			Title         string  `json:"title"`
			UsernameField bool    `json:"usernameField"`
			LoginForms    int     `json:"loginForms"`
			Display       string  `json:"display"`
			Visibility    string  `json:"visibility"`
			Width         float64 `json:"width"`
			Height        float64 `json:"height"`
		}
		stateContext, cancelState := context.WithTimeout(tab, 3*time.Second)
		defer cancelState()
		_ = chromedp.Run(stateContext, chromedp.Evaluate(`(() => {
const field = document.querySelector("#username");
const rect = field ? field.getBoundingClientRect() : {width: 0, height: 0};
return {path: location.pathname, title: document.title, usernameField: Boolean(field), loginForms: document.querySelectorAll("form[action='/server/auth/login']").length, display: field ? getComputedStyle(field).display : "", visibility: field ? getComputedStyle(field).visibility : "", width: rect.width, height: rect.height};
})()`, &state))
		return fmt.Errorf("open login form: %w (path=%q title=%q usernameField=%t loginForms=%d display=%q visibility=%q size=%.1fx%.1f)", err, state.Path, state.Title, state.UsernameField, state.LoginForms, state.Display, state.Visibility, state.Width, state.Height)
	}
	if err := chromedp.Run(loginContext,
		chromedp.SendKeys("#username", username),
		chromedp.SendKeys("#password", password),
		chromedp.Submit("#username"),
		waitForPath(path),
	); err != nil {
		return fmt.Errorf("submit login and wait for %q: %w", path, err)
	}
	return nil
}

func waitForSpeedTestResult() chromedp.Action {
	return chromedp.ActionFunc(func(ctx context.Context) error {
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			var location string
			if err := chromedp.Evaluate("location.pathname", &location).Do(ctx); err != nil {
				return err
			}
			if strings.Contains(location, "/speed-tests/") || strings.Contains(location, "/shares/") {
				return nil
			}
			time.Sleep(100 * time.Millisecond)
		}
		return context.DeadlineExceeded
	})
}

func waitForPath(path string) chromedp.Action {
	return chromedp.ActionFunc(func(ctx context.Context) error {
		deadline := time.Now().Add(30 * time.Second)
		lastLocation := "<unavailable>"
		lastPath := "<unavailable>"
		for time.Now().Before(deadline) {
			var location struct {
				Path string `json:"path"`
				Href string `json:"href"`
			}
			if err := chromedp.Evaluate("({path: location.pathname, href: location.href})", &location).Do(ctx); err != nil {
				return fmt.Errorf("read browser location while waiting for %q (last location %q): %w", path, lastLocation, err)
			}
			lastLocation = location.Href
			lastPath = location.Path
			if strings.HasPrefix(lastPath, path) {
				return nil
			}
			time.Sleep(100 * time.Millisecond)
		}
		return fmt.Errorf("browser path %q (URL %q) did not reach %q: %w", lastPath, lastLocation, path, context.DeadlineExceeded)
	})
}
