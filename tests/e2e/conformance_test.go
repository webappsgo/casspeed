//go:build e2e

package e2e

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"
)

//go:embed vendor/axe.min.js
var axeCore string

const axeCoreVersion = "4.14.1"
const axeCoreSHA256 = "29348999450cdf2849a8e70b7912fc2da85a849da39c0d0d5394f51d4a9ed95c"

func TestAnnouncementsPageFitsNarrowViewport(t *testing.T) {
	tab, _ := newBrowserWithTimeout(t, false, 2*time.Minute)
	if err := loginWithBrowser(tab, adminUser, adminPassword); err != nil {
		t.Fatalf("log in before announcements page check: %v", err)
	}
	if err := chromedp.Run(tab,
		emulation.SetDeviceMetricsOverride(320, 640, 1, false),
		chromedp.Navigate(browserURL+"/server/administration/announcements"),
		chromedp.WaitReady("body"),
		chromedp.Evaluate("document.documentElement.setAttribute('data-theme', 'dark')", nil),
	); err != nil {
		t.Fatalf("open announcements page at narrow viewport: %v", err)
	}
	checkPageConformance(t, tab)
}

func TestSessionlessMaintenanceDashboardConformance(t *testing.T) {
	artifactDir := os.Getenv("CASSPEED_E2E_ARTIFACT_DIR")
	if artifactDir == "" {
		t.Fatal("E2E artifact directory is not configured")
	}
	runDir, err := os.MkdirTemp(filepath.Dir(artifactDir), "maintenance-conformance-")
	if err != nil {
		t.Fatalf("create isolated maintenance server directory: %v", err)
	}
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("preserving isolated maintenance server directory for diagnosis: %s", runDir)
			return
		}
		if err := os.RemoveAll(runDir); err != nil {
			t.Errorf("remove isolated maintenance server directory: %v", err)
		}
	})
	serviceAccount, err := user.Lookup("casspeed")
	if err != nil {
		t.Fatalf("look up the server service account: %v", err)
	}
	serviceUID, err := strconv.Atoi(serviceAccount.Uid)
	if err != nil {
		t.Fatalf("parse server service account UID %q: %v", serviceAccount.Uid, err)
	}
	serviceGID, err := strconv.Atoi(serviceAccount.Gid)
	if err != nil {
		t.Fatalf("parse server service account GID %q: %v", serviceAccount.Gid, err)
	}
	if err := os.Chown(runDir, serviceUID, serviceGID); err != nil {
		t.Fatalf("assign isolated maintenance server directory to service account: %v", err)
	}
	for _, directory := range []string{"config", "data", "cache", "log", "backup"} {
		path := filepath.Join(runDir, directory)
		if err := os.MkdirAll(path, 0700); err != nil {
			t.Fatalf("create maintenance server %s directory: %v", directory, err)
		}
		if err := os.Chown(path, serviceUID, serviceGID); err != nil {
			t.Fatalf("assign maintenance server %s directory to service account: %v", directory, err)
		}
	}
	databaseDirectory := filepath.Join(runDir, "data", "db")
	if err := os.MkdirAll(databaseDirectory, 0700); err != nil {
		t.Fatalf("create isolated maintenance database directory: %v", err)
	}
	if err := os.Chown(databaseDirectory, serviceUID, serviceGID); err != nil {
		t.Fatalf("assign isolated maintenance database directory to service account: %v", err)
	}
	usersDatabase := filepath.Join(databaseDirectory, "users.db")
	if err := os.WriteFile(usersDatabase, []byte("corrupted isolated SQLite users database"), 0600); err != nil {
		t.Fatalf("seed isolated startup database failure: %v", err)
	}
	if err := os.Chown(usersDatabase, serviceUID, serviceGID); err != nil {
		t.Fatalf("assign isolated startup database to service account: %v", err)
	}
	configPath := filepath.Join(runDir, "config", "server.yml")
	config := []byte("lang: en\nserver:\n  mode: production\n  database:\n    driver: file\n  contact:\n    admin:\n      email: ' '\n")
	if err := os.WriteFile(configPath, config, 0600); err != nil {
		t.Fatalf("write isolated maintenance server config: %v", err)
	}
	if err := os.Chown(configPath, serviceUID, serviceGID); err != nil {
		t.Fatalf("assign isolated maintenance server config to service account: %v", err)
	}
	listener, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatalf("reserve maintenance server port: %v", err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	if err := listener.Close(); err != nil {
		t.Fatalf("release maintenance server port: %v", err)
	}
	logFile, err := os.OpenFile(filepath.Join(runDir, "server.log"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		t.Fatalf("open isolated maintenance server log: %v", err)
	}
	serverContext, stopServer := context.WithCancel(context.Background())
	t.Cleanup(stopServer)
	binary := filepath.Join(filepath.Dir(artifactDir), "bin", "casspeed")
	command := exec.CommandContext(serverContext, binary,
		"--config", filepath.Join(runDir, "config"),
		"--data", filepath.Join(runDir, "data"),
		"--cache", filepath.Join(runDir, "cache"),
		"--log", filepath.Join(runDir, "log"),
		"--backup", filepath.Join(runDir, "backup"),
		"--pid", filepath.Join(runDir, "casspeed.pid"),
		"--address", "0.0.0.0", "--port", strconv.Itoa(port),
	)
	command.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(serviceUID), Gid: uint32(serviceGID)}}
	command.Stdout = logFile
	command.Stderr = logFile
	if err := command.Start(); err != nil {
		_ = logFile.Close()
		t.Fatalf("start isolated maintenance server: %v", err)
	}
	t.Cleanup(func() {
		stopServer()
		_ = command.Wait()
		_ = logFile.Close()
	})
	parsedBrowserURL, err := url.Parse(browserURL)
	if err != nil || parsedBrowserURL.Hostname() == "" {
		t.Fatalf("parse E2E browser URL %q: %v", browserURL, err)
	}
	serverBaseURL := "http://" + net.JoinHostPort(parsedBrowserURL.Hostname(), strconv.Itoa(port))
	healthURL := serverBaseURL + "/server/healthz"
	maintenanceURL := serverBaseURL + "/server/administration/maintenance"
	client := &http.Client{Timeout: 2 * time.Second}
	readHealth := func() (int, string, string, error) {
		request, requestErr := http.NewRequest(http.MethodGet, healthURL, nil)
		if requestErr == nil {
			request.Header.Set("Accept", "application/json")
		}
		if requestErr != nil {
			return 0, "", "", requestErr
		}
		response, requestErr := client.Do(request)
		if requestErr != nil {
			return 0, "", "", requestErr
		}
		defer response.Body.Close()
		body, readErr := io.ReadAll(response.Body)
		if readErr != nil {
			return response.StatusCode, "", "", readErr
		}
		var health struct {
			Status      string `json:"status"`
			Maintenance *struct {
				Reason string `json:"reason"`
			} `json:"maintenance"`
		}
		if err := json.Unmarshal(body, &health); err != nil {
			return response.StatusCode, "", "", err
		}
		reason := ""
		if health.Maintenance != nil {
			reason = health.Maintenance.Reason
		}
		return response.StatusCode, health.Status, reason, nil
	}
	readServerLog := func() string {
		serverLog, logErr := os.ReadFile(filepath.Join(runDir, "server.log"))
		if logErr != nil {
			return fmt.Sprintf("could not read server.log: %v", logErr)
		}
		return strings.TrimSpace(string(serverLog))
	}
	maintenanceDeadline := time.Now().Add(45 * time.Second)
	maintenanceActive := false
	var lastHealth string
	for time.Now().Before(maintenanceDeadline) {
		statusCode, status, reason, healthErr := readHealth()
		lastHealth = fmt.Sprintf("HTTP %d, status=%q, reason=%q, error=%v", statusCode, status, reason, healthErr)
		if healthErr == nil && statusCode == http.StatusServiceUnavailable && status == "maintenance" && reason == "database_connection" {
			maintenanceActive = true
			break
		}
		time.Sleep(2 * time.Second)
	}
	if !maintenanceActive {
		t.Fatalf("isolated server did not enter database maintenance after startup database failure: %s\nserver.log:\n%s", lastHealth, readServerLog())
	}
	response, err := client.Get(maintenanceURL)
	if err != nil {
		t.Fatalf("request isolated sessionless maintenance dashboard: %v\nserver.log:\n%s", err, readServerLog())
	}
	body, readErr := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if readErr != nil {
		t.Fatalf("read isolated maintenance response: %v", readErr)
	}
	if response.StatusCode != http.StatusServiceUnavailable || response.Header.Get("Cache-Control") != "no-store" || !strings.Contains(response.Header.Get("X-Robots-Tag"), "noindex") {
		t.Fatalf("sessionless maintenance response status=%d headers=%v", response.StatusCode, response.Header)
	}
	if !strings.Contains(string(body), "database_connection") || !strings.Contains(string(body), "Administrator contact email is unavailable; recovery notifications cannot be sent.") {
		t.Fatalf("sessionless maintenance response omitted safe diagnostics or missing-contact notice: %s", body)
	}
	for _, forbidden := range []string{runDir, "secrets.yml", "server.database.driver"} {
		if strings.Contains(string(body), forbidden) {
			t.Errorf("sessionless maintenance response exposed forbidden configuration detail %q", forbidden)
		}
	}

	tab, issues := newBrowserWithTimeout(t, false, 2*time.Minute)
	for _, theme := range []string{"dark", "light"} {
		t.Run(theme, func(t *testing.T) {
			if err := chromedp.Run(tab,
				emulation.SetDeviceMetricsOverride(320, 640, 1, false),
				emulation.SetScriptExecutionDisabled(true),
				chromedp.ActionFunc(func(ctx context.Context) error {
					return network.SetCookie("theme", theme).WithURL(maintenanceURL).Do(ctx)
				}),
				chromedp.Navigate(maintenanceURL),
				chromedp.WaitReady("body"),
			); err != nil {
				t.Fatalf("open sessionless maintenance dashboard without JavaScript: %v", err)
			}
			var state struct {
				Theme          string `json:"theme"`
				H1Count        int    `json:"h1_count"`
				H1Class        bool   `json:"h1_class"`
				SkipLinks      int    `json:"skip_links"`
				SkipTarget     string `json:"skip_target"`
				TopbarLinks    int    `json:"topbar_links"`
				BadgeCount     int    `json:"badge_count"`
				MainCount      int    `json:"main_count"`
				FooterCount    int    `json:"footer_count"`
				Navigation     int    `json:"navigation"`
				Forms          int    `json:"forms"`
				Scripts        int    `json:"scripts"`
				InlineStyles   int    `json:"inline_styles"`
				InlineHandlers int    `json:"inline_handlers"`
				Overflow       bool   `json:"overflow"`
				BodyText       string `json:"body_text"`
			}
			if err := chromedp.Run(tab, chromedp.Evaluate(`(() => ({
				theme: document.documentElement.className,
				h1_count: document.querySelectorAll('h1').length,
				h1_class: document.querySelector('h1')?.classList.contains('page-title') || false,
				skip_links: document.querySelectorAll('a.skip-link').length,
				skip_target: document.querySelector('a.skip-link')?.getAttribute('href') || '',
				topbar_links: document.querySelectorAll('.admin-topbar a').length,
				badge_count: document.querySelectorAll('.admin-topbar .admin-footer-status').length,
				main_count: document.querySelectorAll('main#main-content.site-main').length,
				footer_count: document.querySelectorAll('footer.admin-footer').length,
				navigation: document.querySelectorAll('nav').length,
				forms: document.querySelectorAll('form, input, button').length,
				scripts: document.querySelectorAll('script').length,
				inline_styles: document.querySelectorAll('[style]').length,
				inline_handlers: Array.from(document.querySelectorAll('*')).flatMap(element => Array.from(element.attributes)).filter(attribute => /^on/i.test(attribute.name)).length,
				overflow: document.documentElement.scrollWidth > document.documentElement.clientWidth,
				body_text: document.body.innerText
			}))()`, &state)); err != nil {
				t.Fatalf("inspect maintenance dashboard structure: %v", err)
			}
			if state.Theme != "theme-"+theme || state.H1Count != 1 || !state.H1Class || state.SkipLinks != 1 || state.SkipTarget != "#main-content" || state.TopbarLinks != 1 || state.BadgeCount != 1 || state.MainCount != 1 || state.FooterCount != 1 || state.Navigation != 0 || state.Forms != 0 || state.Scripts != 0 || state.InlineStyles != 0 || state.InlineHandlers != 0 || state.Overflow {
				t.Errorf("maintenance shell does not meet browser conformance: %#v", state)
			}
			for _, expected := range []string{"Maintenance", "database_connection", "Database connection failed", "Since", "Recovery", "Recovery guidance", "--maintenance", "Administrator contact email is unavailable; recovery notifications cannot be sent."} {
				if !strings.Contains(state.BodyText, expected) {
					t.Errorf("maintenance dashboard is missing %q", expected)
				}
			}
			for _, forbidden := range []string{runDir, "secrets.yml", "server.database.driver", "csrf_token", "Sign out", "Notifications"} {
				if strings.Contains(state.BodyText, forbidden) {
					t.Errorf("maintenance dashboard exposed forbidden content %q", forbidden)
				}
			}
		})
	}
	if browserIssues := issues.snapshot(); len(browserIssues) != 0 {
		t.Errorf("maintenance dashboard emitted browser issues: %s", strings.Join(browserIssues, "; "))
	}
}

func TestAdminSettingsSavedToastIsOneShot(t *testing.T) {
	tab, _ := newBrowserWithTimeout(t, false, 2*time.Minute)
	if err := loginWithBrowser(tab, adminUser, adminPassword); err != nil {
		t.Fatalf("log in before settings toast check: %v", err)
	}
	if err := chromedp.Run(tab,
		chromedp.Navigate(browserURL+"/server/administration/settings?saved=1"),
		chromedp.WaitVisible("#toast-container .toast-success .toast-message"),
	); err != nil {
		t.Fatalf("open saved settings page and wait for success toast: %v", err)
	}
	var state struct {
		ToastText string `json:"toast_text"`
		URL       string `json:"url"`
	}
	if err := chromedp.Run(tab, chromedp.Evaluate(`(() => ({
		toast_text: document.querySelector("#toast-container .toast-success .toast-message")?.textContent || "",
		url: window.location.href
	}))()`, &state)); err != nil {
		t.Fatalf("read settings toast state: %v", err)
	}
	if state.ToastText == "" || strings.Contains(state.URL, "saved=") {
		t.Fatalf("settings toast state = %#v, want a visible toast and cleared saved query", state)
	}
	if err := chromedp.Run(tab,
		chromedp.Navigate(state.URL),
		chromedp.WaitReady("body"),
	); err != nil {
		t.Fatalf("reload settings after consuming saved query: %v", err)
	}
	var toastCount int
	if err := chromedp.Run(tab, chromedp.Evaluate(`document.querySelectorAll("#toast-container .toast-success").length`, &toastCount)); err != nil {
		t.Fatalf("check reloaded settings page for repeated toast: %v", err)
	}
	if toastCount != 0 {
		t.Fatalf("reloaded settings page has %d success toasts, want none", toastCount)
	}
}

func TestAdminSettingsValidationErrorShowsToast(t *testing.T) {
	tab, _ := newBrowserWithTimeout(t, false, 2*time.Minute)
	if err := loginWithBrowser(tab, adminUser, adminPassword); err != nil {
		t.Fatalf("log in before settings validation toast check: %v", err)
	}
	if err := chromedp.Run(tab,
		chromedp.Navigate(browserURL+"/server/administration/settings"),
		chromedp.WaitReady("body"),
		chromedp.Evaluate(`(() => {
			const port = document.querySelector('input[name="port"]');
			port.removeAttribute("max");
			port.value = "70000";
		})()`, nil),
		chromedp.Submit(`form[action="/server/administration/settings"]`),
		chromedp.WaitVisible("#toast-container .toast-error .toast-message"),
	); err != nil {
		t.Fatalf("submit invalid settings and wait for error toast: %v", err)
	}
	var message string
	if err := chromedp.Run(tab, chromedp.Text("#toast-container .toast-error .toast-message", &message)); err != nil {
		t.Fatalf("read settings validation toast: %v", err)
	}
	if strings.TrimSpace(message) == "" {
		t.Fatal("settings validation error toast has an empty message")
	}
}

func TestAdminBackupPageExposesProtectedNoJavaScriptActions(t *testing.T) {
	tab, _ := newBrowserWithTimeout(t, false, 2*time.Minute)
	if err := loginWithBrowser(tab, adminUser, adminPassword); err != nil {
		t.Fatalf("log in before backup page check: %v", err)
	}
	if err := chromedp.Run(tab,
		chromedp.Navigate(browserURL+"/server/administration/backup"),
		chromedp.WaitReady("body"),
	); err != nil {
		t.Fatalf("open admin backup page: %v", err)
	}
	for _, action := range []string{"/server/administration/backup/settings", "/server/administration/backup/password", "/server/administration/backup"} {
		var count int
		selector := `form[action="` + action + `"]`
		if err := chromedp.Run(tab, chromedp.Evaluate(`document.querySelectorAll(`+strconv.Quote(selector)+`).length`, &count)); err != nil {
			t.Fatalf("count backup page form action %s: %v", action, err)
		}
		if count != 1 {
			t.Errorf("backup page has %d forms for %s, want one", count, action)
		}
	}
	if err := chromedp.Run(tab,
		chromedp.SetValue("#backup-current-password", adminPassword),
		chromedp.SetValue("#backup-new-password", "e2e scheduled backup password"),
		chromedp.SetValue("#backup-confirm-password", "e2e scheduled backup password"),
		chromedp.Submit(`form[action="/server/administration/backup/password"]`),
		chromedp.WaitReady("body"),
	); err != nil {
		t.Fatalf("set scheduled backup password: %v", err)
	}
	var removeFormCount int
	if err := chromedp.Run(tab, chromedp.Evaluate(`document.querySelectorAll('form[action="/server/administration/backup/password/remove"]').length`, &removeFormCount)); err != nil {
		t.Fatalf("check backup password removal form: %v", err)
	}
	if removeFormCount != 1 {
		t.Fatalf("backup password removal form count = %d, want one after enabling encryption", removeFormCount)
	}
	if err := chromedp.Run(tab,
		chromedp.SetValue("#backup-remove-current-password", adminPassword),
		chromedp.Submit(`form[action="/server/administration/backup/password/remove"]`),
		chromedp.WaitReady("body"),
	); err != nil {
		t.Fatalf("remove scheduled backup password: %v", err)
	}
	if err := chromedp.Run(tab, chromedp.Evaluate(`document.querySelectorAll('form[action="/server/administration/backup/password/remove"]').length`, &removeFormCount)); err != nil {
		t.Fatalf("check removed backup password form state: %v", err)
	}
	if removeFormCount != 0 {
		t.Fatalf("backup password removal form count = %d after removal, want zero", removeFormCount)
	}
	var csrfCount int
	if err := chromedp.Run(tab, chromedp.Evaluate(`Array.from(document.querySelectorAll('form')).filter(form => form.method.toLowerCase() === 'post' && !form.querySelector('input[name="csrf_token"]')).length`, &csrfCount)); err != nil {
		t.Fatalf("check backup page forms for CSRF tokens: %v", err)
	}
	if csrfCount != 0 {
		t.Fatalf("backup page has %d POST forms without CSRF tokens", csrfCount)
	}
}

func TestSubmitButtonsBlockDuplicatesAndRestoreAfterHistoryNavigation(t *testing.T) {
	tab, _ := newBrowser(t, false)
	if err := navigateAndWaitForPath(tab, browserURL+"/server/about", "/server/about"); err != nil {
		t.Fatalf("open a page with the shared submit behavior: %v", err)
	}
	var state struct {
		Submissions        int    `json:"submissions"`
		Submitting         bool   `json:"submitting"`
		ExternalBusy       bool   `json:"external_busy"`
		ExternalText       string `json:"external_text"`
		InputBusy          bool   `json:"input_busy"`
		InputText          string `json:"input_text"`
		NamedValue         string `json:"named_value"`
		ExternalAssociated bool   `json:"external_associated"`
		Disabled           bool   `json:"disabled"`
		Restored           bool   `json:"restored"`
		RestoredLabel      string `json:"restored_label"`
		WidthPropertyGone  bool   `json:"width_property_gone"`
	}
	if err := chromedp.Run(tab, chromedp.Evaluate(`(() => {
const form = document.createElement("form");
form.id = "submit-contract";
form.method = "post";
form.action = "/server/consent";
form.innerHTML = '<button class="btn" type="submit" name="choice" value="accept" data-loading-text="Saving...">Accept</button><input class="btn" type="submit" value="Send" data-loading-text="Sending...">';
const external = document.createElement("button");
external.className = "btn";
external.type = "submit";
external.name = "secondary";
external.value = "keep";
external.textContent = "External";
external.dataset.loadingText = "Saving...";
external.setAttribute("form", form.id);
document.body.append(form, external);
let submissions = 0;
form.addEventListener("submit", (event) => { submissions += 1; event.preventDefault(); });
form.requestSubmit(external);
const during = {
  submissions,
  submitting: form.dataset.submitting === "true",
  external_busy: external.getAttribute("aria-busy") === "true",
  external_text: external.textContent,
  input_busy: form.querySelector("input").getAttribute("aria-busy") === "true",
  input_text: form.querySelector("input").value,
  named_value: new FormData(form, external).get("secondary"),
  external_associated: Array.from(form.elements).includes(external),
  disabled: external.disabled || form.querySelector("input").disabled
};
form.requestSubmit(external);
const event = new Event("pageshow");
Object.defineProperty(event, "persisted", {value: true});
window.dispatchEvent(event);
return {
  ...during,
  submissions,
  restored: form.dataset.submitting !== "true" && !external.hasAttribute("aria-busy") && !form.querySelector("input").hasAttribute("aria-busy"),
  restored_label: external.textContent,
  width_property_gone: !external.style.getPropertyValue("--btn-hold-width") && !form.querySelector("input").style.getPropertyValue("--btn-hold-width")
};
})()`, &state)); err != nil {
		t.Fatalf("exercise shared submit behavior: %v", err)
	}
	if state.Submissions != 1 || !state.Submitting || !state.ExternalBusy || state.ExternalText != "Saving..." || !state.InputBusy || state.InputText != "Sending..." || state.NamedValue != "keep" || !state.ExternalAssociated || state.Disabled || !state.Restored || state.RestoredLabel != "External" || !state.WidthPropertyGone {
		t.Fatalf("submit state = %#v, want one guarded submission, associated and input submit controls visibly busy without disabling, preserved named value, and restored ready controls", state)
	}
}

func TestSpeedGaugeAnimationDoesNotWriteInlineStyles(t *testing.T) {
	tab, _ := newBrowser(t, false)
	if err := navigateAndWaitForPath(tab, browserURL+"/", "/"); err != nil {
		t.Fatalf("open the speed-test page: %v", err)
	}
	var state struct {
		GaugeStyle    bool `json:"gauge_style"`
		ProgressStyle bool `json:"progress_style"`
	}
	if err := chromedp.Run(tab, chromedp.Evaluate(`(() => ({
  gauge_style: document.querySelector("#gaugeArc")?.hasAttribute("style") ?? false,
  progress_style: document.querySelector("#progressFill")?.hasAttribute("style") ?? false
}))()`, &state)); err != nil {
		t.Fatalf("inspect speed-test animation markup: %v", err)
	}
	if state.GaugeStyle || state.ProgressStyle {
		t.Fatalf("speed-test animation wrote inline styles: %#v", state)
	}
}

func TestMobileNavigationDrawerOpensAndCloses(t *testing.T) {
	tab, _ := newBrowserWithTimeout(t, false, 2*time.Minute)
	if err := navigateAndWaitForPath(tab, browserURL+"/", "/"); err != nil {
		t.Fatalf("open homepage: %v", err)
	}
	var state struct {
		OpenDisplay    string  `json:"open_display"`
		OpenHeight     float64 `json:"open_height"`
		OpenVisibility string  `json:"open_visibility"`
		ClosedDisplay  string  `json:"closed_display"`
		ClosedVisible  string  `json:"closed_visibility"`
		Checked        bool    `json:"checked"`
		BodyOverflow   string  `json:"body_overflow"`
	}
	if err := chromedp.Run(tab,
		emulation.SetDeviceMetricsOverride(320, 640, 1, false),
		chromedp.Evaluate(`(async () => {
const toggle = document.querySelector("#nav-toggle");
const label = document.querySelector(".nav-toggle");
const drawer = document.querySelector("#nav-panel");
toggle.checked = false;
label.click();
const openDisplay = getComputedStyle(drawer).display;
const openHeight = drawer.getBoundingClientRect().height;
const openVisibility = getComputedStyle(drawer).visibility;
const bodyOverflow = getComputedStyle(document.body).overflow;
label.click();
await new Promise((resolve) => setTimeout(resolve, 350));
return {open_display: openDisplay, open_height: openHeight, open_visibility: openVisibility, closed_display: getComputedStyle(drawer).display, closed_visibility: getComputedStyle(drawer).visibility, checked: toggle.checked, body_overflow: bodyOverflow};
})()`, &state, func(params *runtime.EvaluateParams) *runtime.EvaluateParams {
			return params.WithAwaitPromise(true)
		}),
	); err != nil {
		t.Fatalf("open and close the mobile navigation drawer: %v", err)
	}
	if state.OpenDisplay != "grid" || state.OpenHeight != 640 || state.OpenVisibility != "visible" || state.ClosedDisplay != "grid" || state.ClosedVisible != "hidden" || state.Checked || state.BodyOverflow != "hidden" {
		t.Fatalf("mobile drawer state = %#v, want a viewport-sized visible open drawer, a clipped hidden closed drawer, and page scroll locked while open", state)
	}
	var desktopState struct {
		ToggleDisplay string `json:"toggle_display"`
		DrawerDisplay string `json:"drawer_display"`
	}
	if err := chromedp.Run(tab,
		emulation.SetDeviceMetricsOverride(768, 640, 1, false),
		chromedp.Evaluate(`(() => ({toggle_display: getComputedStyle(document.querySelector(".nav-toggle")).display, drawer_display: getComputedStyle(document.querySelector("#nav-panel")).display}))()`, &desktopState),
	); err != nil {
		t.Fatalf("check desktop navigation baseline: %v", err)
	}
	if desktopState.ToggleDisplay != "none" || desktopState.DrawerDisplay != "none" {
		t.Fatalf("desktop navigation state = %#v, want inline navigation without hamburger drawer at 768px", desktopState)
	}
	var keyboardState struct {
		FocusedInside   bool `json:"focused_inside"`
		PanelActive     bool `json:"panel_active"`
		PanelInert      bool `json:"panel_inert"`
		MainInert       bool `json:"main_inert"`
		ForwardWrapped  bool `json:"forward_wrapped"`
		BackwardWrapped bool `json:"backward_wrapped"`
		EscapeClosed    bool `json:"escape_closed"`
		FocusReturned   bool `json:"focus_returned"`
	}
	if err := chromedp.Run(tab,
		emulation.SetDeviceMetricsOverride(375, 812, 1, false),
		chromedp.Evaluate(`(() => {
const toggle = document.querySelector("#nav-toggle");
const label = document.querySelector(".nav-toggle");
const panel = document.querySelector("#nav-panel");
const main = document.querySelector("#main-content");
const focusable = Array.from(panel.querySelectorAll('a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])')).filter((element) => element.getClientRects().length > 0);
if (focusable.length < 2) { throw new Error("drawer needs at least two keyboard targets"); }
toggle.checked = false;
label.click();
const focusedInside = panel.contains(document.activeElement);
const panelActive = !panel.inert;
const mainInert = main.inert;
focusable[focusable.length - 1].focus();
document.dispatchEvent(new KeyboardEvent("keydown", {key: "Tab", bubbles: true}));
const forwardWrapped = document.activeElement === focusable[0];
focusable[0].focus();
document.dispatchEvent(new KeyboardEvent("keydown", {key: "Tab", shiftKey: true, bubbles: true}));
const backwardWrapped = document.activeElement === focusable[focusable.length - 1];
document.dispatchEvent(new KeyboardEvent("keydown", {key: "Escape", bubbles: true}));
return {focused_inside: focusedInside, panel_active: panelActive, panel_inert: panel.inert, main_inert: mainInert, forward_wrapped: forwardWrapped, backward_wrapped: backwardWrapped, escape_closed: !toggle.checked, focus_returned: document.activeElement === toggle};
})()`, &keyboardState),
	); err != nil {
		t.Fatalf("check mobile navigation keyboard behavior: %v", err)
	}
	if !keyboardState.FocusedInside || !keyboardState.PanelActive || !keyboardState.PanelInert || !keyboardState.MainInert || !keyboardState.ForwardWrapped || !keyboardState.BackwardWrapped || !keyboardState.EscapeClosed || !keyboardState.FocusReturned {
		t.Fatalf("mobile navigation keyboard state = %#v, want panel inertness outside its open state, background inertness, focus wrapping, Escape close, and focus restoration", keyboardState)
	}
	var overflowState struct {
		Collapsed     bool   `json:"collapsed"`
		ToggleDisplay string `json:"toggle_display"`
	}
	if err := chromedp.Run(tab,
		emulation.SetDeviceMetricsOverride(768, 640, 1, false),
		chromedp.Evaluate(`(async () => {
const nav = document.querySelector(".nav-links");
const links = Array.from(nav.querySelectorAll("a"));
nav.style.width = "10px";
nav.style.flex = "0 0 10px";
links.forEach((link) => { link.style.flex = "0 0 100px"; });
window.dispatchEvent(new Event("resize"));
await new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve)));
return {collapsed: document.documentElement.classList.contains("nav-collapsed"), toggle_display: getComputedStyle(document.querySelector(".nav-toggle")).display};
})()`, &overflowState, func(params *runtime.EvaluateParams) *runtime.EvaluateParams {
			return params.WithAwaitPromise(true)
		}),
	); err != nil {
		t.Fatalf("check wide navigation overflow enhancement: %v", err)
	}
	if !overflowState.Collapsed || overflowState.ToggleDisplay == "none" {
		t.Fatalf("wide navigation overflow state = %#v, want nav-collapsed and a visible hamburger", overflowState)
	}
	var singleLinkState struct {
		Visible bool `json:"visible"`
		Toggle  bool `json:"toggle"`
		Panel   bool `json:"panel"`
	}
	if err := chromedp.Run(tab,
		emulation.SetDeviceMetricsOverride(375, 812, 1, false),
		chromedp.Evaluate(`(() => {
document.querySelector(".nav-checkbox").remove();
document.querySelector(".nav-toggle").remove();
document.querySelector(".nav-panel").remove();
document.querySelector(".nav-overlay").remove();
const nav = document.querySelector(".nav-links");
Array.from(nav.querySelectorAll("a")).slice(1).forEach((link) => link.remove());
return {visible: getComputedStyle(nav).display !== "none", toggle: Boolean(document.querySelector(".nav-toggle")), panel: Boolean(document.querySelector(".nav-panel"))};
})()`, &singleLinkState),
	); err != nil {
		t.Fatalf("check one-link mobile navigation: %v", err)
	}
	if !singleLinkState.Visible || singleLinkState.Toggle || singleLinkState.Panel {
		t.Fatalf("one-link mobile navigation state = %#v, want the lone link visible without drawer controls", singleLinkState)
	}
}

func TestMobileNavigationDrawerWorksWithoutJavaScript(t *testing.T) {
	tab, _ := newBrowserWithTimeout(t, false, 2*time.Minute)
	if err := chromedp.Run(tab,
		emulation.SetDeviceMetricsOverride(375, 812, 1, false),
		chromedp.Navigate(browserURL+"/"),
		chromedp.WaitReady("body"),
		emulation.SetScriptExecutionDisabled(true),
		chromedp.Click(".nav-toggle"),
	); err != nil {
		t.Fatalf("open the mobile drawer with JavaScript disabled: %v", err)
	}
	var state struct {
		Open       bool `json:"open"`
		Overlay    bool `json:"overlay"`
		Closed     bool `json:"closed"`
		NoOverflow bool `json:"no_overflow"`
	}
	if err := chromedp.Run(tab,
		chromedp.Evaluate(`(() => {
const checkbox = document.querySelector(".nav-checkbox");
const panel = document.querySelector(".nav-panel");
const overlay = document.querySelector(".nav-overlay");
const open = checkbox.checked && getComputedStyle(panel).visibility === "visible";
const overlayVisible = getComputedStyle(overlay).display !== "none";
overlay.click();
return {open, overlay: overlayVisible, closed: !checkbox.checked, no_overflow: document.documentElement.scrollWidth <= document.documentElement.clientWidth};
})()`, &state),
	); err != nil {
		t.Fatalf("read the JavaScript-free drawer state: %v", err)
	}
	if !state.Open || !state.Overlay || !state.Closed || !state.NoOverflow {
		t.Fatalf("JavaScript-free drawer state = %#v, want CSS open, scrim close, and no horizontal overflow", state)
	}
}

type axeViolation struct {
	ID     string `json:"id"`
	Impact string `json:"impact"`
	Help   string `json:"help"`
	Nodes  []struct {
		Target         []string `json:"target"`
		FailureSummary string   `json:"failureSummary"`
	} `json:"nodes"`
}

func TestRegisteredPagesMeetAccessibilityAndLayoutContract(t *testing.T) {
	if got := regexp.MustCompile(`axe.version="([^"]+)"`).FindStringSubmatch(axeCore); len(got) != 2 || got[1] != axeCoreVersion {
		t.Fatalf("vendored axe-core version is not pinned to %s", axeCoreVersion)
	}
	if got := fmt.Sprintf("%x", sha256Bytes([]byte(axeCore))); got != axeCoreSHA256 {
		t.Fatal("vendored axe-core checksum differs from the pinned release")
	}

	adminPages := readAdminPageInventory(t)
	userPages := readUserPageInventory(t)
	publicPages := readSitemapPageInventory(t)
	pageFilter := strings.TrimSpace(os.Getenv("CASSPEED_E2E_PAGE_FILTER"))
	includeAgentDetails := pageFilter == "" || strings.Contains(pageFilter, "{id}")
	shardIndexes, shardCount := e2ePageShards(t)
	viewports := []struct{ width, height int }{
		{320, 640}, {375, 812}, {390, 844}, {639, 800}, {640, 800},
		{767, 900}, {768, 1024}, {820, 1180}, {1023, 900}, {1024, 768},
		{1279, 900}, {1280, 800}, {1440, 900}, {1920, 1080},
	}

	tab, issues := newBrowserWithTimeout(t, false, 90*time.Minute)
	if err := loginWithBrowser(tab, adminUser, adminPassword); err != nil {
		t.Fatalf("log in before page conformance pass: %v", err)
	}
	var adminAgentDetailPath string
	if includeAgentDetails {
		if err := navigateAndWaitForPath(tab, browserURL+"/server/administration/agents/add", "/server/administration/agents/add"); err != nil {
			t.Fatalf("open admin agent enrollment before page conformance: %v", err)
		}
		adminAgentName := "e2e-layout-admin-" + strconv.FormatInt(time.Now().UTC().UnixNano(), 10)
		if err := chromedp.Run(tab,
			chromedp.SendKeys("#agent-name", adminAgentName),
			chromedp.Click("form[action='/server/administration/agents/add'] button[type='submit']"),
			chromedp.WaitVisible("pre code"),
		); err != nil {
			t.Fatalf("enroll admin agent for page conformance: %v", err)
		}
		var enrollment string
		if err := chromedp.Run(tab, chromedp.Evaluate("document.body.innerText", &enrollment)); err != nil {
			t.Fatalf("read admin agent enrollment for page conformance: %v", err)
		}
		token := agentEnrollmentToken.FindString(enrollment)
		if token == "" {
			t.Fatal("admin agent enrollment omitted its one-time credential")
		}
		id := registerE2EAgent(t, token, "/api/v1/server/administration/agents/register", adminAgentName)
		adminAgentDetailPath = "/server/administration/agents/" + id
	}
	pagePaths := append([]string{"/debug/components"}, publicPages...)
	pagePaths = append(pagePaths, adminPages...)
	pagePaths = append(pagePaths, "/server/administration/agents/add")
	if adminAgentDetailPath != "" {
		pagePaths = append(pagePaths, adminAgentDetailPath)
	}
	knownPagePaths := append(append([]string(nil), pagePaths...), userPages...)
	knownPagePaths = append(knownPagePaths, "/users/agents")
	pagePaths = selectPageShards(pagePaths, shardIndexes, shardCount)
	if pageFilter != "" {
		var err error
		pagePaths, err = filterPagePathsForAudience(pagePaths, pageFilter, knownPagePaths)
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range pagePaths {
		if path == "/server/administration/setup" || strings.Contains(path, "/billing") || strings.Contains(path, "{provider}") || strings.Contains(path, "{node}") || strings.Contains(path, "{tracking_id}") {
			continue
		}
		for _, theme := range []string{"dark", "light"} {
			for _, viewport := range viewports {
				viewport := viewport
				t.Run(fmt.Sprintf("%s/%s/%dx%d", path, theme, viewport.width, viewport.height), func(t *testing.T) {
					graphQLDocs := path == "/server/docs/graphql"
					if graphQLDocs {
						if err := chromedp.Run(tab, emulation.SetScriptExecutionDisabled(true)); err != nil {
							t.Fatal(err)
						}
					}
					if path == "/debug/components" {
						if err := chromedp.Run(tab, network.SetExtraHTTPHeaders(network.Headers{"Authorization": "Bearer " + operatorToken})); err != nil {
							t.Fatal(err)
						}
					}
					if err := chromedp.Run(tab, emulation.SetDeviceMetricsOverride(int64(viewport.width), int64(viewport.height), 1, false)); err != nil {
						t.Fatal(err)
					}
					if err := navigateAndWaitForPath(tab, browserURL+path, path); err != nil {
						t.Fatalf("open registered page: %v", err)
					}
					if graphQLDocs {
						if err := chromedp.Run(tab, emulation.SetScriptExecutionDisabled(false)); err != nil {
							t.Fatal(err)
						}
					}
					if err := chromedp.Run(tab, chromedp.Evaluate("document.documentElement.setAttribute('data-theme', '"+theme+"')", nil)); err != nil {
						t.Fatal(err)
					}
					if err := chromedp.Run(tab, chromedp.Sleep(200*time.Millisecond)); err != nil {
						t.Fatal(err)
					}
					checkPageConformance(t, tab)
				})
			}
		}
	}
	var userIssues *browserIssueLog
	if includeAgentDetails {
		userTab, issues := newBrowserWithTimeout(t, false, 25*time.Minute)
		userIssues = issues
		if err := navigateAndWaitForPath(userTab, browserURL+"/server/auth/register", "/server/auth/register"); err != nil {
			t.Fatalf("open user registration page: %v", err)
		}
		registrationContext, cancelRegistration := context.WithTimeout(userTab, 30*time.Second)
		if err := chromedp.Run(registrationContext,
			chromedp.WaitVisible("#register-username"),
			chromedp.SendKeys("#register-username", "e2e-layout-user"),
			chromedp.SendKeys("#register-email", "e2e-layout-user@example.test"),
			chromedp.SendKeys("#register-password", "E2E-Layout-User-Password-9283!"),
			chromedp.Click("form[action='/server/auth/register'] button[type='submit']"),
			waitForPath("/server/auth/login"),
		); err != nil {
			cancelRegistration()
			t.Fatalf("register the conformance user: %v", err)
		}
		cancelRegistration()
		if err := loginUserWithBrowser(userTab, "e2e-layout-user", "E2E-Layout-User-Password-9283!"); err != nil {
			t.Fatalf("log in conformance user: %v", err)
		}
		var notificationResponse struct {
			Status int    `json:"status"`
			Body   string `json:"body"`
		}
		if err := chromedp.Run(userTab, chromedp.Evaluate(`(async () => {
const response = await fetch("/users/notifications?limit=5", {credentials: "same-origin", headers: {Accept: "application/json"}});
return {status: response.status, body: await response.text()};
	})()`, &notificationResponse, func(params *runtime.EvaluateParams) *runtime.EvaluateParams {
			return params.WithAwaitPromise(true)
		})); err != nil {
			t.Fatalf("request cookie-authenticated notification polling response: %v", err)
		}
		if notificationResponse.Status != http.StatusOK {
			t.Fatalf("cookie-authenticated notification polling returned %d: %s", notificationResponse.Status, notificationResponse.Body)
		}
		if err := navigateAndWaitForPath(userTab, browserURL+"/users/agents", "/users/agents"); err != nil {
			t.Fatalf("open user agent enrollment before page conformance: %v", err)
		}
		if err := chromedp.Run(userTab,
			chromedp.SendKeys("#agent-name", "e2e-layout-agent"),
			chromedp.Click("form[action='/users/agents'] button[type='submit']"),
			chromedp.WaitVisible("pre code"),
		); err != nil {
			t.Fatalf("enroll user agent for page conformance: %v", err)
		}
		var userEnrollment string
		if err := chromedp.Run(userTab, chromedp.Evaluate("document.body.innerText", &userEnrollment)); err != nil {
			t.Fatalf("read user agent enrollment for page conformance: %v", err)
		}
		userToken := agentEnrollmentToken.FindString(userEnrollment)
		if userToken == "" {
			t.Fatal("user agent enrollment omitted its one-time credential")
		}
		userAgentID := registerE2EAgent(t, userToken, "/api/v1/users/agents/register", "e2e-layout-agent")
		userPages = append(userPages, "/users/agents", "/users/agents/"+userAgentID)
		userPages = selectPageShards(userPages, shardIndexes, shardCount)
		if pageFilter != "" {
			var err error
			userPages, err = filterPagePathsForAudience(userPages, pageFilter, knownPagePaths)
			if err != nil {
				t.Fatal(err)
			}
		}
		for _, path := range userPages {
			for _, theme := range []string{"dark", "light"} {
				for _, viewport := range viewports {
					viewport := viewport
					t.Run(fmt.Sprintf("%s/%s/%dx%d", path, theme, viewport.width, viewport.height), func(t *testing.T) {
						if err := chromedp.Run(userTab, emulation.SetDeviceMetricsOverride(int64(viewport.width), int64(viewport.height), 1, false)); err != nil {
							t.Fatal(err)
						}
						if err := navigateAndWaitForPath(userTab, browserURL+path, path); err != nil {
							t.Fatalf("open registered user page: %v", err)
						}
						if err := chromedp.Run(userTab, chromedp.Evaluate("document.documentElement.setAttribute('data-theme', '"+theme+"')", nil)); err != nil {
							t.Fatal(err)
						}
						if err := chromedp.Run(userTab, chromedp.Sleep(200*time.Millisecond)); err != nil {
							t.Fatal(err)
						}
						checkPageConformance(t, userTab)
					})
				}
			}
		}
	}

	var errorIssues *browserIssueLog
	if pageFilter == "" {
		errorTab, issues := newBrowserWithTimeout(t, false, 25*time.Minute)
		errorIssues = issues
		if hasPageShard(shardIndexes, 0) {
			for _, path := range []string{"/missing-page-for-e2e", "/debug/error500"} {
				for _, theme := range []string{"dark", "light"} {
					for _, viewport := range viewports {
						viewport := viewport
						t.Run(fmt.Sprintf("error/%s/%s/%dx%d", path, theme, viewport.width, viewport.height), func(t *testing.T) {
							if path == "/debug/error500" {
								if err := chromedp.Run(errorTab, chromedp.ActionFunc(func(ctx context.Context) error {
									return network.SetExtraHTTPHeaders(network.Headers{"Authorization": "Bearer " + operatorToken}).Do(ctx)
								})); err != nil {
									t.Fatal(err)
								}
							}
							if err := chromedp.Run(errorTab, emulation.SetDeviceMetricsOverride(int64(viewport.width), int64(viewport.height), 1, false)); err != nil {
								t.Fatalf("set error-page viewport: %v", err)
							}
							if err := navigateAndWaitForPath(errorTab, browserURL+path, path); err != nil {
								t.Fatalf("open error page: %v", err)
							}
							if err := chromedp.Run(errorTab, chromedp.Evaluate("document.documentElement.setAttribute('data-theme', '"+theme+"')", nil)); err != nil {
								t.Fatalf("set error-page theme: %v", err)
							}
							if err := chromedp.Run(errorTab, chromedp.Sleep(200*time.Millisecond)); err != nil {
								t.Fatal(err)
							}
							checkPageConformance(t, errorTab)
						})
					}
				}
			}
		}
	}
	if browserIssues := issues.snapshot(); len(browserIssues) != 0 {
		t.Errorf("browser emitted console or network issues during page conformance: %s", strings.Join(browserIssues, "; "))
	}
	if userIssues != nil {
		if browserIssues := userIssues.snapshot(); len(browserIssues) != 0 {
			t.Errorf("user pages emitted console or network issues during conformance: %s", strings.Join(browserIssues, "; "))
		}
	}
	if errorIssues != nil {
		if browserIssues := errorIssues.snapshot(); len(browserIssues) != 0 {
			t.Errorf("error pages emitted console or network issues during conformance: %s", strings.Join(browserIssues, "; "))
		}
	}
}

func filterPagePaths(paths []string, requested string) ([]string, error) {
	wanted := make(map[string]struct{})
	for _, path := range strings.Split(requested, ",") {
		path = strings.TrimSpace(path)
		if path == "" || !strings.HasPrefix(path, "/") {
			return nil, fmt.Errorf("invalid E2E page filter path %q", path)
		}
		wanted[path] = struct{}{}
	}
	selected := make([]string, 0, len(wanted))
	matched := make(map[string]struct{}, len(wanted))
	for _, path := range paths {
		for pattern := range wanted {
			if pagePathMatches(pattern, path) {
				selected = append(selected, path)
				matched[pattern] = struct{}{}
			}
		}
	}
	for pattern := range matched {
		delete(wanted, pattern)
	}
	for pattern := range wanted {
		if strings.HasSuffix(pattern, "*") || strings.HasSuffix(pattern, "{id}") {
			delete(wanted, pattern)
		}
	}
	if len(wanted) != 0 {
		missing := make([]string, 0, len(wanted))
		for path := range wanted {
			missing = append(missing, path)
		}
		sort.Strings(missing)
		return nil, fmt.Errorf("E2E page filter paths are not in the selected shard: %s", strings.Join(missing, ", "))
	}
	return selected, nil
}

func filterPagePathsForAudience(paths []string, requested string, allPaths []string) ([]string, error) {
	patterns := strings.Split(requested, ",")
	localPatterns := make([]string, 0, len(patterns))
	for _, pattern := range patterns {
		pattern = strings.TrimSpace(pattern)
		matchesCurrent := false
		matchesAny := false
		for _, path := range paths {
			if pagePathMatches(pattern, path) {
				matchesCurrent = true
				matchesAny = true
			}
		}
		for _, path := range allPaths {
			if pagePathMatches(pattern, path) {
				matchesAny = true
			}
		}
		if matchesCurrent || !matchesAny || strings.HasSuffix(pattern, "*") || strings.HasSuffix(pattern, "{id}") {
			localPatterns = append(localPatterns, pattern)
		}
	}
	if len(localPatterns) == 0 {
		return nil, nil
	}
	return filterPagePaths(paths, strings.Join(localPatterns, ","))
}

func pagePathMatches(pattern, path string) bool {
	prefix := strings.TrimSuffix(strings.TrimSuffix(pattern, "*"), "{id}")
	remainder := strings.TrimPrefix(path, prefix)
	wildcardMatch := strings.HasSuffix(pattern, "*") && strings.HasPrefix(path, prefix)
	idMatch := strings.HasSuffix(pattern, "{id}") && strings.HasPrefix(path, prefix) && isUUIDPathSegment(remainder)
	return pattern == path || wildcardMatch || idMatch
}

func isUUIDPathSegment(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}
	for index, char := range value {
		if index == 8 || index == 13 || index == 18 || index == 23 {
			continue
		}
		if (char < '0' || char > '9') && (char < 'a' || char > 'f') && (char < 'A' || char > 'F') {
			return false
		}
	}
	return true
}

func TestFilterPagePathsSelectsRequestedRoutes(t *testing.T) {
	paths, err := filterPagePaths([]string{"/server/help", "/server/docs/swagger", "/server/about"}, "/server/docs/swagger, /server/help")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"/server/help", "/server/docs/swagger"}; !reflect.DeepEqual(paths, want) {
		t.Fatalf("filtered page paths = %#v, want %#v", paths, want)
	}
	if _, err := filterPagePaths([]string{"/server/help"}, "/server/docs/swagger"); err == nil {
		t.Fatal("filter for a route outside the selected shard succeeded")
	}
}

func TestFilterPagePathsSupportsMultipleAudiences(t *testing.T) {
	allPaths := []string{"/server/administration/agents", "/server/administration/agents/00000000-0000-4000-8000-000000000001", "/users/agents", "/users/agents/00000000-0000-4000-8000-000000000002"}
	requested := "/server/administration/agents,/server/administration/agents/{id},/users/agents,/users/agents/{id}"
	adminPaths, err := filterPagePathsForAudience(allPaths[:2], requested, allPaths)
	if err != nil {
		t.Fatal(err)
	}
	if want := allPaths[:2]; !reflect.DeepEqual(adminPaths, want) {
		t.Fatalf("filtered admin paths = %#v, want %#v", adminPaths, want)
	}
	userPaths, err := filterPagePathsForAudience(allPaths[2:], requested, allPaths)
	if err != nil {
		t.Fatal(err)
	}
	if want := allPaths[2:]; !reflect.DeepEqual(userPaths, want) {
		t.Fatalf("filtered user paths = %#v, want %#v", userPaths, want)
	}
	if _, err := filterPagePathsForAudience(allPaths[:2], "/server/missing", allPaths); err == nil {
		t.Fatal("filter for an unknown route succeeded")
	}
}

func hasPageShard(indexes []int, wanted int) bool {
	for _, index := range indexes {
		if index == wanted {
			return true
		}
	}
	return false
}

func e2ePageShards(t *testing.T) ([]int, int) {
	t.Helper()
	value := strings.TrimSpace(os.Getenv("CASSPEED_E2E_PAGE_SHARD"))
	if value == "" {
		return []int{0}, 1
	}
	var indexes []int
	count := 0
	seen := make(map[int]struct{})
	for _, shard := range strings.Split(value, ",") {
		indexValue, countValue, ok := strings.Cut(strings.TrimSpace(shard), "/")
		if !ok {
			t.Fatalf("invalid E2E page shard %q; expected INDEX/COUNT entries separated by commas", value)
		}
		index, indexErr := strconv.Atoi(indexValue)
		shardCount, countErr := strconv.Atoi(countValue)
		if indexErr != nil || countErr != nil || shardCount < 1 || index < 1 || index > shardCount || count != 0 && shardCount != count {
			t.Fatalf("invalid E2E page shard %q; every entry must use the same count and satisfy 1 <= INDEX <= COUNT", value)
		}
		count = shardCount
		if _, duplicate := seen[index-1]; duplicate {
			t.Fatalf("invalid E2E page shard %q; duplicate index %d", value, index)
		}
		seen[index-1] = struct{}{}
		indexes = append(indexes, index-1)
	}
	return indexes, count
}

func selectPageShards(paths []string, indexes []int, count int) []string {
	if count <= 1 {
		return paths
	}
	selectedIndexes := make(map[int]struct{}, len(indexes))
	for _, index := range indexes {
		selectedIndexes[index] = struct{}{}
	}
	selected := make([]string, 0, (len(paths)+count-1)/count)
	for pathIndex, path := range paths {
		if _, include := selectedIndexes[pathIndex%count]; include {
			selected = append(selected, path)
		}
	}
	return selected
}

func TestSelectPageShardsIncludesEverySelectedIndex(t *testing.T) {
	paths := []string{"page-1", "page-2", "page-3", "page-4", "page-5", "page-6"}
	got := selectPageShards(paths, []int{0, 2}, 3)
	want := []string{"page-1", "page-3", "page-4", "page-6"}
	if !slices.Equal(got, want) {
		t.Fatalf("selectPageShards() = %v, want %v", got, want)
	}
}

func readAdminPageInventory(t *testing.T) []string {
	t.Helper()
	content, err := os.ReadFile(filepath.Join("..", "..", "AI.md"))
	if err != nil {
		t.Fatalf("read AI.md page inventory: %v", err)
	}
	lines := strings.Split(string(content), "\n")
	inside := false
	var paths []string
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "### Required Admin Pages" {
			inside = true
			continue
		}
		if inside && trimmed == "#### Admin downloads" {
			break
		}
		if inside && strings.HasPrefix(trimmed, "### ") {
			break
		}
		if !inside || !strings.HasPrefix(strings.TrimSpace(line), "|") || !strings.Contains(line, "| GET | ") {
			continue
		}
		columns := strings.Split(strings.Trim(strings.TrimSpace(line), "|"), "|")
		if len(columns) < 2 {
			continue
		}
		path := strings.TrimSpace(columns[0])
		if !strings.HasPrefix(path, "`/server/") {
			continue
		}
		path = strings.Trim(path, "`")
		path = strings.ReplaceAll(path, "{admin_path}", "administration")
		path = strings.ReplaceAll(path, "{admin_username}", adminUser)
		if strings.Contains(path, "{") {
			continue
		}
		paths = append(paths, path)
	}
	if len(paths) == 0 {
		t.Fatal("AI.md Required Admin Pages inventory yielded no routes")
	}
	return paths
}

func readUserPageInventory(t *testing.T) []string {
	t.Helper()
	content, err := os.ReadFile(filepath.Join("..", "..", "AI.md"))
	if err != nil {
		t.Fatalf("read AI.md user page inventory: %v", err)
	}
	lines := strings.Split(string(content), "\n")
	inside := false
	var paths []string
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "### Users (`/users/`)" {
			inside = true
			continue
		}
		if inside && strings.HasPrefix(trimmed, "### ") {
			break
		}
		if !inside || !strings.HasPrefix(trimmed, "|") {
			continue
		}
		columns := strings.Split(strings.Trim(trimmed, "|"), "|")
		if len(columns) < 1 {
			continue
		}
		path := strings.Trim(strings.TrimSpace(columns[0]), "`")
		if strings.HasPrefix(path, "/users") && !strings.Contains(path, "{") {
			paths = append(paths, path)
		}
	}
	if len(paths) == 0 {
		t.Fatal("AI.md Users page inventory yielded no routes")
	}
	return paths
}

func readSitemapPageInventory(t *testing.T) []string {
	t.Helper()
	response, err := (&http.Client{Timeout: 10 * time.Second}).Get(baseURL + "/sitemap.xml")
	if err != nil {
		t.Fatalf("load public page registry sitemap: %v", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("public page registry sitemap returned HTTP %d", response.StatusCode)
	}
	var sitemap struct {
		URLs []struct {
			Location string `xml:"loc"`
		} `xml:"url"`
	}
	if err := xml.NewDecoder(response.Body).Decode(&sitemap); err != nil {
		t.Fatalf("decode public page registry sitemap: %v", err)
	}
	base, err := url.Parse(baseURL)
	if err != nil {
		t.Fatalf("parse E2E origin: %v", err)
	}
	paths := make([]string, 0, len(sitemap.URLs))
	for _, entry := range sitemap.URLs {
		page, parseErr := url.Parse(entry.Location)
		if parseErr != nil || page.Host != base.Host || page.Path == "" {
			t.Errorf("sitemap contains an invalid or non-local page URL %q", entry.Location)
			continue
		}
		paths = append(paths, page.Path)
	}
	if len(paths) == 0 {
		t.Fatal("public page registry sitemap contains no pages")
	}
	return paths
}

func checkPageConformance(t *testing.T, tab context.Context) {
	t.Helper()
	t.Cleanup(func() {
		if t.Failed() {
			captureFailureArtifact(tab, t)
		}
	})
	var problems []string
	if err := chromedp.Run(tab, chromedp.Evaluate(`(() => {
const errors = [];
const width = window.innerWidth;
for (const form of document.forms) {
  if (form.method === "dialog") continue;
  if (!form.getAttribute("action")) {
    errors.push("form has no explicit action: method=" + form.method + " id=" + (form.id || ""));
  }
  if (form.method !== "get" && form.method !== "post") {
    errors.push("form has unsupported method: " + form.method + " id=" + (form.id || ""));
  }
  for (const button of form.elements) {
    if (button.type === "submit" && !button.dataset.loadingText?.trim()) {
      errors.push("submit control has no visible loading text: form=" + form.action + " button=" + (button.name || button.textContent.trim() || button.value));
    }
    if (button.matches("input[type=submit][name]")) {
      errors.push("named submit control must be a button: form=" + form.action + " name=" + button.name);
    }
  }
}
for (const button of document.querySelectorAll("button[type=submit][form], input[type=submit][form]")) {
  if (!document.getElementById(button.form?.id) || button.form.id !== button.getAttribute("form")) {
    errors.push("externally associated submit control has no matching form: " + button.outerHTML);
  }
}
if (document.documentElement.scrollWidth > width || document.body.scrollWidth > width) {
  const offenders = Array.from(document.body.querySelectorAll("*"))
    .map((element) => ({element, rect: element.getBoundingClientRect()}))
    .filter(({element, rect}) => rect.width > 0 && rect.right > width + 1 && getComputedStyle(element).position !== "fixed")
    .slice(0, 5)
    .map(({element, rect}) => {
      const chain = [];
      for (let current = element; current && chain.length < 8; current = current.parentElement) {
        const box = current.getBoundingClientRect();
        const style = getComputedStyle(current);
        chain.push(current.tagName.toLowerCase() + "." + String(current.className || "").trim().replace(/\\s+/g, ".") + ":width=" + Math.round(box.width) + ":right=" + Math.round(box.right) + ":overflow=" + style.overflowX + ":min=" + style.minWidth + ":contain=" + style.contain);
      }
      return chain.join("<");
    });
  errors.push("horizontal document overflow (document=" + document.documentElement.scrollWidth + ", body=" + document.body.scrollWidth + ", width=" + width + ", offenders=" + offenders.join(",") + ")");
}
const visible = (element) => {
  const rect = element.getBoundingClientRect();
  if (rect.width <= 0 || rect.height <= 0 || element.closest("[hidden], dialog:not([open]), [popover]:not(:popover-open)")) return false;
  for (let current = element; current; current = current.parentElement) {
    const style = getComputedStyle(current);
    if (style.display === "none" || style.visibility === "hidden" || Number(style.opacity) === 0 || /inset\(50%\)/.test(style.clipPath) || (current.matches("details") && !current.open && current !== element)) return false;
  }
  return true;
};
const navToggle = document.querySelector("#nav-toggle");
if (navToggle) navToggle.checked = false;
const elements = Array.from(document.querySelectorAll("body *")).filter(visible);
for (const element of elements) {
  const rect = element.getBoundingClientRect();
  const clipped = element.closest(".table-wrapper, .code-block, .CodeMirror-scroll, .CodeMirror-hscrollbar");
  if (!clipped || clipped === element) {
    if (rect.left < -1 || rect.right > width + 1) errors.push("element outside viewport: " + element.tagName + "#" + (element.id || "") + "." + (element.className || "") + " rect=" + JSON.stringify(rect.toJSON()));
  }
  if (element.matches("select") && element.options.length === 0) errors.push("empty select");
  if (element.matches("input:not([type=hidden]):not([type=submit]):not([type=button]):not([type=reset]), select, textarea")) {
    const label = element.labels && element.labels.length > 0 || element.getAttribute("aria-label") || element.getAttribute("aria-labelledby") || element.title;
    if (!label) errors.push("unlabeled control: " + (element.name || element.tagName));
  }
  if (element.matches("button, a[href], input[type=submit], input[type=button], [role=button], [tabindex]:not([tabindex='-1'])")) {
    const name = element.getAttribute("aria-label") || element.getAttribute("aria-labelledby") || element.innerText || element.value || element.title;
    if (!name || !name.trim()) errors.push("unnamed interactive element: " + element.tagName + " class=" + (element.className || "") + " href=" + (element.getAttribute("href") || ""));
    const size = width < 768 ? 44 : element.matches(".btn-sm, .input-sm, .toggle-sm") ? 24 : 44;
    const rect = element.getBoundingClientRect();
    if ((!element.matches(".skip-link") || element.matches(":focus")) && (rect.width + 0.5 < size || rect.height + 0.5 < size)) errors.push("undersized hit target: " + (element.className || element.tagName) + " href=" + (element.getAttribute("href") || "") + " (" + Math.round(rect.width) + "x" + Math.round(rect.height) + ", min=" + getComputedStyle(element).minHeight + ", display=" + getComputedStyle(element).display + ", parent=" + (element.parentElement.className || element.parentElement.tagName) + ")");
  }
}
const skipLink = document.querySelector(".skip-link");
if (skipLink) {
  skipLink.focus();
  const rect = skipLink.getBoundingClientRect();
  if (rect.width + 0.5 < 44 || rect.height + 0.5 < 44) errors.push("focused skip link is undersized (" + Math.round(rect.width) + "x" + Math.round(rect.height) + ")");
  skipLink.blur();
}
for (const part of document.querySelectorAll(".toggle-track, .tile, .segmented-option")) {
  if (!visible(part)) continue;
  const rect = part.getBoundingClientRect();
  const parent = part.parentElement && part.parentElement.getBoundingClientRect();
  if (rect.width <= 0 || rect.height <= 0) errors.push("zero-size custom control: " + part.className);
  if (parent && (rect.left < parent.left - 1 || rect.right > parent.right + 1 || rect.top < parent.top - 1 || rect.bottom > parent.bottom + 1)) errors.push("custom control outside its container: " + part.className);
}
const text = document.body.innerText || "";
if (/\b(?:coming soon|feature\s+1|no raw keys or placeholders)\b/i.test(text)) errors.push("placeholder text visible");
for (const line of text.split(/\n+/).map((value) => value.trim())) {
  if (line.length < 80 && /^[a-z][a-z0-9_-]*(?:\.[a-z][a-z0-9_-]*){2,}$/.test(line)) errors.push("raw translation/config key visible: " + line);
}
const drawer = document.querySelector("#nav-panel");
const drawerLabel = document.querySelector(".nav-toggle");
if (width < 768 && drawer && drawerLabel && navToggle) {
  navToggle.checked = true;
  const style = getComputedStyle(drawer);
  const rect = drawer.getBoundingClientRect();
  if (style.display === "none" || Math.abs(rect.height - window.innerHeight) > 2) errors.push("open nav drawer does not cover viewport height");
  const navCount = document.querySelectorAll(".nav-links a").length;
  if (navCount && document.querySelectorAll("#nav-panel a").length !== navCount) errors.push("nav drawer link set is incomplete");
  drawerLabel.click();
  navToggle.checked = false;
  if (navToggle.checked) errors.push("nav drawer checkbox remained checked after closing");
}
const overlappingCandidates = elements
  .filter((element) => element.matches("a[href], button, input, select, textarea, [role=button]") || Array.from(element.childNodes).some((node) => node.nodeType === Node.TEXT_NODE && node.textContent.trim()))
  .filter((element) => !element.closest("#nav-panel, .nav-overlay"))
  .filter((element) => !element.closest(".toast-container, .site-banner"))
  .filter((element) => !element.closest(".CodeMirror"))
  .filter((element) => !element.closest("[hidden], [aria-hidden=true], dialog:not([open]), dialog[open], [popover]:not(:popover-open), [popover]:popover-open"))
  .filter((element) => getComputedStyle(element).position !== "fixed" && getComputedStyle(element).position !== "sticky")
  .flatMap((element) => Array.from(element.getClientRects()).map((rect) => ({element, rect})))
  .sort((a, b) => a.rect.top - b.rect.top);
for (let i = 0; i < overlappingCandidates.length; i++) {
  const a = overlappingCandidates[i];
  for (let j = i + 1; j < overlappingCandidates.length && overlappingCandidates[j].rect.top < a.rect.bottom - 2; j++) {
    const b = overlappingCandidates[j];
    if (a.element.contains(b.element) || b.element.contains(a.element)) continue;
    if (a.rect.left < b.rect.right - 2 && a.rect.right > b.rect.left + 2 && a.rect.top < b.rect.bottom - 2 && a.rect.bottom > b.rect.top + 2) {
      if (a.element.matches(".skip-link") || b.element.matches(".skip-link")) continue;
      errors.push("overlapping text/interactive boxes: " + a.element.tagName + "." + (a.element.className || "") + " href=" + (a.element.getAttribute("href") || "") + " rect=" + JSON.stringify(a.rect.toJSON()) + " and " + b.element.tagName + "." + (b.element.className || "") + " text=" + ((a.element.innerText || b.element.innerText || "").trim().slice(0, 48)) + " rect=" + JSON.stringify(b.rect.toJSON()));
      break;
    }
  }
}
const headings = Array.from(document.querySelectorAll("h1, h2, h3, h4, h5, h6")).filter(visible).map((heading) => heading.innerText.trim().toLowerCase()).filter(Boolean);
const duplicateHeadings = headings.filter((heading, index) => headings.indexOf(heading) !== index);
if (duplicateHeadings.length) errors.push("duplicate visible heading: " + Array.from(new Set(duplicateHeadings)).join(", "));
const blockSelector = ".section-card, .card, .btn-row, .button-row, .form-actions";
for (const parent of document.querySelectorAll("body *")) {
  const blocks = Array.from(parent.children).filter((element) => element.matches(blockSelector) && visible(element));
  for (let index = 1; index < blocks.length; index++) {
    const first = blocks[index - 1].getBoundingClientRect();
    const next = blocks[index].getBoundingClientRect();
    const verticalGap = next.top - first.bottom;
    const horizontalGap = next.left - first.right;
    const sameRow = first.top < next.bottom && first.bottom > next.top;
    if ((sameRow && horizontalGap <= 0) || (!sameRow && verticalGap <= 0)) {
      const parentStyle = getComputedStyle(parent);
      errors.push("adjacent card, section, or action row has no visible gap: " + blocks[index - 1].className + " and " + blocks[index].className + " parent=" + parent.tagName + "." + parent.className + " display=" + parentStyle.display + " gap=" + parentStyle.gap + " horizontal=" + horizontalGap + " vertical=" + verticalGap);
    }
  }
}
if (location.pathname === "/debug/components") {
  const gallery = document.querySelector("[data-component-gallery]");
  if (!gallery) errors.push("component gallery has no data-component-gallery root");
  const requiredStates = {
    button: ["default", "hover", "active", "focus-visible", "disabled", "loading"],
    link: ["default", "hover", "focus-visible", "current-page"],
    input: ["default", "hover", "focus", "invalid", "disabled", "read-only"],
    select: ["default", "hover", "focus", "invalid", "disabled", "read-only"],
    textarea: ["default", "hover", "focus", "invalid", "disabled", "read-only"],
    toggle: ["off", "on", "focus", "off-disabled", "on-disabled"],
    checkbox: ["off", "on", "focus", "off-disabled", "on-disabled", "indeterminate"],
    radio: ["off", "on", "focus", "off-disabled", "on-disabled"],
    check: ["off", "on", "focus", "off-disabled", "on-disabled", "indeterminate"],
    "form-group": ["default", "error", "success"],
    tile: ["default", "hover", "selected", "focus", "disabled"],
    badge: ["ok", "warning", "error", "info", "neutral"],
    status: ["ok", "warning", "error", "info", "neutral"],
    alert: ["info", "success", "warning", "error"],
    toast: ["info", "success", "warning", "error"],
    table: ["empty", "one-row", "many-rows", "sorted-column"],
    modal: ["open", "closing", "focus-trapped", "backdrop"],
    popover: ["open", "closing", "focus-trapped", "backdrop"],
    "hub-entry": ["default", "hover", "focus-visible"],
    navigation: ["default", "hover", "focus-visible", "current-page"],
    header: ["default"],
    footer: ["default"],
    "hub-list": ["default", "hover", "focus-visible"],
    "info-list": ["default"],
    "empty-state": ["default"],
    "site-banner": ["info", "warning", "error", "success"],
    icon: ["default"]
  };
  const requiredSizes = {
    button: ["sm", "lg", "xl"],
    input: ["sm", "lg"],
    select: ["sm", "lg"],
    textarea: ["sm", "lg"],
    toggle: ["sm", "lg"],
    tile: ["sm", "lg", "xl"],
    badge: ["sm", "lg"],
    table: ["sm"],
    "empty-state": ["lg", "xl"],
    icon: ["sm", "lg", "xl"]
  };
  const samples = Array.from((gallery || document).querySelectorAll("[data-component-example]"));
  const variants = new Set();
  for (const sample of samples) {
    const themeDirection = sample.closest("[data-theme][dir]");
    if (!themeDirection || !["dark", "light"].includes(themeDirection.getAttribute("data-theme")) || !["ltr", "rtl"].includes(themeDirection.getAttribute("dir"))) {
      errors.push("component example is missing a dark/light and ltr/rtl wrapper");
      continue;
    }
    const component = sample.getAttribute("data-component");
    const state = sample.getAttribute("data-state");
    if (!component || !state) {
      errors.push("component example is missing data-component or data-state");
      continue;
    }
    const size = sample.getAttribute("data-size") || "default";
    variants.add([component, state, size, themeDirection.getAttribute("data-theme"), themeDirection.getAttribute("dir")].join("|"));
  }
  for (const [component, states] of Object.entries(requiredStates)) {
    for (const state of states) {
      for (const theme of ["dark", "light"]) {
        for (const direction of ["ltr", "rtl"]) {
          for (const size of requiredSizes[component] || ["default"]) {
            if (!variants.has([component, state, size, theme, direction].join("|"))) errors.push("component matrix is missing " + component + "/" + state + "/" + size + "/" + theme + "/" + direction);
          }
        }
      }
    }
  }
  const sizeSelectors = [".btn-sm", ".btn-lg", ".btn-xl", ".input-sm", ".input-lg", ".toggle-sm", ".toggle-lg", ".badge-sm", ".badge-lg", ".tile-sm", ".tile-lg", ".tile-xl", ".data-table-sm", ".empty-state-lg", ".empty-state-xl", ".icon", ".icon-sm", ".icon-lg", ".icon-xl"];
  for (const selector of sizeSelectors) {
    const examples = Array.from(document.querySelectorAll(selector)).filter(visible);
    if (examples.length === 0) errors.push("component gallery is missing " + selector);
    for (const example of examples) {
      const height = example.getBoundingClientRect().height;
      if (height <= 0) errors.push("component gallery size has no rendered height: " + selector);
    }
  }
}
return errors;
})()`, &problems)); err != nil {
		t.Fatalf("evaluate layout contract: %v", err)
	}
	if err := chromedp.Run(tab,
		chromedp.Evaluate(`(() => {
const toggle = document.querySelector("#nav-toggle");
if (toggle) {
  toggle.checked = false;
  toggle.dispatchEvent(new Event("change", {bubbles: true}));
}
})()`, nil),
		chromedp.Sleep(50*time.Millisecond),
	); err != nil {
		t.Fatalf("close navigation drawer after layout check: %v", err)
	}
	for _, problem := range problems {
		t.Error(problem)
	}
	var axeResult []axeViolation
	if err := chromedp.Run(tab,
		chromedp.Evaluate(axeCore, nil),
		chromedp.Evaluate(`window.__casspeedAxeResult = null; window.axe.run(document, {runOnly: {type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]}}).then((result) => { window.__casspeedAxeResult = result.violations.map((violation) => ({id: violation.id, impact: violation.impact, help: violation.help, nodes: violation.nodes.map((node) => ({target: node.target, failureSummary: node.failureSummary}))})); });`, nil),
		chromedp.Poll("window.__casspeedAxeResult !== null", nil, chromedp.WithPollingInterval(50)),
		chromedp.Evaluate("window.__casspeedAxeResult", &axeResult),
	); err != nil {
		t.Fatalf("run axe-core %s: %v", axeCoreVersion, err)
	}
	var navigationColors string
	for _, violation := range axeResult {
		if violation.ID == "color-contrast" {
			if err := chromedp.Run(tab, chromedp.Evaluate(`(() => {
const sample = (selector) => {
  const element = document.querySelector(selector);
  if (!element) return null;
  const style = getComputedStyle(element);
  return {selector, color: style.color, background: style.backgroundColor, opacity: style.opacity};
};
return JSON.stringify({theme: document.documentElement.dataset.theme, className: document.documentElement.className, text: getComputedStyle(document.documentElement).getPropertyValue('--color-text').trim(), muted: getComputedStyle(document.documentElement).getPropertyValue('--color-muted').trim(), dashboard: sample('.admin-nav__standalone a'), active: sample('.admin-nav a.active'), footer: sample('.admin-nav__footer a')});
})()`, &navigationColors)); err != nil {
				t.Errorf("inspect page colors after contrast violation: %v", err)
			}
			break
		}
	}
	for _, violation := range axeResult {
		for _, node := range violation.Nodes {
			t.Errorf("axe %s (%s): %s at %v: %s %s", violation.ID, violation.Impact, violation.Help, node.Target, node.FailureSummary, navigationColors)
		}
	}
	var layoutShift float64
	if err := chromedp.Run(tab, chromedp.Evaluate(`(() => {
const entries = performance.getEntriesByType("layout-shift");
return entries.filter((entry) => !entry.hadRecentInput).reduce((sum, entry) => sum + entry.value, 0);
})()`, &layoutShift)); err != nil {
		t.Fatal(err)
	}
	if layoutShift >= 0.1 {
		t.Errorf("cumulative layout shift = %.4f, want < 0.1", layoutShift)
	}
}

func sha256Bytes(input []byte) [32]byte {
	return sha256.Sum256(input)
}
