package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/server/store"
	"golang.org/x/net/html"
)

type unavailableMaintenancePageStore struct {
	store.Store
}

func (unavailableMaintenancePageStore) Ping(context.Context) error {
	return errors.New("database unavailable")
}

func TestAdminNetworkSecurityPagesRender(t *testing.T) {
	server := newRouteDriftServer(t)
	tests := []struct {
		name    string
		path    string
		handler http.HandlerFunc
	}{
		{name: "firewall", path: "/server/administration/security/firewall", handler: server.handleAdminFirewallPage},
		{name: "blocked IPs", path: "/server/administration/security/blocked-ips", handler: server.handleAdminBlockedIPsPage},
		{name: "allowlist", path: "/server/administration/security/allowlist", handler: server.handleAdminAllowlistPage},
		{name: "locked accounts", path: "/server/administration/security/locked-accounts", handler: server.handleAdminLockedAccountsPage},
		{name: "maintenance", path: "/server/administration/maintenance", handler: server.handleAdminMaintenancePage},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "http://casspeed.test"+test.path, nil)
			response := httptest.NewRecorder()
			test.handler(response, request)
			if response.Code != http.StatusOK {
				t.Fatalf("GET %s returned %d: %s", test.path, response.Code, response.Body.String())
			}
			body := response.Body.String()
			if !strings.Contains(body, `<main id="main-content"`) || !strings.Contains(body, `class="section-card"`) || !strings.Contains(body, `<h1`) {
				t.Fatalf("GET %s did not render admin shell and labelled page content", test.path)
			}
			if strings.Contains(body, `href="/server/administration/security/../../`) {
				t.Fatalf("GET %s rendered a traversal-shaped navigation link", test.path)
			}
		})
	}
}

func TestMaintenanceDiagnosticsUsesAdminShellWithoutDatabaseSession(t *testing.T) {
	server := newRouteDriftServer(t)
	server.Config.Server.Contact.Admin.Email = ""
	server.healthSnapshot = healthResponse{
		Status: "maintenance",
		Maintenance: &healthMaintenance{
			Reason:  "database_connection",
			Message: "The database is unavailable.",
			Since:   "2026-12-06T12:00:00Z",
			SelfHealing: healthSelfHealingStatus{
				Enabled:  true,
				Attempts: 2,
			},
		},
	}
	server.healthSnapshotAt = time.Now().UTC()
	originalStore := server.Store
	server.Store = unavailableMaintenancePageStore{Store: originalStore}
	t.Cleanup(func() { server.Store = originalStore })

	request := httptest.NewRequest(http.MethodGet, "http://casspeed.test/server/administration/maintenance", nil)
	response := httptest.NewRecorder()
	server.maintenancePageAccess(server.handleAdminMaintenancePage).ServeHTTP(response, request)
	body := response.Body.String()
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("unauthenticated maintenance diagnostics returned %d: %s", response.Code, body)
	}
	for _, expected := range []string{
		`class="admin-topbar"`,
		`<main id="main-content" class="site-main`,
		`class="admin-footer`,
		`<h1 class="admin-page-title page-title">`,
		`The database is unavailable.`,
		`database_connection`,
		`Administrator contact email is unavailable; recovery notifications cannot be sent.`,
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("maintenance diagnostics omitted admin shell or status content %q", expected)
		}
	}
	if strings.Count(body, `<h1 `) != 1 || strings.Count(body, `class="skip-link"`) != 1 {
		t.Errorf("maintenance page heading or skip-link count is invalid: h1=%d skip-links=%d", strings.Count(body, `<h1 `), strings.Count(body, `class="skip-link"`))
	}
	mainSkip := strings.Index(body, `href="#main-content"`)
	header := strings.Index(body, `class="admin-topbar"`)
	if mainSkip < 0 || header <= mainSkip {
		t.Error("maintenance page does not place its skip link before the admin chrome")
	}
	for _, forbidden := range []string{`<nav`, `<form`, `csrf_token`, `admin-notification-link`, `admin-menu`, `admin-logout`, `session-expired-dialog`} {
		if strings.Contains(body, forbidden) {
			t.Errorf("sessionless maintenance shell exposed %q", forbidden)
		}
	}
	document, err := html.Parse(strings.NewReader(body))
	if err != nil {
		t.Fatalf("parse maintenance diagnostics HTML: %v", err)
	}
	var main *html.Node
	var findMain func(*html.Node)
	findMain = func(node *html.Node) {
		if node.Type == html.ElementNode && node.Data == "main" {
			main = node
			return
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			findMain(child)
		}
	}
	findMain(document)
	if main == nil {
		t.Fatal("maintenance diagnostics has no main content")
	}
	var hasPostForm func(*html.Node) bool
	hasPostForm = func(node *html.Node) bool {
		if node.Type == html.ElementNode && node.Data == "form" {
			for _, attribute := range node.Attr {
				if attribute.Key == "method" && strings.EqualFold(attribute.Val, http.MethodPost) {
					return true
				}
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			if hasPostForm(child) {
				return true
			}
		}
		return false
	}
	if hasPostForm(main) {
		t.Error("unauthenticated maintenance diagnostics exposed a mutating form")
	}
}

func TestAdminSecuritySettingsPageRendersAndSavesPolicy(t *testing.T) {
	server := newRouteDriftServer(t)
	server.ConfigPath = filepath.Join(t.TempDir(), "server.yml")
	path := "/server/administration/security/settings"
	get := httptest.NewRecorder()
	server.handleAdminSecuritySettingsPage(get, httptest.NewRequest(http.MethodGet, "http://casspeed.test"+path, nil))
	if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), `name="settings"`) || !strings.Contains(get.Body.String(), `method="post"`) {
		t.Fatalf("settings page GET returned %d: %s", get.Code, get.Body.String())
	}
	settings := `{"reports":{"retention_days":91},"password":{"min_length":14,"require_uppercase":true,"require_lowercase":true,"require_number":true,"require_special":true,"max_age_days":0,"history_count":5},"account_lockout":{"soft_lock_attempts":5,"soft_lock_window":"15m","soft_lock_duration":"15m","hard_lock_attempts":10,"hard_lock_window":"1h","hard_lock_duration":"1h","permanent_lock_attempts":20,"permanent_lock_window":"24h"},"ip_blocks":{"enabled":true,"escalation":true,"first_duration":"1h","max_duration":"168h","history_retention_days":30},"allowlist":[],"blocklist":[],"blocklists":{"enabled":false,"auto_update":false,"extra_sources":[],"action":"reject","log_blocked":true}}`
	form := url.Values{"csrf_token": {"security-page-csrf"}, "settings": {settings}}
	request := httptest.NewRequest(http.MethodPost, "http://casspeed.test"+path, strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "http://casspeed.test")
	request.AddCookie(&http.Cookie{Name: preferenceCSRFCookie, Value: "security-page-csrf"})
	response := httptest.NewRecorder()
	server.handleAdminSecuritySettingsPage(response, request)
	if response.Code != http.StatusSeeOther || server.Config.Server.Security.Reports.RetentionDays != 91 {
		t.Fatalf("settings page POST returned %d, retention=%d body=%s", response.Code, server.Config.Server.Security.Reports.RetentionDays, response.Body.String())
	}
}

func TestAdminBlockedIPPageAddsAndRetainsReleasedHistory(t *testing.T) {
	server := newRouteDriftServer(t)
	path := "/server/administration/security/blocked-ips"
	post := func(values url.Values) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(http.MethodPost, "http://casspeed.test"+path, strings.NewReader(values.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Header.Set("Origin", "http://casspeed.test")
		request.AddCookie(&http.Cookie{Name: preferenceCSRFCookie, Value: "page-csrf"})
		response := httptest.NewRecorder()
		server.handleAdminBlockedIPsPage(response, request)
		return response
	}
	created := post(url.Values{"csrf_token": {"page-csrf"}, "action": {"block"}, "target": {"10.20.30.44"}, "type": {"temporary"}, "reason": {"manual test"}, "expiry_minutes": {"60"}})
	if created.Code != http.StatusSeeOther {
		t.Fatalf("block form returned %d: %s", created.Code, created.Body.String())
	}
	state, err := server.loadAdminNetworkSecurityState()
	if err != nil || len(state.Blocks) != 1 {
		t.Fatalf("load created block: blocks=%#v err=%v", state.Blocks, err)
	}
	released := post(url.Values{"csrf_token": {"page-csrf"}, "action": {"unblock"}, "target": {"10.20.30.44"}})
	if released.Code != http.StatusSeeOther {
		t.Fatalf("unblock form returned %d: %s", released.Code, released.Body.String())
	}
	state, err = server.loadAdminNetworkSecurityState()
	if err != nil || len(state.Blocks) != 1 || state.Blocks[0].ReleasedAt == nil || state.Blocks[0].UnblockedBy == "" {
		t.Fatalf("unblock did not retain release history: blocks=%#v err=%v", state.Blocks, err)
	}
	allowlisted, block, err := server.adminNetworkIPDecision("10.20.30.44")
	if err != nil || allowlisted || block != nil {
		t.Fatalf("released address is still blocked: allowlisted=%v block=%#v err=%v", allowlisted, block, err)
	}
}

func TestAdminBlockedIPPageExtendsConvertsExportsAndBulkUnblocks(t *testing.T) {
	server := newRouteDriftServer(t)
	path := "/server/administration/security/blocked-ips"
	post := func(values url.Values) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(http.MethodPost, "http://casspeed.test"+path, strings.NewReader(values.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Header.Set("Origin", "http://casspeed.test")
		request.AddCookie(&http.Cookie{Name: preferenceCSRFCookie, Value: "page-csrf"})
		response := httptest.NewRecorder()
		server.handleAdminBlockedIPsPage(response, request)
		return response
	}
	created := post(url.Values{"csrf_token": {"page-csrf"}, "action": {"block"}, "target": {"192.0.2.88"}, "type": {"temporary"}, "reason": {"manual test"}, "expiry_minutes": {"60"}})
	if created.Code != http.StatusSeeOther {
		t.Fatalf("create block returned %d: %s", created.Code, created.Body.String())
	}
	state, err := server.loadAdminNetworkSecurityState()
	if err != nil || len(state.Blocks) != 1 || state.Blocks[0].ExpiresAt == nil {
		t.Fatalf("load created block: blocks=%#v err=%v", state.Blocks, err)
	}
	initialExpiry := *state.Blocks[0].ExpiresAt

	request := httptest.NewRequest(http.MethodGet, "http://casspeed.test"+path+"?format=csv", nil)
	csvResponse := httptest.NewRecorder()
	server.handleAdminBlockedIPsPage(csvResponse, request)
	if csvResponse.Code != http.StatusOK || !strings.Contains(csvResponse.Header().Get("Content-Disposition"), "blocked-ips.csv") || !strings.Contains(csvResponse.Body.String(), "192.0.2.88") {
		t.Fatalf("CSV export returned %d: %s", csvResponse.Code, csvResponse.Body.String())
	}

	extended := post(url.Values{"csrf_token": {"page-csrf"}, "action": {"extend"}, "target": {"192.0.2.88"}, "expiry_minutes": {"30"}})
	if extended.Code != http.StatusSeeOther {
		t.Fatalf("extend block returned %d: %s", extended.Code, extended.Body.String())
	}
	state, err = server.loadAdminNetworkSecurityState()
	if err != nil || state.Blocks[0].Type != "extended" || state.Blocks[0].ExpiresAt == nil || !state.Blocks[0].ExpiresAt.After(initialExpiry) {
		t.Fatalf("extended block = %#v err=%v", state.Blocks, err)
	}

	permanent := post(url.Values{"csrf_token": {"page-csrf"}, "action": {"permanent"}, "target": {"192.0.2.88"}})
	if permanent.Code != http.StatusSeeOther {
		t.Fatalf("make permanent returned %d: %s", permanent.Code, permanent.Body.String())
	}
	state, err = server.loadAdminNetworkSecurityState()
	if err != nil || state.Blocks[0].Type != "permanent" || state.Blocks[0].ExpiresAt != nil {
		t.Fatalf("permanent block = %#v err=%v", state.Blocks, err)
	}

	second := post(url.Values{"csrf_token": {"page-csrf"}, "action": {"block"}, "target": {"198.51.100.88"}, "type": {"temporary"}, "reason": {"second test"}, "expiry_minutes": {"60"}})
	if second.Code != http.StatusSeeOther {
		t.Fatalf("create second block returned %d: %s", second.Code, second.Body.String())
	}
	bulk := post(url.Values{"csrf_token": {"page-csrf"}, "action": {"bulk_unblock"}, "target": {"192.0.2.88", "198.51.100.88"}})
	if bulk.Code != http.StatusSeeOther {
		t.Fatalf("bulk unblock returned %d: %s", bulk.Code, bulk.Body.String())
	}
	state, err = server.loadAdminNetworkSecurityState()
	if err != nil || len(state.Blocks) != 2 || state.Blocks[0].ReleasedAt == nil || state.Blocks[1].ReleasedAt == nil {
		t.Fatalf("bulk-unblocked state = %#v err=%v", state.Blocks, err)
	}
}

func TestAdminBlockedIPPageLinksRelatedAuditEvents(t *testing.T) {
	server := newRouteDriftServer(t)
	request := httptest.NewRequest(http.MethodPost, "http://casspeed.test/", nil)
	if _, err := server.addAdminIPBlock(request, "192.0.2.44", "permanent", "audit link test", "", 0); err != nil {
		t.Fatal(err)
	}
	pageRequest := httptest.NewRequest(http.MethodGet, "http://casspeed.test/server/administration/security/blocked-ips", nil)
	response := httptest.NewRecorder()
	server.handleAdminBlockedIPsPage(response, pageRequest)
	body := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(body, "security.ip_blocked") || !strings.Contains(body, "q=192.0.2.44") {
		t.Fatalf("related audit event missing from blocked IP page (%d): %s", response.Code, body)
	}
}

func TestAdminBlockedIPTemplateProvidesNoJavaScriptManagementControls(t *testing.T) {
	labels := make(map[string]string, len(adminNetworkPageLabelKeys))
	for _, key := range adminNetworkPageLabelKeys {
		labels[key] = key
	}
	page := adminNetworkSecurityPageData{
		Path:   "/server/administration/security/blocked-ips",
		CSRF:   "form-token",
		Labels: labels,
		BlockRows: []adminBlockedIPRow{{
			adminIPBlock: adminIPBlock{
				IP: "192.0.2.44", Type: "temporary", Reason: "test offense",
				BlockedAt:    time.Date(2026, time.November, 30, 12, 0, 0, 0, time.UTC),
				ExpiresAt:    ptrAdminNetworkTime(time.Date(2026, time.November, 30, 13, 0, 0, 0, time.UTC)),
				OffenseCount: 3,
			},
			Target: "192.0.2.44", Countdown: "1h0m0s",
			RelatedEvents: []adminBlockRelatedEvent{{Name: "security.ip_blocked", Timestamp: "2026-11-30T12:00:00Z", URL: "/server/administration/logs?type=audit"}},
		}},
	}
	var rendered strings.Builder
	if err := adminBlockedIPsPageTemplate.Execute(&rendered, page); err != nil {
		t.Fatal(err)
	}
	body := rendered.String()
	for _, expected := range []string{
		`name="format" value="csv"`,
		`name="action" value="bulk_unblock"`,
		`form="bulk-block-actions" type="checkbox"`,
		`name="action" value="extend"`,
		`name="action" value="permanent"`,
		`<th scope="col">offense_count</th>`,
		`security.ip_blocked`,
		`aria-label="select_block 192.0.2.44"`,
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("blocked-IP management template omitted %q", expected)
		}
	}
}

func TestAdminNetworkPageRejectsMissingCSRF(t *testing.T) {
	server := newRouteDriftServer(t)
	request := httptest.NewRequest(http.MethodPost, "http://casspeed.test/server/administration/security/allowlist", strings.NewReader("action=add&cidr=192.0.2.0%2F24"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "http://casspeed.test")
	response := httptest.NewRecorder()
	server.handleAdminAllowlistPage(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("missing CSRF status = %d, want %d", response.Code, http.StatusForbidden)
	}
}

func TestCleanupIPBlockHistoryRetainsPermanentAndActiveBlocks(t *testing.T) {
	server := newRouteDriftServer(t)
	now := time.Date(2026, time.November, 30, 12, 0, 0, 0, time.UTC)
	old := now.AddDate(0, 0, -91)
	recent := now.AddDate(0, 0, -20)
	expired := old
	server.Config.Server.Security.IPBlock.HistoryRetentionDays = 90
	state := adminNetworkSecurityState{Blocks: []adminIPBlock{
		{IP: "192.0.2.1", Type: "temporary", BlockedAt: old, ReleasedAt: &old},
		{IP: "192.0.2.2", Type: "extended", BlockedAt: old, ExpiresAt: &expired},
		{IP: "192.0.2.3", Type: "temporary", BlockedAt: recent, ExpiresAt: ptrAdminNetworkTime(now.Add(time.Hour))},
		{IP: "192.0.2.4", Type: "permanent", BlockedAt: old, ReleasedAt: &old},
		{IP: "192.0.2.5", Type: "permanent", BlockedAt: old},
	}}
	if err := server.saveAdminNetworkSecurityState(state); err != nil {
		t.Fatal(err)
	}
	if err := server.cleanupIPBlockHistory(now); err != nil {
		t.Fatal(err)
	}
	cleaned, err := server.loadAdminNetworkSecurityState()
	if err != nil {
		t.Fatal(err)
	}
	if len(cleaned.Blocks) != 3 {
		t.Fatalf("retained block history = %#v, want recent active and both permanent records", cleaned.Blocks)
	}
}

func ptrAdminNetworkTime(value time.Time) *time.Time { return &value }
