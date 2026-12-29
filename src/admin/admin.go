package admin

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"html/template"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	requestutil "github.com/casapps/casspeed/src/common/httputil"
	"github.com/casapps/casspeed/src/common/i18n"
	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/metrics"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
	templateengine "github.com/casapps/casspeed/src/server/template"
	"golang.org/x/crypto/argon2"
)

type contextKey string

const adminIDContextKey contextKey = "admin_id"

// AdminIDFromContext returns the authenticated administrator ID set by RequireAuth.
func AdminIDFromContext(ctx context.Context) (int, bool) {
	id, ok := ctx.Value(adminIDContextKey).(int)
	return id, ok && id > 0
}

type Handler struct {
	store               store.Store
	settingsMu          sync.Mutex
	config              *config.Config
	configPath          string
	version             string
	logDir              string
	startedAt           time.Time
	setupStep           func(http.ResponseWriter, *http.Request, string, []byte)
	setupTokenValidator func(context.Context, string) bool
	statusProvider      func(context.Context) (string, error)
	restartProvider     func(context.Context) ([]string, error)
	sslExpiryProvider   func(context.Context) (string, int, bool)
	pathBuilder         func(*http.Request, string) string
}

var errInvalidSettings = errors.New("settings values are outside the allowed range")

type settingsUpdate struct {
	Server serverSettingsUpdate `json:"server"`
	Test   testSettingsUpdate   `json:"test"`
}

type serverSettingsUpdate struct {
	Port *int   `json:"port"`
	Mode string `json:"mode"`
}

type testSettingsUpdate struct {
	MaxThreads      *int `json:"max_threads"`
	DefaultDuration *int `json:"default_duration"`
	MaxConcurrent   *int `json:"max_concurrent"`
}

type settingsPageData struct {
	Mode          string
	Port          string
	MaxThreads    string
	Duration      string
	MaxConcurrent string
	Saved         bool
	Error         string
	ErrorField    string
	AdminRoot     string
	CSRFToken     string
	Lang          string
	Direction     string
}

type adminAppearanceOption struct {
	Value    string
	Label    string
	Selected bool
}

var adminAppearanceTemplate = template.Must(template.New("admin-appearance").Parse(`<form class="stack" method="post" action="{{.Path}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><fieldset><legend>{{.Appearance}}</legend><label for="admin-theme">{{.ThemeLabel}}</label><select class="input" id="admin-theme" name="theme">{{range .Themes}}<option value="{{.Value}}" {{if .Selected}}selected{{end}}>{{.Label}}</option>{{end}}</select><label for="admin-font-size">{{.FontSizeLabel}}</label><select class="input" id="admin-font-size" name="font_size">{{range .FontSizes}}<option value="{{.Value}}" {{if .Selected}}selected{{end}}>{{.Label}}</option>{{end}}</select><label><input type="checkbox" name="reduce_motion" value="true" {{if .ReduceMotion}}checked{{end}}> {{.ReduceMotionLabel}}</label><label for="admin-date-format">{{.DateFormatLabel}}</label><select class="input" id="admin-date-format" name="date_format">{{range .DateFormats}}<option value="{{.Value}}" {{if .Selected}}selected{{end}}>{{.Label}}</option>{{end}}</select><label for="admin-time-format">{{.TimeFormatLabel}}</label><select class="input" id="admin-time-format" name="time_format">{{range .TimeFormats}}<option value="{{.Value}}" {{if .Selected}}selected{{end}}>{{.Label}}</option>{{end}}</select></fieldset><button class="btn btn-primary" type="submit" data-loading-text="{{.Loading}}">{{.Save}}</button></form>`))

type adminTemplateData struct {
	AdminRoot     string
	AdminUsername string
	CSRFToken     string
	Lang          string
	Direction     string
}

func adminLocale(r *http.Request) (*i18n.Catalog, string) {
	language := strings.TrimSpace(r.URL.Query().Get("lang"))
	if language != "" {
		language = i18n.Normalize(language)
	} else if cookie, err := r.Cookie("lang"); err == nil && i18n.IsSupportedTag(cookie.Value) {
		language = cookie.Value
	} else {
		language = strings.SplitN(r.Header.Get("Accept-Language"), ",", 2)[0]
		language = strings.SplitN(language, ";", 2)[0]
		language = i18n.Normalize(language)
	}
	catalog, err := i18n.Resolve(language)
	if err != nil {
		catalog, _ = i18n.Resolve("en")
	}
	return catalog, language
}

func adminLabels(catalog *i18n.Catalog) map[string]string {
	keys := []string{"brand", "skip_content", "skip_navigation", "navigation", "dashboard", "settings", "public_pages", "privacy", "analytics", "users", "roles", "logs", "backup", "blocklists", "security", "server_information", "version", "sign_out"}
	labels := make(map[string]string, len(keys))
	for _, key := range keys {
		labels["admin.legacy."+key] = catalog.T("admin.legacy."+key, nil)
	}
	labels["nav.toggle_navigation"] = catalog.T("nav.toggle_navigation", nil)
	labels["theme.color_theme"] = catalog.T("theme.color_theme", nil)
	labels["theme.dark"] = catalog.T("theme.dark", nil)
	labels["theme.light"] = catalog.T("theme.light", nil)
	labels["theme.auto"] = catalog.T("theme.auto", nil)
	labels["admin.search"] = catalog.T("user_admin.search_label", nil)
	labels["admin.search_button"] = catalog.T("user_admin.search", nil)
	labels["admin.notifications"] = catalog.T("notifications.title", nil)
	labels["common.close"] = catalog.T("common.close", nil)
	labels["notifications.reconnecting"] = catalog.T("notifications.reconnecting", nil)
	labels["admin.profile"] = catalog.T("admin.legacy.page.profile", nil)
	labels["admin.preferences"] = catalog.T("admin.legacy.page.preferences", nil)
	labels["admin.security_tokens.title"] = catalog.T("admin.security_tokens.title", nil)
	labels["admin.operator_token.title"] = catalog.T("admin.operator_token.title", nil)
	labels["admin.status_healthy"] = catalog.T("admin.legacy.online", nil)
	labels["admin.status_degraded"] = catalog.T("admin.legacy.degraded", nil)
	labels["admin.status_unavailable"] = catalog.T("admin.legacy.unavailable", nil)
	labels["admin.admins_online"] = catalog.T("admin.legacy.admins_online", nil)
	return labels
}

type adminNavItem struct {
	URL    string
	Label  string
	Active bool
}

type adminNavSection struct {
	ID    string
	Label string
	Icon  template.HTML
	Open  bool
	Items []adminNavItem
}

func (h *Handler) adminNavigation(catalog *i18n.Catalog, root, currentPath string) []adminNavSection {
	icon := func(svg string) template.HTML { return template.HTML(svg) }
	section := func(id, label, svg string, items ...adminNavItem) adminNavSection {
		open := false
		for _, item := range items {
			open = open || item.Active
		}
		return adminNavSection{ID: "admin-nav-" + id, Label: catalog.T("admin.legacy."+label, nil), Icon: icon(svg), Open: open, Items: items}
	}
	item := func(path, key string) adminNavItem {
		url := root + path
		cleanURL := strings.TrimSuffix(url, "/")
		active := currentPath == cleanURL || strings.HasPrefix(currentPath, cleanURL+"/")
		if path == "users" && strings.HasPrefix(currentPath, cleanURL+"/invites") {
			active = false
		}
		return adminNavItem{URL: url, Label: catalog.T("admin.legacy."+key, nil), Active: active}
	}
	page := func(path, key string) adminNavItem {
		url := root + path
		return adminNavItem{URL: url, Label: catalog.T("admin.legacy.page."+key, nil), Active: currentPath == strings.TrimSuffix(url, "/") || strings.HasPrefix(currentPath, strings.TrimSuffix(url, "/")+"/")}
	}
	return []adminNavSection{
		section("server", "server_section", `<svg viewBox="0 0 24 24"><rect x="3" y="3" width="18" height="7" rx="1"/><rect x="3" y="14" width="18" height="7" rx="1"/><path d="M7 6.5h.01M7 17.5h.01M11 6.5h6M11 17.5h6"/></svg>`,
			item("settings", "settings"), item("branding", "branding"), page("ssl", "ssl"), page("scheduler", "scheduler"), page("email", "email"), adminNavItem{URL: root + "notifications", Label: catalog.T("admin.notification_policy.title", nil), Active: currentPath == strings.TrimSuffix(root, "/")+"/notifications"}, item("logs", "logs"), item("backup", "backup"), adminNavItem{URL: root + "maintenance", Label: catalog.T("admin.network_security.maintenance_title", nil), Active: currentPath == strings.TrimSuffix(root, "/")+"/maintenance"}, page("updates", "updates"), item("info", "server_information"), item("web", "web"), item("pages", "public_pages"), item("announcements", "announcements"), item("footer", "footer"), item("privacy", "privacy"), item("tracking", "analytics"), page("metrics", "metrics"), item("reports", "reports.title"), item("compliance", "compliance")),
		section("security", "security", `<svg viewBox="0 0 24 24"><path d="M12 3 20 6v5c0 5-3.5 8.5-8 10-4.5-1.5-8-5-8-10V6z"/><path d="m9 12 2 2 4-4"/></svg>`,
			page("security/settings", "security-settings"), page("security/auth", "security-auth"), page("security/tokens", "security-tokens"), item("security/ratelimit", "rate_limiting"), adminNavItem{URL: root + "security/firewall", Label: catalog.T("admin.network_security.firewall_title", nil), Active: currentPath == strings.TrimSuffix(root, "/")+"/security/firewall"}, adminNavItem{URL: root + "security/blocked-ips", Label: catalog.T("admin.network_security.blocked_title", nil), Active: strings.HasPrefix(currentPath, strings.TrimSuffix(root, "/")+"/security/blocked-ips")}, adminNavItem{URL: root + "security/allowlist", Label: catalog.T("admin.network_security.allowlist_title", nil), Active: strings.HasPrefix(currentPath, strings.TrimSuffix(root, "/")+"/security/allowlist")}, adminNavItem{URL: root + "security/locked-accounts", Label: catalog.T("admin.network_security.locked_title", nil), Active: strings.HasPrefix(currentPath, strings.TrimSuffix(root, "/")+"/security/locked-accounts")}, adminNavItem{URL: root + "security", Label: catalog.T("admin.operator_token.title", nil), Active: currentPath == strings.TrimSuffix(root, "/")+"/security"}),
		section("network", "network_section", `<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a15 15 0 0 1 0 18M12 3a15 15 0 0 0 0 18"/></svg>`,
			page("network/tor", "network-tor"), item("network/i2p", "i2p"), page("network/geoip", "network-geoip"), item("network/blocklists", "blocklists")),
		section("users", "users", `<svg viewBox="0 0 24 24"><circle cx="9" cy="8" r="3"/><path d="M3 20v-1a6 6 0 0 1 12 0v1zM16 5a3 3 0 0 1 0 6M18 14a5 5 0 0 1 3 5v1"/></svg>`,
			item("users", "users"), item("users/invites", "invites"), item("users/roles", "roles")),
		section("help", "help_section", `<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M9.6 9a2.5 2.5 0 1 1 4.7 1.2c-.9 1.4-2.3 1.5-2.3 3.3M12 17h.01"/></svg>`,
			adminNavItem{URL: "https://casapps-casspeed.readthedocs.io", Label: catalog.T("admin.legacy.documentation", nil)}),
	}
}

func adminText(r *http.Request, key string) string {
	catalog, _ := adminLocale(r)
	return catalog.T("admin.legacy."+key, nil)
}

func localizedAdminMode(catalog *i18n.Catalog, mode string) string {
	key := "admin.legacy." + strings.ToLower(mode)
	translated := catalog.T(key, nil)
	if translated == key {
		return mode
	}
	return translated
}

func (h *Handler) templateData(r *http.Request) adminTemplateData {
	catalog, language := adminLocale(r)
	root := h.adminRootPath()
	h.settingsMu.Lock()
	pathBuilder := h.pathBuilder
	h.settingsMu.Unlock()
	if pathBuilder != nil {
		root = pathBuilder(r, root)
	}
	return adminTemplateData{AdminRoot: root, AdminUsername: h.currentAdminUsername(r), CSRFToken: csrfToken(r), Lang: language, Direction: catalog.Meta.Direction}
}

func (h *Handler) currentAdminUsername(r *http.Request) string {
	if h.store == nil {
		return ""
	}
	adminID, ok := AdminIDFromContext(r.Context())
	if !ok {
		cookie, err := r.Cookie("admin_session")
		if err != nil {
			return ""
		}
		session, err := h.store.GetAdminSession(r.Context(), cookie.Value)
		if err != nil || session == nil || !session.ExpiresAt.After(time.Now()) {
			return ""
		}
		adminID = session.AdminID
	}
	usernameStore, ok := h.store.(store.AdminUsernameStore)
	if !ok {
		return ""
	}
	username, err := usernameStore.GetAdminUsername(r.Context(), adminID)
	if err != nil {
		return ""
	}
	return username
}

type dashboardPageData struct {
	adminTemplateData
	TotalTests       string
	ActiveUsers      string
	Status           string
	RestartRequested bool
	Version          string
	Mode             string
	ModeLabel        string
	Port             int
	MaxThreads       int
	MaxConcurrent    int
	SSLExpiry        string
	SSLExpiryURL     string
}

type serverInfoPageData struct {
	adminTemplateData
	Version   string
	Mode      string
	ModeLabel string
	GoVersion string
	Platform  string
	Uptime    string
}

type logsPageData struct {
	adminTemplateData
	Logs []string
}

// Alias AdminHandler to Handler for consistency
type AdminHandler = Handler

func NewHandler(st store.Store) *Handler {
	return &Handler{store: st}
}

func (h *Handler) ConfigureSettings(cfg *config.Config, path string, values ...string) {
	h.settingsMu.Lock()
	defer h.settingsMu.Unlock()
	h.config = cfg
	h.configPath = path
	if len(values) > 0 {
		h.version = values[0]
	}
	if len(values) > 1 {
		h.logDir = values[1]
	}
	h.startedAt = time.Now()
}

// ConfigureSetupStep wires the server's canonical setup services into the web wizard.
func (h *Handler) ConfigureSetupStep(handler func(http.ResponseWriter, *http.Request, string, []byte)) {
	h.settingsMu.Lock()
	defer h.settingsMu.Unlock()
	h.setupStep = handler
}

func (h *Handler) ConfigureSetupTokenValidator(validator func(context.Context, string) bool) {
	h.settingsMu.Lock()
	defer h.settingsMu.Unlock()
	h.setupTokenValidator = validator
}

func (h *Handler) validateSetupToken(ctx context.Context, token string) bool {
	h.settingsMu.Lock()
	validator := h.setupTokenValidator
	h.settingsMu.Unlock()
	if validator != nil {
		return validator(ctx, token)
	}
	return ValidateSetupToken(token)
}

// ConfigureChrome wires request-aware health and path rendering into the admin shell.
func (h *Handler) ConfigureChrome(statusProvider func(context.Context) (string, error), pathBuilder func(*http.Request, string) string) {
	h.settingsMu.Lock()
	defer h.settingsMu.Unlock()
	h.statusProvider = statusProvider
	h.pathBuilder = pathBuilder
}

// ConfigureSSLExpiryProvider supplies an administrator-specific urgent certificate notice.
func (h *Handler) ConfigureSSLExpiryProvider(provider func(context.Context) (string, int, bool)) {
	h.settingsMu.Lock()
	defer h.settingsMu.Unlock()
	h.sslExpiryProvider = provider
}

func (h *Handler) ConfigureRestartNotice(provider func(context.Context) ([]string, error)) {
	h.settingsMu.Lock()
	defer h.settingsMu.Unlock()
	h.restartProvider = provider
}

func (h *Handler) adminRootPath() string {
	h.settingsMu.Lock()
	defer h.settingsMu.Unlock()
	adminPath := "administration"
	if h.config != nil && h.config.Server.AdminPath != "" {
		adminPath = h.config.Server.AdminPath
	}
	return "/server/" + adminPath
}

func configPort(cfg *config.Config) int {
	switch value := cfg.Server.Port.(type) {
	case int:
		if value > 0 {
			return value
		}
	case string:
		if port, err := strconv.Atoi(value); err == nil && port > 0 {
			return port
		}
	}
	return 64580
}

func settingsResponse(cfg *config.Config) map[string]any {
	return map[string]any{
		"server": map[string]any{"port": configPort(cfg), "mode": cfg.Server.Mode},
		"test":   map[string]any{"max_threads": cfg.Test.MaxThreads, "default_duration": cfg.Test.DefaultDuration, "max_concurrent": cfg.Test.MaxConcurrent},
	}
}

func (h *Handler) saveSettings(update settingsUpdate) error {
	h.settingsMu.Lock()
	defer h.settingsMu.Unlock()
	if h.config == nil || h.configPath == "" {
		return errors.New("settings persistence is not configured")
	}
	if update.Server.Port != nil && (*update.Server.Port < 1 || *update.Server.Port > 65535) || update.Server.Mode != "" && update.Server.Mode != "production" && update.Server.Mode != "development" || update.Test.MaxThreads != nil && (*update.Test.MaxThreads < 1 || *update.Test.MaxThreads > 16) || update.Test.DefaultDuration != nil && (*update.Test.DefaultDuration < 1 || *update.Test.DefaultDuration > 60) || update.Test.MaxConcurrent != nil && (*update.Test.MaxConcurrent < 1 || *update.Test.MaxConcurrent > 100) {
		return errInvalidSettings
	}
	previous := *h.config
	if update.Server.Port != nil {
		h.config.Server.Port = *update.Server.Port
	}
	if update.Server.Mode != "" {
		h.config.Server.Mode = update.Server.Mode
	}
	if update.Test.MaxThreads != nil {
		h.config.Test.MaxThreads = *update.Test.MaxThreads
	}
	if update.Test.DefaultDuration != nil {
		h.config.Test.DefaultDuration = *update.Test.DefaultDuration
	}
	if update.Test.MaxConcurrent != nil {
		h.config.Test.MaxConcurrent = *update.Test.MaxConcurrent
	}
	if err := config.Save(h.config, h.configPath); err != nil {
		*h.config = previous
		return err
	}
	return nil
}

func HashPassword(password string) string {
	salt := make([]byte, 16)
	rand.Read(salt)
	hash := argon2.IDKey([]byte(password), salt, 1, 64*1024, 4, 32)
	return hex.EncodeToString(salt) + "$" + hex.EncodeToString(hash)
}

func VerifyPassword(password, stored string) bool {
	parts := []byte(stored)
	if len(parts) < 33 {
		return false
	}
	saltHex := string(parts[:32])
	hashHex := string(parts[33:])

	salt, _ := hex.DecodeString(saltHex)
	storedHash, _ := hex.DecodeString(hashHex)
	hash := argon2.IDKey([]byte(password), salt, 1, 64*1024, 4, 32)

	// Constant-time comparison prevents timing attacks (PART 11)
	return subtle.ConstantTimeCompare(hash, storedHash) == 1
}

func (h *Handler) Login(w http.ResponseWriter, r *http.Request) {
	// Check if setup is complete
	if !IsSetupComplete() {
		// Show setup token entry page
		h.renderSetupTokenPage(w, r, "")
		return
	}

	if r.Method == "GET" {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	status := "failure"
	defer func() { metrics.RecordAuthentication("admin_password", status) }()

	ctx := r.Context()
	username := r.FormValue("username")
	password := r.FormValue("password")

	admin, err := h.store.GetAdminByUsername(ctx, username)
	if err != nil || admin == nil {
		http.Error(w, adminText(r, "errors.invalid_credentials"), http.StatusUnauthorized)
		return
	}

	if !admin.LockedUntil.IsZero() && time.Now().Before(admin.LockedUntil) {
		http.Error(w, adminText(r, "errors.account_locked"), http.StatusForbidden)
		return
	}

	if !VerifyPassword(password, admin.Password) {
		attempts := admin.FailedAttempts + 1
		if err := h.store.UpdateAdminFailedAttempts(ctx, admin.ID, attempts); err != nil {
			http.Error(w, adminText(r, "errors.http_500_message"), http.StatusInternalServerError)
			return
		}

		if attempts >= 5 {
			if err := h.store.LockAdmin(ctx, admin.ID, time.Now().Add(15*time.Minute)); err != nil {
				http.Error(w, adminText(r, "errors.http_500_message"), http.StatusInternalServerError)
				return
			}
			http.Error(w, adminText(r, "errors.rate_limited"), http.StatusForbidden)
			return
		}

		http.Error(w, adminText(r, "errors.invalid_credentials"), http.StatusUnauthorized)
		return
	}

	if err := h.store.UpdateAdminLastLogin(ctx, admin.ID); err != nil {
		http.Error(w, adminText(r, "errors.http_500_message"), http.StatusInternalServerError)
		return
	}

	sessionID := make([]byte, 32)
	rand.Read(sessionID)
	sessionIDHex := hex.EncodeToString(sessionID)

	session := &model.AdminSession{
		ID:        sessionIDHex,
		AdminID:   admin.ID,
		IPAddress: r.RemoteAddr,
		UserAgent: r.UserAgent(),
		ExpiresAt: time.Now().Add(30 * 24 * time.Hour),
	}

	if err := h.store.CreateAdminSession(ctx, session); err != nil {
		http.Error(w, adminText(r, "errors.session_failed"), http.StatusInternalServerError)
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     "admin_session",
		Value:    sessionIDHex,
		Path:     "/", // Cookie path covers all admin paths
		MaxAge:   86400 * 30,
		HttpOnly: true,
		Secure:   r.TLS != nil,
		SameSite: http.SameSiteStrictMode,
	})

	http.Redirect(w, r, h.adminRootPath()+"/", http.StatusSeeOther)
	status = "success"
}

func (h *Handler) Logout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, adminText(r, "error.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil || !validAdminCSRF(r) {
		http.Error(w, adminText(r, "errors.csrf_invalid"), http.StatusForbidden)
		return
	}
	ctx := r.Context()

	cookie, err := r.Cookie("admin_session")
	if err == nil {
		if err := h.store.DeleteAdminSession(ctx, cookie.Value); err != nil {
			http.Error(w, adminText(r, "errors.http_500_message"), http.StatusInternalServerError)
			return
		}
	}

	http.SetCookie(w, &http.Cookie{
		Name:     "admin_session",
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
	})

	http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
}

func validAdminCSRF(r *http.Request) bool {
	cookie, err := r.Cookie("admin_session")
	if err != nil || cookie.Value == "" {
		return false
	}
	provided := r.FormValue("csrf_token")
	if len(provided) != len(cookie.Value) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(provided), []byte(cookie.Value)) == 1
}

func preferenceCSRFToken(w http.ResponseWriter, r *http.Request, basePath string) string {
	if cookie, err := r.Cookie("casspeed_preferences_csrf"); err == nil && len(cookie.Value) > 0 {
		return cookie.Value
	}
	value := make([]byte, 32)
	if _, err := rand.Read(value); err != nil {
		return ""
	}
	token := hex.EncodeToString(value)
	cookiePath := basePath + "/"
	if cookiePath == "/" {
		cookiePath = "/"
	}
	http.SetCookie(w, &http.Cookie{
		Name: "casspeed_preferences_csrf", Value: token, Path: cookiePath, MaxAge: 600,
		HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode,
	})
	return token
}

func csrfToken(r *http.Request) string {
	cookie, err := r.Cookie("admin_session")
	if err != nil {
		return ""
	}
	return cookie.Value
}

func (h *Handler) Dashboard(w http.ResponseWriter, r *http.Request) {
	testCount, testErr := h.store.CountSpeedTests(r.Context())
	userCount, userErr := h.store.CountUsers(r.Context())
	catalog, _ := adminLocale(r)
	data := dashboardPageData{adminTemplateData: h.templateData(r), Version: catalog.T("admin.legacy.unknown", nil), ModeLabel: catalog.T("admin.legacy.unknown", nil)}
	data.RestartRequested = r.URL.Query().Get("restart") == "requested"
	data.TotalTests = catalog.T("admin.legacy.unavailable", nil)
	data.ActiveUsers = catalog.T("admin.legacy.unavailable", nil)
	data.Status = catalog.T("admin.legacy.degraded", nil)
	if testErr == nil {
		data.TotalTests = strconv.Itoa(testCount)
	}
	if userErr == nil {
		data.ActiveUsers = strconv.Itoa(userCount)
	}
	if testErr == nil && userErr == nil {
		data.Status = catalog.T("admin.legacy.online", nil)
	}
	h.settingsMu.Lock()
	sslExpiryProvider := h.sslExpiryProvider
	if h.config != nil {
		data.Mode = h.config.Server.Mode
		data.ModeLabel = localizedAdminMode(catalog, data.Mode)
		data.Port = configPort(h.config)
		data.MaxThreads = h.config.Test.MaxThreads
		data.MaxConcurrent = h.config.Test.MaxConcurrent
	}
	if h.version != "" {
		data.Version = h.version
	}
	h.settingsMu.Unlock()
	if sslExpiryProvider != nil {
		if domain, days, urgent := sslExpiryProvider(r.Context()); urgent {
			data.SSLExpiry = catalog.T("admin.ssl_expiring_banner", map[string]string{"domain": domain, "count": strconv.Itoa(days)})
			data.SSLExpiryURL = strings.TrimSuffix(data.AdminRoot, "/") + "/ssl"
		}
	}
	h.renderAdminTemplate(w, r, "dashboard.html", data)
}

func (h *Handler) GetSettings(w http.ResponseWriter, r *http.Request) {
	h.settingsMu.Lock()
	defer h.settingsMu.Unlock()
	if h.config == nil {
		http.Error(w, adminText(r, "errors.settings_unavailable"), http.StatusServiceUnavailable)
		return
	}
	settings := settingsResponse(h.config)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(settings)
}

func (h *Handler) UpdateSettings(w http.ResponseWriter, r *http.Request) {
	var req settingsUpdate
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		http.Error(w, adminText(r, "errors.settings_request_invalid"), http.StatusBadRequest)
		return
	}
	if err := h.saveSettings(req); err != nil {
		if err == errInvalidSettings {
			http.Error(w, adminText(r, "errors.settings_invalid"), http.StatusBadRequest)
		} else {
			http.Error(w, adminText(r, "errors.settings_save_failed"), http.StatusInternalServerError)
		}
		return
	}
	h.settingsMu.Lock()
	currentSettings := settingsResponse(h.config)
	h.settingsMu.Unlock()
	response := map[string]any{"ok": true, "data": currentSettings}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(response)
}

func (h *Handler) RequireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()

		cookie, err := r.Cookie("admin_session")
		if err != nil {
			http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
			return
		}

		session, err := h.store.GetAdminSession(ctx, cookie.Value)
		if err != nil || session == nil || !session.ExpiresAt.After(time.Now()) {
			http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
			return
		}
		if SetupRecoveryPending() {
			if accounts, ok := h.store.(store.AdminPasswordLifecycleStore); ok {
				account, accountErr := accounts.GetAdminByID(ctx, session.AdminID)
				if accountErr != nil || account == nil || account.Role == "primary" {
					http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
					return
				}
			}
		}

		if !requestutil.IsHeadRequest(ctx) {
			if err := h.store.UpdateAdminSessionActivity(ctx, session.ID); err != nil {
				http.Error(w, adminText(r, "errors.http_500_message"), http.StatusInternalServerError)
				return
			}
		}

		ctx = context.WithValue(ctx, adminIDContextKey, session.AdminID)
		next.ServeHTTP(w, r.WithContext(ctx))
	}
}

// ServerSettings shows settings page
func (h *Handler) ServerSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			h.renderSettingsPage(w, r, false, http.StatusBadRequest, "", adminText(r, "errors.settings_form_invalid"))
			return
		}
		if !validAdminCSRF(r) {
			http.Error(w, adminText(r, "errors.csrf_invalid"), http.StatusForbidden)
			return
		}
		port, err := strconv.Atoi(r.FormValue("port"))
		if err != nil {
			h.renderSettingsPage(w, r, false, http.StatusBadRequest, "port", adminText(r, "errors.port_number"))
			return
		}
		threads, err := strconv.Atoi(r.FormValue("max_threads"))
		if err != nil {
			h.renderSettingsPage(w, r, false, http.StatusBadRequest, "max_threads", adminText(r, "errors.threads_number"))
			return
		}
		duration, err := strconv.Atoi(r.FormValue("duration"))
		if err != nil {
			h.renderSettingsPage(w, r, false, http.StatusBadRequest, "duration", adminText(r, "errors.duration_number"))
			return
		}
		concurrent, err := strconv.Atoi(r.FormValue("max_concurrent"))
		if err != nil {
			h.renderSettingsPage(w, r, false, http.StatusBadRequest, "max_concurrent", adminText(r, "errors.concurrent_number"))
			return
		}
		if err := h.saveSettings(settingsUpdate{Server: serverSettingsUpdate{Port: &port, Mode: r.FormValue("mode")}, Test: testSettingsUpdate{MaxThreads: &threads, DefaultDuration: &duration, MaxConcurrent: &concurrent}}); err != nil {
			if err == errInvalidSettings {
				field := invalidSettingsField(port, r.FormValue("mode"), threads, duration, concurrent)
				h.renderSettingsPage(w, r, false, http.StatusBadRequest, field, adminText(r, "errors.settings_invalid"))
			} else {
				http.Error(w, adminText(r, "errors.settings_save_failed"), http.StatusInternalServerError)
			}
			return
		}
		h.settingsMu.Lock()
		adminPath := h.config.Server.AdminPath
		pathBuilder := h.pathBuilder
		h.settingsMu.Unlock()
		if adminPath == "" {
			adminPath = "administration"
		}
		redirectPath := "/server/" + adminPath + "/settings?saved=1"
		if pathBuilder != nil {
			redirectPath = pathBuilder(r, redirectPath)
		}
		http.Redirect(w, r, redirectPath, http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, adminText(r, "error.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	h.renderSettingsPage(w, r, r.URL.Query().Get("saved") == "1", http.StatusOK, "", "")
}

func (h *Handler) renderSettingsPage(w http.ResponseWriter, r *http.Request, saved bool, status int, errorField, message string) {
	h.settingsMu.Lock()
	if h.config == nil {
		h.settingsMu.Unlock()
		http.Error(w, adminText(r, "errors.settings_unavailable"), http.StatusServiceUnavailable)
		return
	}
	adminPath := h.config.Server.AdminPath
	if adminPath == "" {
		adminPath = "administration"
	}
	adminRoot := "/server/" + adminPath
	pathBuilder := h.pathBuilder
	csrfToken := ""
	if cookie, err := r.Cookie("admin_session"); err == nil {
		csrfToken = cookie.Value
	}
	catalog, language := adminLocale(r)
	settings := settingsPageData{
		Mode: h.config.Server.Mode, Port: strconv.Itoa(configPort(h.config)),
		MaxThreads: strconv.Itoa(h.config.Test.MaxThreads), Duration: strconv.Itoa(h.config.Test.DefaultDuration),
		MaxConcurrent: strconv.Itoa(h.config.Test.MaxConcurrent), Saved: saved, Error: message,
		ErrorField: errorField, AdminRoot: adminRoot, CSRFToken: csrfToken, Lang: language, Direction: catalog.Meta.Direction,
	}
	if status != http.StatusOK && r.Method == http.MethodPost {
		settings.Mode = r.FormValue("mode")
		settings.Port = r.FormValue("port")
		settings.MaxThreads = r.FormValue("max_threads")
		settings.Duration = r.FormValue("duration")
		settings.MaxConcurrent = r.FormValue("max_concurrent")
	}
	h.settingsMu.Unlock()
	if pathBuilder != nil {
		settings.AdminRoot = pathBuilder(r, settings.AdminRoot)
	}
	if status != http.StatusOK {
		w.WriteHeader(status)
	}
	h.renderAdminTemplate(w, r, "settings.html", settings)
}

func invalidSettingsField(port int, mode string, threads, duration, concurrent int) string {
	switch {
	case port < 1 || port > 65535:
		return "port"
	case mode != "production" && mode != "development":
		return "mode"
	case threads < 1 || threads > 16:
		return "max_threads"
	case duration < 1 || duration > 60:
		return "duration"
	case concurrent < 1 || concurrent > 100:
		return "max_concurrent"
	default:
		return ""
	}
}

// ServerInfo shows server info page
func (h *Handler) ServerInfo(w http.ResponseWriter, r *http.Request) {
	catalog, _ := adminLocale(r)
	templateData := h.templateData(r)
	h.settingsMu.Lock()
	data := serverInfoPageData{adminTemplateData: templateData, Version: h.version, Mode: "unknown", ModeLabel: catalog.T("admin.legacy.unknown", nil), GoVersion: runtime.Version(), Platform: runtime.GOOS + "/" + runtime.GOARCH, Uptime: catalog.T("admin.legacy.unknown", nil)}
	if h.config != nil {
		data.Mode = h.config.Server.Mode
		data.ModeLabel = localizedAdminMode(catalog, data.Mode)
	}
	if !h.startedAt.IsZero() {
		data.Uptime = time.Since(h.startedAt).Round(time.Second).String()
	}
	h.settingsMu.Unlock()
	h.renderAdminTemplate(w, r, "info.html", data)
}

// ServerLogs shows logs page
func (h *Handler) ServerLogs(w http.ResponseWriter, r *http.Request) {
	h.settingsMu.Lock()
	path := h.logDir
	h.settingsMu.Unlock()
	catalog, _ := adminLocale(r)
	logs := []string{catalog.T("admin.legacy.no_logs", nil)}
	if path != "" {
		if entries, err := readRecentLogLines(filepath.Join(path, "server.log"), 100); err == nil && len(entries) > 0 {
			logs = entries
		}
	}
	h.renderAdminTemplate(w, r, "logs.html", logsPageData{adminTemplateData: h.templateData(r), Logs: logs})
}

func readRecentLogLines(path string, limit int) ([]string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	start := info.Size() - 64*1024
	if start < 0 {
		start = 0
	}
	if _, err := file.Seek(start, 0); err != nil {
		return nil, err
	}
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 4096), 16*1024)
	lines := make([]string, 0, limit)
	for scanner.Scan() {
		lines = append(lines, scanner.Text())
		if len(lines) > limit {
			lines = lines[1:]
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return lines, nil
}

func (h *Handler) renderAdminTemplate(w http.ResponseWriter, r *http.Request, name string, data ...any) {
	titles := map[string]string{
		"dashboard.html": "dashboard", "settings.html": "server_settings",
		"logs.html": "recent_logs", "info.html": "server_information",
	}
	descriptions := map[string]string{
		"dashboard.html": "Review current server health and speed test activity.",
		"settings.html":  "Manage server and speed test settings.",
		"logs.html":      "Review recent server log entries.",
		"info.html":      "Review server runtime and platform details.",
	}
	key := titles[name]
	if key == "" {
		http.Error(w, adminText(r, "errors.page_template_unavailable"), http.StatusInternalServerError)
		return
	}
	catalog, _ := adminLocale(r)
	title := catalog.T("admin.legacy."+key, nil)
	if title == "admin.legacy."+key {
		title = key
	}
	descriptionKey := "admin.legacy.description." + strings.TrimSuffix(name, ".html")
	description := catalog.T(descriptionKey, nil)
	if description == descriptionKey {
		description = descriptions[name]
	}
	var pageData any
	if len(data) > 0 {
		pageData = data[0]
	}
	h.renderAdminPageTemplate(w, r, "admin/"+strings.TrimSuffix(name, ".html")+".tmpl", title, description, "", pageData)
}

// Profile shows admin's own profile page
func (h *Handler) Profile(w http.ResponseWriter, r *http.Request) {
	h.renderAdminPage(w, r, "profile")
}

// Preferences shows admin's own preferences page
func (h *Handler) Preferences(w http.ResponseWriter, r *http.Request) {
	catalog, _ := adminLocale(r)
	adminID, authenticated := AdminIDFromContext(r.Context())
	preferences, hasPreferences := h.store.(store.AdminPreferenceStore)
	values := map[string]string{"theme": "dark", "font_size": "medium", "reduce_motion": "false", "date_format": "auto", "time_format": "auto"}
	if authenticated && hasPreferences {
		for key, fallback := range values {
			if value, err := preferences.GetAdminPreference(r.Context(), adminID, key); err == nil && value != "" {
				values[key] = value
			} else if err != nil {
				http.Error(w, adminText(r, "errors.http_500_message"), http.StatusInternalServerError)
				return
			} else {
				values[key] = fallback
			}
		}
	}
	if r.Method == http.MethodPost {
		if !authenticated || !hasPreferences {
			http.Error(w, adminText(r, "errors.http_500_message"), http.StatusServiceUnavailable)
			return
		}
		if err := r.ParseForm(); err != nil || !validAdminCSRF(r) {
			http.Error(w, adminText(r, "errors.csrf_invalid"), http.StatusForbidden)
			return
		}
		values["theme"], values["font_size"] = r.FormValue("theme"), r.FormValue("font_size")
		values["reduce_motion"] = strconv.FormatBool(r.FormValue("reduce_motion") == "true")
		values["date_format"], values["time_format"] = r.FormValue("date_format"), r.FormValue("time_format")
		if !validAdminAppearance(values) {
			http.Error(w, adminText(r, "errors.settings_invalid"), http.StatusBadRequest)
			return
		}
		for key, value := range values {
			if err := preferences.SetAdminPreference(r.Context(), adminID, key, value); err != nil {
				http.Error(w, adminText(r, "errors.settings_save_failed"), http.StatusInternalServerError)
				return
			}
		}
		http.Redirect(w, r, r.URL.Path, http.StatusSeeOther)
		return
	}
	optionList := func(key string, choices []string) []adminAppearanceOption {
		options := make([]adminAppearanceOption, 0, len(choices))
		for _, value := range choices {
			label := catalog.T("user_settings.option_"+value, nil)
			if label == "user_settings.option_"+value {
				label = value
			}
			options = append(options, adminAppearanceOption{Value: value, Label: label, Selected: values[key] == value})
		}
		return options
	}
	data := map[string]any{
		"Path": r.URL.Path, "CSRF": csrfToken(r), "Appearance": catalog.T("pages.appearance", nil), "Loading": catalog.T("common.loading", nil),
		"ThemeLabel": catalog.T("user_settings.theme", nil), "FontSizeLabel": catalog.T("user_settings.font_size", nil),
		"ReduceMotionLabel": catalog.T("user_settings.reduce_motion", nil), "DateFormatLabel": catalog.T("user_settings.date_format", nil),
		"TimeFormatLabel": catalog.T("user_settings.time_format", nil), "Save": catalog.T("common.save", nil),
		"Themes":       optionList("theme", []string{"dark", "light", "auto"}),
		"FontSizes":    optionList("font_size", []string{"small", "medium", "large"}),
		"DateFormats":  optionList("date_format", []string{"auto", "YYYY-MM-DD", "MM/DD/YYYY", "DD/MM/YYYY"}),
		"TimeFormats":  optionList("time_format", []string{"auto", "12h", "24h"}),
		"ReduceMotion": values["reduce_motion"] == "true",
	}
	var content bytes.Buffer
	if err := adminAppearanceTemplate.Execute(&content, data); err != nil {
		http.Error(w, adminText(r, "errors.http_500_message"), http.StatusInternalServerError)
		return
	}
	h.RenderContentPage(w, r, catalog.T("admin.legacy.page.preferences", nil), catalog.T("admin.legacy.description.preferences", nil), content.String())
}

func validAdminAppearance(values map[string]string) bool {
	valid := func(value string, choices ...string) bool {
		for _, choice := range choices {
			if value == choice {
				return true
			}
		}
		return false
	}
	return valid(values["theme"], "dark", "light", "auto") &&
		valid(values["font_size"], "small", "medium", "large") &&
		valid(values["reduce_motion"], "true", "false") &&
		valid(values["date_format"], "auto", "YYYY-MM-DD", "MM/DD/YYYY", "DD/MM/YYYY") &&
		valid(values["time_format"], "auto", "12h", "24h")
}

// Notifications shows admin's own notifications page
func (h *Handler) Notifications(w http.ResponseWriter, r *http.Request) {
	h.renderAdminPage(w, r, "notifications")
}

// ServerAuditLogs shows audit logs page
func (h *Handler) ServerAuditLogs(w http.ResponseWriter, r *http.Request) {
	h.renderAdminPage(w, r, "audit-logs")
}

// ServerBackup shows backup management page
func (h *Handler) ServerBackup(w http.ResponseWriter, r *http.Request) {
	h.renderAdminPage(w, r, "backup")
}

// ServerUpdates shows update management page
func (h *Handler) ServerUpdates(w http.ResponseWriter, r *http.Request) {
	h.renderAdminPage(w, r, "updates")
}

// ServerSSL shows SSL/TLS configuration page
func (h *Handler) ServerSSL(w http.ResponseWriter, r *http.Request) {
	h.renderAdminPage(w, r, "ssl")
}

// ServerEmail shows email configuration page
func (h *Handler) ServerEmail(w http.ResponseWriter, r *http.Request) {
	h.renderAdminPage(w, r, "email")
}

// ServerScheduler shows scheduler page
func (h *Handler) ServerScheduler(w http.ResponseWriter, r *http.Request) {
	h.renderAdminPage(w, r, "scheduler")
}

// ServerMetrics shows metrics dashboard page
func (h *Handler) ServerMetrics(w http.ResponseWriter, r *http.Request) {
	h.renderAdminPage(w, r, "metrics")
}

// NetworkTor shows Tor configuration page
func (h *Handler) NetworkTor(w http.ResponseWriter, r *http.Request) {
	h.renderAdminPage(w, r, "network-tor")
}

// NetworkGeoIP shows GeoIP settings page
func (h *Handler) NetworkGeoIP(w http.ResponseWriter, r *http.Request) {
	h.renderAdminPage(w, r, "network-geoip")
}

// SecurityAuth shows authentication settings page
func (h *Handler) SecurityAuth(w http.ResponseWriter, r *http.Request) {
	h.renderAdminPage(w, r, "security-auth")
}

// SecurityTokens shows API token management page
func (h *Handler) SecurityTokens(w http.ResponseWriter, r *http.Request) {
	h.renderAdminPage(w, r, "security-tokens")
}

// ServerUsers shows user management page
func (h *Handler) ServerUsers(w http.ResponseWriter, r *http.Request) {
	h.renderAdminPage(w, r, "users")
}

// renderAdminPage renders a standard admin page with sidebar layout
func (h *Handler) renderAdminPage(w http.ResponseWriter, r *http.Request, pageID string) {
	catalog, _ := adminLocale(r)
	h.RenderContentPage(w, r, catalog.T("admin.legacy.page."+pageID, nil), catalog.T("admin.legacy.description."+pageID, nil), "")
}

// RenderContentPage places generated admin controls inside the isolated admin shell.
func (h *Handler) RenderContentPage(w http.ResponseWriter, r *http.Request, title, description, content string) {
	content = strings.ReplaceAll(strings.ReplaceAll(content, "</h1>", "</h2>"), "<h1", "<h2")
	h.renderAdminPageTemplate(w, r, "", title, description, content, nil)
}

func (h *Handler) RenderContentPageWithMetaRefresh(w http.ResponseWriter, r *http.Request, title, description, content string, enabled bool) {
	content = strings.ReplaceAll(strings.ReplaceAll(content, "</h1>", "</h2>"), "<h1", "<h2")
	metaRefresh := template.HTML("")
	if enabled {
		metaRefresh = template.HTML(`<meta http-equiv="refresh" content="30">`)
	}
	h.renderAdminPageTemplate(w, r, "", title, description, content, map[string]any{"MetaRefresh": metaRefresh})
}

func (h *Handler) renderAdminPageTemplate(w http.ResponseWriter, r *http.Request, page, title, description, content string, pageData any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	catalog, language := adminLocale(r)
	h.settingsMu.Lock()
	version := h.version
	statusProvider := h.statusProvider
	restartProvider := h.restartProvider
	pathBuilder := h.pathBuilder
	h.settingsMu.Unlock()
	root := h.adminRootPath()
	if pathBuilder != nil {
		root = pathBuilder(r, root)
	}
	status := "unavailable"
	if statusProvider != nil {
		if value, err := statusProvider(r.Context()); err == nil {
			status = value
		}
	}
	var restartReasons []string
	if restartProvider != nil {
		if values, err := restartProvider(r.Context()); err == nil {
			restartReasons = values
		}
	}
	theme := "dark"
	if cookie, err := r.Cookie("theme"); err == nil && (cookie.Value == "dark" || cookie.Value == "light" || cookie.Value == "auto") {
		theme = cookie.Value
	} else {
		h.settingsMu.Lock()
		if h.config != nil && (h.config.Web.UI.Theme == "dark" || h.config.Web.UI.Theme == "light" || h.config.Web.UI.Theme == "auto") {
			theme = h.config.Web.UI.Theme
		}
		h.settingsMu.Unlock()
	}
	themeClass, nextTheme, themeIcon := "theme-dark", "dark", "◐"
	switch theme {
	case "light":
		themeClass, nextTheme, themeIcon = "theme-light", "auto", "◑"
	case "auto":
		themeClass, nextTheme, themeIcon = "theme-auto", "dark", "◎"
	case "dark":
		nextTheme = "light"
	}
	basePath := ""
	if pathBuilder != nil {
		basePath = strings.TrimSuffix(pathBuilder(r, "/"), "/")
	}
	adminUsername := h.currentAdminUsername(r)
	adminRoot := strings.TrimSuffix(root, "/") + "/"
	labels := adminLabels(catalog)
	labels["loading"] = catalog.T("common.loading", nil)
	labels["dashboard"] = catalog.T("admin.legacy.dashboard", nil)
	labels["brand"] = catalog.T("admin.legacy.brand", nil)
	labels["admins_online"] = catalog.T("admin.admins_online", nil)
	labels["search"] = catalog.T("user_admin.search_label", nil)
	labels["search_button"] = catalog.T("user_admin.search", nil)
	labels["notifications"] = catalog.T("notifications.title", nil)
	labels["profile"] = catalog.T("admin.legacy.page.profile", nil)
	labels["preferences"] = catalog.T("admin.legacy.page.preferences", nil)
	labels["theme_group"] = catalog.T("theme.color_theme", nil)
	labels["dark"] = catalog.T("theme.dark", nil)
	labels["light"] = catalog.T("theme.light", nil)
	labels["auto"] = catalog.T("theme.auto", nil)
	labels["sign_out"] = catalog.T("admin.legacy.sign_out", nil)
	labels["toggle_navigation"] = catalog.T("nav.toggle_navigation", nil)
	labels["close_navigation"] = catalog.T("nav.toggle_navigation", nil)
	labels["navigation"] = catalog.T("admin.legacy.navigation", nil)
	labels["version"] = catalog.T("admin.legacy.version", nil)
	labels["status_healthy"] = catalog.T("admin.status_healthy", nil)
	labels["status_degraded"] = catalog.T("admin.status_degraded", nil)
	labels["status_unavailable"] = catalog.T("admin.status_unavailable", nil)
	labels["restart_required"] = catalog.T("admin.restart.title", nil)
	labels["restart_explanation"] = catalog.T("admin.restart.warning", nil)
	labels["review_settings"] = catalog.T("admin.legacy.settings", nil)
	values := map[string]any{
		"Root": adminRoot, "AdminRoot": strings.TrimSuffix(root, "/"), "AdminUsername": adminUsername,
		"OnlineAdmins": h.activeAdminUsernames(r), "UnreadAdminNotifications": h.unreadAdminNotificationCount(r),
		"RestartReasons": restartReasons, "DashboardActive": strings.TrimSuffix(r.URL.Path, "/") == strings.TrimSuffix(adminRoot, "/"),
		"NavSections":        h.adminNavigation(catalog, adminRoot, r.URL.Path),
		"DocumentationLabel": catalog.T("admin.legacy.documentation", nil), "CollapseAllLabel": catalog.T("admin.legacy.collapse_all", nil),
		"LogoutPath": func() string {
			if pathBuilder != nil {
				return pathBuilder(r, "/server/auth/logout")
			}
			return "/server/auth/logout"
		}(),
		"BasePath": basePath, "APIBase": basePath + "/api/v1", "Theme": theme, "NextTheme": nextTheme,
		"ThemeIcon": themeIcon, "ThemeButtonLabel": catalog.T("theme.color_theme", nil) + ": " + catalog.T("theme."+theme, nil),
		"ThemeClass": themeClass, "CSRF": csrfToken(r),
		"PreferenceCSRF": preferenceCSRFToken(w, r, basePath), "Title": title, "Description": description,
		"Content": template.HTML(content), "Lang": language, "Dir": catalog.Meta.Direction, "Direction": catalog.Meta.Direction,
		"Labels": labels, "Version": version, "HealthStatus": status,
		"SkipMain": catalog.T("admin.legacy.skip_content", nil), "SkipNavigation": catalog.T("admin.legacy.skip_navigation", nil),
		"NoIndex": true, "NoJS": false, "SEO": map[string]any{"NoIndex": true, "MetaTags": map[string]string{}, "OpenGraph": map[string]any{"Enabled": false}, "Twitter": map[string]any{"Enabled": false}},
		"MetaRefresh":    template.HTML(""),
		"SEODescription": description, "SEOTitle": title, "SEOKeywords": "", "CanonicalURL": "",
		"PageAssets":     template.HTML(`<link rel="stylesheet" href="` + template.HTMLEscapeString(basePath) + `/static/css/admin.css">`),
		"Loading":        catalog.T("common.loading", nil),
		"PageScript":     basePath + "/static/js/app.js",
		"StructuredData": template.JS(""), "BrandFavicon": "", "ToastDismiss": labels["common.close"],
		"NotificationTitle": labels["admin.notifications"], "NotificationEmpty": "", "NotificationUnread": "", "ReconnectingLabel": labels["notifications.reconnecting"],
		"ConfirmDialogLabel": "", "ConfirmDialogClose": labels["common.close"],
		"HomeTranslationsData": "", "OfflineStringsData": "", "PageScriptsData": "", "TrackingMarkupData": "",
		"ConsentBannerTop": template.HTML(""), "ConsentBanner": template.HTML(""), "SiteAnnouncements": template.HTML(""),
		"TrackingMarkup": template.HTML(""), "TrackingNoscript": template.HTML(""), "OfflineStrings": template.JS(""),
	}
	mergeTemplateFields(values, pageData)
	funcs := template.FuncMap{"t": func(key string) string { return catalog.T(key, nil) }}
	files := []string{"layout/base.tmpl", "layout/admin.tmpl", "partial/*.tmpl", "partial/admin/*.tmpl"}
	if page != "" {
		files = append(files, page)
	}
	parsed, err := templateengine.Parse(templateengine.FS, files, funcs)
	if err != nil {
		http.Error(w, adminText(r, "errors.page_template_invalid"), http.StatusInternalServerError)
		return
	}
	var rendered bytes.Buffer
	if err := parsed.ExecuteTemplate(&rendered, "base", values); err != nil {
		http.Error(w, adminText(r, "errors.page_template_invalid"), http.StatusInternalServerError)
		return
	}
	_, _ = w.Write(rendered.Bytes())
}

func mergeTemplateFields(target map[string]any, value any) {
	if value == nil {
		return
	}
	switch typed := value.(type) {
	case dashboardPageData:
		mergeTemplateFields(target, typed.adminTemplateData)
	case serverInfoPageData:
		mergeTemplateFields(target, typed.adminTemplateData)
	case logsPageData:
		mergeTemplateFields(target, typed.adminTemplateData)
	case map[string]any:
		for key, field := range typed {
			target[key] = field
		}
	}
	reflected := reflect.ValueOf(value)
	for reflected.Kind() == reflect.Pointer || reflected.Kind() == reflect.Interface {
		if reflected.IsNil() {
			return
		}
		reflected = reflected.Elem()
	}
	if reflected.Kind() != reflect.Struct {
		return
	}
	typeOf := reflected.Type()
	for index := 0; index < reflected.NumField(); index++ {
		field := reflected.Field(index)
		metadata := typeOf.Field(index)
		if metadata.Anonymous {
			continue
		}
		if metadata.PkgPath == "" && field.CanInterface() {
			target[metadata.Name] = field.Interface()
		}
	}
}

func (h *Handler) unreadAdminNotificationCount(r *http.Request) int {
	adminID, ok := AdminIDFromContext(r.Context())
	if !ok || h.store == nil {
		return 0
	}
	notificationStore, ok := h.store.(store.AdminNotificationStore)
	if !ok {
		return 0
	}
	count, err := notificationStore.CountUnreadAdminNotifications(r.Context(), adminID)
	if err != nil || count < 0 {
		return 0
	}
	return count
}

func (h *Handler) activeAdminUsernames(r *http.Request) []string {
	if h.store == nil {
		return nil
	}
	visibilityStore, ok := h.store.(store.AdminSessionVisibilityStore)
	if !ok {
		return nil
	}
	usernames, err := visibilityStore.ListActiveAdminUsernames(r.Context(), time.Now())
	if err != nil {
		return nil
	}
	return usernames
}
