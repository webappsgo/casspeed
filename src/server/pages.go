package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"html/template"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/admin"
	"github.com/casapps/casspeed/src/auth"
	"github.com/casapps/casspeed/src/common/i18n"
	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/service"
	"github.com/casapps/casspeed/src/server/store"
	"github.com/go-chi/chi/v5"
	"github.com/microcosm-cc/bluemonday"
	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/extension"
)

type publicPage struct {
	Title   string
	Lead    string
	Content string
}

var publicPages = map[string]publicPage{
	"about":           {Title: "About CasSpeed", Lead: "A self-hosted, privacy-respecting internet speed test.", Content: "CasSpeed is a free, open-source alternative to commercial speed test sites for home users, network administrators, and developers. It measures download and upload throughput, latency, jitter, and packet loss without advertisements or tracking.\n\nYou can run a test anonymously. Registered users can keep history, associate tests with named devices, and use API tokens for automation. Results stay private unless their owner explicitly creates a share link.\n\nThe product has no paid feature gates and does not require an external testing API. Source code and documentation are available at [GitHub](https://github.com/webappsgo/casspeed)."},
	"privacy":         {Title: "Privacy", Lead: "How this CasSpeed deployment handles speed test and account data.", Content: "This CasSpeed service is operated by the organization that installed it. The operator controls service availability and server-side retention settings.\n\nSpeed tests store measurement results, a one-way hash of the client IP address, and the user agent. The application does not store the plain client IP address. Anonymous results are retained for {retention}. Account history remains until the user deletes it or the account is removed.\n\nUnshared results are visible only to the originating anonymous browser session or the account that owns them. A result becomes public only after its owner explicitly creates a share link. A shared result contains measurements and does not disclose the plain IP address or user agent.\n\nAccount profile details, devices, and API tokens are private to their owner. Raw API tokens are shown once at creation and stored as SHA-256 hashes. Contact the service operator for privacy requests."},
	"terms":           {Title: "Terms of Service", Lead: "Use the service responsibly and only on networks you are authorized to test.", Content: "Use CasSpeed only to measure networks you are authorized to use. Do not use the service to disrupt its operation, evade access controls, or submit harmful content. The service is provided by its operator, who controls availability, retention, and applicable terms."},
	"help":            {Title: "Help", Lead: "Run a test, understand your result, or use the API.", Content: "Choose **Start speed test** on the [home page](/). The test measures latency, download speed, and upload speed using this CasSpeed server. Keep the page open while the test runs.\n\nUnshared results remain private to the browser session that started the test. Choose **Share result** to create a public link. Registered users can sign in to keep history and manage devices and API tokens.\n\n### API quick start\n\nStart a test with `POST /api/v1/speed-tests`. The response includes an `id`; connect to `GET /api/v1/speed-tests/{id}/status` for live updates. Retrieve an owned result with `GET /api/v1/speed-tests/{id}`. See the [API reference](/server/docs/swagger) for the API contract.\n\n### API documentation\n\n- [Swagger UI](/server/docs/swagger) explores REST operations.\n- [GraphiQL](/server/docs/graphql) runs read-only queries for public health, your own results, and shared results.\n- [MCP server](/server/help/mcp) makes API operations available to configured MCP clients.\n\nFor machine use, send a bearer API token in the `Authorization` header. Never place tokens in a URL or share them in logs. MCP clients use the same API token."},
	"help/mcp":        {Title: "MCP Help", Lead: "Connect an MCP client with a dedicated API bearer token.", Content: "CasSpeed exposes a Streamable HTTP MCP endpoint at `/api/v1/server/mcp`, with direct aliases at `/api/mcp` and `/mcp`. The endpoint accepts JSON-RPC over HTTP POST and requires the same `Authorization: Bearer …` API token used by the REST API.\n\nConfigure your MCP client to use the endpoint URL and a dedicated, revocable API token. Keep the token secret. The MCP transport uses protocol revision `2026-07-28`; clients must send `MCP-Protocol-Version` and `Mcp-Method` headers that match the JSON-RPC request metadata.\n\nMCP operations must enforce the same ownership and permissions as the matching API operations."},
	"dpo":             {Title: "Data Protection Contact", Lead: "Contact details for privacy requests.", Content: ""},
	"security":        {Title: "Security", Lead: "Report vulnerabilities privately and give the operator time to investigate.", Content: ""},
	"security/policy": {Title: "Security Disclosure Policy", Lead: "Coordinated disclosure helps protect users while issues are investigated.", Content: "Please report suspected vulnerabilities privately to the service operator. Allow reasonable time for investigation and remediation before public disclosure. Do not access, modify, or retain other users' data."},
	"security/thanks": {Title: "Security Hall of Fame", Lead: "Acknowledging responsible security research.", Content: "No security acknowledgements have been published."},
}

type registeredPage struct {
	Path            string
	Hub             string
	TitleKey        string
	DescriptionKey  string
	Order           int
	SitemapPriority float64
	Enabled         func(*Server) bool
	Audience        string
	RouteSummary    string
}

type registeredPublicPage = registeredPage

// Public pages and their hub links share one route registry.
func pageAlwaysEnabled(*Server) bool { return true }

var publicPageRegistry = []registeredPublicPage{
	{Path: "/", TitleKey: "home.title", SitemapPriority: 1.0, Enabled: pageAlwaysEnabled},
	{Path: "/server/about", TitleKey: "page_titles.about", SitemapPriority: 0.6, Enabled: pageAlwaysEnabled},
	{Path: "/server/privacy", TitleKey: "page_titles.privacy", SitemapPriority: 0.5, Enabled: pageAlwaysEnabled},
	{Path: "/server/help", TitleKey: "page_titles.help", SitemapPriority: 0.5, Enabled: pageAlwaysEnabled},
	{Path: "/server/preferences", TitleKey: "pages.preferences", Enabled: pageAlwaysEnabled},
	{Path: "/server/terms", TitleKey: "page_titles.terms", SitemapPriority: 0.4, Enabled: pageAlwaysEnabled},
	{Path: "/server/dpo", TitleKey: "page_titles.dpo", SitemapPriority: 0.4, Enabled: pageAlwaysEnabled},
	{Path: "/server/security", TitleKey: "page_titles.security", SitemapPriority: 0.5, Enabled: pageAlwaysEnabled},
	{Path: "/server/security/policy", TitleKey: "page_titles.security_policy", SitemapPriority: 0.4, Enabled: pageAlwaysEnabled},
	{Path: "/server/security/thanks", TitleKey: "page_titles.security_thanks", SitemapPriority: 0.3, Enabled: pageAlwaysEnabled},
	{Path: "/server/docs/swagger", TitleKey: "page_titles.swagger", SitemapPriority: 0.6, Enabled: pageAlwaysEnabled},
	{Path: "/server/docs/graphql", TitleKey: "page_titles.graphql", SitemapPriority: 0.6, Enabled: pageAlwaysEnabled},
	{Path: "/server/preferences/sync", Hub: "/server/preferences", TitleKey: "pages.sync", DescriptionKey: "pages.sync_description", Order: 10, Enabled: pageAlwaysEnabled},
	{Path: "/server/preferences/tokens", Hub: "/server/preferences", TitleKey: "pages.tokens", DescriptionKey: "auth.tokens_description", Order: 20, Enabled: pageAlwaysEnabled},
	{Path: "/server/help/mcp", Hub: "/server/help", TitleKey: "page_titles.help_mcp", DescriptionKey: "page_leads.help_mcp", Order: 10, Enabled: pageAlwaysEnabled},
}

var swaggerPageContentTemplate = template.Must(template.New("swagger-content").Parse(`<noscript><p>{{.NoScript}} <a href="{{.SpecURL}}">{{.SpecURL}}</a>.</p></noscript><div id="swagger-ui" data-spec-url="{{.SpecURL}}" data-url-label="{{.URLLabel}}" data-server-label="{{.ServerLabel}}" data-control-label="{{.ControlLabel}}" data-loading-label="{{.LoadingLabel}}" aria-live="polite"></div>`))
var graphqlPageContentTemplate = template.Must(template.New("graphql-content").Parse(`<div id="graphiql" class="graphiql-container" role="region" aria-label="{{.ExplorerLabel}}" aria-live="polite" aria-busy="true" data-endpoint="{{.Endpoint}}" data-editor-label="{{.ExplorerLabel}}">{{.Loading}}</div><noscript><p>{{.NoScript}} <a class="long-string" href="{{.Endpoint}}?query=%7Bhealth%7Bstatus%7D%7D">{{.Endpoint}}</a>.</p></noscript>`))
var privacyPageShellTemplate = template.Must(template.New("privacy-page-shell").Parse(`<div class="container container-md"><header class="page-header"><h1 class="page-title">{{.Title}}</h1><p class="page-lead">{{.Lead}}</p></header><div class="page-content">{{.Content}}</div></div>`))
var aboutFeaturesTemplate = template.Must(template.New("about-features").Parse(`<ul><li>{{.Download}}</li><li>{{.Upload}}</li><li>{{.Ping}}</li><li>{{.Jitter}}</li><li>{{.PacketLoss}}</li><li>{{.API}}</li></ul>`))
var aboutVersionTemplate = template.Must(template.New("about-version").Parse(`<dl><div><dt>{{.Version}}</dt><dd>{{.VersionValue}}</dd></div><div><dt>{{.BuildDate}}</dt><dd>{{.BuildDateValue}}</dd></div></dl>`))
var aboutLinksTemplate = template.Must(template.New("about-links").Parse(`<ul><li><a href="https://github.com/webappsgo/casspeed" rel="noopener noreferrer">GitHub</a></li><li><a href="{{.DocsURL}}">{{.DocsLabel}}</a></li></ul>`))
var aboutAttributionTemplate = template.Must(template.New("about-attribution").Parse(`<p><a href="https://db-ip.com/">IP Geolocation by DB-IP</a></p><p>IP geolocation city data (CC BY 4.0) by <a href="https://db-ip.com/">DB-IP</a>, distributed by <a href="https://github.com/sapics/ip-location-db">sapics/ip-location-db</a>.</p><p>IP geolocation ASN and country data (PDDL) from public routing and network data distributed by <a href="https://github.com/sapics/ip-location-db">sapics/ip-location-db</a>.</p>`))
var publicHubCardTemplate = template.Must(template.New("public-hub-card").Parse(`<section class="section-card" aria-labelledby="{{.ID}}"><h2 id="{{.ID}}">{{.Title}}</h2><ul class="hub-list">{{range .Pages}}<li class="hub-item"><a class="hub-link" href="{{.Path}}"><span class="hub-title">{{.Title}}</span><span class="hub-desc">{{.Description}}</span></a></li>{{end}}</ul></section>`))

type publicHubLink struct {
	Path, Title, Description string
}

func (s *Server) publicHubCard(r *http.Request, hub string) template.HTML {
	language, _ := requestLanguage(r)
	catalog, err := i18n.Resolve(language)
	if err != nil {
		return ""
	}
	key, id := "pages.more_help", "more-help"
	if hub == "/server/preferences" {
		key, id = "pages.more_preferences", "more-preferences"
	}
	links := make([]publicHubLink, 0)
	for _, registered := range registeredPagesForHub(hub, s) {
		links = append(links, publicHubLink{
			Path:        prefixPagePath(requestPathPrefix(r), registered.Path),
			Title:       catalog.T(registered.TitleKey, nil),
			Description: catalog.T(registered.DescriptionKey, nil),
		})
	}
	return template.HTML(executeTemplate(publicHubCardTemplate, map[string]any{
		"ID":    id,
		"Title": catalog.T(key, nil), "Pages": links,
	}))
}

var themeControlsTemplate = template.Must(template.New("theme-controls").Parse(`<div class="theme-toggle" role="group" aria-label="{{.GroupLabel}}"><form method="post" action="{{.Path}}" class="theme-toggle-form"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="theme" value="dark"><button class="theme-toggle__btn" type="submit" aria-pressed="{{if eq .Theme "dark"}}true{{else}}false{{end}}" aria-label="{{.DarkLabel}}" title="{{.DarkLabel}}" data-loading-text="{{$.Loading}}">◐</button></form><form method="post" action="{{.Path}}" class="theme-toggle-form"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="theme" value="light"><button class="theme-toggle__btn" type="submit" aria-pressed="{{if eq .Theme "light"}}true{{else}}false{{end}}" aria-label="{{.LightLabel}}" title="{{.LightLabel}}" data-loading-text="{{$.Loading}}">◑</button></form><form method="post" action="{{.Path}}" class="theme-toggle-form"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="theme" value="auto"><button class="theme-toggle__btn" type="submit" aria-pressed="{{if eq .Theme "auto"}}true{{else}}false{{end}}" aria-label="{{.AutoLabel}}" title="{{.AutoLabel}}" data-loading-text="{{$.Loading}}">◎</button></form></div>`))

func renderThemeControls(r *http.Request, csrf, theme string, catalog *i18n.Catalog) template.HTML {
	return template.HTML(executeTemplate(themeControlsTemplate, map[string]string{
		"Path":       prefixPagePath(requestPathPrefix(r), "/server/preferences"),
		"CSRF":       csrf,
		"Theme":      theme,
		"Loading":    catalog.T("common.loading", nil),
		"GroupLabel": catalog.T("theme.color_theme", nil),
		"DarkLabel":  catalog.T("theme.dark", nil),
		"LightLabel": catalog.T("theme.light", nil),
		"AutoLabel":  catalog.T("theme.auto", nil),
	}))
}

var accountActionsTemplate = template.Must(template.New("account-actions").Parse(`<div class="notification-bell"><details><summary aria-label="{{.Notifications}}{{if gt .Unread 0}} {{.UnreadDisplay}} {{.UnreadLabel}}{{end}}"><svg class="bell-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M18 9a6 6 0 0 0-12 0c0 7-3 7-3 9h18c0-2-3-2-3-9M10 21h4" fill="{{if gt .Unread 0}}currentColor{{else}}none{{end}}" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg>{{if gt .Unread 0}}<span class="badge" aria-label="{{.UnreadDisplay}} {{.UnreadLabel}}">{{.UnreadDisplay}}</span>{{end}}</summary><div class="notification-dropdown"><div class="dropdown-header"><strong>{{.Notifications}}</strong><form class="stack" method="post" action="/users/notifications/read-all"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><button class="btn" type="submit" data-loading-text="{{$.Loading}}">{{.MarkAllRead}}</button></form></div><div class="notification-list">{{if .Items}}{{range .Items}}<form method="post" action="/users/notifications/{{.ID}}/read" class="notification-item {{if .Unread}}unread{{end}}"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><input type="hidden" name="next" value="{{.Link}}"><button class="btn" type="submit" data-loading-text="{{$.Loading}}"><span class="notification-icon" aria-hidden="true">{{.Icon}}</span><span class="notification-title">{{.Title}}</span><span class="notification-message">{{.Message}}</span><time class="notification-time">{{.CreatedAt}}</time></button></form>{{end}}{{else}}<p>{{.Empty}}</p>{{end}}</div><a class="dropdown-footer" href="/users/notifications">{{.ViewAll}}</a></div></details></div><details class="profile-menu"><summary><img class="avatar" src="{{.Avatar}}" alt=""><span>{{.Username}}</span></summary><div class="profile-dropdown"><a href="/users">{{.Profile}}</a><a href="/history">{{.History}}</a><a href="/devices">{{.Devices}}</a><a href="/users/settings">{{.Settings}}</a><a href="/users/settings/email">{{.EmailSettings}}</a><a href="/users/security">{{.Security}}</a><a href="/users/tokens">{{.Tokens}}</a><a href="/users/data/export">{{.DataExport}}</a><a href="/server/preferences">{{.Preferences}}</a><a href="/server/help">{{.Help}}</a><form class="stack" method="post" action="/server/auth/logout"><input type="hidden" name="csrf_token" value="{{.SessionCSRF}}"><button class="btn" type="submit" data-loading-text="{{$.Loading}}">{{.SignOut}}</button></form>{{if .ShowThemeToggle}}{{.ThemeControls}}{{end}}</div></details>`))
var notificationListTemplate = template.Must(template.New("notification-list").Parse(`<form class="stack" method="post" action="/users/notifications/read-all"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><button class="btn btn-secondary" type="submit" data-loading-text="{{$.Loading}}">{{.MarkAllRead}}</button></form><form class="stack" method="post" action="/users/notifications/clear"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><button class="btn btn-danger" type="button" popovertarget="clear-notifications">{{.ClearAll}}</button><div id="clear-notifications" popover aria-labelledby="clear-notifications-title"><h3 id="clear-notifications-title">{{.ClearAll}}</h3><p>{{.ClearAll}}?</p><button class="btn btn-secondary" type="button" popovertarget="clear-notifications" popovertargetaction="hide">{{.Cancel}}</button><button class="btn btn-danger" type="submit" data-loading-text="{{$.Loading}}">{{.Confirm}}</button></div></form>{{if .Items}}<div class="notification-list">{{range .Items}}<form method="post" action="/users/notifications/{{.ID}}/read" class="notification-item {{if .Unread}}unread{{end}}"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><input type="hidden" name="next" value="{{.Link}}"><button class="btn" type="submit" data-loading-text="{{$.Loading}}"><span class="notification-icon" aria-hidden="true">{{.Icon}}</span><span class="notification-title">{{.Title}}</span><span class="notification-message">{{.Message}}</span><time class="notification-time">{{.CreatedAt}}</time></button></form>{{end}}</div>{{else}}<p class="empty-state">{{.Empty}}</p>{{end}}`))
var userProfilePageTemplate = template.Must(template.New("user-profile").Parse(`<dl><dt>{{.UsernameLabel}}</dt><dd>{{.Username}}</dd><dt>{{.EmailLabel}}</dt><dd>{{.Email}}</dd></dl>{{.SettingsForm}}<div class="user-profile-actions"><a class="btn btn-secondary" href="/users/tokens">{{.Tokens}}</a><a class="btn btn-secondary" href="/users/notifications">{{.Notifications}}</a></div>`))
var publicProfileTemplate = template.Must(template.New("public-profile").Parse(`<div class="profile-card">{{if .Avatar}}<img class="profile-avatar" src="{{.Avatar}}" alt="">{{end}}<h2>{{.DisplayName}}</h2><p class="profile-username">@{{.Username}}</p>{{if .Verified}}<p>{{.VerifiedLabel}}</p>{{end}}{{if .Bio}}<p>{{.Bio}}</p>{{end}}{{if .Location}}<p>{{.Location}}</p>{{end}}{{if .Website}}<p><a href="{{.Website}}" rel="nofollow noopener">{{.Website}}</a></p>{{end}}{{if .Email}}<p><a href="mailto:{{.Email}}">{{.Email}}</a></p>{{end}}<p>{{.JoinedLabel}} {{.CreatedAt}}</p></div>`))
var emailVerificationFormTemplate = template.Must(template.New("email-verification").Parse(`<p>{{.Message}}</p><form class="stack" method="post" action="/server/auth/verify"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="token" value="{{.Token}}"><button class="btn" type="submit" data-loading-text="{{$.Loading}}">{{.Confirm}}</button></form>`))
var userEmailSettingsTemplate = template.Must(template.New("user-email-settings").Parse(`{{if .Status}}<p role="status">{{.Status}}</p>{{end}}{{if .Error}}<p role="alert">{{.Error}}</p>{{end}}<section class="settings-section"><h2>{{.AccountTitle}}</h2><p>{{.AccountValue}} — {{.AccountVerified}}</p><form class="stack" method="post" action="/users/settings/email/account"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><div class="form-group"><label for="account_email">{{.NewEmail}}</label><input class="input" id="account_email" type="email" name="email" autocomplete="email" required></div><div class="form-group"><label for="account_current_password">{{.CurrentPassword}}</label><input class="input" id="account_current_password" type="password" name="current_password" autocomplete="current-password" required></div><button class="btn" type="submit" data-loading-text="{{$.Loading}}">{{.ChangeAccount}}</button></form></section><section class="settings-section"><h2>{{.NotificationTitle}}</h2><p>{{.NotificationValue}} — {{.NotificationStatus}}</p><form class="stack" method="post" action="/users/settings/email/notification"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><div class="form-group"><label for="notification_email">{{.NotificationEmail}}</label><input class="input" id="notification_email" type="email" name="email" value="{{.NotificationAddress}}" autocomplete="email"></div><button class="btn" type="submit" data-loading-text="{{$.Loading}}">{{.SaveNotification}}</button></form><form class="stack" method="post" action="/users/settings/email/use-account"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="use_account_email" value="on"><button class="btn" type="submit" data-loading-text="{{$.Loading}}">{{.UseAccount}}</button></form><form class="stack" method="post" action="/users/settings/email/notification/remove"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><button class="btn" type="submit" data-loading-text="{{$.Loading}}">{{.RemoveNotification}}</button></form></section>`))
var userTokensPageTemplate = template.Must(template.New("user-tokens").Parse(`<p>{{.Description}}</p>{{if .OneTimeToken}}<section class="section-card" aria-labelledby="user-token-once-title"><h2 id="user-token-once-title">{{.YourToken}}</h2><p role="status">{{.OneTimeLabel}}</p><div class="copy-block"><code id="user-one-time-token" class="copy-value">{{.OneTimeToken}}</code><button class="btn btn-secondary copy-btn" type="button" data-copy="user-one-time-token" data-copy-success="{{.CopySuccess}}" data-copy-failure="{{.CopyFailure}}">{{.CopyButton}}</button><span class="copy-feedback" aria-live="polite"></span></div></section>{{end}}<form class="stack" method="post" action="/users/tokens"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><div class="form-group"><label for="new-token-name">{{.NameLabel}}</label><input class="input" id="new-token-name" name="name" maxlength="64" required></div><div class="form-group"><label for="new-token-scope">{{.ScopeLabel}}</label><select class="input" id="new-token-scope" name="scope"><option value="global" selected>global</option><option value="read">{{.ReadScope}}</option><option value="read-write">{{.WriteScope}}</option></select></div><div class="form-group"><label for="new-token-expiration">{{.ExpiresLabel}}</label><select class="input" id="new-token-expiration" name="expires_in"><option value="">{{.ConfiguredDefault}}</option><option value="never">{{.NeverExpires}}</option><option value="7d">7 days</option><option value="1m">1 month</option><option value="6m">6 months</option><option value="1y">1 year</option><option value="custom">{{.CustomExpiry}}</option></select></div><div class="form-group"><label for="new-token-expiry-date">{{.ExpiryDateLabel}}</label><input class="input" id="new-token-expiry-date" name="expires_at" type="date"></div><button class="btn btn-primary" type="submit" data-loading-text="{{$.Loading}}">{{.CreateToken}}</button></form>{{if .Tokens}}<div class="table-wrapper" tabindex="0"><table class="data-table"><thead><tr><th scope="col">{{.NameLabel}}</th><th scope="col">{{.TokenLabel}}</th><th scope="col">{{.ScopeLabel}}</th><th scope="col">{{.CreatedLabel}}</th><th scope="col">{{.LastUsedLabel}}</th><th scope="col">{{.ExpiresLabel}}</th><th scope="col">{{.ActionsLabel}}</th></tr></thead><tbody>{{range .Tokens}}<tr><td>{{.Name}}</td><td><code class="copy-value">{{.Masked}}</code></td><td>{{.Scope}}</td><td>{{.CreatedAt}}</td><td>{{.LastUsed}}</td><td>{{.ExpiresAt}}</td><td><form class="stack" method="post" action="/users/tokens/{{.ID}}/rotate"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><button class="btn btn-secondary" type="button" popovertarget="rotate-token-{{.ID}}">{{$.Rotate}}</button><div id="rotate-token-{{.ID}}" popover aria-labelledby="rotate-token-title-{{.ID}}"><h3 id="rotate-token-title-{{.ID}}">{{$.Rotate}}</h3><p>{{$.Rotate}}: {{.Name}}</p><button class="btn btn-secondary" type="button" popovertarget="rotate-token-{{.ID}}" popovertargetaction="hide">{{$.Cancel}}</button><button class="btn btn-danger" type="submit" data-loading-text="{{$.Loading}}">{{$.Confirm}}</button></div></form><form class="stack" method="post" action="/users/tokens/{{.ID}}/delete"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><button class="btn btn-danger" type="button" popovertarget="revoke-token-{{.ID}}">{{$.Revoke}}</button><div id="revoke-token-{{.ID}}" popover aria-labelledby="revoke-token-title-{{.ID}}"><h3 id="revoke-token-title-{{.ID}}">{{$.Revoke}}</h3><p>{{$.Revoke}}: {{.Name}}</p><button class="btn btn-secondary" type="button" popovertarget="revoke-token-{{.ID}}" popovertargetaction="hide">{{$.Cancel}}</button><button class="btn btn-danger" type="submit" data-loading-text="{{$.Loading}}">{{$.Confirm}}</button></div></form></td></tr>{{end}}</tbody></table></div>{{else}}<p class="empty-state">{{.Empty}}</p>{{end}}`))
var userSettingsPageTemplate = template.Must(template.New("user-settings-page").Parse(`{{if .Error}}<p role="alert">{{.Error}}</p>{{end}}{{if .Status}}<p role="status">{{.Status}}</p>{{end}}{{if .Notifications}}<p role="status">{{if .SMTPReady}}{{.SMTPAvailable}}{{else}}{{.SMTPUnavailable}}{{end}}</p><form class="stack" method="post" action="{{.Action}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><div class="table-wrapper" tabindex="0"><table class="data-table"><thead><tr><th scope="col">{{.EventLabel}}</th><th scope="col">{{.WebUILabel}}</th><th scope="col">{{.EmailLabel}}</th></tr></thead><tbody>{{range .Fields}}{{if .CategoryStart}}<tr class="notification-category"><th scope="rowgroup" colspan="3">{{.Category}}</th></tr>{{end}}<tr><th scope="row">{{.Label}}</th><td><input id="webui-{{.Name}}" aria-label="{{.Label}} — {{$.WebUILabel}}" name="webui.{{.Name}}" type="checkbox" value="true" {{if .Checked}}checked{{end}} {{if .Disabled}}disabled{{end}}>{{if not .Disabled}}<input type="hidden" name="webui.{{.Name}}" value="false">{{end}}</td><td>{{if .HasEmail}}<input id="email-{{.Name}}" aria-label="{{.Label}} — {{$.EmailLabel}}" name="email.{{.Name}}" type="checkbox" value="true" {{if .EmailChecked}}checked{{end}} {{if .Disabled}}disabled{{end}}>{{if not .Disabled}}<input type="hidden" name="email.{{.Name}}" value="false">{{end}}{{else}}—{{end}}</td></tr>{{end}}</tbody></table></div><button class="btn btn-primary" type="submit" data-loading-text="{{$.Loading}}">{{.Save}}</button></form>{{else}}<form class="stack" method="post" action="{{.Action}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}">{{range .Fields}}<div class="form-group"><label for="{{.Name}}">{{.Label}}</label>{{if eq .Type "select"}}<select class="input" id="{{.Name}}" name="{{.Name}}">{{range .Options}}<option value="{{.Value}}" {{if .Selected}}selected{{end}}>{{.Label}}</option>{{end}}</select>{{else if eq .Type "textarea"}}<textarea class="input" id="{{.Name}}" name="{{.Name}}" maxlength="{{.MaxLength}}">{{.Value}}</textarea>{{else if eq .Type "checkbox"}}<input class="input" id="{{.Name}}" name="{{.Name}}" type="checkbox" value="true" {{if .Checked}}checked{{end}} {{if .Disabled}}disabled{{end}}>{{if not .Disabled}}<input type="hidden" name="{{.Name}}" value="false">{{end}}{{else}}<input class="input" id="{{.Name}}" name="{{.Name}}" type="{{.Type}}" value="{{.Value}}" maxlength="{{.MaxLength}}">{{end}}</div>{{end}}<button class="btn btn-primary" type="submit" data-loading-text="{{$.Loading}}">{{.Save}}</button></form>{{end}}{{if .Avatar}}<section class="settings-section" aria-labelledby="avatar-settings-title"><h2 id="avatar-settings-title">{{.AvatarTitle}}</h2><img class="avatar" src="{{.AvatarPreview}}" alt="{{.AvatarCurrent}}"><form class="stack" method="post" action="{{.Action}}" enctype="multipart/form-data"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="form_type" value="avatar"><div class="form-group"><label for="avatar_type">{{.AvatarTypeLabel}}</label><select class="input" id="avatar_type" name="type"><option value="gravatar" {{if eq .AvatarType "gravatar"}}selected{{end}}>{{.AvatarGravatar}}</option><option value="upload" {{if eq .AvatarType "upload"}}selected{{end}}>{{.AvatarUpload}}</option></select></div><div class="form-group"><label for="avatar_file">{{.AvatarUpload}}</label><input class="input" id="avatar_file" type="file" name="file" accept="image/png,image/jpeg,image/gif,image/bmp,image/webp,image/x-icon,image/vnd.microsoft.icon"></div><button class="btn btn-primary" type="submit" data-loading-text="{{$.Loading}}">{{.AvatarSave}}</button></form><form class="stack" method="post" action="{{.Action}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="form_type" value="avatar"><input type="hidden" name="type" value="gravatar"><button class="btn btn-secondary" type="submit" data-loading-text="{{$.Loading}}">{{.AvatarReset}}</button></form></section>{{end}}`))
var userSecurityHomeTemplate = template.Must(template.New("user-security-home").Parse(`<ul><li><a href="/users/security/password">{{.Password}}</a></li><li><a href="/users/security/2fa">{{.TwoFactor}}</a></li><li><a href="/users/security/passkeys">{{.Passkeys}}</a></li><li><a href="/users/security/sessions">{{.Sessions}}</a></li></ul>`))
var userPasswordFormTemplate = template.Must(template.New("user-password-form").Parse(`{{if .Error}}<p role="alert">{{.Error}}</p>{{end}}<form class="stack" method="post" action="/users/security/password"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><div class="form-group"><label for="current_password">{{.Current}}</label><input class="input" type="password" id="current_password" name="current_password" autocomplete="current-password" required></div><div class="form-group"><label for="new_password">{{.New}}</label><input class="input" type="password" id="new_password" name="new_password" autocomplete="new-password" required></div><div class="form-group"><label for="confirm_password">{{.Confirm}}</label><input class="input" type="password" id="confirm_password" name="confirm_password" autocomplete="new-password" required></div><button class="btn btn-primary" type="submit" data-loading-text="{{$.Loading}}">{{.Save}}</button></form>`))
var userSessionsTemplate = template.Must(template.New("user-sessions").Parse(`<p>{{.Description}}</p><ul>{{range .Sessions}}<li>{{.CreatedAt}} {{if .Current}}<strong>{{$.CurrentLabel}}</strong>{{end}}<form class="stack" method="post" action="/users/security/sessions/{{.ID}}/revoke"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><button class="btn btn-danger" type="button" popovertarget="revoke-session-{{.ID}}">{{$.Revoke}}</button><div id="revoke-session-{{.ID}}" popover aria-labelledby="revoke-session-title-{{.ID}}"><h3 id="revoke-session-title-{{.ID}}">{{$.Revoke}}</h3><p>{{$.Revoke}}: {{.CreatedAt}}</p><button class="btn btn-secondary" type="button" popovertarget="revoke-session-{{.ID}}" popovertargetaction="hide">{{$.Cancel}}</button><button class="btn btn-danger" type="submit" data-loading-text="{{$.Loading}}">{{$.Confirm}}</button></div></form></li>{{else}}<li class="empty-state">{{.Empty}}</li>{{end}}</ul>`))

var userRegistrationFormTemplate = template.Must(template.New("user-registration-form").Parse(`<form class="stack" method="post" action="/server/auth/register"><input type="hidden" name="csrf_token" value="{{.CSRF}}">{{if .Error}}<p class="alert alert-danger" role="alert">{{.Error}}</p>{{end}}<div class="form-group"><label for="register-username">{{.Username}}</label><input id="register-username" name="username" type="text" autocomplete="username" minlength="2" maxlength="39" required></div><div class="form-group"><label for="register-email">{{.Email}}</label><input id="register-email" name="email" type="email" autocomplete="email" required></div><div class="form-group"><label for="register-password">{{.Password}}</label><input id="register-password" name="password" type="password" autocomplete="new-password" minlength="8" required></div><button class="btn" type="submit" data-loading-text="{{$.Loading}}">{{.Submit}}</button></form><p><a href="/server/auth/login">{{.Login}}</a></p>`))

func (s *Server) renderUserRegistrationPage(w http.ResponseWriter, r *http.Request, csrf, message string, status int) {
	language, _ := requestLanguage(r)
	catalog, _ := i18n.Resolve(language)
	errorMessage := ""
	if message != "" {
		errorMessage = catalog.T("auth.register_failed", nil)
	}
	content := executeTemplate(userRegistrationFormTemplate, map[string]string{
		"Loading": catalog.T("common.loading", nil),
		"CSRF":    csrf, "Error": errorMessage, "Username": catalog.T("auth.username_create", nil),
		"Email": catalog.T("auth.email", nil), "Password": catalog.T("auth.password", nil),
		"Submit": catalog.T("auth.register", nil), "Login": catalog.T("auth.already_have_account", nil),
	})
	page := publicPageTemplateData{Title: catalog.T("auth.register", nil), Lead: catalog.T("auth.registration_lead", nil), NoIndex: true, CSRFToken: csrf, Sections: []renderedPageSection{{ID: "registration", Title: catalog.T("auth.register", nil), Content: template.HTML(content)}}}
	if err := s.preparePageChrome(w, r, &page); err != nil {
		writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	w.WriteHeader(status)
	_ = renderPublicPage(w, r, page)
}

func (s *Server) handleEmailVerificationPage(w http.ResponseWriter, r *http.Request) {
	token := chi.URLParam(r, "token")
	writeTokenError := func(status int) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		safeRequest := r.Clone(r.Context())
		safeURL := *r.URL
		safeURL.Path = "/server/auth/verify"
		safeURL.RawPath = ""
		safeURL.RawQuery = ""
		safeRequest.URL = &safeURL
		s.renderPrivatePageError(w, safeRequest, status)
	}
	if len(token) < 32 || len(token) > 256 {
		writeTokenError(http.StatusNotFound)
		return
	}
	verificationStore, ok := s.Store.(store.EmailVerificationStore)
	if !ok {
		writeTokenError(http.StatusServiceUnavailable)
		return
	}
	tokenHash := sha256.Sum256([]byte(token))
	valid, err := verificationStore.ValidateEmailVerification(r.Context(), hex.EncodeToString(tokenHash[:]), time.Now().UTC())
	if err != nil {
		writeTokenError(http.StatusServiceUnavailable)
		return
	}
	if !valid {
		writeTokenError(http.StatusNotFound)
		return
	}
	language, _ := requestLanguage(r)
	catalog, err := i18n.Resolve(language)
	if err != nil {
		writeTokenError(http.StatusInternalServerError)
		return
	}
	csrf := s.issuePreferenceCSRF(w, r)
	content := executeTemplate(emailVerificationFormTemplate, map[string]string{
		"Loading": catalog.T("common.loading", nil),
		"Token":   token,
		"CSRF":    csrf,
		"Message": catalog.T("auth.verify_email_lead", nil),
		"Confirm": catalog.T("auth.verify_email", nil),
	})
	page := publicPageTemplateData{Title: catalog.T("auth.verify_email", nil), Lead: catalog.T("auth.verify_email_lead", nil), NoIndex: true, Sections: []renderedPageSection{{ID: "email-verification", Title: catalog.T("auth.verify_email", nil), Content: template.HTML(content)}}}
	if err := s.preparePageChrome(w, r, &page); err != nil {
		writeTokenError(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	if err := renderPublicPage(w, r, page); err != nil {
		return
	}
}

func (s *Server) handleUserEmailSettings(w http.ResponseWriter, r *http.Request) {
	identity, err := s.userPageIdentity(r)
	if err != nil {
		writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	if identity == nil || identity.User == nil {
		http.Redirect(w, r, "/server/auth/login?redirect="+url.QueryEscape(r.URL.Path), http.StatusSeeOther)
		return
	}
	language, _ := requestLanguage(r)
	catalog, err := i18n.Resolve(language)
	if err != nil {
		writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	statusMessage := ""
	errorMessage := ""
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil || !sameOriginPageRequest(r) || !validPreferenceCSRF(r) {
			writeLocalizedPageHTTPError(w, r, http.StatusForbidden)
			return
		}
		actionType := r.FormValue("type")
		switch r.URL.Path {
		case "/users/settings/email/account":
			actionType = "account"
		case "/users/settings/email/notification", "/users/settings/email/notification/remove", "/users/settings/email/use-account":
			actionType = "notification"
		}
		payload, _ := json.Marshal(map[string]string{"type": actionType, "email": r.FormValue("email"), "current_password": r.FormValue("current_password")})
		apiRequest := r.Clone(r.Context())
		apiRequest.Body = io.NopCloser(strings.NewReader(string(payload)))
		apiRequest.Header = r.Header.Clone()
		apiRequest.Header.Set("Content-Type", "application/json")
		apiResponse := httptest.NewRecorder()
		s.UserHandler.UpdateEmail(apiResponse, apiRequest)
		if apiResponse.Code == http.StatusAccepted {
			statusMessage = catalog.T("auth.email_verification_sent", nil)
		} else if apiResponse.Code >= 200 && apiResponse.Code < 300 {
			statusMessage = catalog.T("auth.email_settings_updated", nil)
		} else {
			errorMessage = catalog.T("auth.email_settings_failed", nil)
		}
	}
	user, err := s.Store.GetUser(r.Context(), userIDString(identity.User.ID))
	if err != nil || user == nil {
		writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	csrf := s.issuePreferenceCSRF(w, r)
	verified := catalog.T("auth.email_unverified", nil)
	if user.EmailVerified {
		verified = catalog.T("auth.email_verified", nil)
	}
	notificationEmail := user.NotificationEmail
	notificationStatus := catalog.T("auth.email_verified", nil)
	if user.NotificationEmail != "" && !user.NotificationEmailVerified {
		notificationStatus = catalog.T("auth.email_unverified", nil)
	}
	if notificationEmail == "" {
		notificationEmail = catalog.T("auth.account_email_default", nil)
	}
	content := executeTemplate(userEmailSettingsTemplate, map[string]string{
		"Loading": catalog.T("common.loading", nil),
		"CSRF":    csrf, "Status": statusMessage, "Error": errorMessage,
		"AccountTitle": catalog.T("auth.account_email", nil), "AccountValue": user.Email, "AccountVerified": verified,
		"NewEmail": catalog.T("auth.new_email", nil), "CurrentPassword": catalog.T("auth.current_password", nil), "ChangeAccount": catalog.T("auth.change_account_email", nil),
		"NotificationTitle": catalog.T("auth.notification_email", nil), "NotificationValue": notificationEmail, "NotificationStatus": notificationStatus,
		"NotificationEmail": catalog.T("auth.notification_email", nil), "NotificationAddress": user.NotificationEmail,
		"SaveNotification": catalog.T("user_settings.save", nil),
		"UseAccount":       catalog.T("auth.account_email_default", nil), "RemoveNotification": catalog.T("auth.remove_notification_email", nil),
	})
	page := publicPageTemplateData{Title: catalog.T("auth.email_settings", nil), Lead: catalog.T("auth.email_settings_lead", nil), NoIndex: true, CSRFToken: csrf, Sections: []renderedPageSection{{ID: "email-settings", Title: catalog.T("auth.email_settings", nil), Content: template.HTML(content)}}}
	if err := s.preparePageChrome(w, r, &page); err != nil {
		writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err := renderPublicPage(w, r, page); err != nil {
		return
	}
}

type publicUserProfile struct {
	Username    string            `json:"username"`
	DisplayName string            `json:"display_name"`
	Avatar      map[string]string `json:"avatar,omitempty"`
	Bio         string            `json:"bio,omitempty"`
	Location    string            `json:"location,omitempty"`
	Website     string            `json:"website,omitempty"`
	Email       string            `json:"email,omitempty"`
	Verified    bool              `json:"verified"`
	CreatedAt   time.Time         `json:"created_at"`
}

func (s *Server) publicUserProfile(r *http.Request, username string) (*publicUserProfile, error) {
	user, err := s.Store.GetUserByUsername(r.Context(), username)
	if err != nil || user == nil || user.Visibility == "private" {
		return nil, err
	}
	settings := &model.UserSettings{}
	if settingsStore, ok := s.Store.(store.UserSettingsReader); ok {
		settings, err = settingsStore.GetUserSettings(r.Context(), userIDString(user.ID))
		if err != nil {
			return nil, err
		}
	}
	profile := &publicUserProfile{
		Username: user.Username, DisplayName: user.DisplayName, Bio: user.Bio,
		Website: user.Website, Verified: user.EmailVerified, CreatedAt: user.CreatedAt,
	}
	torRequest := overlayRequestKind(r) == "tor"
	if profile.DisplayName == "" {
		profile.DisplayName = user.Username
	}
	profile.Location = user.Location
	if settings.ShowEmail && !torRequest {
		profile.Email = user.Email
	}
	if torRequest {
		profile.Website = ""
		profile.CreatedAt = profile.CreatedAt.UTC()
		profile.Avatar = avatarURLs(user, true)
	} else {
		profile.Avatar = avatarURLs(user, false)
	}
	return profile, nil
}

func publicPageText(r *http.Request, key string, values map[string]string) string {
	language, _ := requestLanguage(r)
	catalog, err := i18n.Resolve(language)
	if err != nil {
		catalog, _ = i18n.Resolve("en")
	}
	return catalog.T(key, values)
}

func (s *Server) handlePublicUserProfileAPI(w http.ResponseWriter, r *http.Request) {
	profile, err := s.publicUserProfile(r, chi.URLParam(r, "username"))
	if err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": publicPageText(r, "pages.security.profile_load_failed", nil)})
		return
	}
	if profile == nil {
		writeUserJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": publicPageText(r, "pages.security.profile_not_found", nil)})
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=60, stale-while-revalidate=300")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "data": profile})
}

func (s *Server) handlePublicUserProfilePage(w http.ResponseWriter, r *http.Request) {
	profile, err := s.publicUserProfile(r, chi.URLParam(r, "username"))
	if err != nil {
		http.Error(w, publicPageText(r, "pages.security.profile_load_failed", nil), http.StatusInternalServerError)
		return
	}
	if profile == nil {
		http.Error(w, publicPageText(r, "pages.security.profile_not_found", nil), http.StatusNotFound)
		return
	}
	language, _ := requestLanguage(r)
	catalog, err := i18n.Resolve(language)
	if err != nil {
		http.Error(w, publicPageText(r, "pages.security.profile_unavailable", nil), http.StatusInternalServerError)
		return
	}
	avatar := profile.Avatar["256"]
	content := executeTemplate(publicProfileTemplate, map[string]any{
		"Username": profile.Username, "DisplayName": profile.DisplayName, "Avatar": avatar,
		"Bio": profile.Bio, "Location": profile.Location, "Website": profile.Website, "Email": profile.Email,
		"Verified": profile.Verified, "VerifiedLabel": catalog.T("auth.email_verified", nil),
		"JoinedLabel": catalog.T("profile.joined", nil), "CreatedAt": FormatDate(r, profile.CreatedAt, language),
	})
	page := publicPageTemplateData{Title: profile.DisplayName, Lead: "@" + profile.Username, Sections: []renderedPageSection{{ID: "public-profile", Title: profile.DisplayName, Content: template.HTML(content)}}}
	if err := s.preparePageChrome(w, r, &page); err != nil {
		http.Error(w, publicPageText(r, "pages.security.profile_unavailable", nil), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=60, stale-while-revalidate=300")
	if err := renderPublicPage(w, r, page); err != nil {
		return
	}
}

type userSettingsOption struct {
	Value, Label string
	Selected     bool
}
type userSettingsField struct {
	Name, Label, Type, Value string
	Category                 string
	CategoryStart            bool
	MaxLength                int
	Checked, Disabled        bool
	EmailChecked, HasEmail   bool
	Options                  []userSettingsOption
}

func loadUserSettingsForPage(r *http.Request, settingsStore store.UserSettingsStore, userID string) (*model.UserSettings, error) {
	if r.Method == http.MethodPost {
		return settingsStore.GetOrCreateUserSettings(r.Context(), userID)
	}
	reader, ok := settingsStore.(store.UserSettingsReader)
	if !ok {
		return nil, fmt.Errorf("read-only user settings store is unavailable")
	}
	return reader.GetUserSettings(r.Context(), userID)
}

func (s *Server) handleUserSettingsPage(w http.ResponseWriter, r *http.Request) {
	category := strings.Trim(strings.TrimPrefix(r.URL.Path, "/users/settings"), "/")
	if category == "" {
		category = "account"
	}
	if category != "account" && category != "privacy" && category != "notifications" && category != "appearance" {
		s.renderPrivatePageError(w, r, http.StatusNotFound)
		return
	}
	identity, err := s.userPageIdentity(r)
	if err != nil {
		writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	if identity == nil || identity.User == nil {
		http.Redirect(w, r, "/server/auth/login?redirect="+url.QueryEscape(r.URL.Path), http.StatusSeeOther)
		return
	}
	settingsStore, ok := s.Store.(store.UserSettingsStore)
	if !ok {
		writeLocalizedPageHTTPError(w, r, http.StatusServiceUnavailable)
		return
	}
	settings, err := loadUserSettingsForPage(r, settingsStore, userIDString(identity.User.ID))
	if err != nil {
		writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, maxAvatarBytes+64*1024)
		var parseErr error
		if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
			parseErr = r.ParseMultipartForm(64 * 1024)
			if r.MultipartForm != nil {
				defer func() { _ = r.MultipartForm.RemoveAll() }()
			}
		} else {
			parseErr = r.ParseForm()
		}
		if parseErr != nil {
			writeLocalizedPageHTTPError(w, r, http.StatusBadRequest)
			return
		}
		if !sameOriginPageRequest(r) || !validPreferenceCSRF(r) {
			writeLocalizedPageHTTPError(w, r, http.StatusForbidden)
			return
		}
		if r.FormValue("form_type") == "avatar" {
			if err := s.applyUserAvatarForm(r, identity.User); err != nil {
				s.renderUserSettingsForm(w, r, identity.User, settings, "account", err.Error(), http.StatusBadRequest)
				return
			}
			http.Redirect(w, r, "/users/settings?avatar_updated=1", http.StatusSeeOther)
			return
		}
		if err := s.applyUserSettingsForm(r, identity.User, settings, category); err != nil {
			s.renderUserSettingsForm(w, r, identity.User, settings, category, err.Error(), http.StatusBadRequest)
			return
		}
		if err := settingsStore.UpdateUserSettings(r.Context(), settings); err != nil {
			writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
			return
		}
		if category == "account" {
			if err := s.Store.UpdateUser(r.Context(), identity.User); err != nil {
				writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
				return
			}
		}
		if category == "account" {
			if err := s.createUserNotification(r.Context(), userIDString(identity.User.ID), "success", "notifications.profile_updated", "notifications.settings_saved", r.URL.Path); err != nil {
				log.Printf("user settings notification failed: %v", err)
			}
		}
		http.Redirect(w, r, r.URL.Path, http.StatusSeeOther)
		return
	}
	s.renderUserSettingsForm(w, r, identity.User, settings, category, "", http.StatusOK)
}

func (s *Server) createUserNotification(ctx context.Context, userID, kind, title, message, link string) error {
	return s.createUserNotificationWithEmailData(ctx, userID, kind, title, message, link, nil)
}

func (s *Server) createUserNotificationWithEmailData(ctx context.Context, userID, kind, title, message, link string, emailData map[string]string) error {
	event := userNotificationEventKey(title)
	notifications, ok := s.Store.(store.UserNotificationStore)
	if !ok {
		return fmt.Errorf("notification storage is unavailable")
	}
	var settings *model.UserSettings
	if settingsStore, ok := s.Store.(store.UserSettingsReader); ok {
		var err error
		settings, err = settingsStore.GetUserSettings(ctx, userID)
		if err != nil {
			return fmt.Errorf("load notification preferences: %w", err)
		}
	}
	if _, required := requiredUserNotificationEvents[event]; required || settings == nil || settings.NotificationWebUI[event] {
		idBytes := make([]byte, 16)
		if _, err := rand.Read(idBytes); err != nil {
			return fmt.Errorf("generate notification ID: %w", err)
		}
		notification := &model.Notification{
			ID: hex.EncodeToString(idBytes), UserID: userID, Type: kind, Title: title,
			Message: message, Link: link, CreatedAt: time.Now().UTC(),
		}
		if err := notifications.CreateUserNotification(ctx, notification); err != nil {
			return err
		}
		s.publishUserNotification(notification)
	}
	if s.EmailService == nil || !s.EmailService.Available() {
		return nil
	}
	templateName := userNotificationEmailTemplate(event, title)
	if templateName == "" || !userNotificationEmailEnabled(event, settings, s.Config) {
		return nil
	}
	user, err := s.Store.GetUser(ctx, userID)
	if err != nil {
		return fmt.Errorf("load notification recipient: %w", err)
	}
	if user == nil {
		return nil
	}
	recipient := userNotificationEmailRecipient(event, user)
	if recipient == "" {
		return nil
	}
	templateValue, err := s.loadAdminEmailTemplate(templateName)
	if err != nil {
		return fmt.Errorf("load user notification email template %q: %w", templateName, err)
	}
	values := s.emailSampleData(recipient)
	values["recipient_username"] = user.Username
	for key, value := range emailData {
		values[key] = value
	}
	values["timestamp"] = s.formatEmailTime(ctx, userID, 0, time.Now())
	subject := renderAdminEmailText(templateValue.Subject, values)
	body := renderAdminEmailText(templateValue.Body, values)
	if err := s.EmailService.SendMessage(recipient, "", subject, body); err != nil {
		if s.Logger != nil && s.Logger.Error != nil {
			s.Logger.Error.Printf("user notification email delivery failed event=%s: %v", event, err)
		} else {
			log.Printf("user notification email delivery failed event=%s: %v", event, err)
		}
	}
	return nil
}

func userNotificationEmailEnabled(event string, settings *model.UserSettings, cfg *config.Config) bool {
	if _, required := requiredUserNotificationEmailEvents[event]; required {
		return true
	}
	if settings != nil {
		if enabled, configured := settings.NotificationEmail[event]; configured {
			return enabled
		}
	}
	defaults := config.DefaultEmailEventPolicies()
	if cfg != nil {
		if enabled, configured := cfg.Server.Notifications.Email.Events[event]; configured {
			return enabled
		}
	}
	return defaults[event]
}

func userNotificationEmailTemplate(event, title string) string {
	switch event {
	case "password_changed":
		return "password_changed"
	case "two_factor_changed":
		if title == "notifications.mfa_enabled" {
			return "2fa_enabled"
		}
		if title == "notifications.mfa_disabled" {
			return "2fa_disabled"
		}
	case "login_alert":
		return "login_alert"
	case "recovery_key_used":
		return "recovery_key_used"
	case "recovery_keys_low":
		return "recovery_keys_low"
	}
	return ""
}

func userNotificationEmailRecipient(event string, user *model.User) string {
	if user == nil {
		return ""
	}
	if _, securityEvent := requiredUserNotificationEvents[event]; securityEvent {
		if user.EmailVerified {
			return user.Email
		}
		return ""
	}
	if user.NotificationEmail != "" {
		if user.NotificationEmailVerified {
			return user.NotificationEmail
		}
	}
	if user.EmailVerified {
		return user.Email
	}
	return ""
}

func userNotificationEventKey(title string) string {
	switch title {
	case "notifications.password_changed":
		return "password_changed"
	case "notifications.session_started", "notifications.login_alert":
		return "login_alert"
	case "notifications.mfa_enabled", "notifications.mfa_disabled":
		return "two_factor_changed"
	case "notifications.recovery_key_used":
		return "recovery_key_used"
	case "notifications.recovery_keys_low":
		return "recovery_keys_low"
	case "notifications.api_token_created":
		return "api_token_created"
	case "notifications.api_token_revoked":
		return "api_token_revoked"
	case "notifications.profile_updated":
		return "profile_updated"
	case "notifications.agent_connected", "notifications.agent_disconnected":
		return "agent_status"
	default:
		return ""
	}
}

func (s *Server) handleUserSecurityPage(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/users/security/sessions") {
		w.Header().Set("Cache-Control", "no-store")
	}
	identity, err := s.userPageIdentity(r)
	if err != nil {
		writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	if identity == nil || identity.User == nil {
		http.Redirect(w, r, "/server/auth/login?redirect="+url.QueryEscape(r.URL.Path), http.StatusSeeOther)
		return
	}
	if r.URL.Path == "/users/security/recovery-keys/ack" && r.Method == http.MethodPost {
		w.Header().Set("Cache-Control", "no-store")
		if r.ParseForm() != nil || !sameOriginPageRequest(r) || !validPreferenceCSRF(r) || r.FormValue("acknowledged") != "true" {
			writeLocalizedPageHTTPError(w, r, http.StatusForbidden)
			return
		}
		response := httptest.NewRecorder()
		s.handleUserRecoveryKeysAck(response, r)
		if response.Code != http.StatusOK {
			writeLocalizedPageHTTPError(w, r, response.Code)
			return
		}
		http.Redirect(w, r, "/users/security", http.StatusSeeOther)
		return
	}
	language, _ := requestLanguage(r)
	catalog, _ := i18n.Resolve(language)
	title := catalog.T("auth.security", nil)
	var content string
	status := http.StatusOK
	switch {
	case r.URL.Path == "/users/security/password":
		errText := ""
		if r.Method == http.MethodPost {
			if parseErr := r.ParseForm(); parseErr != nil {
				writeLocalizedPageHTTPError(w, r, http.StatusBadRequest)
				return
			}
			if !sameOriginPageRequest(r) || !validPreferenceCSRF(r) {
				writeLocalizedPageHTTPError(w, r, http.StatusForbidden)
				return
			}
			current, next, confirm := r.FormValue("current_password"), r.FormValue("new_password"), r.FormValue("confirm_password")
			switch {
			case !auth.VerifyPassword(current, identity.User.PasswordHash):
				errText = catalog.T("auth.invalid_credentials", nil)
			case s.validateUserPassword(next) != nil:
				errText = catalog.T("auth.password_requirements", nil)
			case next != confirm:
				errText = catalog.T("auth.password_mismatch", nil)
			default:
				historyStore, ok := s.Store.(store.PasswordLifecycleStore)
				if !ok {
					writeLocalizedPageHTTPError(w, r, http.StatusServiceUnavailable)
					return
				}
				history, historyErr := historyStore.PasswordHistory(r.Context(), "user", userIDString(identity.User.ID))
				if historyErr != nil {
					writeLocalizedPageHTTPError(w, r, http.StatusServiceUnavailable)
					return
				}
				if auth.VerifyPassword(next, identity.User.PasswordHash) || passwordMatchesHistory(next, history, false) {
					errText = "Password was used recently"
					break
				}
				hash, hashErr := auth.HashPassword(next)
				if hashErr != nil {
					writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
					return
				}
				if updateErr := historyStore.ChangeUserPassword(r.Context(), userIDString(identity.User.ID), hash, time.Now().UTC(), s.passwordHistoryCount()); updateErr != nil {
					writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
					return
				}
				if eventErr := s.createUserNotification(r.Context(), userIDString(identity.User.ID), "security", "notifications.password_changed", "notifications.password_changed_message", "/users/security"); eventErr != nil {
					log.Printf("password change notification failed: %v", eventErr)
				}
				if clearErr := s.Store.DeleteUserSessions(r.Context(), userIDString(identity.User.ID)); clearErr != nil {
					writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
					return
				}
				http.SetCookie(w, &http.Cookie{Name: "user_session", Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode})
				http.Redirect(w, r, "/server/auth/login?password_changed=1", http.StatusSeeOther)
				return
			}
			status = http.StatusBadRequest
		}
		csrf := s.issuePreferenceCSRF(w, r)
		content = executeTemplate(userPasswordFormTemplate, map[string]string{"Loading": catalog.T("common.loading", nil), "CSRF": csrf, "Current": catalog.T("auth.current_password", nil), "New": catalog.T("auth.new_password", nil), "Confirm": catalog.T("auth.confirm_password", nil), "Save": catalog.T("user_settings.save", nil), "Error": errText})
		title = catalog.T("auth.change_password", nil)
	case strings.HasPrefix(r.URL.Path, "/users/security/sessions"):
		sessionStore, ok := s.Store.(store.UserSessionStore)
		if !ok {
			writeLocalizedPageHTTPError(w, r, http.StatusServiceUnavailable)
			return
		}
		if r.Method == http.MethodPost {
			if parseErr := r.ParseForm(); parseErr != nil {
				writeLocalizedPageHTTPError(w, r, http.StatusBadRequest)
				return
			}
			if !sameOriginPageRequest(r) || !validPreferenceCSRF(r) {
				writeLocalizedPageHTTPError(w, r, http.StatusForbidden)
				return
			}
			sessionID := chi.URLParam(r, "sessionID")
			currentSession := ""
			if cookie, cookieErr := r.Cookie("user_session"); cookieErr == nil {
				digest := sha256.Sum256([]byte(cookie.Value))
				currentSession = hex.EncodeToString(digest[:])
			}
			if revokeErr := sessionStore.RevokeUserSession(r.Context(), userIDString(identity.User.ID), sessionID); revokeErr != nil {
				s.renderPrivatePageError(w, r, http.StatusNotFound)
				return
			}
			if sessionID == currentSession {
				http.SetCookie(w, &http.Cookie{Name: "user_session", Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: requestIsHTTPS(r), SameSite: http.SameSiteStrictMode})
				http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
				return
			}
			http.Redirect(w, r, "/users/security/sessions", http.StatusSeeOther)
			return
		}
		items, err := sessionStore.ListUserSessions(r.Context(), userIDString(identity.User.ID))
		if err != nil {
			writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
			return
		}
		current := ""
		if cookie, cookieErr := r.Cookie("user_session"); cookieErr == nil {
			digest := sha256.Sum256([]byte(cookie.Value))
			current = hex.EncodeToString(digest[:])
		}
		views := make([]map[string]any, 0, len(items))
		for _, item := range items {
			views = append(views, map[string]any{"ID": item.ID, "CreatedAt": formatRequestTime(r, item.CreatedAt), "Current": item.ID == current})
		}
		csrf := s.issuePreferenceCSRF(w, r)
		content = executeTemplate(userSessionsTemplate, map[string]any{"Loading": catalog.T("common.loading", nil), "Sessions": views, "Description": catalog.T("auth.sessions_description", nil), "Empty": catalog.T("auth.no_sessions", nil), "CSRF": csrf, "CurrentLabel": catalog.T("auth.current_session", nil), "Revoke": catalog.T("auth.revoke_session", nil), "Cancel": catalog.T("common.cancel", nil), "Confirm": catalog.T("common.confirm", nil)})
		title = catalog.T("auth.sessions", nil)
	default:
		content = executeTemplate(userSecurityHomeTemplate, map[string]string{"Password": catalog.T("auth.change_password", nil), "TwoFactor": catalog.T("auth.two_factor", nil), "Passkeys": catalog.T("auth.passkeys", nil), "Sessions": catalog.T("auth.sessions", nil)})
	}
	csrf := s.issuePreferenceCSRF(w, r)
	page := publicPageTemplateData{Title: title, Lead: catalog.T("auth.security_lead", nil), NoIndex: true, CSRFToken: csrf, Sections: []renderedPageSection{{ID: "account-security", Title: catalog.T("auth.security_settings_title", nil), Content: template.HTML(content)}}}
	if err := s.preparePageChrome(w, r, &page); err != nil {
		writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = renderPublicPage(w, r, page)
}

func (s *Server) applyUserSettingsForm(r *http.Request, user *model.User, settings *model.UserSettings, category string) error {
	formBool := func(key string) bool { return r.FormValue(key) == "true" || r.FormValue(key) == "on" }
	switch category {
	case "account":
		if err := r.ParseForm(); err != nil {
			return fmt.Errorf("invalid account settings form")
		}
		allowed := map[string]struct{}{"csrf_token": {}, "display_name": {}, "bio": {}, "location": {}, "website": {}, "timezone": {}}
		for key := range r.Form {
			if _, ok := allowed[key]; !ok {
				return fmt.Errorf("unknown account setting")
			}
		}
		user.DisplayName = strings.TrimSpace(r.FormValue("display_name"))
		user.Bio = strings.TrimSpace(r.FormValue("bio"))
		user.Location = strings.TrimSpace(r.FormValue("location"))
		user.Website = strings.TrimSpace(r.FormValue("website"))
		user.Timezone = strings.TrimSpace(r.FormValue("timezone"))
		if len(user.DisplayName) > 100 || len(user.Bio) > 500 || len(user.Location) > 100 || len(user.Website) > 2048 {
			return fmt.Errorf("one or more fields exceed their length limit")
		}
		if user.Website != "" {
			parsed, err := url.ParseRequestURI(user.Website)
			if err != nil || parsed.Host == "" || parsed.Scheme != "https" || parsed.User != nil {
				return fmt.Errorf("website must be an HTTPS URL or empty")
			}
		}
		if user.Timezone != "" {
			if _, err := time.LoadLocation(user.Timezone); err != nil {
				return fmt.Errorf("choose a valid IANA timezone")
			}
		}
	case "privacy":
		user.Visibility = r.FormValue("visibility")
		if user.Visibility != "public" && user.Visibility != "private" {
			return fmt.Errorf("choose public or private visibility")
		}
		settings.ShowEmail = formBool("show_email")
	case "notifications":
		webui := userNotificationWebUIDefaults()
		for event := range webui {
			if _, required := requiredUserNotificationEvents[event]; required {
				webui[event] = true
				continue
			}
			webui[event] = formBool("webui." + event)
		}
		settings.NotificationWebUI = webui
		email := userNotificationEmailDefaults()
		for event := range email {
			if _, required := requiredUserNotificationEvents[event]; required {
				email[event] = true
				continue
			}
			email[event] = formBool("email." + event)
		}
		settings.NotificationEmail = email
	case "appearance":
		settings.Theme, settings.FontSize = r.FormValue("theme"), r.FormValue("font_size")
		settings.ReduceMotion = formBool("reduce_motion")
		settings.DateFormat, settings.TimeFormat = r.FormValue("date_format"), r.FormValue("time_format")
		if settings.Theme != "dark" && settings.Theme != "light" && settings.Theme != "auto" {
			return fmt.Errorf("choose a valid theme")
		}
		if settings.FontSize != "small" && settings.FontSize != "medium" && settings.FontSize != "large" {
			return fmt.Errorf("choose a valid font size")
		}
		if settings.DateFormat != "auto" && settings.DateFormat != "YYYY-MM-DD" && settings.DateFormat != "MM/DD/YYYY" && settings.DateFormat != "DD/MM/YYYY" {
			return fmt.Errorf("choose a valid date format")
		}
		if settings.TimeFormat != "auto" && settings.TimeFormat != "12h" && settings.TimeFormat != "24h" {
			return fmt.Errorf("choose a valid time format")
		}
	}
	return nil
}

var userSettingsContainerTemplate = template.Must(template.New("user-settings-container").Parse(`<div class="container container-md"><header class="page-header"><h1 class="page-title">{{.Title}}</h1><p class="page-lead">{{.Lead}}</p></header><div class="section-card">{{.Content}}</div></div>`))

func (s *Server) renderUserSettingsForm(w http.ResponseWriter, r *http.Request, user *model.User, settings *model.UserSettings, category, message string, status int) {
	language, _ := requestLanguage(r)
	catalog, _ := i18n.Resolve(language)
	key := "auth.settings"
	if category != "account" {
		key += "_" + category
	}
	fields := s.userSettingsFields(catalog, user, settings, category)
	csrf := s.issuePreferenceCSRF(w, r)
	avatarType := effectiveAvatarType(user)
	avatarURLs := avatarURLs(user, overlayRequestKind(r) == "tor")
	statusMessage := ""
	if r.URL.Query().Get("avatar_updated") == "1" {
		statusMessage = catalog.T("user_settings.avatar_saved", nil)
	}
	content := executeTemplate(userSettingsPageTemplate, map[string]any{"Loading": catalog.T("common.loading", nil), "Action": r.URL.Path, "CSRF": csrf, "Fields": fields, "Save": catalog.T("user_settings.save", nil), "Error": message, "Status": statusMessage, "Notifications": category == "notifications", "SMTPReady": s.EmailService != nil && s.EmailService.Available(), "SMTPAvailable": catalog.T("notifications.email_available", nil), "SMTPUnavailable": catalog.T("notifications.email_unavailable", nil), "EventLabel": catalog.T("notifications.event_label", nil), "WebUILabel": catalog.T("notifications.webui_channel", nil), "EmailLabel": catalog.T("notifications.email_channel", nil), "Avatar": category == "account", "AvatarType": avatarType, "AvatarPreview": avatarURLs["64"], "AvatarCurrent": catalog.T("user_settings.avatar_current", nil), "AvatarTitle": catalog.T("user_settings.avatar_title", nil), "AvatarTypeLabel": catalog.T("user_settings.avatar_type", nil), "AvatarGravatar": catalog.T("user_settings.avatar_gravatar", nil), "AvatarUpload": catalog.T("user_settings.avatar_upload", nil), "AvatarSave": catalog.T("user_settings.avatar_save", nil), "AvatarReset": catalog.T("user_settings.avatar_reset", nil)})
	title := catalog.T(key, nil)
	lead := catalog.T("user_settings.lead", nil)
	mainContent := executeTemplate(userSettingsContainerTemplate, map[string]any{"Title": title, "Lead": lead, "Content": template.HTML(content)})
	page := publicPageTemplateData{Title: title, Lead: lead, MainContent: template.HTML(mainContent), NoIndex: true, CSRFToken: csrf}
	if err := s.preparePageChrome(w, r, &page); err != nil {
		writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = renderPublicPage(w, r, page)
}

func (s *Server) userSettingsFields(catalog *i18n.Catalog, user *model.User, settings *model.UserSettings, category string) []userSettingsField {
	field := func(name, kind, value string, max int) userSettingsField {
		return userSettingsField{Name: name, Type: kind, Value: value, MaxLength: max, Label: catalog.T("user_settings."+name, nil)}
	}
	checkbox := func(name string, checked bool) userSettingsField {
		result := field(name, "checkbox", "", 0)
		result.Checked = checked
		return result
	}
	selectField := func(name, selected string, values []string) userSettingsField {
		result := field(name, "select", "", 0)
		for _, value := range values {
			result.Options = append(result.Options, userSettingsOption{Value: value, Label: catalog.T("user_settings.option_"+value, nil), Selected: selected == value})
		}
		return result
	}
	switch category {
	case "account":
		fields := []userSettingsField{field("display_name", "text", user.DisplayName, 100), field("bio", "textarea", user.Bio, 500), field("location", "text", user.Location, 100), field("website", "url", user.Website, 2048), field("timezone", "text", user.Timezone, 128)}
		return fields
	case "privacy":
		return []userSettingsField{selectField("visibility", user.Visibility, []string{"public", "private"}), checkbox("show_email", settings.ShowEmail)}
	case "notifications":
		fields := make([]userSettingsField, 0, 8)
		previousCategory := ""
		for _, event := range []string{"password_changed", "two_factor_changed", "login_alert", "recovery_key_used", "recovery_keys_low", "api_token_created", "api_token_revoked", "profile_updated", "agent_status"} {
			_, required := requiredUserNotificationEvents[event]
			categoryKey := "notifications.preference_account"
			if required {
				categoryKey = "notifications.preference_security"
			} else if event == "agent_status" {
				categoryKey = "notifications.preference_agents"
			}
			category := catalog.T(categoryKey, nil)
			labelKey := "notifications." + event
			if event == "two_factor_changed" {
				labelKey = "notifications.mfa_enabled"
			}
			fields = append(fields, userSettingsField{
				Name: event, Label: catalog.T(labelKey, nil), Type: "notification",
				Category: category, CategoryStart: category != previousCategory,
				Checked: settings.NotificationWebUI[event] || required, Disabled: required,
				EmailChecked: settings.NotificationEmail[event] || required,
				HasEmail:     event == "password_changed" || event == "two_factor_changed" || event == "login_alert" || event == "recovery_key_used" || event == "recovery_keys_low",
			})
			previousCategory = category
		}
		return fields
	default:
		return []userSettingsField{selectField("theme", settings.Theme, []string{"dark", "light", "auto"}), selectField("font_size", settings.FontSize, []string{"small", "medium", "large"}), checkbox("reduce_motion", settings.ReduceMotion), selectField("date_format", settings.DateFormat, []string{"auto", "YYYY-MM-DD", "MM/DD/YYYY", "DD/MM/YYYY"}), selectField("time_format", settings.TimeFormat, []string{"auto", "12h", "24h"})}
	}
}

func (s *Server) handleSwaggerPage(w http.ResponseWriter, r *http.Request) {
	lang, _ := requestLanguage(r)
	catalog, _ := i18n.Resolve(lang)
	specURL := BuildURL(r, s.Config.APIBasePath()+"/server/swagger")
	content := executeTemplate(swaggerPageContentTemplate, map[string]string{
		"NoScript": catalog.T("docs.javascript_required", nil), "SpecURL": specURL,
		"URLLabel": catalog.T("docs.swagger_spec_url", nil), "ServerLabel": catalog.T("docs.swagger_server", nil),
		"ControlLabel": catalog.T("docs.swagger_control", nil), "LoadingLabel": catalog.T("common.loading", nil),
	})
	page := publicPageTemplateData{
		Title: catalog.T("page_titles.swagger", nil), Lead: catalog.T("docs.swagger_lead", nil),
		Sections:    []renderedPageSection{{ID: "interactive-api-reference", Title: catalog.T("docs.interactive_api_reference", nil), Content: template.HTML(content)}},
		PageAssets:  template.HTML(`<link rel="stylesheet" href="/static/vendor/swagger-ui/swagger-ui.css"><link rel="stylesheet" href="/static/css/swagger-ui-theme.css">`),
		PageScripts: []string{"/static/vendor/swagger-ui/swagger-ui-bundle.js", "/static/vendor/swagger-ui/swagger-ui-standalone-preset.js", "/static/js/swagger-init.js"},
	}
	s.renderPageShell(w, r, page)
}

func (s *Server) handleGraphQLPage(w http.ResponseWriter, r *http.Request) {
	lang, _ := requestLanguage(r)
	catalog, _ := i18n.Resolve(lang)
	endpoint := BuildURL(r, s.Config.APIBasePath()+"/server/graphql")
	content := executeTemplate(graphqlPageContentTemplate, map[string]string{
		"Endpoint": endpoint, "Loading": catalog.T("docs.graphql_loading", nil), "ExplorerLabel": catalog.T("docs.interactive_explorer", nil),
		"NoScript": catalog.T("docs.javascript_required", nil),
	})
	page := publicPageTemplateData{
		Title: catalog.T("page_titles.graphql", nil), Lead: catalog.T("docs.graphql_lead", nil),
		Sections:    []renderedPageSection{{ID: "graphql-explorer", Title: catalog.T("docs.interactive_explorer", nil), Content: template.HTML(content)}},
		PageAssets:  template.HTML(`<link rel="stylesheet" href="/static/vendor/graphiql/graphiql.min.css"><link rel="stylesheet" href="/static/css/graphql-theme.css">`),
		PageScripts: []string{"/static/vendor/graphiql/react.production.min.js", "/static/vendor/graphiql/react-dom.production.min.js", "/static/vendor/graphiql/graphiql.min.js", "/static/js/docs-graphql.js"},
	}
	s.renderPageShell(w, r, page)
}

func (s *Server) renderPageShell(w http.ResponseWriter, r *http.Request, page publicPageTemplateData) {
	if err := s.preparePageChrome(w, r, &page); err != nil {
		writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = renderPublicPage(w, r, page)
}

func (s *Server) renderPrivatePageError(w http.ResponseWriter, r *http.Request, status int) {
	language, _ := requestLanguage(r)
	catalog, err := i18n.Resolve(language)
	if err != nil {
		http.Error(w, http.StatusText(status), status)
		return
	}
	key := "500"
	switch status {
	case http.StatusBadRequest, http.StatusMethodNotAllowed:
		key = "400"
	case http.StatusUnauthorized:
		key = "401"
	case http.StatusForbidden:
		key = "403"
	case http.StatusNotFound:
		key = "404"
	case http.StatusBadGateway:
		key = "502"
	case http.StatusTooManyRequests:
		key = "429"
	case http.StatusServiceUnavailable:
		key = "503"
	}
	title := catalog.T("errors.http_"+key+"_title", nil)
	message := catalog.T("errors.http_"+key+"_message", nil)
	if strings.HasPrefix(title, "errors.") {
		title = http.StatusText(status)
	}
	if strings.HasPrefix(message, "errors.") {
		message = "The request could not be completed. Please try again later."
	}
	page := publicPageTemplateData{
		Title: title, Lead: message, NoIndex: true,
		Sections: []renderedPageSection{{ID: "request-error", Title: catalog.T("common.error", nil), Content: template.HTML(`<p class="alert alert-danger" role="alert">` + template.HTMLEscapeString(message) + `</p>`)}},
	}
	if err := s.preparePageChrome(w, r, &page); err != nil {
		http.Error(w, http.StatusText(status), status)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	w.WriteHeader(status)
	_ = renderPublicPage(w, r, page)
}

func (s *Server) handleUserNotifications(w http.ResponseWriter, r *http.Request) {
	identity, err := s.userPageIdentity(r)
	if err != nil {
		writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	if identity == nil || identity.User == nil {
		if acceptsAPIContentType(r.Header.Get("Accept"), "application/json") {
			writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnauthorized)})
			return
		}
		http.Redirect(w, r, "/server/auth/login?redirect=%2Fusers%2Fnotifications", http.StatusSeeOther)
		return
	}
	notificationStore, ok := s.Store.(store.UserNotificationStore)
	if !ok {
		writeLocalizedPageHTTPError(w, r, http.StatusServiceUnavailable)
		return
	}
	if acceptsAPIContentType(r.Header.Get("Accept"), "application/json") {
		limit := 50
		if raw := r.URL.Query().Get("limit"); raw != "" {
			parsed, parseErr := strconv.Atoi(raw)
			if parseErr != nil || parsed < 1 || parsed > 100 {
				writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
				return
			}
			limit = parsed
		}
		unreadOnly, parseErr := optionalBoolQuery(r, "unread")
		if parseErr != nil {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
			return
		}
		items, loadErr := notificationStore.GetUserNotifications(r.Context(), userIDString(identity.User.ID), 100)
		if loadErr != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		unreadCount, countErr := notificationStore.CountUnreadUserNotifications(r.Context(), userIDString(identity.User.ID))
		if countErr != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		language, _ := requestLanguage(r)
		catalog, _ := i18n.Resolve(language)
		result := make([]map[string]any, 0, limit)
		for _, item := range items {
			if unreadOnly && item.ReadAt != nil {
				continue
			}
			if len(result) == limit {
				break
			}
			result = append(result, userNotificationResponseWithCatalog(item, catalog))
		}
		w.Header().Set("Cache-Control", "private, no-store")
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"items": result, "count": len(result), "unread_count": unreadCount}})
		return
	}
	items, err := notificationStore.GetUserNotifications(r.Context(), userIDString(identity.User.ID), 100)
	if err != nil {
		writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	language, _ := requestLanguage(r)
	catalog, _ := i18n.Resolve(language)
	views := make([]notificationView, 0, len(items))
	for _, item := range items {
		views = append(views, notificationView{ID: item.ID, Icon: notificationIcon(item.Type), Title: catalog.T(item.Title, nil), Message: catalog.T(item.Message, nil), Link: safeNotificationLink(item.Link), CreatedAt: relativeNotificationTime(catalog, time.Since(item.CreatedAt)), Unread: item.ReadAt == nil})
	}
	csrf := s.issuePreferenceCSRF(w, r)
	content := executeTemplate(notificationListTemplate, map[string]any{
		"CSRF": csrf, "Loading": catalog.T("common.loading", nil), "Items": views, "Empty": catalog.T("notifications.empty", nil),
		"MarkAllRead": catalog.T("notifications.mark_all_read", nil), "ClearAll": catalog.T("notifications.clear_all", nil),
		"Cancel": catalog.T("common.cancel", nil), "Confirm": catalog.T("common.confirm", nil),
	})
	page := publicPageTemplateData{Title: catalog.T("notifications.title", nil), Lead: catalog.T("notifications.history", nil), NoIndex: true, CSRFToken: csrf, Sections: []renderedPageSection{{ID: "notifications", Title: catalog.T("notifications.history", nil), Content: template.HTML(content)}}}
	s.renderPageShell(w, r, page)
}

func (s *Server) handleUserProfilePage(w http.ResponseWriter, r *http.Request) {
	identity, err := s.userPageIdentity(r)
	if err != nil {
		writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	if identity == nil || identity.User == nil {
		http.Redirect(w, r, "/server/auth/login?redirect=%2Fusers", http.StatusSeeOther)
		return
	}
	settingsStore, ok := s.Store.(store.UserSettingsStore)
	if !ok {
		writeLocalizedPageHTTPError(w, r, http.StatusServiceUnavailable)
		return
	}
	settings, err := loadUserSettingsForPage(r, settingsStore, userIDString(identity.User.ID))
	if err != nil {
		writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			writeLocalizedPageHTTPError(w, r, http.StatusBadRequest)
			return
		}
		if !sameOriginPageRequest(r) || !validPreferenceCSRF(r) {
			writeLocalizedPageHTTPError(w, r, http.StatusForbidden)
			return
		}
		if err := s.applyUserSettingsForm(r, identity.User, settings, "account"); err != nil {
			writeLocalizedPageHTTPError(w, r, http.StatusBadRequest)
			return
		}
		if err := s.Store.UpdateUser(r.Context(), identity.User); err != nil {
			writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
			return
		}
		if err := settingsStore.UpdateUserSettings(r.Context(), settings); err != nil {
			writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
			return
		}
		if err := s.createUserNotification(r.Context(), userIDString(identity.User.ID), "success", "notifications.profile_updated", "notifications.settings_saved", "/users"); err != nil {
			log.Printf("profile update notification failed: %v", err)
		}
		http.Redirect(w, r, "/users", http.StatusSeeOther)
		return
	}
	language, _ := requestLanguage(r)
	catalog, _ := i18n.Resolve(language)
	csrf := s.issuePreferenceCSRF(w, r)
	form := executeTemplate(userSettingsPageTemplate, map[string]any{"Loading": catalog.T("common.loading", nil), "Action": "/users", "CSRF": csrf, "Fields": s.userSettingsFields(catalog, identity.User, settings, "account"), "Save": catalog.T("user_settings.save", nil)})
	content := executeTemplate(userProfilePageTemplate, map[string]any{
		"UsernameLabel": catalog.T("auth.username_label", nil), "Username": identity.User.Username,
		"EmailLabel": catalog.T("auth.email", nil), "Email": identity.User.Email,
		"Tokens": catalog.T("pages.tokens", nil), "Notifications": catalog.T("notifications.title", nil),
		"SettingsForm": template.HTML(form),
	})
	page := publicPageTemplateData{Title: catalog.T("auth.profile", nil), Lead: catalog.T("auth.profile_lead", nil), NoIndex: true, CSRFToken: csrf, Sections: []renderedPageSection{{ID: "profile", Title: catalog.T("auth.profile_details", nil), Content: template.HTML(content)}}}
	s.renderPageShell(w, r, page)
}

func (s *Server) handleUserTokensPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	identity, err := s.userPageIdentity(r)
	if err != nil {
		writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	if identity == nil || identity.User == nil {
		http.Redirect(w, r, "/server/auth/login?redirect=%2Fusers%2Ftokens", http.StatusSeeOther)
		return
	}
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			writeLocalizedPageHTTPError(w, r, http.StatusBadRequest)
			return
		}
		if !sameOriginPageRequest(r) || !validPreferenceCSRF(r) {
			writeLocalizedPageHTTPError(w, r, http.StatusForbidden)
			return
		}
		expiresIn := strings.TrimSpace(r.FormValue("expires_in"))
		expiresAt := strings.TrimSpace(r.FormValue("expires_at"))
		if expiresIn == "custom" && expiresAt != "" {
			date, parseErr := time.Parse("2006-01-02", expiresAt)
			if parseErr != nil {
				writeLocalizedPageHTTPError(w, r, http.StatusUnprocessableEntity)
				return
			}
			expiresAt = date.Add(24*time.Hour - time.Second).Format(time.RFC3339)
		} else if expiresIn != "custom" {
			expiresAt = ""
		}
		payload, err := json.Marshal(map[string]string{"name": strings.TrimSpace(r.FormValue("name")), "scope": r.FormValue("scope"), "expires_in": expiresIn, "expires_at": expiresAt})
		if err != nil {
			writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
			return
		}
		apiRequest := r.Clone(r.Context())
		apiRequest.Body = io.NopCloser(bytes.NewReader(payload))
		apiRequest.Header.Set("Content-Type", "application/json")
		apiResponse := httptest.NewRecorder()
		s.handleCreateUserTokenAPI(apiResponse, apiRequest)
		var envelope struct {
			Data struct {
				ID    string `json:"id"`
				Token string `json:"token"`
			} `json:"data"`
		}
		if apiResponse.Code != http.StatusCreated || json.Unmarshal(apiResponse.Body.Bytes(), &envelope) != nil || envelope.Data.ID == "" || envelope.Data.Token == "" {
			writeLocalizedPageHTTPError(w, r, http.StatusBadRequest)
			return
		}
		storeUserTokenView(envelope.Data.ID, userIDString(identity.User.ID), envelope.Data.Token, time.Now())
		http.SetCookie(w, &http.Cookie{Name: userTokenViewCookie, Value: envelope.Data.ID, Path: "/users/tokens", MaxAge: 60, HttpOnly: true, Secure: requestIsHTTPS(r), SameSite: http.SameSiteStrictMode})
		http.Redirect(w, r, "/users/tokens", http.StatusSeeOther)
		return
	}
	s.renderUserTokensPage(w, r, identity)
}

func (s *Server) renderUserTokensPage(w http.ResponseWriter, r *http.Request, identity *pageIdentity) {
	w.Header().Set("Cache-Control", "no-store")
	tokens, err := s.Store.GetUserAPITokens(r.Context(), userIDString(identity.User.ID))
	if err != nil {
		writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	oneTimeToken := ""
	if cookie, cookieErr := r.Cookie(userTokenViewCookie); cookieErr == nil && cookie.Value != "" {
		oneTimeToken = consumeUserTokenView(cookie.Value, userIDString(identity.User.ID), time.Now())
		http.SetCookie(w, &http.Cookie{Name: userTokenViewCookie, Value: "", Path: "/users/tokens", MaxAge: -1, Expires: time.Unix(1, 0), HttpOnly: true, Secure: requestIsHTTPS(r), SameSite: http.SameSiteStrictMode})
	}
	language, _ := requestLanguage(r)
	catalog, _ := i18n.Resolve(language)
	csrf := s.issuePreferenceCSRF(w, r)
	content := executeTemplate(userTokensPageTemplate, map[string]any{
		"Tokens": userTokenPageItems(r, tokens, catalog.T("admin.security_tokens.never", nil)), "CSRF": csrf, "Description": catalog.T("auth.tokens_description", nil), "OneTimeToken": oneTimeToken, "OneTimeLabel": catalog.T("auth.token_once_page_load", nil), "YourToken": catalog.T("auth.your_token", nil),
		"CopyButton": catalog.T("common.copy", nil), "CopySuccess": catalog.T("common.copied", nil), "CopyFailure": catalog.T("common.copy_failed", nil),
		"NameLabel": catalog.T("auth.token_name", nil), "TokenLabel": catalog.T("auth.token_value", nil), "ScopeLabel": catalog.T("auth.token_scope", nil),
		"CreatedLabel": catalog.T("auth.token_created", nil), "LastUsedLabel": catalog.T("admin.security_tokens.last_used", nil), "ExpiresLabel": catalog.T("admin.security_tokens.expiry", nil), "ActionsLabel": catalog.T("auth.actions", nil),
		"Revoke": catalog.T("auth.revoke_token", nil), "Rotate": catalog.T("admin.security_tokens.rotate", nil), "Empty": catalog.T("auth.no_tokens", nil), "CreateToken": catalog.T("auth.create_token", nil),
		"Cancel": catalog.T("common.cancel", nil), "Confirm": catalog.T("common.confirm", nil),
		"Loading":   catalog.T("common.loading", nil),
		"ReadScope": catalog.T("auth.scope_read", nil), "WriteScope": catalog.T("auth.scope_read_write", nil),
		"ConfiguredDefault": "Configured default", "NeverExpires": catalog.T("admin.security_tokens.never", nil), "CustomExpiry": "Custom date", "ExpiryDateLabel": catalog.T("admin.security_tokens.expiry", nil),
	})
	page := publicPageTemplateData{Title: catalog.T("auth.token_management", nil), Lead: catalog.T("auth.tokens_description", nil), NoIndex: true, ContainerClass: "container-lg", CSRFToken: csrf, Sections: []renderedPageSection{{ID: "api-tokens", Title: catalog.T("pages.tokens", nil), Content: template.HTML(content)}}}
	if strings.TrimSuffix(r.URL.Path, "/") == "/server/preferences/tokens" {
		page.Breadcrumb = catalog.T("pages.preferences", nil)
		page.BreadcrumbPath = "/server/preferences"
	}
	s.renderPageShell(w, r, page)
}

type userTokenPageItem struct {
	ID, Name, Scope, Masked, CreatedAt, LastUsed, ExpiresAt string
}

func userTokenPageItems(r *http.Request, tokens []*model.APIToken, never string) []userTokenPageItem {
	items := make([]userTokenPageItem, 0, len(tokens))
	for _, token := range tokens {
		if token == nil {
			continue
		}
		prefix := token.TokenPrefix
		if len(prefix) > 4 {
			prefix = prefix[:4]
		}
		masked := prefix + strings.Repeat("•", 28) + token.TokenLast4
		items = append(items, userTokenPageItem{
			ID: token.ID, Name: token.Name, Scope: token.Scope, Masked: masked,
			CreatedAt: formatRequestTime(r, token.CreatedAt),
			LastUsed:  formatAdminLastUsed(r, token.LastUsed, never),
			ExpiresAt: formatAdminTokenTime(r, token.ExpiresAt, never),
		})
	}
	return items
}

func (s *Server) handleRotateUserTokenPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if err := r.ParseForm(); err != nil {
		writeLocalizedPageHTTPError(w, r, http.StatusBadRequest)
		return
	}
	if !userTokenActionForm(r) || !sameOriginPageRequest(r) || !validPreferenceCSRF(r) {
		writeLocalizedPageHTTPError(w, r, http.StatusForbidden)
		return
	}
	identity, err := s.userPageIdentity(r)
	if err != nil {
		writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	if identity == nil || identity.User == nil {
		http.Redirect(w, r, "/server/auth/login?redirect=%2Fusers%2Ftokens", http.StatusSeeOther)
		return
	}
	apiResponse := httptest.NewRecorder()
	_, status := s.rotateUserToken(apiResponse, r, userIDString(identity.User.ID), chi.URLParam(r, "tokenID"))
	if status != http.StatusOK {
		writeLocalizedPageHTTPError(w, r, status)
		return
	}
	var envelope struct {
		Data struct {
			ID    string `json:"id"`
			Token string `json:"token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(apiResponse.Body.Bytes(), &envelope); err != nil || envelope.Data.ID == "" || envelope.Data.Token == "" {
		writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	storeUserTokenView(envelope.Data.ID, userIDString(identity.User.ID), envelope.Data.Token, time.Now())
	http.SetCookie(w, &http.Cookie{Name: userTokenViewCookie, Value: envelope.Data.ID, Path: "/users/tokens", MaxAge: 60, HttpOnly: true, Secure: requestIsHTTPS(r), SameSite: http.SameSiteStrictMode})
	http.Redirect(w, r, "/users/tokens", http.StatusSeeOther)
}

func (s *Server) handleRevokeUserTokenPage(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeLocalizedPageHTTPError(w, r, http.StatusBadRequest)
		return
	}
	if !userTokenActionForm(r) || !sameOriginPageRequest(r) || !validPreferenceCSRF(r) {
		writeLocalizedPageHTTPError(w, r, http.StatusForbidden)
		return
	}
	identity, err := s.userPageIdentity(r)
	if err != nil {
		writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	if identity == nil || identity.User == nil {
		http.Redirect(w, r, "/server/auth/login?redirect=%2Fusers%2Ftokens", http.StatusSeeOther)
		return
	}
	token, err := s.Store.GetAPIToken(r.Context(), chi.URLParam(r, "tokenID"))
	if err != nil {
		writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	if token == nil || token.UserID != userIDString(identity.User.ID) {
		s.renderPrivatePageError(w, r, http.StatusNotFound)
		return
	}
	tokenStore, ok := s.Store.(store.UnifiedAPITokenStore)
	if !ok {
		writeLocalizedPageHTTPError(w, r, http.StatusServiceUnavailable)
		return
	}
	deleted, err := tokenStore.DeleteOwnedAPIToken(r.Context(), "user", userIDString(identity.User.ID), token.ID)
	if err != nil {
		writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.NotFound(w, r)
		return
	}
	s.auditNetworkSecurity(r, "security.token_revoked", map[string]any{"token_id": maskedAPITokenID(token.ID), "owner_type": "user", "owner_id": token.UserID, "revoked_by": "user:" + token.UserID})
	http.Redirect(w, r, "/users/tokens", http.StatusSeeOther)
}

func userTokenActionForm(r *http.Request) bool {
	values, ok := r.PostForm["csrf_token"]
	return len(r.PostForm) == 1 && ok && len(values) == 1
}

func (s *Server) userPageIdentity(r *http.Request) (*pageIdentity, error) {
	identity := pageIdentityFromRequest(r)
	if identity != nil || s.Store == nil {
		return identity, nil
	}
	return s.resolvePageIdentity(r)
}

func (s *Server) mutateUserNotifications(w http.ResponseWriter, r *http.Request, mutate func(store.UserNotificationStore, string) error) {
	if !sameOriginPageRequest(r) || !validPreferenceCSRF(r) {
		writeLocalizedPageHTTPError(w, r, http.StatusForbidden)
		return
	}
	identity, err := s.userPageIdentity(r)
	if err != nil {
		writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	if identity == nil || identity.User == nil {
		http.Redirect(w, r, "/server/auth/login?redirect=%2Fusers%2Fnotifications", http.StatusSeeOther)
		return
	}
	notificationStore, ok := s.Store.(store.UserNotificationStore)
	if !ok {
		writeLocalizedPageHTTPError(w, r, http.StatusServiceUnavailable)
		return
	}
	if err := mutate(notificationStore, userIDString(identity.User.ID)); err != nil {
		writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	next := safeNotificationLink(r.FormValue("next"))
	if next == "/users/notifications" {
		next = "/users/notifications"
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func (s *Server) handleMarkAllUserNotificationsRead(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeLocalizedPageHTTPError(w, r, http.StatusBadRequest)
		return
	}
	s.mutateUserNotifications(w, r, func(notificationStore store.UserNotificationStore, userID string) error {
		return notificationStore.MarkAllUserNotificationsRead(r.Context(), userID, time.Now().UTC())
	})
}

func (s *Server) handleMarkUserNotificationRead(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeLocalizedPageHTTPError(w, r, http.StatusBadRequest)
		return
	}
	notificationID := chi.URLParam(r, "notificationID")
	s.mutateUserNotifications(w, r, func(notificationStore store.UserNotificationStore, userID string) error {
		return notificationStore.MarkUserNotificationRead(r.Context(), userID, notificationID, time.Now().UTC())
	})
}

func (s *Server) handleClearUserNotifications(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeLocalizedPageHTTPError(w, r, http.StatusBadRequest)
		return
	}
	s.mutateUserNotifications(w, r, func(notificationStore store.UserNotificationStore, userID string) error {
		return notificationStore.ClearUserNotifications(r.Context(), userID)
	})
}

var legacyMainPattern = regexp.MustCompile(`(?is)<main\b[^>]*>(.*?)</main>`)
var legacyHeadingPattern = regexp.MustCompile(`(?is)<h1\b[^>]*>(.*?)</h1>`)
var legacyTagPattern = regexp.MustCompile(`<[^>]+>`)
var noJSScriptPattern = regexp.MustCompile(`(?is)<script\b[^>]*>.*?</script\s*>`)
var noJSNoscriptTagPattern = regexp.MustCompile(`(?i)</?noscript\b[^>]*>`)

func renderNoJSHTML(w http.ResponseWriter, r *http.Request, data publicPageTemplateData) error {
	data.NoJS = true
	data.PageScript = ""
	data.PageScripts = nil
	data.PageAssets = noJSHTML(data.PageAssets)
	data.MainContent = noJSHTML(data.MainContent)
	data.AccountActions = noJSHTML(data.AccountActions)
	data.ConsentBanner = noJSHTML(data.ConsentBanner)
	data.ConsentBannerTop = noJSHTML(data.ConsentBannerTop)
	data.TrackingMarkup = ""
	data.TrackingNoscript = ""
	data.FormActions = noJSHTML(data.FormActions)
	data.Bottom = noJSHTML(data.Bottom)
	for index := range data.Sections {
		data.Sections[index].Content = noJSHTML(data.Sections[index].Content)
	}
	page := data.TemplatePage
	if page == "" {
		page = "page/page.tmpl"
	}
	if page == "page/index.tmpl" {
		page = "page/index-nojs.tmpl"
	}
	return executePageTemplate(w, r, page, data)
}

func noJSHTML(content template.HTML) template.HTML {
	withoutScripts := noJSScriptPattern.ReplaceAllString(string(content), "")
	return template.HTML(noJSNoscriptTagPattern.ReplaceAllString(withoutScripts, ""))
}

func renderPublicPage(w http.ResponseWriter, r *http.Request, data publicPageTemplateData) error {
	w.Header().Set("Cache-Control", "no-store")
	page := data.TemplatePage
	if page == "" {
		page = "page/page.tmpl"
	}
	if isTextBrowserUserAgent(r.UserAgent()) {
		return renderNoJSHTML(w, r, data)
	}
	return executePageTemplate(w, r, page, data)
}

func (s *Server) pageShellHandler(handler http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, r)
		if !strings.HasPrefix(recorder.Header().Get("Content-Type"), "text/html") {
			copyResponse(w, recorder)
			return
		}
		match := legacyMainPattern.FindSubmatch(recorder.Body.Bytes())
		if len(match) != 2 {
			copyResponse(w, recorder)
			return
		}
		for key, values := range recorder.Header() {
			if strings.EqualFold(key, "Content-Length") {
				continue
			}
			for _, value := range values {
				w.Header().Add(key, value)
			}
		}
		title := "Account"
		if heading := legacyHeadingPattern.FindSubmatch(match[1]); len(heading) == 2 {
			title = strings.TrimSpace(html.UnescapeString(legacyTagPattern.ReplaceAllString(string(heading[1]), "")))
		}
		legacyContent := strings.ReplaceAll(string(match[1]), "<h1>", `<h1 class="page-title">`)
		page := publicPageTemplateData{Title: title, Lead: title, MainContent: template.HTML(legacyContent), NoIndex: strings.Contains(recorder.Header().Get("X-Robots-Tag"), "noindex")}
		if err := s.preparePageChrome(w, r, &page); err != nil {
			writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(recorder.Code)
		_ = renderPublicPage(w, r, page)
	})
}

func registeredPagesForHub(hub string, server *Server) []registeredPublicPage {
	return pagesForHub(server.PageRegistry(), hub, server)
}

func (s *Server) PageRegistry() []registeredPage {
	if s == nil {
		return nil
	}
	s.routeMu.RLock()
	registry := s.routeRegistry
	var pages []registeredPage
	if registry != nil {
		pages = registry.PagesWhen(s.routeConditionEnabled)
	}
	s.routeMu.RUnlock()
	if registry == nil {
		pages = append(pages, publicPageRegistry...)
	}
	for index := range pages {
		if strings.HasSuffix(pages[index].Path, "/setup") && admin.IsSetupComplete() {
			pages[index].Path = ""
			continue
		}
		for _, public := range publicPageRegistry {
			if !registeredPathMatches(public.Path, pages[index].Path) || public.Enabled != nil && !public.Enabled(s) {
				continue
			}
			pages[index].Hub = public.Hub
			pages[index].TitleKey = public.TitleKey
			pages[index].DescriptionKey = public.DescriptionKey
			pages[index].Order = public.Order
			pages[index].SitemapPriority = public.SitemapPriority
			pages[index].Enabled = public.Enabled
			break
		}
	}
	filtered := pages[:0]
	for _, page := range pages {
		if page.Path != "" {
			filtered = append(filtered, page)
		}
	}
	pages = filtered
	return pages
}

func pagesForHub(registry []registeredPublicPage, hub string, server *Server) []registeredPublicPage {
	pages := make([]registeredPublicPage, 0)
	for _, page := range registry {
		if page.Hub == hub && page.Enabled != nil && page.Enabled(server) {
			pages = append(pages, page)
		}
	}
	sort.Slice(pages, func(i, j int) bool { return pages[i].Order < pages[j].Order })
	return pages
}

var pageURLAttributePattern = regexp.MustCompile(`(?i)(href|action|src|formaction|data-spec-url)="([^"]*)"`)

func requestPathPrefix(r *http.Request) string {
	resolved, err := url.Parse(BuildURL(r, "/"))
	if err != nil {
		return ""
	}
	prefix := strings.TrimSuffix(resolved.EscapedPath(), "/")
	if prefix == "/" {
		return ""
	}
	return prefix
}

func requestRoutePath(r *http.Request) string {
	path := r.URL.Path
	if prefix := requestPathPrefix(r); prefix != "" && strings.HasPrefix(path, prefix+"/") {
		path = strings.TrimPrefix(path, prefix)
	}
	return path
}

func validatedSEOMetaTags(input map[string]string) map[string]string {
	allowed := regexp.MustCompile(`^[a-z0-9:_.-]+$`)
	reserved := map[string]bool{"description": true, "keywords": true, "author": true, "robots": true, "viewport": true}
	output := make(map[string]string)
	for name, value := range input {
		if len(output) == 20 {
			break
		}
		name = strings.ToLower(strings.TrimSpace(name))
		if name == "" || !allowed.MatchString(name) || reserved[name] {
			continue
		}
		output[name] = value
	}
	return output
}

func (s *Server) publicSEORoute(path string) bool {
	for _, page := range s.PageRegistry() {
		if page.Path == path && page.SitemapPriority > 0 {
			return true
		}
	}
	return false
}

func prefixPagePath(prefix, value string) string {
	if prefix == "" || !strings.HasPrefix(value, "/") || strings.HasPrefix(value, "//") || value == prefix || strings.HasPrefix(value, prefix+"/") {
		return value
	}
	return prefix + value
}

func prefixPageHTML(prefix string, content template.HTML) template.HTML {
	if prefix == "" || content == "" {
		return content
	}
	return template.HTML(pageURLAttributePattern.ReplaceAllStringFunc(string(content), func(attribute string) string {
		parts := pageURLAttributePattern.FindStringSubmatch(attribute)
		if len(parts) != 3 {
			return attribute
		}
		return parts[1] + `="` + prefixPagePath(prefix, parts[2]) + `"`
	}))
}

func (s *Server) handlePublicPage(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, "/server/")
	page, ok := publicPages[name]
	if !ok {
		s.renderPrivatePageError(w, r, http.StatusNotFound)
		return
	}
	page = s.localizePublicPage(r, name, page)
	page.Content = s.publicPageContent(r, name, page.Content)
	switch name {
	case "security":
		page.Content = s.securityPageContent(r)
	case "security/thanks":
		content, err := s.securityThanksMarkdown(r)
		if err != nil {
			http.Error(w, publicPageText(r, "pages.security.thanks_load_failed", nil), http.StatusInternalServerError)
			return
		}
		page.Content = content
	}
	if name == "help/mcp" {
		content, _, _, err := s.mcpHelp(r)
		if err != nil {
			writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
			return
		}
		page.Content = content
	}
	sections, err := renderPageSections(page.Content)
	if err != nil {
		writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	if name == "help/mcp" {
		sectionIDs := []string{"overview", "endpoint", "authentication", "connect", "tools", "limits", "troubleshooting", "project"}
		catalog := i18n.RequestCatalog(r)
		for index := range sections {
			if index < len(sectionIDs) {
				sections[index].ID = sectionIDs[index]
			}
			if index == 1 {
				copyMarkup := executeTemplate(mcpEndpointCopyTemplate, map[string]string{
					"ID": "mcp-endpoint-copy", "URL": absoluteRequestURL(r, "/api/v1/server/mcp"),
					"Copy": catalog.T("common.copy", nil), "Copied": catalog.T("common.copied", nil), "Failed": catalog.T("common.copy_failed", nil),
				})
				sections[index].Content = template.HTML(string(sections[index].Content) + copyMarkup)
			}
		}
	}
	if name == "help" {
		language, _ := requestLanguage(r)
		catalog, err := i18n.Resolve(language)
		if err != nil {
			writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
			return
		}
		sections = s.helpPageSections(r, catalog)
	}
	if name == "about" {
		language, _ := requestLanguage(r)
		catalog, err := i18n.Resolve(language)
		if err != nil {
			writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
			return
		}
		if len(sections) > 0 {
			sections[0].Title = catalog.T("pages.about", nil)
			sections[0].ID = "about-description"
		}
		sections = append(sections,
			renderedPageSection{ID: "about-features", Title: catalog.T("about_page.features", nil), Content: template.HTML(executeTemplate(aboutFeaturesTemplate, map[string]string{
				"Download": catalog.T("result_page.download", nil), "Upload": catalog.T("result_page.upload", nil),
				"Ping": catalog.T("result_page.ping", nil), "Jitter": catalog.T("result_page.jitter", nil),
				"PacketLoss": catalog.T("result_page.packet_loss", nil), "API": catalog.T("pages.tokens", nil),
			}))},
		)
		version := strings.TrimSpace(s.version)
		if version == "" {
			version = "development"
		}
		buildDate := strings.TrimSpace(s.buildDate)
		if buildDate == "" {
			buildDate = catalog.T("common.not_available", nil)
		}
		sections = append(sections,
			renderedPageSection{ID: "about-version", Title: catalog.T("about_page.version", nil), Content: template.HTML(executeTemplate(aboutVersionTemplate, map[string]string{
				"Version": catalog.T("health_page.version", nil), "VersionValue": version,
				"BuildDate": catalog.T("about_page.build_date", nil), "BuildDateValue": buildDate,
			}))},
			renderedPageSection{ID: "about-links", Title: catalog.T("about_page.links", nil), Content: template.HTML(executeTemplate(aboutLinksTemplate, map[string]string{
				"DocsURL": BuildURL(r, "/server/docs/swagger"), "DocsLabel": catalog.T("page_titles.swagger", nil),
			}))},
			renderedPageSection{ID: "about-attribution", Title: catalog.T("about_page.attribution", nil), Content: template.HTML(executeTemplate(aboutAttributionTemplate, nil))},
		)
		if s.Config != nil {
			s.configMu.RLock()
			branding := s.Config.Server.Branding
			s.configMu.RUnlock()
			if strings.TrimSpace(branding.Title) != "" {
				page.Title = strings.TrimSpace(branding.Title)
			}
			if strings.TrimSpace(branding.Tagline) != "" {
				page.Lead = strings.TrimSpace(branding.Tagline)
			} else if strings.TrimSpace(branding.Description) != "" {
				page.Lead = strings.TrimSpace(branding.Description)
			}
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	data := publicPageTemplateData{Title: page.Title, Lead: page.Lead, Sections: sections}
	if name == "help/mcp" {
		data.ContainerClass = "container-lg"
	}
	for _, registered := range publicPageRegistry {
		if registered.Path != "/server/"+name || registered.Hub == "" {
			continue
		}
		language, _ := requestLanguage(r)
		catalog, err := i18n.Resolve(language)
		if err != nil {
			writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
			return
		}
		key := "pages.help"
		if registered.Hub == "/server/preferences" {
			key = "pages.preferences"
		}
		data.Breadcrumb = catalog.T(key, nil)
		data.BreadcrumbPath = registered.Hub
		break
	}
	if name == "privacy" {
		language, _ := requestLanguage(r)
		catalog, err := i18n.Resolve(language)
		if err != nil {
			writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
			return
		}
		data.Title = catalog.T("privacy_page.page_title", nil)
	}
	if err := s.preparePageChrome(w, r, &data); err != nil {
		writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	if name == "help" {
		data.Bottom = s.publicHubCard(r, "/server/help")
	}
	if name == "privacy" {
		content, err := s.privacyPageContent(r, data.CSRFToken)
		if err != nil {
			writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
			return
		}
		data.MainContent = template.HTML(executeTemplate(privacyPageShellTemplate, map[string]any{"Title": data.Title, "Lead": data.Lead, "Content": content}))
	}
	if err := renderPublicPage(w, r, data); err != nil {
		writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
	}
}

func (s *Server) preparePageChrome(w http.ResponseWriter, r *http.Request, data *publicPageTemplateData) error {
	language, direction := requestLanguage(r)
	catalog, err := i18n.Resolve(language)
	if err != nil {
		return err
	}
	data.Lang, data.Dir = language, direction
	data.Loading = catalog.T("common.loading", nil)
	data.SessionExpiryTitle = catalog.T("auth.session_expired_title", nil)
	data.SessionExpiryMessage = catalog.T("auth.session_expired_message", nil)
	data.SessionExpiryLogin = catalog.T("auth.session_expired_login", nil)
	data.SessionExpiryURL = requestRoutePath(r)
	if requestRoutePath(r) == "/server/auth/login" {
		data.SessionExpiryURL = safeUserLoginRedirect(r.URL.Query().Get("redirect"))
	}
	adminID, adminAuthenticated := admin.AdminIDFromContext(r.Context())
	data.SessionProtected = pageIdentityFromRequest(r) != nil || adminAuthenticated && adminID > 0
	offlineStrings, _ := json.Marshal(map[string]string{
		"lang": language, "dir": direction,
		"title": catalog.T("offline.title", nil), "heading": catalog.T("offline.heading", nil),
		"message": catalog.T("offline.message", nil), "unavailable_title": catalog.T("offline.unavailable_title", nil),
		"unavailable_heading": catalog.T("offline.unavailable_heading", nil),
		"unavailable_message": catalog.T("offline.unavailable_message", nil), "reload": catalog.T("offline.reload", nil),
		"update_available": catalog.T("offline.update_available", nil), "update_now": catalog.T("offline.update_now", nil),
		"later": catalog.T("offline.later", nil),
	})
	data.OfflineStrings = template.JS(offlineStrings)
	data.OfflineStringsData = string(offlineStrings)
	data.HomeTranslationsData = string(data.HomeTranslations)
	data.TrackingMarkup = s.trackingPageMarkup(r)
	data.TrackingNoscript = s.trackingNoscript(r)
	data.Theme = s.readPreferenceState(r).Theme
	data.NextTheme = nextTheme(data.Theme)
	if data.CSRFToken == "" {
		data.CSRFToken = s.issuePreferenceCSRF(w, r)
	}
	if data.CSRFToken == "" {
		return fmt.Errorf("issue page CSRF token")
	}
	data.SiteAnnouncements = s.renderSiteAnnouncements(r, data.CSRFToken, catalog.T("common.dismiss", nil))
	data.ThemeControls = renderThemeControls(r, data.CSRFToken, data.Theme, catalog)
	data.Brand = "CasSpeed"
	if s.Config != nil {
		s.configMu.RLock()
		brand, seo := s.Config.Server.Branding, s.Config.Server.SEO
		footerHTML := s.Config.Server.Branding.Content.Footer
		s.configMu.RUnlock()
		data.FooterCustom = template.HTML(SanitizeFooterHTML(footerHTML))
		if strings.TrimSpace(brand.Title) != "" {
			data.Brand = brand.Title
		}
		data.SEO = seo
		data.SEO.MetaTags = validatedSEOMetaTags(seo.MetaTags)
		data.SEOKeywords = strings.Join(seo.Keywords, ", ")
		jsonLD, _ := json.Marshal(map[string]string{"@context": "https://schema.org", "@type": "WebSite", "name": brand.Title, "description": brand.Description})
		data.StructuredData = template.JS(jsonLD)
		data.BrandLogo = s.brandingImageURL(r, brand.Logo)
		data.BrandFavicon = s.brandingImageURL(r, brand.Favicon)
		data.SEO.OGImage = s.brandingImageURL(r, seo.OGImage)
		data.SEODescription = strings.TrimSpace(brand.Description)
		if data.SEODescription == "" {
			data.SEODescription = strings.TrimSpace(brand.Tagline)
		}
		if data.SEODescription == "" {
			data.SEODescription = data.Lead
		}
		separator := seo.TitleSeparator
		if separator == "" {
			separator = " - "
		}
		data.SEOTitle = data.Brand + separator + strings.TrimSpace(brand.Tagline)
		if strings.TrimSpace(brand.Tagline) == "" {
			data.SEOTitle = data.Brand
		}
		if data.SEO.OpenGraph.SiteName == "" {
			data.SEO.OpenGraph.SiteName = data.Brand
		}
		if seo.Canonical != "" {
			base, parseErr := url.Parse(seo.Canonical)
			if parseErr == nil {
				base.Path = strings.TrimRight(base.Path, "/") + requestRoutePath(r)
				data.CanonicalURL = base.String()
			}
		} else {
			data.CanonicalURL = BuildURL(r, requestRoutePath(r))
		}
		if data.NoIndex || seo.NoIndex || !s.publicSEORoute(requestRoutePath(r)) {
			data.NoIndex = true
			w.Header().Set("X-Robots-Tag", "noindex, nofollow")
		}
		jsonLD, _ = json.Marshal(map[string]string{"@context": "https://schema.org", "@type": "WebSite", "name": data.Brand, "description": data.SEODescription, "url": data.CanonicalURL})
		data.StructuredData = template.JS(jsonLD)
	} else {
		data.SEODescription, data.SEOTitle = data.Lead, data.Title+" — "+data.Brand
		jsonLD, _ := json.Marshal(map[string]string{"@context": "https://schema.org", "@type": "WebSite", "name": data.Brand, "description": data.Lead, "url": BuildURL(r, requestRoutePath(r))})
		data.StructuredData = template.JS(jsonLD)
	}
	data.NavHome = catalog.T("nav.home", nil)
	data.HomePageTitle = catalog.T("home.document_title", nil)
	data.NavAria = catalog.T("nav.main_navigation", nil)
	data.NavToggleLabel = catalog.T("nav.toggle_navigation", nil)
	data.NavOpenLabel = catalog.T("nav.open_navigation", nil)
	data.NavCloseLabel = catalog.T("nav.close_navigation", nil)
	data.NavAuth = catalog.T("auth.sign_in", nil)
	requestPath := requestRoutePath(r)
	data.NavAuthCurrent = requestPath == "/server/auth/login"
	data.NavRegister = catalog.T("auth.register", nil)
	data.NavRegisterCurrent = requestPath == "/server/auth/register"
	data.NavHomeCurrent = requestPath == "/"
	data.SuppressThemeToggle = requestPath == "/server/preferences"
	data.Preferences = catalog.T("common.preferences", nil)
	data.ConfirmDialogLabel = catalog.T("common.confirm", nil)
	data.ConfirmDialogClose = catalog.T("common.close", nil)
	data.AccountNavAria = catalog.T("nav.main_navigation", nil)
	data.FooterVersion = strings.TrimSpace(s.version)
	data.CurrentPath = requestPath
	data.SkipMain = catalog.T("nav.skip_to_content", nil)
	data.SkipNavigation = catalog.T("nav.skip_to_navigation", nil)
	data.FooterAbout = catalog.T("pages.about", nil)
	data.FooterPrivacy = catalog.T("pages.privacy", nil)
	data.FooterHelp = catalog.T("pages.help", nil)
	data.ToastDismiss = catalog.T("common.dismiss", nil)
	data.NotificationEmpty = catalog.T("notifications.empty", nil)
	data.NotificationUnread = catalog.T("notifications.unread_count", map[string]string{"count": "{count}"})
	data.NotificationTitle = catalog.T("notifications.title", nil)
	data.ReconnectingLabel = catalog.T("notifications.reconnecting", nil)
	themeLabel := catalog.T("theme."+data.NextTheme, nil)
	data.ThemeButtonLabel = catalog.T("theme.switch_to", map[string]string{"theme": themeLabel})
	showConsent := s.Config == nil || s.Config.Server.Privacy.Consent.ShowUntilAcknowledged
	if showConsent && !hasConsentChoice(r) {
		message, accept, decline, manage := catalog.T("cookie_consent.message", nil), catalog.T("cookie_consent.accept", nil), catalog.T("cookie_consent.decline", nil), catalog.T("cookie_consent.manage_preferences", nil)
		position := "bottom"
		policyText, policyURL := catalog.T("pages.privacy", nil), prefixPagePath(requestPathPrefix(r), "/server/privacy")
		if s.Config != nil {
			privacy := s.Config.Server.Privacy
			if configured := privacyConsentMessage(privacy.Consent, privacy.Data.Sold); configured != "" {
				message = configured
			}
			if privacy.Consent.Buttons.Accept != "" {
				accept = privacy.Consent.Buttons.Accept
			}
			if privacy.Consent.Buttons.Decline != "" {
				decline = privacy.Consent.Buttons.Decline
			}
			if privacy.Consent.PreferencesText != "" {
				manage = privacy.Consent.PreferencesText
			}
			if privacy.Consent.Position == "top" {
				position = "top"
			}
			if !privacy.Consent.ShowPreferences {
				manage = ""
			}
			if privacy.Consent.Policy.Text != "" {
				policyText = privacy.Consent.Policy.Text
			}
			if privacy.Consent.Policy.URL != "" && overlayRequestKind(r) != "tor" {
				policyURL = privacy.Consent.Policy.URL
			}
		}
		banner := template.HTML(executeTemplate(consentBannerTemplate, map[string]string{
			"Loading":    catalog.T("common.loading", nil),
			"CSRF":       data.CSRFToken,
			"Message":    message,
			"Accept":     accept,
			"Decline":    decline,
			"Manage":     manage,
			"Position":   position,
			"PolicyText": policyText,
			"PolicyURL":  policyURL,
		}))
		if position == "top" {
			data.ConsentBannerTop = banner
		} else {
			data.ConsentBanner = banner
		}
	}
	data.LanguageName = language
	if locales, localeErr := i18n.Supported(); localeErr == nil {
		for _, locale := range locales {
			if locale.Language == language {
				data.LanguageName = locale.Native
				break
			}
		}
	}
	identity := pageIdentityFromRequest(r)
	if identity == nil && s.Store != nil {
		resolved, resolveErr := s.resolvePageIdentity(r)
		if resolveErr != nil {
			return resolveErr
		}
		identity = resolved
	}
	data.ShowLogin = (identity == nil || identity.User == nil) && s.Config != nil && s.Config.Server.Users.Enabled
	data.ShowRegister = data.ShowLogin && s.Config != nil && s.Config.Server.Users.Enabled && s.Config.Server.Users.Registration.Mode == "open"
	prefix := requestPathPrefix(r)
	registeredPaths := make(map[string]bool)
	for _, registered := range s.PageRegistry() {
		registeredPaths[registered.Path] = true
	}
	if registeredPaths["/"] {
		data.NavLinks = append(data.NavLinks, publicNavLink{Path: prefixPagePath(prefix, "/"), Label: data.NavHome, Current: requestPath == "/"})
	}
	if data.ShowLogin && registeredPaths["/server/auth/login"] {
		data.NavLinks = append(data.NavLinks, publicNavLink{Path: prefixPagePath(prefix, "/server/auth/login"), Label: data.NavAuth, Current: data.NavAuthCurrent})
	}
	if data.ShowRegister && registeredPaths["/server/auth/register"] {
		data.NavLinks = append(data.NavLinks, publicNavLink{Path: prefixPagePath(prefix, "/server/auth/register"), Label: data.NavRegister, Current: data.NavRegisterCurrent})
	}
	if requestPath == "/" && len(data.NavLinks) == 1 && data.NavLinks[0].Path == prefixPagePath(prefix, "/") {
		data.NavLinks = nil
	}
	data.HasDrawer = len(data.NavLinks) > 1
	if identity != nil && identity.User != nil {
		data.Authenticated = true
		data.SignedIn = true
		accountItems := []accountNavLink{
			{Path: prefixPagePath(prefix, "/users"), Label: catalog.T("auth.profile", nil)},
			{Path: prefixPagePath(prefix, "/history"), Label: catalog.T("user_admin.history_nav", nil)},
			{Path: prefixPagePath(prefix, "/devices"), Label: catalog.T("user_admin.devices_nav", nil)},
			{Path: prefixPagePath(prefix, "/users/settings"), Label: catalog.T("auth.settings", nil)},
			{Path: prefixPagePath(prefix, "/users/tokens"), Label: catalog.T("pages.tokens", nil)},
		}
		for index := range accountItems {
			itemPath := strings.TrimSuffix(strings.TrimPrefix(accountItems[index].Path, prefix), "/")
			accountItems[index].Current = requestPath == itemPath || strings.HasPrefix(requestPath, itemPath+"/")
		}
		data.AccountNav = accountItems
		if settingsStore, ok := s.Store.(store.UserSettingsReader); ok {
			settings, settingsErr := settingsStore.GetUserSettings(r.Context(), userIDString(identity.User.ID))
			if settingsErr != nil {
				return settingsErr
			}
			if settings.Theme == "dark" || settings.Theme == "light" || settings.Theme == "auto" {
				data.Theme = settings.Theme
				data.NextTheme = nextTheme(data.Theme)
				data.ThemeControls = renderThemeControls(r, data.CSRFToken, data.Theme, catalog)
			}
		}
		items := make([]notificationView, 0)
		unread := 0
		if notificationStore, ok := s.Store.(store.UserNotificationStore); ok {
			stored, listErr := notificationStore.GetUserNotifications(r.Context(), userIDString(identity.User.ID), 5)
			if listErr != nil {
				return listErr
			}
			unread, listErr = notificationStore.CountUnreadUserNotifications(r.Context(), userIDString(identity.User.ID))
			if listErr != nil {
				return listErr
			}
			for _, item := range stored {
				items = append(items, notificationView{ID: item.ID, Icon: notificationIcon(item.Type), Title: catalog.T(item.Title, nil), Message: catalog.T(item.Message, nil), Link: safeNotificationLink(item.Link), CreatedAt: relativeNotificationTime(catalog, time.Since(item.CreatedAt)), Unread: item.ReadAt == nil})
			}
		}
		unreadDisplay := fmt.Sprint(unread)
		if unread > 9 {
			unreadDisplay = "9+"
		}
		data.AccountActions = template.HTML(executeTemplate(accountActionsTemplate, accountActionsData{
			CSRF: data.CSRFToken, SessionCSRF: identity.SessionID, NextTheme: data.NextTheme, UnreadDisplay: unreadDisplay,
			Loading:  catalog.T("common.loading", nil),
			Username: identity.User.Username, Avatar: avatarURLs(identity.User, overlayRequestKind(r) == "tor")["32"], Items: items, Unread: unread,
			UnreadLabel:   catalog.T("notifications.unread", nil),
			Notifications: catalog.T("notifications.title", nil), Empty: catalog.T("notifications.empty", nil),
			MarkAllRead: catalog.T("notifications.mark_all_read", nil), ViewAll: catalog.T("notifications.view_all", nil),
			Profile: catalog.T("auth.profile", nil), Settings: catalog.T("auth.settings", nil), Security: catalog.T("auth.security", nil), Tokens: catalog.T("pages.tokens", nil),
			History: catalog.T("user_admin.history_nav", nil), Devices: catalog.T("user_admin.devices_nav", nil),
			DataExport:    catalog.T("user_admin.data_title", nil),
			EmailSettings: catalog.T("auth.email_settings", nil),
			Preferences:   data.Preferences, Help: data.FooterHelp, SignOut: catalog.T("auth.sign_out", nil),
			ThemeLabel: data.ThemeButtonLabel, ThemeControls: data.ThemeControls, ShowThemeToggle: !data.SuppressThemeToggle,
		}))
	}
	data.BasePath = requestPathPrefix(r)
	if s.Config != nil {
		data.APIBase = prefixPagePath(data.BasePath, s.Config.APIBasePath())
	}
	data.BreadcrumbPath = prefixPagePath(data.BasePath, data.BreadcrumbPath)
	data.FormAction = prefixPagePath(data.BasePath, data.FormAction)
	if data.PageScript != "" {
		data.PageScripts = append(data.PageScripts, data.PageScript)
	}
	data.PageScript = prefixPagePath(data.BasePath, "/static/js/app.js")
	for index, script := range data.PageScripts {
		data.PageScripts[index] = prefixPagePath(data.BasePath, script)
	}
	pageScripts, err := json.Marshal(data.PageScripts)
	if err != nil {
		return fmt.Errorf("encode page scripts: %w", err)
	}
	data.PageScriptsData = string(pageScripts)
	data.PageAssets = prefixPageHTML(data.BasePath, data.PageAssets)
	data.MainContent = prefixPageHTML(data.BasePath, data.MainContent)
	data.AccountActions = prefixPageHTML(data.BasePath, data.AccountActions)
	data.ConsentBanner = prefixPageHTML(data.BasePath, data.ConsentBanner)
	data.ConsentBannerTop = prefixPageHTML(data.BasePath, data.ConsentBannerTop)
	data.TrackingMarkup = prefixPageHTML(data.BasePath, data.TrackingMarkup)
	data.TrackingMarkupData = string(data.TrackingMarkup)
	data.TrackingNoscript = prefixPageHTML(data.BasePath, data.TrackingNoscript)
	data.FormActions = prefixPageHTML(data.BasePath, data.FormActions)
	data.Bottom = prefixPageHTML(data.BasePath, data.Bottom)
	for index := range data.Sections {
		data.Sections[index].Content = prefixPageHTML(data.BasePath, data.Sections[index].Content)
	}
	return nil
}

type pageIdentityContextKey struct{}

type pageIdentity struct {
	User      *model.User
	SessionID string
}

type notificationView struct {
	ID        string
	Icon      string
	Title     string
	Message   string
	Link      string
	CreatedAt string
	Unread    bool
}

type accountActionsData struct {
	CSRF, SessionCSRF, NextTheme, Username, Avatar, UnreadLabel, UnreadDisplay, Loading                                      string
	Notifications, Empty, MarkAllRead, ViewAll                                                                               string
	Profile, Settings, EmailSettings, Security, Tokens, History, Devices, DataExport, Preferences, Help, SignOut, ThemeLabel string
	Items                                                                                                                    []notificationView
	ThemeControls                                                                                                            template.HTML
	Unread                                                                                                                   int
	ShowThemeToggle                                                                                                          bool
}

func (s *Server) pageIdentityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/static/") {
			next.ServeHTTP(w, r)
			return
		}
		identity, err := s.resolvePageIdentity(r)
		if err != nil {
			writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
			return
		}
		ctx := context.WithValue(r.Context(), pageIdentityContextKey{}, identity)
		if identity != nil && identity.User != nil {
			if settingsStore, ok := s.Store.(store.UserSettingsReader); ok {
				if settings, settingsErr := settingsStore.GetUserSettings(r.Context(), userIDString(identity.User.ID)); settingsErr == nil && settings != nil {
					ctx = context.WithValue(ctx, timePreferenceContextKey{}, timePreferences{date: settings.DateFormat, time: settings.TimeFormat})
				}
			}
		}
		if cookie, cookieErr := r.Cookie("admin_session"); cookieErr == nil && cookie.Value != "" && s.Store != nil {
			if session, sessionErr := s.Store.GetAdminSession(r.Context(), cookie.Value); sessionErr == nil && session != nil && session.ExpiresAt.After(time.Now()) {
				if preferences, ok := s.Store.(store.AdminPreferenceStore); ok {
					dateFormat, timeFormat := "auto", "auto"
					if value, err := preferences.GetAdminPreference(r.Context(), session.AdminID, "date_format"); err == nil && value != "" {
						dateFormat = value
					}
					if value, err := preferences.GetAdminPreference(r.Context(), session.AdminID, "time_format"); err == nil && value != "" {
						timeFormat = value
					}
					ctx = context.WithValue(ctx, timePreferenceContextKey{}, timePreferences{date: dateFormat, time: timeFormat})
				}
			}
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *Server) resolvePageIdentity(r *http.Request) (*pageIdentity, error) {
	cookie, err := r.Cookie("user_session")
	if err != nil || cookie.Value == "" || s.Store == nil {
		return nil, nil
	}
	session, err := s.Store.GetSession(r.Context(), cookie.Value)
	if err != nil {
		return nil, err
	}
	if session == nil || !session.ExpiresAt.After(time.Now()) {
		return nil, nil
	}
	user, err := s.Store.GetUser(r.Context(), session.UserID)
	if err != nil {
		return nil, err
	}
	if user == nil || user.Disabled || !user.Approved {
		return nil, nil
	}
	return &pageIdentity{User: user, SessionID: session.ID}, nil
}

func pageIdentityFromRequest(r *http.Request) *pageIdentity {
	identity, _ := r.Context().Value(pageIdentityContextKey{}).(*pageIdentity)
	return identity
}

func safeNotificationLink(value string) string {
	if strings.HasPrefix(value, "/") && !strings.HasPrefix(value, "//") && !strings.ContainsAny(value, "\\\r\n") {
		return value
	}
	return "/users/notifications"
}

func notificationIcon(kind string) string {
	switch kind {
	case "success":
		return "✓"
	case "warning":
		return "⚠"
	case "error":
		return "✕"
	case "security":
		return "🔒"
	default:
		return "ℹ"
	}
}

func relativeNotificationTime(catalog *i18n.Catalog, elapsed time.Duration) string {
	if elapsed < 0 {
		elapsed = 0
	}
	if elapsed < time.Minute {
		return catalog.T("time.just_now", nil)
	}
	if elapsed < time.Hour {
		return catalog.Plural("time.minutes_ago", int(elapsed/time.Minute), nil)
	}
	if elapsed < 24*time.Hour {
		return catalog.Plural("time.hours_ago", int(elapsed/time.Hour), nil)
	}
	if elapsed < 48*time.Hour {
		return catalog.T("time.yesterday", nil)
	}
	return catalog.Plural("time.days_ago", int(elapsed/(24*time.Hour)), nil)
}

func nextTheme(theme string) string {
	switch theme {
	case "dark":
		return "light"
	case "light":
		return "auto"
	default:
		return "dark"
	}
}

func (s *Server) publicErrorShellMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket") {
			next.ServeHTTP(w, r)
			return
		}
		isPublicPage := !strings.HasPrefix(r.URL.Path, "/api/") && !strings.HasPrefix(r.URL.Path, "/static/")
		if path.Ext(r.URL.Path) != "" && !strings.HasSuffix(strings.ToLower(r.URL.Path), ".html") {
			isPublicPage = false
		}
		if !isPublicPage {
			next.ServeHTTP(w, r)
			return
		}
		accept := r.Header.Get("Accept")
		if accept != "" && !strings.Contains(accept, "text/html") && !strings.Contains(accept, "*/*") {
			next.ServeHTTP(w, r)
			return
		}
		recorder := httptest.NewRecorder()
		next.ServeHTTP(recorder, r)
		contentType := recorder.Header().Get("Content-Type")
		if recorder.Code < 400 || (contentType != "" && !strings.HasPrefix(contentType, "text/plain")) {
			copyResponse(w, recorder)
			return
		}
		for key, values := range recorder.Header() {
			for _, value := range values {
				w.Header().Add(key, value)
			}
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		page := s.publicErrorPage(r, recorder.Code)
		if err := s.preparePageChrome(w, r, &page); err != nil {
			writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
			return
		}
		w.WriteHeader(recorder.Code)
		_ = renderPublicPage(w, r, page)
	})
}

func copyResponse(w http.ResponseWriter, recorder *httptest.ResponseRecorder) {
	for key, values := range recorder.Header() {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
	w.WriteHeader(recorder.Code)
	_, _ = w.Write(recorder.Body.Bytes())
}

func (s *Server) publicErrorPage(r *http.Request, status int) publicPageTemplateData {
	title, lead := "Request failed", "The request could not be completed."
	switch status {
	case http.StatusNotFound:
		title, lead = "Page not found", "The requested page could not be found."
	case http.StatusForbidden:
		title, lead = "Request denied", "This request could not be accepted."
	case http.StatusUnauthorized:
		title, lead = "Authentication required", "Sign in to continue."
	case http.StatusBadRequest:
		title, lead = "Invalid request", "Check the submitted information and try again."
	case http.StatusInternalServerError:
		title, lead = "Service error", "The page could not be displayed. Please try again later."
	case http.StatusBadGateway:
		title, lead = "Upstream service error", "A required service could not complete the request. Please try again later."
	case http.StatusServiceUnavailable:
		title, lead = "Service unavailable", "The service is temporarily unavailable. Try again later."
	}
	language, _ := requestLanguage(r)
	if catalog, err := i18n.Resolve(language); err == nil {
		if translated := catalog.T(fmt.Sprintf("errors.http_%d_title", status), nil); !strings.HasPrefix(translated, "errors.") {
			title = translated
		}
		if translated := catalog.T(fmt.Sprintf("errors.http_%d_message", status), nil); !strings.HasPrefix(translated, "errors.") {
			lead = translated
		}
	}
	return publicPageTemplateData{Title: title, Lead: lead, NoIndex: true, Sections: []renderedPageSection{{ID: "error", Title: title, Content: template.HTML(`<p role="alert">` + template.HTMLEscapeString(lead) + `</p>`)}}}
}

func (s *Server) localizePublicPage(r *http.Request, name string, page publicPage) publicPage {
	language, _ := requestLanguage(r)
	catalog, err := i18n.Resolve(language)
	if err != nil {
		return page
	}
	key := "page_titles." + strings.ReplaceAll(name, "/", "_")
	for _, registered := range publicPageRegistry {
		if strings.TrimPrefix(registered.Path, "/server/") == name {
			key = registered.TitleKey
			break
		}
	}
	if translated := catalog.T(key, nil); translated != key {
		page.Title = translated
	}
	leadKey := "page_leads." + strings.ReplaceAll(name, "/", "_")
	if translated := catalog.T(leadKey, nil); translated != leadKey {
		page.Lead = translated
	}
	contentKey := "page_content." + strings.ReplaceAll(name, "/", "_")
	if translated := catalog.T(contentKey, nil); translated != contentKey {
		page.Content = translated
	}
	if strings.Contains(page.Content, "{retention}") {
		retention := catalog.T("privacy.retention_unlimited", nil)
		if s.Config != nil && s.Config.Test.ResultsRetention > 0 {
			retention = catalog.T("privacy.retention_days", map[string]string{"days": fmt.Sprint(s.Config.Test.ResultsRetention)})
		}
		page.Content = strings.ReplaceAll(page.Content, "{retention}", retention)
	}
	return page
}

type speedTestPageData struct {
	ID         string
	CSRFToken  string
	Timestamp  string
	Download   string
	Upload     string
	Ping       string
	Jitter     string
	PacketLoss string
}

// handleSpeedTestPage renders a private, server-side result view through the canonical API authorization path.
func (s *Server) handleSpeedTestPage(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	test, err := s.Store.GetSpeedTest(r.Context(), id)
	if err != nil {
		writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	if test == nil || !s.canViewSpeedTestPage(r, test) {
		s.renderPrivatePageError(w, r, http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	language, _ := requestLanguage(r)
	catalog, err := i18n.Resolve(language)
	if err != nil {
		writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	data := speedTestPageData{
		ID: test.ID, Timestamp: FormatTime(r, test.Timestamp, language),
		Download: fmt.Sprintf("%.2f", test.DownloadMbps), Upload: fmt.Sprintf("%.2f", test.UploadMbps),
		Ping: fmt.Sprintf("%.2f", test.PingMs), Jitter: fmt.Sprintf("%.2f", test.JitterMs),
		PacketLoss: fmt.Sprintf("%.2f", test.PacketLoss),
	}
	manualUpload := r.URL.Query().Get("mode") == "upload"
	if manualUpload {
		data.Download, data.Ping, data.Jitter, data.PacketLoss = "—", "—", "—", "—"
	}
	detailData := map[string]string{
		"Download": data.Download, "Upload": data.Upload, "Ping": data.Ping, "Jitter": data.Jitter,
		"PacketLoss": data.PacketLoss, "Timestamp": data.Timestamp,
		"DownloadLabel": catalog.T("result_page.download", nil), "UploadLabel": catalog.T("result_page.upload", nil),
		"PingLabel": catalog.T("result_page.ping", nil), "JitterLabel": catalog.T("result_page.jitter", nil),
		"PacketLossLabel": catalog.T("result_page.packet_loss", nil), "TestedLabel": catalog.T("result_page.tested", nil),
		"MeasurementNote": "",
	}
	if manualUpload {
		detailData["MeasurementNote"] = catalog.T("result_page.upload_only_note", nil)
	}
	details := executeTemplate(speedTestResultDetailsTemplate, detailData)
	page := publicPageTemplateData{
		Title: catalog.T("result_page.title", nil), Lead: catalog.T("result_page.lead", nil), NoIndex: true,
		Sections: []renderedPageSection{
			{ID: "measurements", Title: catalog.T("result_page.measurements", nil), Content: template.HTML(details)},
			{ID: "share-result", Title: catalog.T("result_page.share", nil)},
		},
	}
	if manualUpload {
		page.Lead = catalog.T("result_page.upload_only_lead", nil)
	}
	if err := s.preparePageChrome(w, r, &page); err != nil {
		writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	data.CSRFToken = page.CSRFToken
	page.Sections[1].Content = template.HTML(executeTemplate(speedTestShareTemplate, map[string]string{
		"Loading": catalog.T("common.loading", nil),
		"ID":      data.ID, "CSRFToken": data.CSRFToken, "Warning": catalog.T("result_page.share_warning", nil),
		"CreateShare": catalog.T("result_page.create_share", nil),
	}))
	if err := renderPublicPage(w, r, page); err != nil {
		writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
	}
}

func (s *Server) handleStartSpeedTestPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || !strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "multipart/form-data") || s.Store == nil {
		writeLocalizedPageHTTPError(w, r, http.StatusForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, (16<<20)+(16<<10))
	parts, err := r.MultipartReader()
	if err != nil {
		writeLocalizedPageHTTPError(w, r, http.StatusBadRequest)
		return
	}
	csrfValid := false
	var uploadBytes int64
	var uploadDuration time.Duration
	for {
		part, partErr := parts.NextPart()
		if errors.Is(partErr, io.EOF) {
			break
		}
		if partErr != nil {
			var maxBytesError *http.MaxBytesError
			if errors.As(partErr, &maxBytesError) {
				writeLocalizedPageHTTPError(w, r, http.StatusRequestEntityTooLarge)
			} else {
				writeLocalizedPageHTTPError(w, r, http.StatusBadRequest)
			}
			return
		}
		switch part.FormName() {
		case "csrf_token":
			value, readErr := io.ReadAll(io.LimitReader(part, 256))
			if readErr != nil || !validPreferenceCSRFValue(r, string(value)) {
				writeLocalizedPageHTTPError(w, r, http.StatusForbidden)
				return
			}
			csrfValid = true
		case "payload":
			if !csrfValid || part.FileName() == "" {
				writeLocalizedPageHTTPError(w, r, http.StatusBadRequest)
				return
			}
			started := time.Now()
			uploadBytes, err = io.Copy(io.Discard, part)
			uploadDuration = time.Since(started)
			if err != nil {
				var maxBytesError *http.MaxBytesError
				if errors.As(err, &maxBytesError) {
					writeLocalizedPageHTTPError(w, r, http.StatusRequestEntityTooLarge)
				} else {
					writeLocalizedPageHTTPError(w, r, http.StatusBadRequest)
				}
				return
			}
			if uploadBytes == 0 {
				writeLocalizedPageHTTPError(w, r, http.StatusBadRequest)
				return
			}
		default:
			_, _ = io.Copy(io.Discard, part)
		}
	}
	if !csrfValid || uploadBytes == 0 {
		writeLocalizedPageHTTPError(w, r, http.StatusBadRequest)
		return
	}
	userID := ""
	if s.UserHandler != nil {
		userID = s.UserHandler.CurrentUserID(r)
	}
	ownerHash := ""
	if userID == "" {
		cookie, cookieErr := r.Cookie("casspeed_owner")
		if cookieErr != nil || len(cookie.Value) < 32 {
			secret := make([]byte, 32)
			if _, err := rand.Read(secret); err != nil {
				writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
				return
			}
			cookie = &http.Cookie{Name: "casspeed_owner", Value: base64.RawURLEncoding.EncodeToString(secret), Path: prefixPagePath(requestPathPrefix(r), "/"), MaxAge: 30 * 24 * 60 * 60, HttpOnly: true, Secure: requestIsHTTPS(r), SameSite: http.SameSiteLaxMode}
			http.SetCookie(w, cookie)
		}
		secret, err := base64.RawURLEncoding.DecodeString(cookie.Value)
		if err != nil || len(secret) != 32 {
			writeLocalizedPageHTTPError(w, r, http.StatusBadRequest)
			return
		}
		hash := sha256.Sum256(secret)
		ownerHash = hex.EncodeToString(hash[:])
	}
	uploadMbps := 0.0
	if uploadDuration > 0 {
		uploadMbps = float64(uploadBytes*8) / uploadDuration.Seconds() / 1_000_000
	}
	now := time.Now().UTC()
	test := &model.SpeedTest{ID: service.GenerateTestID(), UserID: userID, Timestamp: now, UploadMbps: uploadMbps, ClientIPHash: service.HashIP(r.RemoteAddr), UserAgent: r.UserAgent(), ServerID: "local", OwnerTokenHash: ownerHash, CreatedAt: now}
	if err := s.Store.CreateSpeedTest(r.Context(), test); err != nil {
		writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	location := prefixPagePath(requestPathPrefix(r), "/speed-tests/"+url.PathEscape(test.ID)+"?mode=upload")
	http.Redirect(w, r, location, http.StatusSeeOther)
}

var speedTestResultDetailsTemplate = template.Must(template.New("speed-test-result-details").Parse(`{{if .MeasurementNote}}<p role="note">{{.MeasurementNote}}</p>{{end}}<dl class="health-details"><dt>{{.DownloadLabel}}</dt><dd>{{.Download}} Mbps</dd><dt>{{.UploadLabel}}</dt><dd>{{.Upload}} Mbps</dd><dt>{{.PingLabel}}</dt><dd>{{.Ping}} ms</dd><dt>{{.JitterLabel}}</dt><dd>{{.Jitter}} ms</dd><dt>{{.PacketLossLabel}}</dt><dd>{{.PacketLoss}}%</dd><dt>{{.TestedLabel}}</dt><dd><time>{{.Timestamp}}</time></dd></dl>`))
var speedTestShareTemplate = template.Must(template.New("speed-test-share").Parse(`<p>{{.Warning}}</p><form class="stack" method="post" action="/speed-tests/{{.ID}}"><input type="hidden" name="csrf_token" value="{{.CSRFToken}}"><button class="btn btn-primary" type="submit" data-loading-text="{{$.Loading}}">{{.CreateShare}}</button></form>`))

func (s *Server) canViewSpeedTestPage(r *http.Request, test *model.SpeedTest) bool {
	if cookie, err := r.Cookie("user_session"); err == nil && cookie.Value != "" {
		session, err := s.Store.GetSession(r.Context(), cookie.Value)
		if err == nil && session != nil && session.ExpiresAt.After(time.Now()) {
			user, err := s.Store.GetUser(r.Context(), session.UserID)
			if err == nil && user != nil && userIDString(user.ID) == test.UserID {
				return true
			}
		}
	}
	cookie, err := r.Cookie("casspeed_owner")
	if err != nil {
		return false
	}
	secret, err := base64.RawURLEncoding.DecodeString(cookie.Value)
	if err != nil || len(secret) != 32 || test.OwnerTokenHash == "" {
		return false
	}
	hash := sha256.Sum256(secret)
	return subtle.ConstantTimeCompare([]byte(hex.EncodeToString(hash[:])), []byte(test.OwnerTokenHash)) == 1
}

// createSpeedTestSharePage requires a same-origin browser submission before making a private result public.
func (s *Server) createSpeedTestSharePage(w http.ResponseWriter, r *http.Request) {
	if !sameOriginPageRequest(r) || !validPreferenceCSRF(r) {
		writeLocalizedPageHTTPError(w, r, http.StatusForbidden)
		return
	}
	recorder := httptest.NewRecorder()
	s.Handler.CreateShare(recorder, r)
	if recorder.Code < 200 || recorder.Code >= 300 {
		if recorder.Code == http.StatusNotFound || recorder.Code == http.StatusUnauthorized {
			s.renderPrivatePageError(w, r, http.StatusNotFound)
			return
		}
		writeLocalizedPageHTTPError(w, r, recorder.Code)
		return
	}
	var response struct {
		Data struct {
			URL string `json:"url"`
		} `json:"data"`
	}
	if err := json.NewDecoder(recorder.Body).Decode(&response); err != nil || !strings.HasPrefix(response.Data.URL, "/shares/") {
		writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, response.Data.URL, http.StatusSeeOther)
}

func sameOriginPageRequest(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		origin = strings.TrimSpace(r.Header.Get("Referer"))
	}
	if origin == "" {
		return false
	}
	actual, err := url.Parse(origin)
	if err != nil || actual.Host == "" || actual.User != nil {
		return false
	}
	expected, err := url.Parse(BuildURL(r, "/"))
	return err == nil && strings.EqualFold(actual.Host, expected.Host) && strings.EqualFold(actual.Scheme, expected.Scheme)
}

func renderMarkdown(source string) (string, error) {
	var rendered bytes.Buffer
	markdown := goldmark.New(goldmark.WithExtensions(extension.Table))
	if err := markdown.Convert([]byte(source), &rendered); err != nil {
		return "", err
	}
	policy := bluemonday.UGCPolicy()
	policy.AllowTables()
	safe := policy.Sanitize(rendered.String())
	safe = strings.ReplaceAll(safe, "<table>", `<div class="table-wrapper" tabindex="0"><table class="data-table">`)
	safe = strings.ReplaceAll(safe, "</table>", "</table></div>")
	safe = strings.ReplaceAll(safe, "<th>", `<th scope="col">`)
	return safe, nil
}

type renderedPageSection struct {
	ID        string
	HeadingID string
	Class     string
	Title     string
	Content   template.HTML
}

type publicPageTemplateData struct {
	MetaRefresh          template.HTML
	Loading              string
	TemplatePage         string
	Title                string
	Lead                 string
	BasePath             string
	APIBase              string
	Lang                 string
	Dir                  string
	Theme                string
	NextTheme            string
	CSRFToken            string
	Brand                string
	NavHome              string
	HomePageTitle        string
	NavLinks             []publicNavLink
	HasDrawer            bool
	NavAria              string
	NavToggleLabel       string
	NavOpenLabel         string
	NavCloseLabel        string
	NavAuth              string
	NavRegister          string
	NavAuthCurrent       bool
	NavRegisterCurrent   bool
	NavHomeCurrent       bool
	ShowLogin            bool
	ShowRegister         bool
	SessionExpired       bool
	SessionExpiryTitle   string
	SessionExpiryMessage string
	SessionExpiryLogin   string
	SessionExpiryURL     string
	SessionProtected     bool
	Authenticated        bool
	SignedIn             bool
	CurrentPath          string
	SuppressThemeToggle  bool
	AccountActions       template.HTML
	ThemeControls        template.HTML
	Preferences          string
	ThemeButtonLabel     string
	SkipMain             string
	SkipNavigation       string
	FooterAbout          string
	FooterPrivacy        string
	FooterHelp           string
	FooterVersion        string
	ConfirmDialogLabel   string
	ConfirmDialogClose   string
	AccountNavAria       string
	AccountNav           []accountNavLink
	FooterCustom         template.HTML
	SiteAnnouncements    template.HTML
	LanguageName         string
	ToastDismiss         string
	NotificationEmpty    string
	NotificationUnread   string
	NotificationTitle    string
	ReconnectingLabel    string
	OfflineStrings       template.JS
	OfflineStringsData   string
	ConsentBanner        template.HTML
	ConsentBannerTop     template.HTML
	TrackingMarkup       template.HTML
	TrackingNoscript     template.HTML
	TrackingMarkupData   string
	PageScript           string
	PageScripts          []string
	PageScriptsData      string
	PageAssets           template.HTML
	MainContent          template.HTML
	NoIndex              bool
	SEO                  config.SEO
	SEODescription       string
	SEOKeywords          string
	StructuredData       template.JS
	SEOTitle             string
	CanonicalURL         string
	BrandLogo            string
	BrandFavicon         string
	ContainerClass       string
	Sections             []renderedPageSection
	Breadcrumb           string
	BreadcrumbPath       string
	FormAction           string
	CSRF                 string
	FormActions          template.HTML
	Bottom               template.HTML
	NoJS                 bool
	BrandTitle           string
	BrandTagline         string
	HomeTranslations     template.JS
	HomeTranslationsData string
}

type accountNavLink struct {
	Path    string
	Label   string
	Current bool
}

type publicNavLink struct {
	Path    string
	Label   string
	Current bool
}

func renderPageSections(source string) ([]renderedPageSection, error) {
	var sections []renderedPageSection
	var title string
	var body strings.Builder
	flush := func() error {
		if title == "" && strings.TrimSpace(body.String()) == "" {
			return nil
		}
		if title == "" {
			title = "Overview"
		}
		rendered, err := renderMarkdown(strings.TrimSpace(body.String()))
		if err != nil {
			return err
		}
		sections = append(sections, renderedPageSection{ID: pageSectionID(title), Title: title, Content: template.HTML(rendered)})
		title = ""
		body.Reset()
		return nil
	}
	for _, line := range strings.Split(source, "\n") {
		if strings.HasPrefix(line, "## ") {
			if err := flush(); err != nil {
				return nil, err
			}
			title = strings.TrimSpace(strings.TrimPrefix(line, "## "))
			continue
		}
		body.WriteString(line)
		body.WriteByte('\n')
	}
	if err := flush(); err != nil {
		return nil, err
	}
	return sections, nil
}

func pageSectionID(title string) string {
	mcpSections := map[string]string{
		"what this is":        "overview",
		"endpoint":            "endpoint",
		"authentication":      "authentication",
		"connect a client":    "connect",
		"tools":               "tools",
		"behavior and limits": "limits",
		"troubleshooting":     "troubleshooting",
		"project":             "project",
	}
	if id, ok := mcpSections[strings.ToLower(strings.TrimSpace(title))]; ok {
		return id
	}
	return markdownHeadingID(title)
}

func (s *Server) helpPageSections(r *http.Request, catalog *i18n.Catalog) []renderedPageSection {
	t := func(key string) string { return catalog.T("help_page."+key, nil) }
	sections := []renderedPageSection{
		{ID: "getting-started", Title: t("getting_started"), Content: template.HTML(executeTemplate(helpTextTemplate, map[string]any{
			"Paragraphs": []string{t("getting_started_body"), t("getting_started_privacy")},
		}))},
		{ID: "features", Title: t("features"), Content: template.HTML(executeTemplate(helpListTemplate, []string{
			t("feature_speed_test"), t("feature_results"), t("feature_accounts"), t("feature_agents"), t("feature_api"),
		}))},
	}
	installSteps := []string{t("install_chrome"), t("install_ios"), t("install_safari_macos"), t("install_firefox_android"), t("install_firefox_desktop")}
	sections = append(sections, renderedPageSection{ID: "install", HeadingID: "install-heading", Class: "install-card", Title: t("install_title"), Content: template.HTML(executeTemplate(helpInstallTemplate, map[string]any{
		"Why":        []string{t("install_why_window"), t("install_why_icon"), t("install_why_offline"), t("install_no_permissions")},
		"StepsTitle": t("install_steps_title"), "Steps": installSteps, "Install": t("install_action"),
	}))})
	sections = append(sections,
		renderedPageSection{ID: "api-documentation", Title: t("api_documentation"), Content: template.HTML(executeTemplate(helpAPITemplate, map[string]string{
			"Intro": t("api_intro"), "SwaggerURL": BuildURL(r, "/server/docs/swagger"), "Swagger": catalog.T("page_titles.swagger", nil),
			"GraphQLURL": BuildURL(r, "/server/docs/graphql"), "GraphQL": catalog.T("page_titles.graphql", nil),
		}))},
		renderedPageSection{ID: "faq", Title: t("faq"), Content: template.HTML(executeTemplate(helpFAQTemplate, []helpQuestion{
			{Question: t("faq_account_question"), Answer: t("faq_account_answer")},
			{Question: t("faq_private_question"), Answer: t("faq_private_answer")},
			{Question: t("faq_external_question"), Answer: t("faq_external_answer")},
		}))},
		renderedPageSection{ID: "troubleshooting", Title: t("troubleshooting"), Content: template.HTML(executeTemplate(helpFAQTemplate, []helpQuestion{
			{Question: t("trouble_slow_question"), Answer: t("trouble_slow_answer")},
			{Question: t("trouble_limit_question"), Answer: t("trouble_limit_answer")},
		}))},
	)
	tor := s.torHealth()
	if tor.Enabled && tor.Running && tor.Hostname != "" {
		sections = append(sections, renderedPageSection{ID: "tor-access", Title: t("tor_access"), Content: template.HTML(executeTemplate(helpOverlayTemplate, map[string]any{
			"Intro": t("tor_intro"), "AddressLabel": t("tor_address"), "Address": tor.Hostname,
			"ID": "help-tor-address", "HowTitle": t("how_to_connect"), "Steps": []string{t("tor_step_browser"), t("tor_step_wait"), t("tor_step_open")},
			"Download": t("tor_download"), "URL": "https://www.torproject.org/download/", "Network": "Tor Browser",
			"Copy": catalog.T("common.copy", nil), "Copied": catalog.T("common.copied", nil), "Failed": catalog.T("common.copy_failed", nil),
		}))})
	}
	i2p := s.i2PHealth()
	i2pAddress := s.exposedI2PAddress()
	if i2p.Enabled && i2p.Running && i2pAddress != "" {
		sections = append(sections, renderedPageSection{ID: "i2p-access", Title: t("i2p_access"), Content: template.HTML(executeTemplate(helpOverlayTemplate, map[string]any{
			"Intro": t("i2p_intro"), "AddressLabel": t("i2p_address"), "Address": i2pAddress,
			"ID": "help-i2p-address", "HowTitle": t("how_to_connect"), "Steps": []string{t("i2p_step_install"), t("i2p_step_proxy"), t("i2p_step_open")},
			"Download": t("i2p_download"), "URL": "https://geti2p.net/en/download", "Network": "I2P",
			"Copy": catalog.T("common.copy", nil), "Copied": catalog.T("common.copied", nil), "Failed": catalog.T("common.copy_failed", nil),
		}))})
	}
	return sections
}

var helpTextTemplate = template.Must(template.New("help-text").Parse(`{{range .Paragraphs}}<p>{{.}}</p>{{end}}`))
var helpListTemplate = template.Must(template.New("help-list").Parse(`<ul>{{range .}}<li>{{.}}</li>{{end}}</ul>`))
var helpInstallTemplate = template.Must(template.New("help-install").Parse(`<ul>{{range .Why}}<li>{{.}}</li>{{end}}</ul><h3>{{.StepsTitle}}</h3><ul class="install-steps">{{range .Steps}}<li>{{.}}</li>{{end}}</ul><button type="button" class="btn btn-primary" data-install-action hidden>{{.Install}}</button>`))
var helpAPITemplate = template.Must(template.New("help-api").Parse(`<p>{{.Intro}}</p><ul><li><a href="{{.SwaggerURL}}">{{.Swagger}}</a></li><li><a href="{{.GraphQLURL}}">{{.GraphQL}}</a></li></ul>`))

type helpQuestion struct {
	Question string
	Answer   string
}

var helpFAQTemplate = template.Must(template.New("help-faq").Parse(`{{range .}}<h3>{{.Question}}</h3><p>{{.Answer}}</p>{{end}}`))
var helpOverlayTemplate = template.Must(template.New("help-overlay").Parse(`<p>{{.Intro}}</p><h3>{{.AddressLabel}}</h3><div class="code-block"><code class="copy-value long-string" id="{{.ID}}">{{.Address}}</code><button type="button" class="copy-btn" data-copy="{{.ID}}" data-copy-success="{{.Copied}}" data-copy-failure="{{.Failed}}">{{.Copy}}</button><span aria-live="polite"></span></div><h3>{{.HowTitle}}</h3><p>{{.Download}} <a href="{{.URL}}" target="_blank" rel="noopener">{{.Network}}</a>.</p><ol>{{range .Steps}}<li>{{.}}</li>{{end}}</ol>`))
var mcpEndpointCopyTemplate = template.Must(template.New("mcp-endpoint-copy").Parse(`<div class="code-block"><code class="copy-value long-string" id="{{.ID}}">{{.URL}}</code><button class="copy-btn" type="button" data-copy="{{.ID}}" data-copy-success="{{.Copied}}" data-copy-failure="{{.Failed}}">{{.Copy}}</button><span aria-live="polite"></span></div>`))

func markdownHeadingID(title string) string {
	var id strings.Builder
	lastDash := false
	for _, r := range strings.ToLower(title) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			id.WriteRune(r)
			lastDash = false
		} else if !lastDash && id.Len() > 0 {
			id.WriteByte('-')
			lastDash = true
		}
	}
	return strings.Trim(id.String(), "-")
}

func (s *Server) handlePublicPageAPI(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, "/api/v1/server/")
	page, ok := publicPages[name]
	if !ok {
		s.renderPrivatePageError(w, r, http.StatusNotFound)
		return
	}
	page = s.localizePublicPage(r, name, page)
	page.Content = s.publicPageContent(r, name, page.Content)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	var data any = map[string]interface{}{"title": page.Title, "content": page.Content, "format": "markdown"}
	switch name {
	case "privacy":
		data = s.privacyPageAPI(r)
	case "help":
		pages := registeredPagesForHub("/server/help", s)
		links := make([]map[string]string, 0, len(pages))
		language, _ := requestLanguage(r)
		catalog, _ := i18n.Resolve(language)
		for _, registered := range pages {
			name := strings.TrimPrefix(registered.Path, "/server/")
			page := s.localizePublicPage(r, name, publicPages[name])
			links = append(links, map[string]string{"title": page.Title, "path": registered.Path, "description": catalog.T(registered.DescriptionKey, nil)})
		}
		data.(map[string]interface{})["pages"] = links
	case "help/mcp":
		_, project, tools, err := s.mcpHelp(r)
		if err != nil {
			writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
			return
		}
		data = map[string]interface{}{"enabled": true, "url": absoluteRequestURL(r, "/api/v1/server/mcp"), "aliases": []string{absoluteRequestURL(r, "/api/mcp"), absoluteRequestURL(r, "/mcp")}, "auth": map[string]string{"scheme": "Bearer"}, "tools": tools, "project": project}
	case "dpo":
		name, email := s.dpoContactForRequest(r)
		if parsed, err := mail.ParseAddress(email); err != nil || parsed.Address != email {
			name, email = "", ""
		}
		data = map[string]interface{}{"name": name, "email": email, "privacy_url": absoluteRequestURL(r, "/server/privacy")}
	case "security/policy":
		data = map[string]interface{}{"policy": page.Content}
	case "security":
		data = s.securityPageData(r)
	case "security/thanks":
		publicEntries := make([]map[string]string, 0)
		if s.SecurityReports != nil {
			entries, err := s.SecurityReports.ListSecurityThanks(r.Context())
			if err != nil {
				http.Error(w, publicPageText(r, "pages.security.thanks_load_failed", nil), http.StatusInternalServerError)
				return
			}
			for _, entry := range entries {
				publicEntries = append(publicEntries, map[string]string{"credit": entry.Credit, "date": formatRequestDate(r, entry.DisclosedOn), "severity": entry.Severity})
			}
		}
		data = map[string]interface{}{"entries": publicEntries}
	}
	_ = json.NewEncoder(w).Encode(map[string]interface{}{"ok": true, "data": data})
}

func (s *Server) securityThanksMarkdown(r *http.Request) (string, error) {
	empty := publicPageText(r, "pages.security.thanks_empty", nil)
	if s.SecurityReports == nil {
		return empty + "\n", nil
	}
	entries, err := s.SecurityReports.ListSecurityThanks(r.Context())
	if err != nil {
		return "", err
	}
	if len(entries) == 0 {
		return empty + "\n", nil
	}
	var content strings.Builder
	content.WriteString(publicPageText(r, "pages.security.thanks_intro", nil) + "\n\n")
	for _, entry := range entries {
		credit := strings.NewReplacer("\\", "\\\\", "`", "\\`", "*", "\\*", "_", "\\_", "[", "\\[", "]", "\\]", "<", "&lt;", ">", "&gt;").Replace(entry.Credit)
		content.WriteString("- **" + credit + "** — " + formatRequestDate(r, entry.DisclosedOn) + " — " + entry.Severity + "\n")
	}
	return content.String(), nil
}

type securityContact struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

type securityPageData struct {
	Contacts  []securityContact `json:"contacts"`
	Expires   string            `json:"expires"`
	PGP       map[string]any    `json:"pgp"`
	PolicyURL string            `json:"policy_url"`
	ThanksURL string            `json:"thanks_url"`
	ReportURL string            `json:"report_url,omitempty"`
}

func (s *Server) securityPageData(r *http.Request) securityPageData {
	overlayKind := overlayRequestKind(r)
	now := time.Now().UTC()
	expires := now.AddDate(1, 0, 0)
	if value := strings.TrimSpace(s.Config.Web.Security.Expires); value != "" {
		if value == "1y" {
			expires = now.AddDate(1, 0, 0)
		} else if timestamp, err := time.Parse(time.RFC3339, value); err == nil {
			expires = timestamp.UTC()
		} else if duration, err := time.ParseDuration(value); err == nil && duration > 0 {
			expires = now.Add(duration)
		}
	}
	data := securityPageData{
		Contacts: []securityContact{}, Expires: expires.Format("2006-01-02T15:04:05Z"),
		PGP:       map[string]any{"available": false, "url": nil, "fingerprint": nil},
		PolicyURL: absoluteRequestURL(r, "/server/security/policy"),
		ThanksURL: absoluteRequestURL(r, "/server/security/thanks"),
	}
	if s.SecurityKeypair != nil {
		if metadata, err := s.SecurityKeypair.Metadata(r.Context()); err == nil && metadata != nil && !metadata.Revoked {
			data.PGP = map[string]any{"available": true, "url": absoluteRequestURL(r, "/.well-known/pgp-key.asc"), "fingerprint": metadata.Fingerprint}
		}
	}
	if overlayKind == "" {
		if reportURL := strings.TrimSpace(s.Config.Web.Security.ReportURL); reportURL != "" {
			data.Contacts = append(data.Contacts, securityContact{Type: "github", Value: reportURL})
		}
	}
	if s.Config.Server.Pages.Contact.Enabled {
		if s.SecurityReports != nil {
			contactURL := absoluteRequestURL(r, "/server/contact")
			parsed, err := url.Parse(contactURL)
			if err == nil {
				query := parsed.Query()
				query.Set("security_id", s.SecurityReports.SecurityID(now))
				parsed.RawQuery = query.Encode()
				data.Contacts = append(data.Contacts, securityContact{Type: "contact_form", Value: parsed.String()})
			}
			data.ReportURL = absoluteRequestURL(r, "/server/contact")
		}
	}
	securityEmail := ""
	switch overlayKind {
	case "tor":
		securityEmail = strings.TrimSpace(s.Config.Server.Tor.ContactEmail)
	case "":
		securityEmail = strings.TrimSpace(s.Config.Server.Contact.Security.Email)
		if securityEmail == "" {
			securityEmail = strings.TrimSpace(s.Config.Server.Contact.Admin.Email)
		}
	}
	if parsed, err := mail.ParseAddress(securityEmail); err == nil && parsed.Address == securityEmail {
		data.Contacts = append(data.Contacts, securityContact{Type: "email", Value: "mailto:" + securityEmail})
	}
	return data
}

func (s *Server) securityPageContent(r *http.Request) string {
	data := s.securityPageData(r)
	text := func(key string, values map[string]string) string {
		return publicPageText(r, "pages.security."+key, values)
	}
	var content strings.Builder
	content.WriteString(text("intro", nil) + "\n\n")
	content.WriteString("## " + text("reporting_channels", nil) + "\n\n")
	for _, contact := range data.Contacts {
		label := ""
		switch contact.Type {
		case "github":
			label = text("github_reporting", nil)
		case "contact_form":
			label = text("submit_report", nil)
		case "email":
			label = text("email_contact", nil)
		}
		if label != "" {
			content.WriteString("- [" + label + "](" + contact.Value + ")\n")
		}
	}
	content.WriteString("\n" + text("coordinated_reporting", map[string]string{"policy": data.PolicyURL, "thanks": data.ThanksURL, "security_txt": absoluteRequestURL(r, "/.well-known/security.txt")}) + "\n")
	if available, _ := data.PGP["available"].(bool); available {
		if pgpURL, ok := data.PGP["url"].(string); ok {
			fingerprint, _ := data.PGP["fingerprint"].(string)
			content.WriteString("\n[" + text("download_pgp", nil) + "](" + pgpURL + ") (fingerprint `" + fingerprint + "`).\n")
		}
	}
	if data.ReportURL != "" {
		content.WriteString("\n" + text("terms_privacy", map[string]string{"report_form": data.ReportURL}) + "\n")
	}
	return content.String()
}

func (s *Server) publicPageContent(r *http.Request, name, content string) string {
	switch name {
	case "security/policy":
		s.configMu.RLock()
		configured := strings.TrimSpace(s.Config.Server.Pages.SecurityPolicy)
		appName := strings.TrimSpace(s.Config.Server.Branding.Title)
		fqdn := strings.TrimSpace(s.Config.Server.FQDN)
		s.configMu.RUnlock()
		if configured != "" {
			if appName == "" {
				appName = "CasSpeed"
			}
			if fqdn == "" {
				fqdn = requestHostName(r)
			}
			configured = strings.ReplaceAll(configured, "{app_name}", appName)
			return strings.ReplaceAll(configured, "{fqdn}", fqdn)
		}
		if appName == "" {
			appName = "CasSpeed"
		}
		hosts := make([]string, 0, len(requestDomains())+3)
		addHost := func(host string) {
			host = strings.TrimSpace(host)
			if host == "" {
				return
			}
			for _, existing := range hosts {
				if strings.EqualFold(existing, host) {
					return
				}
			}
			hosts = append(hosts, host)
		}
		if resolved, err := url.Parse(BuildURL(r, "/")); err == nil {
			addHost(resolved.Host)
		}
		for _, host := range requestDomains() {
			addHost(host)
		}
		if hostname := s.torHealth().Hostname; hostname != "" {
			addHost(hostname)
		}
		addHost(s.exposedI2PAddress())
		scope := "the application and API operated by " + appName
		if len(hosts) > 0 {
			scope = appName + " and its API, served at " + strings.Join(hosts, ", ")
		}
		text := func(key string) string { return publicPageText(r, "pages.security.default_policy."+key, nil) }
		return fmt.Sprintf("## %s\n\n%s\n\n## %s\n\n%s\n\n## %s\n\n%s\n\n## %s\n\n%s\n\n## %s\n\n%s", text("scope_title"), publicPageText(r, "pages.security.default_policy.scope", map[string]string{"scope": scope}), text("out_of_scope_title"), text("out_of_scope"), text("coordinated_title"), text("coordinated"), text("safe_harbor_title"), text("safe_harbor"), text("reporting_title"), text("reporting"))
	case "about":
		if extension := strings.TrimSpace(s.Config.Server.Branding.Content.About); extension != "" {
			return content + "\n\n## Additional information\n\n" + extension
		}
	case "privacy":
		content = strings.ReplaceAll(content, "Contact the service operator for privacy requests.", "For privacy requests, see the [security and reporting page](/server/security).")
		if s.Config.Test.ResultsRetention == 0 {
			return strings.ReplaceAll(content, "{retention}", "without an automatic expiry")
		}
		return strings.ReplaceAll(content, "{retention}", fmt.Sprintf("for %d days", s.Config.Test.ResultsRetention))
	case "terms":
		if configured := strings.TrimSpace(s.Config.Server.Branding.Content.Terms); configured != "" {
			content = configured
		}
		appName := strings.TrimSpace(s.Config.Server.Branding.Title)
		if appName == "" {
			appName = "CasSpeed"
		}
		return strings.ReplaceAll(content, "{app_name}", appName)
	case "help":
		if configured := strings.TrimSpace(s.Config.Server.Pages.Help.Content); configured != "" {
			return content + "\n\n" + configured
		}
	case "dpo":
		name, email := s.dpoContactForRequest(r)
		text := func(key string, values map[string]string) string {
			return publicPageText(r, "pages.security."+key, values)
		}
		links := map[string]string{"security": absoluteRequestURL(r, "/server/security"), "privacy": absoluteRequestURL(r, "/server/privacy")}
		if email == "" {
			return text("dpo_missing", links)
		}
		address, err := mail.ParseAddress(email)
		if err != nil || address.Address != email {
			return text("dpo_missing", links)
		}
		if name != "" {
			return fmt.Sprintf("**%s**\n\n[%s](mailto:%s).\n\n%s", name, text("dpo_email", nil), email, text("dpo_privacy", map[string]string{"privacy": links["privacy"]}))
		}
		return fmt.Sprintf("[%s](mailto:%s).\n\n%s", text("dpo_email", nil), email, text("dpo_privacy", map[string]string{"privacy": links["privacy"]}))
	}
	return content
}

func (s *Server) dpoContact() (string, string) {
	name := s.Config.Server.Contact.DPO.Name
	email := s.Config.Server.Contact.DPO.Email
	if email == "" {
		email = s.Config.Server.Contact.General.Email
	}
	return name, email
}

func (s *Server) dpoContactForRequest(r *http.Request) (string, string) {
	if overlayRequestKind(r) == "tor" {
		if s.Config == nil {
			return "", ""
		}
		return "", strings.TrimSpace(s.Config.Server.Tor.ContactEmail)
	}
	return s.dpoContact()
}

func absoluteRequestURL(r *http.Request, path string) string {
	return buildRequestURL(r, path)
}

func writeHealthPage(s *Server, w http.ResponseWriter, r *http.Request, response healthResponse) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	language, _ := requestLanguage(r)
	catalog, err := i18n.Resolve(language)
	if err != nil {
		writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	sections := []healthPageSection{
		{ID: "health-version", Title: catalog.T("health.section.version", nil), Content: healthVersionTemplate(response, catalog, r)},
		{ID: "health-runtime", Title: catalog.T("health.section.runtime", nil), Content: healthRuntimeTemplate(response, catalog, r)},
		{ID: "health-cluster", Title: catalog.T("health.section.cluster", nil), Content: healthClusterTemplate(response, catalog)},
		{ID: "health-features", Title: catalog.T("health.section.features", nil), Content: healthFeaturesTemplate(response, catalog)},
		{ID: "health-checks", Title: catalog.T("health.section.checks", nil), Content: healthChecksTemplate(response, catalog)},
		{ID: "health-stats", Title: catalog.T("health.section.stats", nil), Content: healthStatsTemplate(response, catalog)},
	}
	statusClass, statusIcon, statusLabel := healthStatusPresentation(response.Status, catalog)
	lastChecked := formatRequestTime(r, response.Timestamp)
	degradedReasons := make([]string, 0, len(response.DegradedReasons))
	for _, reason := range response.DegradedReasons {
		degradedReasons = append(degradedReasons, catalog.T("health.degraded_reasons."+reason, nil))
	}
	content := executeTemplate(healthPageTemplate, map[string]any{
		"Project": response.Project, "StatusClass": statusClass, "StatusIcon": statusIcon,
		"StatusLabel": statusLabel, "HealthLabel": catalog.T("health_page.title", nil), "DegradedReasons": degradedReasons,
		"DegradedReasonsTitle": catalog.T("health.degraded_reasons_title", nil), "LastCheckedLabel": catalog.T("health.page.last_checked", nil),
		"LastChecked": lastChecked, "Timestamp": response.Timestamp.UTC().Format(time.RFC3339), "RefreshLabel": catalog.T("health.page.refresh", nil),
		"Sections": sections,
	})
	data := publicPageTemplateData{Title: response.Project.Name, Lead: response.Project.Tagline, MainContent: template.HTML(content), SEODescription: response.Project.Description}
	if err := s.preparePageChrome(w, r, &data); err != nil {
		writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	if err := renderPublicPage(w, r, data); err != nil {
		writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
	}
}

type healthPageSection struct {
	ID      string
	Title   string
	Content template.HTML
}

type healthCheckRow struct {
	Label  string
	Status string
	Class  string
	Icon   string
}

func healthVersionTemplate(response healthResponse, catalog *i18n.Catalog, r *http.Request) template.HTML {
	buildDate := healthLocalizedTimestamp(response.Build.Date, catalog, r)
	return template.HTML(executeTemplate(healthInfoTemplate, []healthInfoRow{
		{Label: catalog.T("health.field.version", nil), Value: template.HTML(`<code>` + template.HTMLEscapeString(response.Version) + `</code>`)},
		{Label: catalog.T("health.field.go_version", nil), Value: template.HTML(`<code>` + template.HTMLEscapeString(response.GoVersion) + `</code>`)},
		{Label: catalog.T("health.field.commit", nil), Value: template.HTML(`<code class="long-string">` + template.HTMLEscapeString(response.Build.Commit) + `</code>`)},
		{Label: catalog.T("health.field.build_date", nil), Value: template.HTML(`<time datetime="` + template.HTMLEscapeString(response.Build.Date) + `">` + template.HTMLEscapeString(buildDate) + `</time>`)},
	}))
}

func healthRuntimeTemplate(response healthResponse, catalog *i18n.Catalog, r *http.Request) template.HTML {
	return template.HTML(executeTemplate(healthInfoTemplate, []healthInfoRow{
		{Label: catalog.T("health.field.uptime", nil), Value: template.HTML(template.HTMLEscapeString(healthHumanDuration(response.Uptime, catalog)))},
		{Label: catalog.T("health.field.mode", nil), Value: template.HTML(`<span class="badge badge-` + template.HTMLEscapeString(response.Mode) + `">` + template.HTMLEscapeString(catalog.T("health.mode."+response.Mode, nil)) + `</span>`)},
		{Label: catalog.T("health.field.checked", nil), Value: template.HTML(`<time datetime="` + template.HTMLEscapeString(response.Timestamp.UTC().Format(time.RFC3339)) + `">` + template.HTMLEscapeString(formatRequestTime(r, response.Timestamp)) + `</time>`)},
	}))
}

func healthClusterTemplate(response healthResponse, catalog *i18n.Catalog) template.HTML {
	cluster := response.Cluster
	state := "disabled"
	if cluster.Enabled {
		state = cluster.Status
	}
	rows := []healthInfoRow{
		{Label: catalog.T("health.field.cluster_status", nil), Value: template.HTML(`<span class="badge badge-neutral">` + template.HTMLEscapeString(catalog.T("health.cluster."+state, nil)) + `</span>`)},
		{Label: catalog.T("health.field.node_count", nil), Value: template.HTML(template.HTMLEscapeString(strconv.Itoa(cluster.NodeCount) + " " + catalog.Plural("health.page.nodes", cluster.NodeCount, map[string]string{"count": strconv.Itoa(cluster.NodeCount)})))},
	}
	if cluster.Role != "" {
		rows = append(rows, healthInfoRow{Label: catalog.T("health.field.cluster_role", nil), Value: template.HTML(template.HTMLEscapeString(catalog.T("health.cluster."+cluster.Role, nil)))})
	}
	content := executeTemplate(healthInfoTemplate, rows)
	if cluster.Primary != "" {
		content += executeTemplate(healthAddressTemplate, map[string]string{"ID": "health-primary", "Label": catalog.T("health.field.primary", nil), "Value": cluster.Primary, "Copy": catalog.T("common.copy", nil), "Copied": catalog.T("common.copied", nil), "Failed": catalog.T("common.copy_failed", nil)})
	}
	if len(cluster.Nodes) > 0 {
		content += executeTemplate(healthNodeListTemplate, map[string]any{"Label": catalog.T("health.field.nodes", nil), "Nodes": cluster.Nodes, "Copy": catalog.T("common.copy", nil), "Copied": catalog.T("common.copied", nil), "Failed": catalog.T("common.copy_failed", nil)})
	}
	return template.HTML(content)
}

func healthFeaturesTemplate(response healthResponse, catalog *i18n.Catalog) template.HTML {
	features := []healthFeatureRow{
		{Label: catalog.T("health.feature.geoip", nil), Value: catalog.T("health.geoip."+response.Features.GeoIP, nil), Enabled: true},
		{Label: catalog.T("health.feature.cache", nil), Value: catalog.T("health.cache.fallback", nil), Enabled: response.Features.Cache.Fallback},
		{Label: catalog.T("health.feature.tor", nil), Value: healthOverlayValue(response.Features.Tor.Status, response.Features.Tor.Hostname, catalog), Enabled: response.Features.Tor.Enabled, Address: response.Features.Tor.Hostname},
		{Label: catalog.T("health.feature.i2p", nil), Value: healthOverlayValue(response.Features.I2P.Status, response.Features.I2P.Hostname, catalog), Enabled: response.Features.I2P.Enabled, Address: response.Features.I2P.Hostname},
	}
	return template.HTML(executeTemplate(healthFeatureListTemplate, map[string]any{"Features": features, "Copy": catalog.T("common.copy", nil), "Copied": catalog.T("common.copied", nil), "Failed": catalog.T("common.copy_failed", nil)}))
}

func healthChecksTemplate(response healthResponse, catalog *i18n.Catalog) template.HTML {
	rows := []healthCheckRow{
		healthCheckPresentation("database", response.Checks.Database, catalog),
		healthCheckPresentation("cache", response.Checks.Cache, catalog),
		healthCheckPresentation("disk", response.Checks.Disk, catalog),
		healthCheckPresentation("scheduler", response.Checks.Scheduler, catalog),
	}
	if response.Checks.Cluster != "" {
		rows = append(rows, healthCheckPresentation("cluster", response.Checks.Cluster, catalog))
	}
	if response.Checks.Tor != "" {
		rows = append(rows, healthCheckPresentation("tor", response.Checks.Tor, catalog))
	}
	if response.Checks.I2P != "" {
		rows = append(rows, healthCheckPresentation("i2p", response.Checks.I2P, catalog))
	}
	for _, key := range response.Checks.DynamicOrder {
		if status, ok := response.Checks.Dynamic[key]; ok {
			rows = append(rows, healthCheckPresentation(key, status, catalog))
		}
	}
	return template.HTML(executeTemplate(healthChecksTableTemplate, map[string]any{"Rows": rows, "CheckLabel": catalog.T("health.field.check", nil), "StatusLabel": catalog.T("health.field.status", nil)}))
}

func healthStatsTemplate(response healthResponse, catalog *i18n.Catalog) template.HTML {
	return template.HTML(executeTemplate(healthStatsListTemplate, []healthStatRow{
		{Label: catalog.T("health.stat.requests_total", nil), Value: healthCount(response.Stats.RequestsTotal)},
		{Label: catalog.T("health.stat.requests_24h", nil), Value: healthCount(response.Stats.Requests24h)},
		{Label: catalog.T("health.stat.active_connections", nil), Value: healthCount(int64(response.Stats.ActiveConns))},
	}))
}

type healthInfoRow struct {
	Label string
	Value template.HTML
}

type healthFeatureRow struct {
	Label   string
	Value   string
	Enabled bool
	Address string
}

type healthStatRow struct {
	Label string
	Value string
}

func healthStatusPresentation(status string, catalog *i18n.Catalog) (string, string, string) {
	class, icon := "status-warning", "⚠️"
	switch status {
	case "healthy":
		class, icon = "status-ok", "✅"
	case "unhealthy", "shutting_down":
		class, icon = "status-error", "❌"
	}
	return class, icon, catalog.T("health.status."+status, nil)
}

func healthCheckPresentation(key, status string, catalog *i18n.Catalog) healthCheckRow {
	label, ok := healthCheckLabel(key, catalog)
	if !ok {
		kind, id, hasKind := strings.Cut(key, "_")
		if hasKind {
			label = catalog.T("health.check_kind."+kind, map[string]string{"id": id})
		} else {
			label = catalog.T("health.check.unknown", map[string]string{"key": key})
		}
	}
	class, icon, word := "status-error", "❌", "error"
	switch status {
	case "ok":
		class, icon, word = "status-ok", "✅", "ok"
	case "degraded":
		class, icon, word = "status-warning", "⚠️", "degraded"
	}
	return healthCheckRow{Label: label, Status: catalog.T("health.check_status."+word, nil), Class: class, Icon: icon}
}

func healthCheckLabel(key string, catalog *i18n.Catalog) (string, bool) {
	known := map[string]bool{"database": true, "cache": true, "disk": true, "scheduler": true, "cluster": true, "tor": true, "i2p": true, "geoip_country": true, "cve_nvd": true}
	if !known[key] {
		return "", false
	}
	return catalog.T("health.check."+key, nil), true
}

func healthOverlayValue(status, hostname string, catalog *i18n.Catalog) string {
	value := catalog.T("health.overlay."+status, nil)
	if hostname != "" {
		return value + " · " + hostname
	}
	return value
}

func healthLocalizedTimestamp(raw string, catalog *i18n.Catalog, r *http.Request) string {
	if raw == "" {
		return catalog.T("health.page.unknown", nil)
	}
	value, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return catalog.T("health.page.unknown", nil)
	}
	return formatRequestTime(r, value)
}

func healthHumanDuration(raw string, catalog *i18n.Catalog) string {
	seconds, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		matches := regexp.MustCompile(`(\d+)([dhms])`).FindAllStringSubmatch(raw, -1)
		if len(matches) == 0 {
			return raw
		}
		for _, match := range matches {
			count, parseErr := strconv.ParseInt(match[1], 10, 64)
			if parseErr != nil {
				return raw
			}
			switch match[2] {
			case "d":
				seconds += count * 86400
			case "h":
				seconds += count * 3600
			case "m":
				seconds += count * 60
			case "s":
				seconds += count
			}
		}
	}
	if seconds < 0 {
		seconds = 0
	}
	units := []struct {
		seconds int64
		key     string
	}{{86400, "days"}, {3600, "hours"}, {60, "minutes"}, {1, "seconds"}}
	parts := make([]string, 0, 2)
	for _, unit := range units {
		count := seconds / unit.seconds
		if count == 0 && len(parts) == 0 && unit.key != "seconds" {
			continue
		}
		if count > 0 || len(parts) == 0 {
			parts = append(parts, catalog.Plural("health.duration."+unit.key, int(count), map[string]string{"count": strconv.FormatInt(count, 10)}))
		}
		seconds %= unit.seconds
		if len(parts) == 2 {
			break
		}
	}
	return strings.Join(parts, " ")
}

func healthCount(value int64) string {
	text := strconv.FormatInt(value, 10)
	if value < 0 {
		return text
	}
	for index := len(text) - 3; index > 0; index -= 3 {
		text = text[:index] + "," + text[index:]
	}
	return text
}

var healthPageTemplate = template.Must(template.New("health-page").Parse(`<div class="health-page"><header class="health-project-header"><h1 class="page-title">{{.Project.Name}}</h1>{{if .Project.Tagline}}<p class="page-lead">{{.Project.Tagline}}</p>{{end}}{{if .Project.Description}}<p>{{.Project.Description}}</p>{{end}}</header><div class="status health-status-banner {{.StatusClass}}" role="status" aria-label="{{.HealthLabel}}"><span aria-hidden="true">{{.StatusIcon}}</span><strong>{{.StatusLabel}}</strong></div>{{if .DegradedReasons}}<section class="health-degraded-reasons" aria-labelledby="health-degraded-reasons-title"><h2 id="health-degraded-reasons-title">{{.DegradedReasonsTitle}}</h2><ul>{{range .DegradedReasons}}<li>{{.}}</li>{{end}}</ul></section>{{end}}{{range .Sections}}<section class="section-card" aria-labelledby="{{.ID}}"><h2 class="section-card-heading" id="{{.ID}}">{{.Title}}</h2><div class="page-content">{{.Content}}</div></section>{{end}}<p class="health-refresh"><span>{{.LastCheckedLabel}} <time datetime="{{.Timestamp}}">{{.LastChecked}}</time></span><a class="health-refresh-link" href="/server/healthz">{{.RefreshLabel}}</a></p></div>`))
var healthInfoTemplate = template.Must(template.New("health-info").Parse(`<dl class="info-list health-info">{{range .}}<dt class="info-label">{{.Label}}</dt><dd class="info-value">{{.Value}}</dd>{{end}}</dl>`))
var healthAddressTemplate = template.Must(template.New("health-address").Parse(`<div class="code-block health-address"><strong>{{.Label}}</strong><code class="copy-value long-string" id="{{.ID}}">{{.Value}}</code><button class="copy-btn" type="button" data-copy="{{.ID}}" data-copy-success="{{.Copied}}" data-copy-failure="{{.Failed}}">{{.Copy}}</button><span aria-live="polite"></span></div>`))
var healthNodeListTemplate = template.Must(template.New("health-node-list").Parse(`<h3>{{.Label}}</h3><ul class="node-list">{{range $index, $node := .Nodes}}<li class="node-item"><code class="copy-value long-string" id="health-node-{{$index}}">{{$node}}</code><button class="copy-btn" type="button" data-copy="health-node-{{$index}}" data-copy-success="{{$.Copied}}" data-copy-failure="{{$.Failed}}">{{$.Copy}}</button><span aria-live="polite"></span></li>{{end}}</ul>`))
var healthFeatureListTemplate = template.Must(template.New("health-features").Parse(`<ul class="feature-list health-feature-list">{{range $index, $feature := .Features}}<li class="{{if $feature.Enabled}}feature-enabled{{else}}feature-disabled{{end}}"><span aria-hidden="true">{{if $feature.Enabled}}✓{{else}}–{{end}}</span><strong>{{$feature.Label}}</strong><span>{{$feature.Value}}</span>{{if $feature.Address}}<span class="code-block health-feature-address"><code class="copy-value long-string" id="health-feature-{{$index}}">{{$feature.Address}}</code><button class="copy-btn" type="button" data-copy="health-feature-{{$index}}" data-copy-success="{{$.Copied}}" data-copy-failure="{{$.Failed}}">{{$.Copy}}</button><span aria-live="polite"></span></span>{{end}}</li>{{end}}</ul>`))
var healthChecksTableTemplate = template.Must(template.New("health-checks").Parse(`<div class="table-wrapper"><table class="data-table health-check-table"><thead><tr><th scope="col">{{.CheckLabel}}</th><th scope="col">{{.StatusLabel}}</th></tr></thead><tbody>{{range .Rows}}<tr><th scope="row">{{.Label}}</th><td><span class="status {{.Class}}"><span aria-hidden="true">{{.Icon}}</span> {{.Status}}</span></td></tr>{{end}}</tbody></table></div>`))
var healthStatsListTemplate = template.Must(template.New("health-stats").Parse(`<dl class="info-list stats-grid health-stats">{{range .}}<dt>{{.Label}}</dt><dd>{{.Value}}</dd>{{end}}</dl>`))
