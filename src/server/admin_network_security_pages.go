package server

import (
	"bytes"
	"html/template"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/common/i18n"
)

type adminNetworkSecurityPageData struct {
	Path, SecurityPath, BlocklistsPath, CSRF, Title, Description, Status, Error string
	Labels                                                                      map[string]string
	Blocks                                                                      []adminIPBlock
	BlockRows                                                                   []adminBlockedIPRow
	History                                                                     []adminIPBlock
	RelatedEvents                                                               map[string][]adminBlockRelatedEvent
	Allowlist                                                                   []adminAllowlistEntry
	Accounts                                                                    []map[string]any
	FirewallEnabled, BlocklistEnabled                                           bool
	CheckIP, CheckResult                                                        string
}

type adminBlockedIPRow struct {
	adminIPBlock
	Target, Countdown, DetailPath string
	RelatedEvents                 []adminBlockRelatedEvent
}

var adminBlockedIPDetailTemplate = template.Must(template.New("admin-blocked-ip-detail").Parse(`<section class="section-card" aria-labelledby="blocked-ip-detail"><h2 id="blocked-ip-detail">{{.Target}}</h2><dl><dt>{{index .Labels "type"}}</dt><dd>{{.Block.Type}}</dd><dt>{{index .Labels "reason"}}</dt><dd>{{.Block.Reason}}</dd><dt>{{index .Labels "blocked_at"}}</dt><dd><time>{{.Block.BlockedAt.Format "2006-01-02T15:04:05Z07:00"}}</time></dd><dt>{{index .Labels "expires_at"}}</dt><dd>{{if .Block.ExpiresAt}}<time>{{.Block.ExpiresAt.Format "2006-01-02T15:04:05Z07:00"}}</time>{{else}}{{index .Labels "never"}}{{end}}</dd><dt>{{index .Labels "offense_count"}}</dt><dd>{{.Block.OffenseCount}}</dd></dl><h3>{{index .Labels "related_events"}}</h3><ul>{{range .Events}}<li><a href="{{.URL}}">{{.Name}}</a> <time>{{.Timestamp}}</time></li>{{else}}<li>{{index $.Labels "no_related_events"}}</li>{{end}}</ul><form class="stack" method="post" action="{{.Path}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="target" value="{{.Target}}"><button class="btn btn-danger" name="action" value="unblock" type="submit" data-loading-text="{{index $.Labels "loading"}}">{{index .Labels "unblock"}}</button></form><a href="{{.ListPath}}">{{index .Labels "blocked_ips"}}</a></section>`))

var adminBlockedIPsPageTemplate = template.Must(template.New("admin-blocked-ips").Parse(`{{if .Status}}<p class="alert alert-info" role="status">{{.Status}}</p>{{end}}{{if .Error}}<p class="alert alert-danger" role="alert">{{.Error}}</p>{{end}}<section class="section-card" aria-labelledby="active-blocks"><h2 id="active-blocks">{{index .Labels "active_blocks"}}</h2><form class="stack" method="get" action="{{.Path}}"><input type="hidden" name="format" value="csv"><button class="btn btn-secondary" type="submit" data-loading-text="{{index $.Labels "loading"}}">{{index .Labels "export_csv"}}</button></form>{{if .BlockRows}}<form class="stack" id="bulk-block-actions" method="post" action="{{.Path}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="action" value="bulk_unblock"><button class="btn btn-danger" type="submit" data-loading-text="{{index $.Labels "loading"}}">{{index .Labels "unblock_selected"}}</button></form><div class="table-wrapper" tabindex="0"><table class="data-table"><caption>{{index .Labels "block_list"}}</caption><thead><tr><th scope="col"><span class="visually-hidden">{{index .Labels "select"}}</span></th><th scope="col">{{index .Labels "ip_cidr"}}</th><th scope="col">{{index .Labels "type"}}</th><th scope="col">{{index .Labels "reason"}}</th><th scope="col">{{index .Labels "offense_count"}}</th><th scope="col">{{index .Labels "blocked_at"}}</th><th scope="col">{{index .Labels "expires_at"}}</th><th scope="col">{{index .Labels "related_events"}}</th><th scope="col">{{index .Labels "actions"}}</th></tr></thead><tbody>{{range .BlockRows}}<tr><td><input form="bulk-block-actions" type="checkbox" name="target" value="{{.Target}}" aria-label="{{index $.Labels "select_block"}} {{.Target}}"></td><th scope="row" class="ip-address"><a href="{{.DetailPath}}">{{.Target}}</a></th><td>{{index $.Labels .Type}}</td><td>{{.Reason}}</td><td>{{.OffenseCount}}</td><td>{{.BlockedAt.Format "2006-01-02 15:04:05 UTC"}}</td><td>{{if .ExpiresAt}}{{.ExpiresAt.Format "2006-01-02 15:04:05 UTC"}}{{if .Countdown}}<br><span>{{.Countdown}}</span>{{end}}{{else}}{{index $.Labels "never"}}{{end}}</td><td>{{if .RelatedEvents}}<ul>{{range .RelatedEvents}}<li><a href="{{.URL}}">{{.Name}}</a> <time datetime="{{.Timestamp}}">{{.Timestamp}}</time></li>{{end}}</ul>{{else}}{{index $.Labels "no_related_events"}}{{end}}</td><td><form class="stack" method="post" action="{{$.Path}}"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><input type="hidden" name="target" value="{{.Target}}"><button class="btn btn-danger" name="action" value="unblock" type="submit" data-loading-text="{{index $.Labels "loading"}}">{{index $.Labels "unblock"}}</button></form><form class="stack" method="post" action="{{$.Path}}"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><input type="hidden" name="target" value="{{.Target}}"><div class="form-group"><label for="extend-{{.Target}}">{{index $.Labels "extend_minutes"}}</label><input class="input" id="extend-{{.Target}}" name="expiry_minutes" type="number" min="1" max="525600" value="60" required></div><button class="btn btn-secondary" name="action" value="extend" type="submit" data-loading-text="{{index $.Labels "loading"}}">{{index $.Labels "extend"}}</button></form><form class="stack" method="post" action="{{$.Path}}"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><input type="hidden" name="target" value="{{.Target}}"><button class="btn btn-secondary" name="action" value="permanent" type="submit" data-loading-text="{{index $.Labels "loading"}}">{{index $.Labels "make_permanent"}}</button></form></td></tr>{{end}}</tbody></table></div>{{else}}<p class="empty-state">{{index .Labels "no_blocks"}}</p>{{end}}</section><section class="section-card" aria-labelledby="block-history"><h2 id="block-history">{{index .Labels "block_history"}}</h2>{{if .History}}<div class="table-wrapper" tabindex="0"><table class="data-table"><caption>{{index .Labels "block_history"}}</caption><thead><tr><th scope="col">{{index .Labels "ip_cidr"}}</th><th scope="col">{{index .Labels "type"}}</th><th scope="col">{{index .Labels "reason"}}</th><th scope="col">{{index .Labels "offense_count"}}</th><th scope="col">{{index .Labels "blocked_at"}}</th><th scope="col">{{index .Labels "released_at"}}</th></tr></thead><tbody>{{range .History}}<tr><th scope="row">{{if .CIDR}}{{.CIDR}}{{else}}{{.IP}}{{end}}</th><td>{{index $.Labels .Type}}</td><td>{{.Reason}}</td><td>{{.OffenseCount}}</td><td>{{.BlockedAt.Format "2006-01-02 15:04:05 UTC"}}</td><td>{{if .ReleasedAt}}{{.ReleasedAt.Format "2006-01-02 15:04:05 UTC"}}{{else}}{{index $.Labels "expired"}}{{end}}</td></tr>{{end}}</tbody></table></div>{{else}}<p class="empty-state">{{index .Labels "no_history"}}</p>{{end}}</section><section class="section-card" aria-labelledby="add-block"><h2 id="add-block">{{index .Labels "add_block"}}</h2><form class="stack" method="post" action="{{.Path}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="action" value="block"><div class="form-group"><label for="block-target">{{index .Labels "ip_cidr"}}</label><input class="input" id="block-target" name="target" maxlength="64" required></div><div class="form-group"><label for="block-type">{{index .Labels "type"}}</label><select class="input" id="block-type" name="type"><option value="temporary">{{index .Labels "temporary"}}</option><option value="permanent">{{index .Labels "permanent"}}</option></select></div><div class="form-group"><label for="block-reason">{{index .Labels "reason"}}</label><input class="input" id="block-reason" name="reason" maxlength="512" required></div><div class="form-group"><label for="block-expiry">{{index .Labels "expiry_minutes"}}</label><input class="input" id="block-expiry" name="expiry_minutes" type="number" min="1" max="525600" value="60"></div><button class="btn btn-primary" type="submit" data-loading-text="{{index $.Labels "loading"}}">{{index .Labels "add_block"}}</button></form></section>`))

var adminAllowlistPageTemplate = template.Must(template.New("admin-allowlist").Parse(`{{if .Status}}<p class="alert alert-info" role="status">{{.Status}}</p>{{end}}{{if .Error}}<p class="alert alert-danger" role="alert">{{.Error}}</p>{{end}}<section class="section-card" aria-labelledby="allowlist-warning"><h2 id="allowlist-warning">{{index .Labels "access_rules"}}</h2><p>{{index .Labels "allowlist_description"}}</p><p>{{index .Labels "authentication_required"}}</p></section><section class="section-card" aria-labelledby="allowlist-entries"><h2 id="allowlist-entries">{{index .Labels "current_entries"}}</h2>{{if .Allowlist}}<div class="table-wrapper" tabindex="0"><table class="data-table"><caption>{{index .Labels "allowlist_entries"}}</caption><thead><tr><th scope="col">{{index .Labels "ip_cidr"}}</th><th scope="col">{{index .Labels "description_label"}}</th><th scope="col">{{index .Labels "added_by"}}</th><th scope="col">{{index .Labels "actions"}}</th></tr></thead><tbody>{{range .Allowlist}}<tr><th scope="row">{{.CIDR}}</th><td>{{.Description}}</td><td>{{.AddedBy}}</td><td>{{if ne .AddedBy "config"}}<form class="stack" method="post" action="{{$.Path}}"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><input type="hidden" name="action" value="remove"><input type="hidden" name="id" value="{{.ID}}"><button class="btn btn-danger" type="submit" data-loading-text="{{index $.Labels "loading"}}">{{index $.Labels "remove"}}</button></form>{{end}}</td></tr>{{end}}</tbody></table></div>{{else}}<p class="empty-state">{{index .Labels "no_allowlist"}}</p>{{end}}</section><section class="section-card" aria-labelledby="allowlist-add"><h2 id="allowlist-add">{{index .Labels "add_entry"}}</h2><form class="stack" method="post" action="{{.Path}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="action" value="add"><div class="form-group"><label for="allowlist-cidr">{{index .Labels "ip_cidr"}}</label><input class="input" id="allowlist-cidr" name="cidr" maxlength="64" required></div><div class="form-group"><label for="allowlist-description">{{index .Labels "description_label"}}</label><input class="input" id="allowlist-description" name="description" maxlength="200"></div><button class="btn btn-primary" type="submit" data-loading-text="{{index $.Labels "loading"}}">{{index .Labels "add_entry"}}</button></form></section><section class="section-card" aria-labelledby="allowlist-check"><h2 id="allowlist-check">{{index .Labels "check_ip"}}</h2><form class="stack" method="post" action="{{.Path}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="action" value="check"><div class="form-group"><label for="check-ip">{{index .Labels "ip_address"}}</label><input class="input" id="check-ip" name="check_ip" value="{{.CheckIP}}" required></div><button class="btn btn-secondary" type="submit" data-loading-text="{{index $.Labels "loading"}}">{{index .Labels "check"}}</button></form>{{if .CheckResult}}<p role="status">{{.CheckResult}}</p>{{end}}</section>`))

var adminLockedAccountsPageTemplate = template.Must(template.New("admin-locked-accounts").Parse(`<section class="section-card" aria-labelledby="locked-accounts"><h2 id="locked-accounts">{{index .Labels "locked_rows"}}</h2>{{if .Accounts}}<div class="table-wrapper" tabindex="0"><table class="data-table"><caption>{{index .Labels "locked_accounts"}}</caption><thead><tr><th scope="col">{{index .Labels "account_type"}}</th><th scope="col">{{index .Labels "username"}}</th><th scope="col">{{index .Labels "lock_type"}}</th><th scope="col">{{index .Labels "locked_until"}}</th><th scope="col">{{index .Labels "actions"}}</th></tr></thead><tbody>{{range .Accounts}}<tr><th scope="row">{{.kind}}</th><td>{{.username}}</td><td>{{.lock_type}}</td><td>{{.locked_until}}</td><td><form class="stack" method="post" action="{{$.Path}}"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><input type="hidden" name="action" value="unlock"><input type="hidden" name="kind" value="{{.kind}}"><input type="hidden" name="id" value="{{.id}}"><button class="btn btn-secondary" type="submit" data-loading-text="{{index $.Labels "loading"}}">{{index $.Labels "unlock"}}</button></form></td></tr>{{end}}</tbody></table></div>{{else}}<p class="empty-state">{{index .Labels "no_locked_accounts"}}</p>{{end}}</section>`))

var adminFirewallPageTemplate = template.Must(template.New("admin-firewall").Parse(`<section class="section-card" aria-labelledby="firewall-status"><h2 id="firewall-status">{{index .Labels "firewall_status"}}</h2><p>{{if .FirewallEnabled}}{{index .Labels "ip_blocking_enabled"}}{{else}}{{index .Labels "ip_blocking_disabled"}}{{end}}</p><p>{{if .BlocklistEnabled}}{{index .Labels "blocklists_enabled"}}{{else}}{{index .Labels "blocklists_disabled"}}{{end}}</p></section><section class="section-card" aria-labelledby="firewall-management"><h2 id="firewall-management">{{index .Labels "network_access"}}</h2><ul><li><a href="{{.SecurityPath}}/blocked-ips">{{index .Labels "blocked_ips"}}</a></li><li><a href="{{.SecurityPath}}/allowlist">{{index .Labels "allowlist"}}</a></li><li><a href="{{.SecurityPath}}/locked-accounts">{{index .Labels "locked_accounts"}}</a></li><li><a href="{{.BlocklistsPath}}">{{index .Labels "blocklists"}}</a></li></ul></section>`))

var adminMaintenancePageTemplate = template.Must(template.New("admin-maintenance").Parse(`<section class="section-card" aria-labelledby="maintenance-status"><h2 id="maintenance-status">{{index .Labels "maintenance_status"}}</h2><p>{{.Status}}</p><p>{{index .Labels "maintenance_read_only"}}</p></section><section class="section-card" aria-labelledby="maintenance-guidance"><h2 id="maintenance-guidance">{{index .Labels "fix_guidance"}}</h2><p>{{index .Labels "maintenance_guidance"}}</p><ul><li>{{index .Labels "check_storage"}}</li><li>{{index .Labels "check_permissions"}}</li><li>{{index .Labels "check_logs"}}</li></ul><p>{{index .Labels "cli_recovery"}}</p></section>`))

var adminBlockedIPAllowlistTemplate = template.Must(template.New("admin-blocked-ip-allowlist").Parse(`<section class="section-card" aria-labelledby="blocked-ip-allowlist"><h2 id="blocked-ip-allowlist">{{index .Labels "allowlist"}}</h2><p><a href="{{.SecurityPath}}/allowlist">{{index .Labels "allowlist"}}</a></p>{{if .Allowlist}}<div class="table-wrapper" tabindex="0"><table class="data-table"><caption>{{index .Labels "allowlist_entries"}}</caption><thead><tr><th scope="col">{{index .Labels "ip_cidr"}}</th><th scope="col">{{index .Labels "description_label"}}</th></tr></thead><tbody>{{range .Allowlist}}<tr><th scope="row">{{.CIDR}}</th><td>{{.Description}}</td></tr>{{end}}</tbody></table></div>{{else}}<p class="empty-state">{{index .Labels "no_allowlist"}}</p>{{end}}</section>`))

var maintenanceDiagnosticsContent = template.Must(template.New("maintenance-diagnostics-content").Parse(`<section class="section-card stack" aria-labelledby="maintenance-state"><h2 id="maintenance-state">{{.StatusLabel}}</h2><dl class="info-list"><dt class="info-label">{{.ReasonLabel}}</dt><dd class="info-value">{{.Reason}}</dd><dt class="info-label">{{.MessageLabel}}</dt><dd class="info-value">{{.Message}}</dd><dt class="info-label">{{.SinceLabel}}</dt><dd class="info-value">{{.Since}}</dd><dt class="info-label">{{.RecoveryLabel}}</dt><dd class="info-value">{{.Recovery}}</dd></dl></section><section class="section-card stack" aria-labelledby="maintenance-guidance"><h2 id="maintenance-guidance">{{.GuidanceTitle}}</h2><p>{{.Guidance}}</p><p>{{.CLI}}</p></section>`))

var sessionlessMaintenanceShell = template.Must(template.New("sessionless-maintenance-shell").Parse(`<!doctype html><html lang="{{.Lang}}" dir="{{.Dir}}" class="theme-{{.Theme}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>{{.Title}}</title><link rel="stylesheet" href="{{.BasePath}}/static/css/admin.css"></head><body><a class="skip-link" href="#main-content">Skip to main content</a><div class="admin-layout"><header class="admin-topbar"><a class="admin-topbar__breadcrumb" href="{{.BrandPath}}">{{.Brand}}</a><span class="admin-footer-status status-error">{{.MaintenanceLabel}}</span></header><div class="admin-main"><main id="main-content" class="site-main"><div class="container container-md"><header class="page-header"><h1 class="admin-page-title page-title">{{.Title}}</h1></header>{{.Content}}{{if .MissingContact}}<p class="alert alert-warning" role="status">{{.MissingContact}}</p>{{end}}</div></main><footer class="admin-footer"><div class="admin-footer-content"><span>{{.MaintenanceLabel}}</span></div></footer></div></div></body></html>`))

type maintenanceAccessContextKey struct{}

func isSessionlessMaintenanceRequest(r *http.Request) bool {
	value, _ := r.Context().Value(maintenanceAccessContextKey{}).(bool)
	return value
}

var adminNetworkPageLabelKeys = []string{"active_blocks", "block_list", "block_history", "no_history", "released_at", "expired", "ip_cidr", "type", "temporary", "extended", "permanent", "reason", "blocked_at", "expires_at", "actions", "never", "unblock", "no_blocks", "add_block", "expiry_minutes", "offense_count", "related_events", "no_related_events", "export_csv", "unblock_selected", "select", "select_block", "extend_minutes", "extend", "make_permanent", "time_remaining", "access_rules", "allowlist_description", "authentication_required", "current_entries", "allowlist_entries", "description_label", "added_by", "remove", "no_allowlist", "add_entry", "check_ip", "ip_address", "check", "locked_accounts", "locked_rows", "account_type", "username", "lock_type", "locked_until", "unlock", "no_locked_accounts", "firewall_status", "ip_blocking_enabled", "ip_blocking_disabled", "blocklists_enabled", "blocklists_disabled", "network_access", "blocked_ips", "allowlist", "blocklists", "maintenance_status", "maintenance_read_only", "fix_guidance", "maintenance_guidance", "check_storage", "check_permissions", "check_logs", "cli_recovery", "saved", "invalid", "error", "allowlisted", "not_allowlisted", "maintenance_healthy"}

func (s *Server) renderAdminNetworkSecurityPage(w http.ResponseWriter, r *http.Request, titleKey, descriptionKey string, data adminNetworkSecurityPageData, page *template.Template) {
	catalog := serverAdminCatalog(r)
	data.Title = catalog.T(titleKey, nil)
	data.Description = catalog.T(descriptionKey, nil)
	data.Labels = make(map[string]string, len(adminNetworkPageLabelKeys))
	for _, key := range adminNetworkPageLabelKeys {
		data.Labels[key] = catalog.T("admin.network_security."+key, nil)
	}
	data.Labels["loading"] = catalog.T("common.loading", nil)
	data.CSRF = s.issuePreferenceCSRF(w, r)
	data.Path = prefixPagePath(requestPathPrefix(r), "/server/"+configuredAdminPath(s.Config)+strings.TrimPrefix(r.URL.Path, "/server/"+configuredAdminPath(s.Config)))
	data.SecurityPath = prefixPagePath(requestPathPrefix(r), "/server/"+configuredAdminPath(s.Config)+"/security")
	data.BlocklistsPath = prefixPagePath(requestPathPrefix(r), "/server/"+configuredAdminPath(s.Config)+"/network/blocklists")
	if data.Status == "" {
		switch r.URL.Query().Get("status") {
		case "saved":
			data.Status = catalog.T("admin.network_security.saved", nil)
		case "invalid":
			data.Error = catalog.T("admin.network_security.invalid", nil)
		case "error":
			data.Error = catalog.T("admin.network_security.error", nil)
		}
	}
	var content bytes.Buffer
	if err := page.Execute(&content, data); err != nil {
		http.Error(w, catalog.T("errors.http_500_message", nil), http.StatusInternalServerError)
		return
	}
	if page == adminBlockedIPsPageTemplate {
		if err := adminBlockedIPAllowlistTemplate.Execute(&content, data); err != nil {
			http.Error(w, catalog.T("errors.http_500_message", nil), http.StatusInternalServerError)
			return
		}
	}
	s.AdminHandler.RenderContentPage(w, r, data.Title, data.Description, content.String())
}

func (s *Server) handleAdminBlockedIPsPage(w http.ResponseWriter, r *http.Request) {
	blockedPath := "/server/" + configuredAdminPath(s.Config) + "/security/blocked-ips"
	if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/security/blocked-ips/export") {
		s.handleAdminBlockedIPExportAPI(w, r)
		return
	}
	if r.Method == http.MethodGet && (r.URL.Query().Get("format") == "csv" || r.URL.Query().Get("format") == "json") {
		s.handleAdminBlockedIPExportAPI(w, r)
		return
	}
	if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, blockedPath+"/") {
		raw := strings.TrimPrefix(r.URL.Path, blockedPath+"/")
		if raw != "export" {
			canonical, _, parseErr := canonicalIPOrPrefix(strings.ReplaceAll(raw, "_", "/"))
			adminNetworkStateMu.Lock()
			state, loadErr := s.loadAdminNetworkSecurityState()
			adminNetworkStateMu.Unlock()
			if parseErr != nil {
				s.renderPrivatePageError(w, r, http.StatusNotFound)
				return
			}
			if loadErr != nil {
				http.Error(w, serverAdminText(r, "errors.http_500_message"), http.StatusInternalServerError)
				return
			}
			var selected *adminIPBlock
			for index := range state.Blocks {
				value := state.Blocks[index].IP
				if state.Blocks[index].CIDR != "" {
					value = state.Blocks[index].CIDR
				}
				if value == canonical {
					selected = &state.Blocks[index]
					break
				}
			}
			if selected == nil {
				s.renderPrivatePageError(w, r, http.StatusNotFound)
				return
			}
			labels := make(map[string]string, len(adminNetworkPageLabelKeys))
			catalog := serverAdminCatalog(r)
			for _, key := range adminNetworkPageLabelKeys {
				labels[key] = catalog.T("admin.network_security."+key, nil)
			}
			labels["loading"] = catalog.T("common.loading", nil)
			target := canonical
			if strings.Contains(target, "/") {
				target = strings.ReplaceAll(target, "/", "_")
			}
			var content bytes.Buffer
			err := adminBlockedIPDetailTemplate.Execute(&content, map[string]any{
				"Target": canonical, "Block": *selected, "Labels": labels,
				"Events":   s.relatedAdminIPBlockEvents(r, []adminIPBlock{*selected})[canonical],
				"Path":     prefixPagePath(requestPathPrefix(r), blockedPath+"/"+target),
				"ListPath": prefixPagePath(requestPathPrefix(r), blockedPath),
				"CSRF":     s.issuePreferenceCSRF(w, r),
			})
			if err != nil {
				http.Error(w, catalog.T("errors.http_500_message", nil), http.StatusInternalServerError)
				return
			}
			title := labels["blocked_ips"] + ": " + canonical
			s.AdminHandler.RenderContentPage(w, r, title, title, content.String())
			return
		}
	}
	if r.Method == http.MethodPost {
		if !validAdminPagePost(w, r) {
			return
		}
		switch r.FormValue("action") {
		case "bulk_unblock":
			if err := s.releaseAdminIPBlocks(r, r.Form["target"]); err != nil {
				s.redirectNetworkPage(w, r, "blocked-ips", "error")
				return
			}
			s.redirectNetworkPage(w, r, "blocked-ips", "saved")
		case "block":
			minutes := 60
			if r.FormValue("type") != "permanent" {
				parsed, err := strconv.Atoi(r.FormValue("expiry_minutes"))
				if err != nil || parsed < 1 || parsed > 525600 {
					s.redirectNetworkPage(w, r, "blocked-ips", "invalid")
					return
				}
				minutes = parsed
			}
			expiry := time.Now().UTC().Add(time.Duration(minutes) * time.Minute)
			rawExpiry := ""
			if r.FormValue("type") != "permanent" {
				rawExpiry = expiry.Format(time.RFC3339)
			}
			if _, err := s.addAdminIPBlock(r, r.FormValue("target"), r.FormValue("type"), r.FormValue("reason"), rawExpiry, 0); err != nil {
				s.redirectNetworkPage(w, r, "blocked-ips", "invalid")
				return
			}
			s.redirectNetworkPage(w, r, "blocked-ips", "saved")
		case "unblock":
			target, _, err := canonicalIPOrPrefix(r.FormValue("target"))
			if err != nil || s.releaseAdminIPBlock(r, target) != nil {
				s.redirectNetworkPage(w, r, "blocked-ips", "error")
				return
			}
			s.redirectNetworkPage(w, r, "blocked-ips", "saved")
		case "extend", "permanent":
			target, _, err := canonicalIPOrPrefix(r.FormValue("target"))
			if err != nil {
				s.redirectNetworkPage(w, r, "blocked-ips", "invalid")
				return
			}
			extension := time.Duration(0)
			if r.FormValue("action") == "extend" {
				minutes, parseErr := strconv.Atoi(r.FormValue("expiry_minutes"))
				if parseErr != nil || minutes < 1 || minutes > 525600 {
					s.redirectNetworkPage(w, r, "blocked-ips", "invalid")
					return
				}
				extension = time.Duration(minutes) * time.Minute
			}
			if err := s.updateAdminIPBlock(r, target, r.FormValue("action"), extension); err != nil {
				s.redirectNetworkPage(w, r, "blocked-ips", "error")
				return
			}
			s.redirectNetworkPage(w, r, "blocked-ips", "saved")
		default:
			s.redirectNetworkPage(w, r, "blocked-ips", "invalid")
		}
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, serverAdminText(r, "errors.http_405_message"), http.StatusMethodNotAllowed)
		return
	}
	adminNetworkStateMu.Lock()
	state, err := s.loadAdminNetworkSecurityState()
	adminNetworkStateMu.Unlock()
	if err != nil {
		http.Error(w, serverAdminText(r, "errors.http_500_message"), http.StatusInternalServerError)
		return
	}
	if r.URL.Query().Get("format") == "csv" {
		if err := writeAdminIPBlockCSV(w, state.Blocks); err != nil {
			http.Error(w, serverAdminText(r, "admin.network_security.export_limit"), http.StatusRequestEntityTooLarge)
		}
		return
	}
	data := adminNetworkSecurityPageData{Allowlist: s.configuredAllowlist()}
	now := time.Now().UTC()
	allBlocks := append([]adminIPBlock(nil), state.Blocks...)
	for _, block := range allBlocks {
		if block.ReleasedAt == nil && (block.ExpiresAt == nil || block.ExpiresAt.After(now)) {
			data.Blocks = append(data.Blocks, block)
		} else {
			data.History = append(data.History, block)
		}
	}
	data.RelatedEvents = s.relatedAdminIPBlockEvents(r, append(append([]adminIPBlock(nil), data.Blocks...), data.History...))
	for _, block := range data.Blocks {
		row := adminBlockedIPRow{adminIPBlock: block, RelatedEvents: data.RelatedEvents[adminIPBlockTarget(block)]}
		row.Target = adminIPBlockTarget(block)
		detailTarget := strings.ReplaceAll(row.Target, "/", "_")
		row.DetailPath = prefixPagePath(requestPathPrefix(r), blockedPath+"/"+detailTarget)
		if block.ExpiresAt != nil {
			remaining := time.Until(*block.ExpiresAt).Round(time.Minute)
			if remaining < 0 {
				remaining = 0
			}
			row.Countdown = serverAdminCatalog(r).T("admin.network_security.time_remaining", map[string]string{"duration": remaining.String()})
		}
		data.BlockRows = append(data.BlockRows, row)
	}
	s.renderAdminNetworkSecurityPage(w, r, "admin.network_security.blocked_title", "admin.network_security.blocked_description", data, adminBlockedIPsPageTemplate)
}

func (s *Server) handleAdminAllowlistPage(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		if !validAdminPagePost(w, r) {
			return
		}
		action := r.FormValue("action")
		switch action {
		case "add":
			if _, err := s.addAdminAllowlist(r, r.FormValue("cidr"), r.FormValue("description")); err != nil {
				s.redirectNetworkPage(w, r, "allowlist", "invalid")
				return
			}
		case "remove":
			canonical, err := canonicalAdminAllowlistID(r.FormValue("id"))
			if err != nil || s.removeAdminAllowlist(r, canonical) != nil {
				s.redirectNetworkPage(w, r, "allowlist", "error")
				return
			}
		case "check":
			address, err := netip.ParseAddr(strings.TrimSpace(r.FormValue("check_ip")))
			if err != nil {
				s.redirectNetworkPage(w, r, "allowlist", "invalid")
				return
			}
			address = address.Unmap()
			result := adminAllowlistMatch(s.configuredAllowlist(), address)
			status := "not_allowlisted"
			if result != nil {
				status = "allowlisted"
			}
			http.Redirect(w, r, prefixPagePath(requestPathPrefix(r), "/server/"+configuredAdminPath(s.Config)+"/security/allowlist")+"?status="+status+"&ip="+url.QueryEscape(address.String()), http.StatusSeeOther)
			return
		default:
			s.redirectNetworkPage(w, r, "allowlist", "invalid")
			return
		}
		s.redirectNetworkPage(w, r, "allowlist", "saved")
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, serverAdminText(r, "errors.http_405_message"), http.StatusMethodNotAllowed)
		return
	}
	data := adminNetworkSecurityPageData{Allowlist: s.configuredAllowlist(), CheckIP: r.URL.Query().Get("ip")}
	switch r.URL.Query().Get("status") {
	case "allowlisted":
		data.CheckResult = serverAdminText(r, "admin.network_security.allowlisted")
	case "not_allowlisted":
		data.CheckResult = serverAdminText(r, "admin.network_security.not_allowlisted")
	case "saved":
		data.Status = serverAdminText(r, "admin.network_security.saved")
	}
	s.renderAdminNetworkSecurityPage(w, r, "admin.network_security.allowlist_title", "admin.network_security.allowlist_description", data, adminAllowlistPageTemplate)
}

func (s *Server) handleAdminLockedAccountsPage(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		if !validAdminPagePost(w, r) {
			return
		}
		if r.FormValue("action") != "unlock" || s.unlockAdminAccount(r, r.FormValue("kind"), r.FormValue("id")) != nil {
			s.redirectNetworkPage(w, r, "locked-accounts", "error")
			return
		}
		s.redirectNetworkPage(w, r, "locked-accounts", "saved")
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, serverAdminText(r, "errors.http_405_message"), http.StatusMethodNotAllowed)
		return
	}
	accounts, err := s.listAdminLockedAccounts(r.Context())
	if err != nil {
		http.Error(w, serverAdminText(r, "errors.http_503_message"), http.StatusServiceUnavailable)
		return
	}
	for _, account := range accounts {
		if account["kind"] == "user" {
			account["kind"] = serverAdminText(r, "admin.network_security.account_user")
		} else {
			account["kind"] = serverAdminText(r, "admin.network_security.account_admin")
		}
		if lockType, ok := account["lock_type"].(string); ok {
			if lockType == "" {
				lockType = "locked"
			}
			account["lock_type"] = serverAdminText(r, "admin.network_security.lock_type_"+lockType)
		}
		if timestamp, ok := account["locked_until"].(string); ok {
			if parsed, err := time.Parse(time.RFC3339Nano, timestamp); err == nil {
				account["locked_until"] = formatRequestTime(r, parsed)
			}
		}
	}
	data := adminNetworkSecurityPageData{Accounts: accounts}
	if r.URL.Query().Get("status") == "saved" {
		data.Status = serverAdminText(r, "admin.network_security.saved")
	}
	s.renderAdminNetworkSecurityPage(w, r, "admin.network_security.locked_title", "admin.network_security.locked_description", data, adminLockedAccountsPageTemplate)
}

func (s *Server) handleAdminFirewallPage(w http.ResponseWriter, r *http.Request) {
	s.configMu.RLock()
	data := adminNetworkSecurityPageData{FirewallEnabled: s.Config.Server.Security.IPBlock.Enabled, BlocklistEnabled: s.Config.Server.Security.Blocklists.Enabled}
	s.configMu.RUnlock()
	s.renderAdminNetworkSecurityPage(w, r, "admin.network_security.firewall_title", "admin.network_security.firewall_description", data, adminFirewallPageTemplate)
}

func (s *Server) handleAdminMaintenancePage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, serverAdminText(r, "errors.http_405_message"), http.StatusMethodNotAllowed)
		return
	}
	health := s.cachedHealthResponse()
	if health.Maintenance != nil {
		preferences := s.readPreferenceState(r)
		language := preferences.Lang
		catalog, resolveErr := i18n.Resolve(language)
		if resolveErr != nil {
			catalog = serverAdminCatalog(r)
		}
		recovery := catalog.T("admin.network_security.maintenance_recovery_status", map[string]string{
			"enabled":   catalog.T(map[bool]string{true: "common.yes", false: "common.no"}[health.Maintenance.SelfHealing.Enabled], nil),
			"exhausted": catalog.T(map[bool]string{true: "common.yes", false: "common.no"}[health.Maintenance.SelfHealing.Exhausted], nil),
			"attempts":  strconv.Itoa(health.Maintenance.SelfHealing.Attempts),
		})
		content := executeTemplate(maintenanceDiagnosticsContent, map[string]string{
			"Title":         catalog.T("admin.network_security.maintenance_title", nil),
			"StatusLabel":   catalog.T("admin.network_security.maintenance_status", nil),
			"ReasonLabel":   catalog.T("admin.network_security.maintenance_reason", nil),
			"MessageLabel":  catalog.T("admin.network_security.maintenance_message", nil),
			"SinceLabel":    catalog.T("admin.network_security.maintenance_since", nil),
			"RecoveryLabel": catalog.T("admin.network_security.maintenance_recovery", nil),
			"Reason":        health.Maintenance.Reason,
			"Message":       health.Maintenance.Message,
			"Since":         health.Maintenance.Since,
			"Recovery":      recovery,
			"GuidanceTitle": catalog.T("admin.network_security.fix_guidance", nil),
			"Guidance":      catalog.T("admin.network_security.maintenance_guidance", nil),
			"CLI":           catalog.T("admin.network_security.cli_recovery", nil),
		})
		if isSessionlessMaintenanceRequest(r) {
			brand := "CasSpeed"
			if s.Config != nil && strings.TrimSpace(s.Config.Server.Branding.Title) != "" {
				brand = s.Config.Server.Branding.Title
			}
			brandPath := prefixPagePath(requestPathPrefix(r), "/server/")
			basePath := strings.TrimSuffix(requestPathPrefix(r), "/")
			theme := "dark"
			if s.Config != nil && (s.Config.Web.UI.Theme == "light" || s.Config.Web.UI.Theme == "auto" || s.Config.Web.UI.Theme == "dark") {
				theme = s.Config.Web.UI.Theme
			}
			if cookie, err := r.Cookie("theme"); err == nil && (cookie.Value == "light" || cookie.Value == "auto" || cookie.Value == "dark") {
				theme = cookie.Value
			}
			missingContact := ""
			if s.Config == nil || strings.TrimSpace(s.Config.Server.Contact.Admin.Email) == "" {
				missingContact = "Administrator contact email is unavailable; recovery notifications cannot be sent."
			}
			values := map[string]any{
				"Lang": catalog.Meta.Language, "Dir": catalog.Meta.Direction, "Theme": theme,
				"Title":    catalog.T("admin.network_security.maintenance_title", nil),
				"BasePath": basePath, "BrandPath": brandPath, "Brand": brand,
				"MaintenanceLabel": "Maintenance", "Content": template.HTML(content),
				"MissingContact": missingContact,
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Robots-Tag", "noindex, nofollow")
			s.setMaintenanceHeaders(w, health.Maintenance)
			w.WriteHeader(http.StatusServiceUnavailable)
			if err := sessionlessMaintenanceShell.Execute(w, values); err != nil && s.Logger != nil && s.Logger.Error != nil {
				s.Logger.Error.Printf("render sessionless maintenance page: %v", err)
			}
			return
		}
		s.AdminHandler.RenderContentPage(w, r, catalog.T("admin.network_security.maintenance_title", nil), catalog.T("admin.network_security.maintenance_description", nil), content)
		return
	}
	status := serverAdminText(r, "admin.network_security.maintenance_healthy")
	if health.Status != "ok" && health.Status != "healthy" {
		status = health.Status
	}
	data := adminNetworkSecurityPageData{Status: status}
	s.renderAdminNetworkSecurityPage(w, r, "admin.network_security.maintenance_title", "admin.network_security.maintenance_description", data, adminMaintenancePageTemplate)
}

func validAdminPagePost(w http.ResponseWriter, r *http.Request) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if r.ParseForm() != nil || !sameOriginPageRequest(r) || !validPreferenceCSRF(r) {
		http.Error(w, serverAdminText(r, "auth.pages.invalid_request"), http.StatusForbidden)
		return false
	}
	return true
}

func (s *Server) redirectNetworkPage(w http.ResponseWriter, r *http.Request, page, status string) {
	target := prefixPagePath(requestPathPrefix(r), "/server/"+configuredAdminPath(s.Config)+"/security/"+page)
	http.Redirect(w, r, target+"?status="+url.QueryEscape(status), http.StatusSeeOther)
}

func adminIPBlockTarget(block adminIPBlock) string {
	if block.CIDR != "" {
		return block.CIDR
	}
	return block.IP
}
