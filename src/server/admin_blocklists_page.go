package server

import (
	"context"
	"errors"
	"html/template"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/common/i18n"
	"github.com/casapps/casspeed/src/config"
	"github.com/go-chi/chi/v5"
)

type adminBlocklistRow struct {
	ID          string
	Type        string
	Format      string
	TypeLabel   string
	FormatLabel string
	URL         string
	Size        int64
	Enabled     bool
	BuiltIn     bool
	Rules       int
	Updated     string
	Status      string
	StatusText  string
}

type adminBlocklistsPageData struct {
	Path          string
	CSRF          string
	Title         string
	Description   string
	Status        string
	Error         string
	Rows          []adminBlocklistRow
	Enabled       bool
	AutoUpdate    bool
	Action        string
	RejectMessage string
	LogBlocked    bool
	TotalRules    int
	CheckIP       string
	CheckResult   string
	Loading       string
	T             func(string) string
}

var adminBlocklistsPageTemplate = template.Must(template.New("admin-blocklists").Parse(`<section aria-labelledby="blocklist-status"><h2 id="blocklist-status">{{call .T "status"}}</h2><p>{{call .T "rules"}}: {{.TotalRules}}</p><form class="stack" method="post" action="{{.Path}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><fieldset class="stack"><legend>{{call .T "status"}}</legend><label class="check"><input type="checkbox" name="enabled" {{if .Enabled}}checked{{end}}> {{call .T "enabled"}}</label><label class="check"><input type="checkbox" name="auto_update" {{if .AutoUpdate}}checked{{end}}> {{call .T "auto_update"}}</label><label for="blocklist-action">{{call .T "action"}}</label><select class="input" id="blocklist-action" name="block_action"><option value="reject" {{if eq .Action "reject"}}selected{{end}}>{{call .T "reject"}}</option><option value="drop" {{if eq .Action "drop"}}selected{{end}}>{{call .T "drop"}}</option></select><label for="reject-message">{{call .T "reject_message"}}</label><input class="input" id="reject-message" name="reject_message" value="{{.RejectMessage}}" maxlength="500"><label class="check"><input type="checkbox" name="log_blocked" {{if .LogBlocked}}checked{{end}}> {{call .T "log_blocked"}}</label><button class="btn btn-secondary" type="submit" name="action" value="save" data-loading-text="{{$.Loading}}">{{call .T "save"}}</button></fieldset></form><form class="stack" method="post" action="{{.Path}}/update"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><button class="btn btn-secondary" type="submit" data-loading-text="{{$.Loading}}">{{call .T "update"}}</button></form>{{if .Status}}<p role="status">{{.Status}}</p>{{end}}{{if .Error}}<p role="alert">{{.Error}}</p>{{end}}</section><section aria-labelledby="blocklist-sources"><h2 id="blocklist-sources">{{call .T "sources"}}</h2><div class="table-wrapper" role="region" aria-label="{{call .T "sources"}}" tabindex="0"><table class="data-table"><caption>{{call .T "sources"}}</caption><thead><tr><th scope="col">{{call .T "source_name"}}</th><th scope="col">{{call .T "source_type"}}</th><th scope="col">{{call .T "format"}}</th><th scope="col">{{call .T "source_url"}}</th><th scope="col">{{call .T "file_size"}}</th><th scope="col">{{call .T "rules"}}</th><th scope="col">{{call .T "last_updated"}}</th><th scope="col">{{call .T "status"}}</th><th scope="col">{{call .T "actions"}}</th></tr></thead><tbody>{{range .Rows}}<tr><th scope="row">{{.ID}}{{if .BuiltIn}} <span>{{call $.T "built_in"}}</span>{{end}}</th><td>{{.TypeLabel}}</td><td>{{.FormatLabel}}</td><td class="blocklist-source-url">{{.URL}}</td><td>{{.Size}}</td><td>{{.Rules}}</td><td>{{.Updated}}</td><td>{{.StatusText}}</td><td>{{if not .BuiltIn}}<form class="stack" method="post" action="{{$.Path}}/sources/{{.ID}}"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><label for="source-url-{{.ID}}">{{call $.T "source_url"}}</label><input class="input" id="source-url-{{.ID}}" name="url" type="url" value="{{.URL}}" required><label for="source-type-{{.ID}}">{{call $.T "source_type"}}</label><select class="input" id="source-type-{{.ID}}" name="type"><option value="ip" {{if eq .Type "ip"}}selected{{end}}>{{call $.T "ip_type"}}</option><option value="domain" {{if eq .Type "domain"}}selected{{end}}>{{call $.T "domain_type"}}</option></select><label for="source-format-{{.ID}}">{{call $.T "format"}}</label><select class="input" id="source-format-{{.ID}}" name="format"><option value="auto" {{if eq .Format "auto"}}selected{{end}}>{{call $.T "format_auto"}}</option><option value="plain" {{if eq .Format "plain"}}selected{{end}}>{{call $.T "format_plain"}}</option><option value="cidr" {{if eq .Format "cidr"}}selected{{end}}>{{call $.T "format_cidr"}}</option><option value="hosts" {{if eq .Format "hosts"}}selected{{end}}>{{call $.T "format_hosts"}}</option></select><input type="hidden" name="enabled" value="0"><label class="check"><input type="checkbox" name="enabled" value="1" {{if .Enabled}}checked{{end}}> {{call $.T "enabled"}}</label><button class="btn btn-secondary" type="submit" data-loading-text="{{$.Loading}}">{{call $.T "save"}}</button></form><form class="stack" method="post" action="{{$.Path}}/update/{{.ID}}"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><button class="btn btn-secondary" type="submit" data-loading-text="{{$.Loading}}">{{call $.T "update"}}</button></form><form class="stack" method="post" action="{{$.Path}}/sources/{{.ID}}/remove"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><label for="confirm-{{.ID}}">{{call $.T "confirm_remove"}}</label><input class="input" id="confirm-{{.ID}}" name="confirm" autocomplete="off"><button class="btn btn-secondary" type="submit" data-loading-text="{{$.Loading}}">{{call $.T "remove"}}</button></form>{{else}}<form class="stack" method="post" action="{{$.Path}}/update/{{.ID}}"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><button class="btn btn-secondary" type="submit" data-loading-text="{{$.Loading}}">{{call $.T "update"}}</button></form>{{end}}</td></tr>{{end}}</tbody></table></div><h3>{{call .T "add_source"}}</h3><form class="stack" method="post" action="{{.Path}}/sources"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="source-id">{{call .T "source_name"}}</label><input class="input" id="source-id" name="id" pattern="[a-z0-9][a-z0-9_-]{0,63}" required><label for="source-type">{{call .T "source_type"}}</label><select class="input" id="source-type" name="type"><option value="ip">{{call .T "ip_type"}}</option><option value="domain">{{call .T "domain_type"}}</option></select><label for="source-format">{{call .T "format"}}</label><select class="input" id="source-format" name="format"><option value="auto" selected>{{call .T "format_auto"}}</option><option value="plain">{{call .T "format_plain"}}</option><option value="cidr">{{call .T "format_cidr"}}</option><option value="hosts">{{call .T "format_hosts"}}</option></select><label for="source-url">{{call .T "source_url"}}</label><input class="input" id="source-url" name="url" type="url" pattern="https://.*" required><input type="hidden" name="enabled" value="0"><label class="check"><input type="checkbox" name="enabled" value="1" checked> {{call .T "enabled"}}</label><button class="btn btn-secondary" type="submit" data-loading-text="{{$.Loading}}">{{call .T "add_source"}}</button></form></section><section aria-labelledby="blocklist-check"><h2 id="blocklist-check">{{call .T "ip_check"}}</h2><form class="stack" method="post" action="{{.Path}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="check-ip">{{call .T "ip"}}</label><input class="input" id="check-ip" name="check_ip" value="{{.CheckIP}}" inputmode="decimal"><button class="btn btn-secondary" type="submit" name="action" value="check" data-loading-text="{{$.Loading}}">{{call .T "check"}}</button></form>{{if .CheckResult}}<p role="status">{{.CheckResult}}</p>{{end}}</section>`))

func (s *Server) handleAdminBlocklistsPage(w http.ResponseWriter, r *http.Request) {
	catalog := serverAdminCatalog(r)
	path := "/server/" + configuredAdminPath(s.Config) + "/network/blocklists"
	status := ""
	pageError := ""
	if r.Method == http.MethodGet {
		switch r.URL.Query().Get("status") {
		case "saved", "source_added", "source_removed", "updated", "throttled", "blocked", "not_blocked":
			status = r.URL.Query().Get("status")
			if status == "blocked" {
				pageError = r.URL.Query().Get("source")
			}
		case "invalid", "error":
			pageError = r.URL.Query().Get("status")
		}
	}
	if r.Method == http.MethodPost {
		if !sameOriginPageRequest(r) || r.ParseForm() != nil || !validPreferenceCSRF(r) {
			http.Error(w, catalog.T("errors.http_403_message", nil), http.StatusForbidden)
			return
		}
		switch r.FormValue("action") {
		case "save":
			if err := s.saveBlocklistPageSettings(r); err != nil {
				pageError = "invalid"
			} else {
				status = "saved"
			}
		case "check":
			address, err := netip.ParseAddr(strings.TrimSpace(r.FormValue("check_ip")))
			if err != nil {
				pageError = "invalid"
			} else {
				source, blocked, matchErr := s.blocklistIPMatch(address.Unmap())
				if matchErr != nil {
					pageError = "error"
				} else if blocked {
					status = "blocked"
					pageError = source
				} else {
					status = "not_blocked"
				}
			}
		default:
			pageError = "invalid"
		}
		values := url.Values{}
		if pageError != "" {
			values.Set("status", pageError)
			if status == "blocked" {
				values.Set("status", "blocked")
				values.Set("source", pageError)
			}
		} else {
			values.Set("status", status)
		}
		http.Redirect(w, r, path+"?"+values.Encode(), http.StatusSeeOther)
		return
	}
	csrf := s.issuePreferenceCSRF(w, r)
	data := s.adminBlocklistsPageData(r, path, csrf, catalog, status, pageError)
	content, err := executeAdminBlocklistsPage(data)
	if err != nil {
		http.Error(w, catalog.T("errors.http_500_message", nil), http.StatusInternalServerError)
		return
	}
	s.AdminHandler.RenderContentPage(w, r, data.Title, data.Description, content)
}

func executeAdminBlocklistsPage(data adminBlocklistsPageData) (string, error) {
	var output strings.Builder
	err := adminBlocklistsPageTemplate.Execute(&output, data)
	return output.String(), err
}

func (s *Server) adminBlocklistsPageData(r *http.Request, path, csrf string, catalog *i18n.Catalog, status, pageError string) adminBlocklistsPageData {
	s.configMu.RLock()
	settings := s.Config.Server.Security.Blocklists
	s.configMu.RUnlock()
	sources := []config.BlocklistSource{{ID: "firehol_level1", Type: "ip", URL: fireholBlocklistURL, Format: "plain", Enabled: true}}
	sources = append(sources, settings.ExtraSources...)
	data := adminBlocklistsPageData{Path: path, CSRF: csrf, Title: catalog.T("admin.blocklists_page.title", nil), Description: catalog.T("admin.blocklists_page.description", nil), Enabled: settings.Enabled, AutoUpdate: settings.AutoUpdate, Action: settings.Action, RejectMessage: settings.RejectMessage, LogBlocked: settings.LogBlocked, Loading: catalog.T("common.loading", nil)}
	data.T = func(key string) string {
		if key == "loading" {
			return catalog.T("common.loading", nil)
		}
		return catalog.T("admin.blocklists_page."+key, nil)
	}
	if status != "" {
		data.Status = data.T(status)
	}
	if pageError != "" {
		switch status {
		case "blocked":
			data.CheckResult = data.T("blocked") + " (" + pageError + ")"
		case "not_blocked":
			data.CheckResult = data.T("not_blocked")
		default:
			data.Error = data.T(pageError)
		}
	}
	data.CheckIP = strings.TrimSpace(r.FormValue("check_ip"))
	for _, source := range sources {
		stats := blocklistSourceStats(s.blocklistDirectory(), source)
		format, _ := stats["format"].(string)
		size, _ := stats["file_size"].(int64)
		row := adminBlocklistRow{ID: source.ID, Type: source.Type, Format: format, TypeLabel: data.T("source_type_" + source.Type), FormatLabel: data.T("format_" + format), URL: source.URL, Size: size, Enabled: source.Enabled, BuiltIn: source.ID == "firehol_level1", Status: stats["status"].(string), Updated: data.T("never")}
		row.Rules, _ = stats["entries"].(int)
		if updated, ok := stats["last_updated"].(string); ok && updated != "" {
			row.Updated = updated
		}
		row.StatusText = data.T("status_" + row.Status)
		data.TotalRules += row.Rules
		data.Rows = append(data.Rows, row)
	}
	return data
}

func (s *Server) saveBlocklistPageSettings(r *http.Request) error {
	s.configMu.Lock()
	defer s.configMu.Unlock()
	previous := s.Config.Server.Security.Blocklists
	updated := previous
	updated.Enabled = r.FormValue("enabled") == "on"
	updated.AutoUpdate = r.FormValue("auto_update") == "on"
	updated.Action = r.FormValue("block_action")
	updated.RejectMessage = strings.TrimSpace(r.FormValue("reject_message"))
	updated.LogBlocked = r.FormValue("log_blocked") == "on"
	s.Config.Server.Security.Blocklists = updated
	if err := s.Config.Validate(); err != nil {
		s.Config.Server.Security.Blocklists = previous
		return err
	}
	if err := config.Save(s.Config, s.ConfigPath); err != nil {
		s.Config.Server.Security.Blocklists = previous
		return err
	}
	s.auditNetworkSecurity(r, "security.blocklists_settings_updated", map[string]any{"updated_by": s.adminNetworkActor(r)})
	return nil
}

func (s *Server) mutateBlocklistPageSource(r *http.Request, action string) error {
	return s.mutateBlocklistPageSourceID(r, strings.TrimSpace(r.FormValue("id")), action)
}

func (s *Server) mutateBlocklistPageSourceID(r *http.Request, id, action string) error {
	if id == "" || id == "firehol_level1" {
		return http.ErrNotSupported
	}
	s.configMu.Lock()
	defer s.configMu.Unlock()
	previous := append([]config.BlocklistSource(nil), s.Config.Server.Security.Blocklists.ExtraSources...)
	updated := append([]config.BlocklistSource(nil), previous...)
	found := false
	switch action {
	case "add":
		for _, source := range updated {
			if source.ID == id {
				return http.ErrBodyNotAllowed
			}
		}
		format := r.FormValue("format")
		if format == "" {
			format = "auto"
		}
		updated = append(updated, config.BlocklistSource{ID: id, Type: r.FormValue("type"), URL: strings.TrimSpace(r.FormValue("url")), Format: format, Enabled: lastBlocklistFormValue(r, "enabled") == "1" || r.FormValue("enabled") == "on"})
	case "toggle":
		for index := range updated {
			if updated[index].ID == id {
				updated[index].Enabled = r.FormValue("source_enabled") == "on"
				found = true
			}
		}
	case "update":
		for index := range updated {
			if updated[index].ID != id {
				continue
			}
			found = true
			updated[index].Type = strings.TrimSpace(r.FormValue("type"))
			updated[index].URL = strings.TrimSpace(r.FormValue("url"))
			updated[index].Format = strings.TrimSpace(r.FormValue("format"))
			updated[index].Enabled = lastBlocklistFormValue(r, "enabled") == "1" || lastBlocklistFormValue(r, "enabled") == "on"
		}
	case "remove":
		if r.FormValue("confirm") != id && r.FormValue("confirm_id") != id {
			return http.ErrBodyNotAllowed
		}
		kept := updated[:0]
		for _, source := range updated {
			if source.ID == id {
				found = true
				continue
			}
			kept = append(kept, source)
		}
		updated = kept
	}
	if action != "add" && !found {
		return http.ErrNoLocation
	}
	s.Config.Server.Security.Blocklists.ExtraSources = updated
	if err := s.Config.Validate(); err != nil {
		s.Config.Server.Security.Blocklists.ExtraSources = previous
		return err
	}
	if err := config.Save(s.Config, s.ConfigPath); err != nil {
		s.Config.Server.Security.Blocklists.ExtraSources = previous
		return err
	}
	if action == "remove" {
		_ = removeBlocklistFiles(s.blocklistDirectory(), id)
	}
	s.auditNetworkSecurity(r, "security.blocklist_source_"+action, map[string]any{"source_id": id, "updated_by": s.adminNetworkActor(r)})
	return nil
}

func lastBlocklistFormValue(r *http.Request, key string) string {
	values := r.Form[key]
	if len(values) == 0 {
		return ""
	}
	return values[len(values)-1]
}

func (s *Server) handleAdminBlocklistSourcePage(w http.ResponseWriter, r *http.Request) {
	catalog := serverAdminCatalog(r)
	path := "/server/" + configuredAdminPath(s.Config) + "/network/blocklists"
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	if !sameOriginPageRequest(r) || r.ParseForm() != nil || !validPreferenceCSRF(r) || r.Form.Has("id") {
		http.Error(w, catalog.T("errors.http_403_message", nil), http.StatusForbidden)
		return
	}
	validationContext, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	err := validateBlocklistURLTarget(validationContext, r.FormValue("url"))
	cancel()
	if err == nil {
		err = s.mutateBlocklistPageSourceID(r, id, "update")
	}
	status := "saved"
	if err != nil {
		status = "invalid"
	}
	http.Redirect(w, r, path+"?status="+status, http.StatusSeeOther)
}

func (s *Server) handleAdminBlocklistSourceAddPage(w http.ResponseWriter, r *http.Request) {
	catalog := serverAdminCatalog(r)
	path := "/server/" + configuredAdminPath(s.Config) + "/network/blocklists"
	if !sameOriginPageRequest(r) || r.ParseForm() != nil || !validPreferenceCSRF(r) {
		http.Error(w, catalog.T("errors.http_403_message", nil), http.StatusForbidden)
		return
	}
	id := strings.TrimSpace(r.FormValue("id"))
	validationContext, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	err := validateBlocklistURLTarget(validationContext, r.FormValue("url"))
	cancel()
	if err == nil {
		err = s.mutateBlocklistPageSourceID(r, id, "add")
	}
	status := "source_added"
	if err != nil {
		status = "invalid"
	}
	http.Redirect(w, r, path+"?status="+status, http.StatusSeeOther)
}

func (s *Server) handleAdminBlocklistSourceRemovePage(w http.ResponseWriter, r *http.Request) {
	catalog := serverAdminCatalog(r)
	path := "/server/" + configuredAdminPath(s.Config) + "/network/blocklists"
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	if !sameOriginPageRequest(r) || r.ParseForm() != nil || !validPreferenceCSRF(r) || r.Form.Has("id") {
		http.Error(w, catalog.T("errors.http_403_message", nil), http.StatusForbidden)
		return
	}
	err := s.mutateBlocklistPageSourceID(r, id, "remove")
	status := "source_removed"
	if err != nil {
		status = "invalid"
	}
	http.Redirect(w, r, path+"?status="+status, http.StatusSeeOther)
}

func (s *Server) handleAdminBlocklistUpdatePage(w http.ResponseWriter, r *http.Request) {
	catalog := serverAdminCatalog(r)
	path := "/server/" + configuredAdminPath(s.Config) + "/network/blocklists"
	if !sameOriginPageRequest(r) || r.ParseForm() != nil || !validPreferenceCSRF(r) || r.Form.Has("id") {
		http.Error(w, catalog.T("errors.http_403_message", nil), http.StatusForbidden)
		return
	}
	err := s.updateBlocklists(r.Context(), strings.TrimSpace(chi.URLParam(r, "id")))
	status := "updated"
	if errors.Is(err, errBlocklistUpdateThrottled) {
		status = "throttled"
	} else if err != nil {
		status = "error"
	}
	http.Redirect(w, r, path+"?status="+status, http.StatusSeeOther)
}

func removeBlocklistFiles(directory, id string) error {
	if !regexp.MustCompile(`^[a-z0-9_]+$`).MatchString(id) || id == "firehol_level1" {
		return errors.New("invalid blocklist ID")
	}
	for _, suffix := range []string{".txt", ".last_updated"} {
		path := filepath.Join(directory, id+suffix)
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	blocklistCache.Delete(filepath.Join(directory, id+".txt"))
	return nil
}
