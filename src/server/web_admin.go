package server

import (
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/config"
	"github.com/go-chi/chi/v5"
)

type webSettingsPatch struct {
	CORS                 *string                   `json:"cors"`
	Robots               *config.WebRobotsConfig   `json:"robots"`
	Security             *config.WebSecurityConfig `json:"security"`
	ContactSecurityEmail *string                   `json:"contact_security_email"`
	LLMS                 *config.WebLLMSConfig     `json:"llms"`
	Healthz              *struct {
		Root *config.HealthzRootConfig `json:"root"`
	} `json:"healthz"`
}

type wellKnownEntry struct {
	Name      string `json:"name"`
	Path      string `json:"path"`
	Required  bool   `json:"required"`
	Enabled   bool   `json:"enabled"`
	Source    string `json:"source"`
	MediaType string `json:"content_type"`
}

func webAdminLabels(r *http.Request) map[string]string {
	keys := []string{
		"allow_paths", "deny_paths", "save_robots", "preview", "report_url", "expiry_duration",
		"openpgp_keyservers", "save_security", "well_known_description", "unknown_entries", "path",
		"required", "available", "source", "content_type", "yes", "no", "root_healthz_alias",
		"cors_origins", "save_web", "robots_txt", "security_txt", "well_known", "source_configuration",
		"source_configuration_routes", "source_dynamic_handler", "source_public_key", "back_well_known",
		"title", "description", "robots_title", "robots_description", "security_title",
		"security_description", "well_known_title", "well_known_page_description", "preview_title",
		"preview_description", "select_preview", "unknown_section", "feature_controlled", "invalid_request",
		"invalid_settings", "invalid_robots", "invalid_security", "save_failed", "method_not_allowed",
	}
	catalog := serverAdminCatalog(r)
	labels := make(map[string]string, len(keys))
	for _, key := range keys {
		labels[key] = catalog.T("web_admin."+key, nil)
	}
	return labels
}

func webAdminPageTitle(r *http.Request, section string) (string, string) {
	catalog := serverAdminCatalog(r)
	switch section {
	case "robots":
		return catalog.T("web_admin.robots_title", nil), catalog.T("web_admin.robots_description", nil)
	case "security":
		return catalog.T("web_admin.security_title", nil), catalog.T("web_admin.security_description", nil)
	case "well-known":
		return catalog.T("web_admin.well_known_title", nil), catalog.T("web_admin.well_known_page_description", nil)
	case "preview":
		return catalog.T("web_admin.preview_title", nil), catalog.T("web_admin.preview_description", nil)
	default:
		return catalog.T("web_admin.title", nil), catalog.T("web_admin.description", nil)
	}
}

var webAdminForm = template.Must(template.New("web-admin").Parse(`<form class="stack" method="post" action="{{.Action}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}">{{if eq .Section "robots"}}<div class="form-group"><label for="robots-allow">{{index .Labels "allow_paths"}}</label><textarea class="input" id="robots-allow" name="allow" rows="6">{{.Allow}}</textarea></div><div class="form-group"><label for="robots-deny">{{index .Labels "deny_paths"}}</label><textarea class="input" id="robots-deny" name="deny" rows="6">{{.Deny}}</textarea></div><div class="form-actions"><button class="btn btn-primary" type="submit" data-loading-text="{{$.Loading}}">{{index .Labels "save_robots"}}</button></div><section class="section-card" aria-labelledby="web-preview-heading"><h2 id="web-preview-heading">{{index .Labels "preview"}}</h2><pre>{{.Preview}}</pre></section>{{else if eq .Section "security"}}<div class="form-group"><label for="security-url">{{index .Labels "report_url"}}</label><input class="input" id="security-url" name="report_url" type="url" value="{{.ReportURL}}"></div><div class="form-group"><label for="security-expiry">{{index .Labels "expiry_duration"}}</label><input class="input" id="security-expiry" name="expires" value="{{.Expires}}"></div><div class="form-group"><label for="security-keys">{{index .Labels "openpgp_keyservers"}}</label><textarea class="input" id="security-keys" name="keyservers">{{.Keyservers}}</textarea></div><div class="form-actions"><button class="btn btn-primary" type="submit" data-loading-text="{{$.Loading}}">{{index .Labels "save_security"}}</button></div><section class="section-card" aria-labelledby="web-preview-heading"><h2 id="web-preview-heading">{{index .Labels "preview"}}</h2><pre>{{.Preview}}</pre></section>{{else if eq .Section "well-known"}}<p>{{index .Labels "well_known_description"}}</p><p>{{index .Labels "unknown_entries"}}</p><div class="table-wrapper" role="region" aria-label="{{index .Labels "well_known"}}" tabindex="0"><table class="data-table"><caption>{{index .Labels "well_known"}}</caption><thead><tr><th scope="col">{{index .Labels "path"}}</th><th scope="col">{{index .Labels "required"}}</th><th scope="col">{{index .Labels "available"}}</th><th scope="col">{{index .Labels "source"}}</th><th scope="col">{{index .Labels "content_type"}}</th></tr></thead><tbody>{{range .Entries}}<tr><td><a href="{{$.Action}}/preview/{{.Name}}">{{.Path}}</a></td><td>{{if .Required}}{{index $.Labels "yes"}}{{else}}{{index $.Labels "no"}}{{end}}</td><td>{{if .Enabled}}{{index $.Labels "yes"}}{{else}}{{index $.Labels "no"}}{{end}}</td><td>{{if eq .Source "generated configuration"}}{{index $.Labels "source_configuration"}}{{else if eq .Source "generated from configuration and routes"}}{{index $.Labels "source_configuration_routes"}}{{else if eq .Source "dynamic handler"}}{{index $.Labels "source_dynamic_handler"}}{{else if eq .Source "generated from stored public key"}}{{index $.Labels "source_public_key"}}{{end}}</td><td>{{.MediaType}}</td></tr>{{end}}</tbody></table></div><section class="section-card" aria-labelledby="web-preview-heading"><h2 id="web-preview-heading">{{index .Labels "preview"}}</h2><pre>{{.Preview}}</pre></section>{{else}}<div class="form-group"><input class="input" id="root-healthz" type="checkbox" name="root_healthz" value="true" {{if .RootHealthz}}checked{{end}}><label for="root-healthz">{{index .Labels "root_healthz_alias"}}</label></div><div class="form-group"><label for="cors">{{index .Labels "cors_origins"}}</label><input class="input" id="cors" name="cors" value="{{.CORS}}"></div><div class="form-actions"><button class="btn btn-primary" type="submit" data-loading-text="{{$.Loading}}">{{index .Labels "save_web"}}</button></div><p><a href="{{.Action}}/robots">{{index .Labels "robots_txt"}}</a> · <a href="{{.Action}}/security">{{index .Labels "security_txt"}}</a> · <a href="{{.Action}}/well-known">{{index .Labels "well_known"}}</a></p>{{end}}</form>`))

var wellKnownPreviewPage = template.Must(template.New("well-known-preview").Parse(`<p>{{index .Labels "path"}}: <code>{{.Path}}</code></p><pre>{{.Body}}</pre><p><a href="{{.Back}}">{{index .Labels "back_well_known"}}</a></p>`))

func (s *Server) handleAdminWebAPI(w http.ResponseWriter, r *http.Request) {
	base := "/api/" + s.Config.APIBasePath()[5:] + "/server/" + configuredAdminPath(s.Config) + "/web"
	path := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, base), "/")
	switch path {
	case "":
		s.handleAdminWebRootAPI(w, r)
	case "/robots":
		s.handleAdminRobotsAPI(w, r)
	case "/robots/preview":
		if r.Method != http.MethodGet {
			webAdminMethodNotAllowed(w, r, http.MethodGet)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(renderRobotsTxt(s, r)))
	case "/security":
		s.handleAdminSecurityTxtAPI(w, r)
	case "/security/preview":
		if r.Method != http.MethodGet {
			webAdminMethodNotAllowed(w, r, http.MethodGet)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		recorder := httptest.NewRecorder()
		s.handleSecurityTxt(recorder, r)
		_, _ = w.Write(recorder.Body.Bytes())
	case "/well-known":
		if r.Method == http.MethodGet {
			writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "entries": s.localizedWellKnownEntries(r), "unsupported": serverAdminCatalog(r).T("web_admin.unknown_entries", nil)})
			return
		}
		webAdminMethodNotAllowed(w, r, http.MethodGet)
	case "/well-known/preview/" + chi.URLParam(r, "name"):
		if r.Method != http.MethodGet {
			webAdminMethodNotAllowed(w, r, http.MethodGet)
			return
		}
		s.previewWellKnownAPI(w, r, chi.URLParam(r, "name"))
	default:
		if strings.HasPrefix(path, "/well-known/preview/") && r.Method == http.MethodGet {
			s.previewWellKnownAPI(w, r, strings.TrimPrefix(path, "/well-known/preview/"))
			return
		}
		http.NotFound(w, r)
	}
}

func (s *Server) handleAdminWebRootAPI(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.configMu.RLock()
		defer s.configMu.RUnlock()
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "web": s.Config.Web, "healthz": s.Config.Server.Healthz, "well_known": s.localizedWellKnownEntries(r)})
	case http.MethodPatch:
		var patch webSettingsPatch
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&patch) != nil || patch.CORS == nil && patch.Robots == nil && patch.Security == nil && patch.Healthz == nil {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": serverAdminCatalog(r).T("web_admin.invalid_settings", nil)})
			return
		}
		if err := s.updateWebSettings(&patch); err != nil {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": serverAdminCatalog(r).T("web_admin.invalid_settings", nil)})
			return
		}
		s.configMu.RLock()
		defer s.configMu.RUnlock()
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "web": s.Config.Web, "healthz": s.Config.Server.Healthz, "well_known": s.localizedWellKnownEntries(r)})
	default:
		webAdminMethodNotAllowed(w, r, http.MethodGet+", "+http.MethodPatch)
	}
}

func (s *Server) handleAdminRobotsAPI(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.configMu.RLock()
		robots := normalizedRobotsConfig(s.Config)
		s.configMu.RUnlock()
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "robots": robots})
	case http.MethodPatch:
		var payload struct {
			Allow *[]string `json:"allow"`
			Deny  *[]string `json:"deny"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&payload) != nil || payload.Allow == nil && payload.Deny == nil {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": serverAdminCatalog(r).T("web_admin.invalid_robots", nil)})
			return
		}
		s.configMu.RLock()
		robots := normalizedRobotsConfig(s.Config)
		s.configMu.RUnlock()
		if payload.Allow != nil {
			robots.Allow = *payload.Allow
		}
		if payload.Deny != nil {
			robots.Deny = *payload.Deny
		}
		if validateRobotsConfig(robots.Allow, robots.Deny, configuredAdminPath(s.Config)) != nil {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": serverAdminCatalog(r).T("web_admin.invalid_robots", nil)})
			return
		}
		if err := s.updateWebSettings(&webSettingsPatch{Robots: &robots}); err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": serverAdminCatalog(r).T("web_admin.save_failed", nil)})
			return
		}
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "robots": robots})
	default:
		webAdminMethodNotAllowed(w, r, http.MethodGet+", "+http.MethodPatch)
	}
}

func (s *Server) handleAdminSecurityTxtAPI(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.configMu.RLock()
		security := s.Config.Web.Security
		s.configMu.RUnlock()
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "security": security})
	case http.MethodPatch:
		var payload struct {
			ReportURL  *string   `json:"report_url"`
			Expires    *string   `json:"expires"`
			Keyservers *[]string `json:"keyservers"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&payload) != nil || payload.ReportURL == nil && payload.Expires == nil && payload.Keyservers == nil {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": serverAdminCatalog(r).T("web_admin.invalid_security", nil)})
			return
		}
		s.configMu.RLock()
		security := s.Config.Web.Security
		s.configMu.RUnlock()
		if payload.ReportURL != nil {
			security.ReportURL = *payload.ReportURL
		}
		if payload.Expires != nil {
			security.Expires = *payload.Expires
		}
		if payload.Keyservers != nil {
			security.Keyservers = *payload.Keyservers
		}
		if validateWebSecurity(security.ReportURL, security.Expires, security.Keyservers) != nil {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": serverAdminCatalog(r).T("web_admin.invalid_security", nil)})
			return
		}
		if err := s.updateWebSettings(&webSettingsPatch{Security: &security}); err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": serverAdminCatalog(r).T("web_admin.save_failed", nil)})
			return
		}
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "security": security})
	default:
		webAdminMethodNotAllowed(w, r, http.MethodGet+", "+http.MethodPatch)
	}
}

func (s *Server) handleAdminWebPage(w http.ResponseWriter, r *http.Request) {
	path := strings.Trim(strings.TrimPrefix(requestRoutePath(r), "/server/"+configuredAdminPath(s.Config)+"/web"), "/")
	section := path
	if section == "" {
		section = "overview"
	}
	if strings.HasPrefix(section, "well-known/preview/") && r.Method == http.MethodGet {
		name := strings.TrimPrefix(section, "well-known/preview/")
		body, status, err := s.wellKnownPreview(r, name)
		if err != nil || status == http.StatusNotFound {
			http.NotFound(w, r)
			return
		}
		labels := webAdminLabels(r)
		content := executeTemplate(wellKnownPreviewPage, map[string]any{"Path": "/.well-known/" + name, "Body": body, "Back": prefixPagePath(requestPathPrefix(r), "/server/"+configuredAdminPath(s.Config)+"/web/well-known"), "Labels": labels})
		title, description := webAdminPageTitle(r, "preview")
		s.AdminHandler.RenderContentPage(w, r, title, description, content)
		return
	}
	if section != "overview" && section != "robots" && section != "security" && section != "well-known" {
		http.NotFound(w, r)
		return
	}
	if r.Method == http.MethodPost {
		catalog := serverAdminCatalog(r)
		if section == "well-known" {
			http.Error(w, catalog.T("web_admin.feature_controlled", nil), http.StatusMethodNotAllowed)
			return
		}
		if err := r.ParseForm(); err != nil || !sameOriginPageRequest(r) || !validPreferenceCSRF(r) {
			http.Error(w, catalog.T("web_admin.invalid_request", nil), http.StatusForbidden)
			return
		}
		var patch webSettingsPatch
		switch section {
		case "overview":
			cors := strings.TrimSpace(r.FormValue("cors"))
			patch.CORS = &cors
			patch.Healthz = &struct {
				Root *config.HealthzRootConfig `json:"root"`
			}{Root: &config.HealthzRootConfig{Enabled: r.FormValue("root_healthz") == "true"}}
		case "robots":
			allow, deny := splitLines(r.FormValue("allow")), splitLines(r.FormValue("deny"))
			patch.Robots = &config.WebRobotsConfig{Allow: allow, Deny: deny}
		case "security":
			keys := splitLines(r.FormValue("keyservers"))
			s.configMu.RLock()
			security := s.Config.Web.Security
			s.configMu.RUnlock()
			security.ReportURL, security.Expires, security.Keyservers = strings.TrimSpace(r.FormValue("report_url")), strings.TrimSpace(r.FormValue("expires")), keys
			patch.Security = &security
		}
		if err := s.updateWebSettings(&patch); err != nil {
			http.Error(w, catalog.T("web_admin.invalid_settings", nil), http.StatusBadRequest)
			return
		}
		http.Redirect(w, r, prefixPagePath(requestPathPrefix(r), "/server/"+configuredAdminPath(s.Config)+"/web/"+section+"?saved=1"), http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		webAdminMethodNotAllowed(w, r, http.MethodGet+", "+http.MethodPost)
		return
	}
	csrf := s.issuePreferenceCSRF(w, r)
	base := "/server/" + configuredAdminPath(s.Config) + "/web"
	action := base
	if section != "overview" {
		action += "/" + section
	}
	data := map[string]any{"Loading": serverAdminCatalog(r).T("common.loading", nil), "Section": section, "CSRF": csrf, "Action": prefixPagePath(requestPathPrefix(r), action), "Entries": s.wellKnownEntries(r), "Labels": webAdminLabels(r)}
	s.configMu.RLock()
	data["CORS"] = s.Config.Web.CORS
	data["RootHealthz"] = s.Config.Server.Healthz.Root.Enabled
	data["Allow"] = strings.Join(normalizedRobotsConfig(s.Config).Allow, "\n")
	data["Deny"] = strings.Join(normalizedRobotsConfig(s.Config).Deny, "\n")
	data["ReportURL"] = s.Config.Web.Security.ReportURL
	data["Expires"] = s.Config.Web.Security.Expires
	data["Keyservers"] = strings.Join(s.Config.Web.Security.Keyservers, "\n")
	s.configMu.RUnlock()
	if section == "robots" {
		data["Preview"] = renderRobotsTxt(s, r)
	}
	if section == "security" {
		rec := httptest.NewRecorder()
		s.handleSecurityTxt(rec, r)
		data["Preview"] = rec.Body.String()
	}
	if section == "well-known" {
		data["Preview"] = serverAdminCatalog(r).T("web_admin.select_preview", nil)
	}
	body := executeTemplate(webAdminForm, data)
	title, description := webAdminPageTitle(r, section)
	s.AdminHandler.RenderContentPage(w, r, title, description, body)
}

func (s *Server) updateWebSettings(patch *webSettingsPatch) error {
	s.configMu.Lock()
	defer s.configMu.Unlock()
	previous := *s.Config
	if patch.CORS != nil {
		s.Config.Web.CORS = strings.TrimSpace(*patch.CORS)
	}
	if patch.Robots != nil {
		if err := validateRobotsConfig(patch.Robots.Allow, patch.Robots.Deny, configuredAdminPath(s.Config)); err != nil {
			return err
		}
		s.Config.Web.Robots = *patch.Robots
	}
	if patch.Security != nil {
		if err := validateWebSecurity(patch.Security.ReportURL, patch.Security.Expires, patch.Security.Keyservers); err != nil {
			return err
		}
		s.Config.Web.Security = *patch.Security
	}
	if patch.ContactSecurityEmail != nil {
		s.Config.Server.Contact.Security.Email = *patch.ContactSecurityEmail
	}
	if patch.LLMS != nil {
		valid, skipped := validLLMSSections(patch.LLMS.CustomSections)
		if skipped || len(valid) != len(patch.LLMS.CustomSections) {
			return fmt.Errorf("invalid llms.txt custom sections")
		}
		s.Config.Web.LLMS = *patch.LLMS
		s.Config.Web.LLMS.CustomSections = valid
	}
	if patch.Healthz != nil && patch.Healthz.Root != nil {
		s.Config.Server.Healthz.Root = *patch.Healthz.Root
	}
	if err := s.Config.Validate(); err != nil {
		*s.Config = previous
		return err
	}
	if err := config.Save(s.Config, s.ConfigPath); err != nil {
		*s.Config = previous
		return err
	}
	if s.SecurityKeypair != nil {
		s.SecurityKeypair.SetKeyservers(s.Config.Web.Security.Keyservers)
	}
	return nil
}

func normalizedRobotsConfig(cfg *config.Config) config.WebRobotsConfig {
	robots := cfg.Web.Robots
	if len(robots.Allow) == 0 {
		robots.Allow = []string{"/", "/api"}
	}
	if len(robots.Deny) == 0 {
		robots.Deny = []string{"/server/" + configuredAdminPath(cfg)}
	}
	return robots
}

func robotsAllowsPath(path string, rules config.WebRobotsConfig) bool {
	allowed := len(rules.Allow) == 0
	for _, rule := range rules.Allow {
		if strings.HasPrefix(path, rule) {
			allowed = true
		}
	}
	for _, rule := range rules.Deny {
		if strings.HasPrefix(path, rule) {
			return false
		}
	}
	return allowed
}

func renderRobotsTxt(s *Server, r *http.Request) string {
	s.configMu.RLock()
	robots := normalizedRobotsConfig(s.Config)
	s.configMu.RUnlock()
	var out strings.Builder
	_, _ = fmt.Fprintln(&out, "# robots.txt")
	_, _ = fmt.Fprintln(&out, "User-agent: *")
	for _, path := range robots.Allow {
		_, _ = fmt.Fprintf(&out, "Allow: %s\n", path)
	}
	for _, path := range robots.Deny {
		_, _ = fmt.Fprintf(&out, "Disallow: %s\n", path)
	}
	_, _ = fmt.Fprintf(&out, "Sitemap: %s\n", BuildURL(r, "/sitemap.xml"))
	return out.String()
}

func validateRobotsConfig(allow, deny []string, adminPath string) error {
	if len(allow) > 100 || len(deny) > 100 {
		return fmt.Errorf("too many crawler rules")
	}
	for _, path := range append(append([]string(nil), allow...), deny...) {
		if len(path) == 0 || len(path) > 512 || path[0] != '/' || strings.HasPrefix(path, "//") || strings.ContainsAny(path, "?#\r\n") {
			return fmt.Errorf("invalid robots path")
		}
	}
	admin := "/server/" + adminPath
	adminDisallowed := false
	for _, path := range deny {
		if path == admin || path == admin+"/" {
			adminDisallowed = true
		}
	}
	if !adminDisallowed {
		return fmt.Errorf("the admin path must remain disallowed")
	}
	return nil
}

func validateWebSecurity(reportURL, expires string, keyservers []string) error {
	if reportURL != "" {
		u, err := url.ParseRequestURI(reportURL)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return fmt.Errorf("report URL must be HTTPS")
		}
	}
	if expires != "" && expires != "1y" {
		if _, err := time.Parse(time.RFC3339, expires); err != nil {
			duration, durationErr := time.ParseDuration(expires)
			if durationErr != nil || duration <= 0 || duration > 2*365*24*time.Hour {
				return fmt.Errorf("expiry must be RFC 3339, 1y, or a duration up to two years")
			}
		}
	}
	if len(keyservers) > 20 {
		return fmt.Errorf("too many keyservers")
	}
	hostPattern := regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
	for _, host := range keyservers {
		if !hostPattern.MatchString(host) || strings.Contains(host, "..") {
			return fmt.Errorf("invalid keyserver host")
		}
	}
	return nil
}

func splitLines(value string) []string {
	items := strings.FieldsFunc(value, func(r rune) bool { return r == '\n' || r == ',' || r == '\r' })
	result := make([]string, 0, len(items))
	for _, item := range items {
		if value := strings.TrimSpace(item); value != "" {
			result = append(result, value)
		}
	}
	return result
}

func webAdminMethodNotAllowed(w http.ResponseWriter, r *http.Request, allow string) {
	w.Header().Set("Allow", allow)
	http.Error(w, serverAdminCatalog(r).T("web_admin.method_not_allowed", nil), http.StatusMethodNotAllowed)
}

func (s *Server) wellKnownEntries(r *http.Request) []wellKnownEntry {
	entries := []wellKnownEntry{
		{Name: "security.txt", Path: "/.well-known/security.txt", Required: true, Enabled: true, Source: "generated configuration", MediaType: "text/plain"},
		{Name: "llms.txt", Path: "/.well-known/llms.txt", Required: true, Enabled: true, Source: "generated from configuration and routes", MediaType: "text/plain"},
		{Name: "change-password", Path: "/.well-known/change-password", Enabled: true, Source: "dynamic handler", MediaType: "redirect"},
	}
	if s.SecurityKeypair != nil {
		if metadata, err := s.SecurityKeypair.Metadata(r.Context()); err == nil && metadata != nil && !metadata.Revoked {
			entries = append(entries, wellKnownEntry{Name: "pgp-key.asc", Path: "/.well-known/pgp-key.asc", Enabled: true, Source: "generated from stored public key", MediaType: "application/pgp-keys"})
		}
	}
	return entries
}

func (s *Server) localizedWellKnownEntries(r *http.Request) []wellKnownEntry {
	entries := s.wellKnownEntries(r)
	labels := webAdminLabels(r)
	for i := range entries {
		switch entries[i].Source {
		case "generated configuration":
			entries[i].Source = labels["source_configuration"]
		case "generated from configuration and routes":
			entries[i].Source = labels["source_configuration_routes"]
		case "dynamic handler":
			entries[i].Source = labels["source_dynamic_handler"]
		case "generated from stored public key":
			entries[i].Source = labels["source_public_key"]
		}
	}
	return entries
}

func (s *Server) previewWellKnownAPI(w http.ResponseWriter, r *http.Request, name string) {
	body, status, err := s.wellKnownPreview(r, name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}

func (s *Server) wellKnownPreview(r *http.Request, name string) (string, int, error) {
	var handler http.HandlerFunc
	switch name {
	case "security.txt":
		handler = s.handleSecurityTxt
	case "llms.txt":
		handler = s.handleLLMS
	case "pgp-key.asc":
		if s.SecurityReports == nil {
			return "", http.StatusNotFound, fmt.Errorf("key service unavailable")
		}
		handler = s.SecurityReports.PGPKeyHandler
	case "change-password":
		handler = s.handleChangePassword
	default:
		return "", http.StatusNotFound, fmt.Errorf("unsupported entry")
	}
	recorder := httptest.NewRecorder()
	handler(recorder, r)
	if recorder.Code == http.StatusNotFound {
		return "", recorder.Code, fmt.Errorf("entry unavailable")
	}
	return recorder.Body.String(), recorder.Code, nil
}
