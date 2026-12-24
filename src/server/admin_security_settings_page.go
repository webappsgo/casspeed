package server

import (
	"bytes"
	"encoding/json"
	"html/template"
	"net/http"
	"strings"
)

var adminSecuritySettingsPageTemplate = template.Must(template.New("admin-security-settings").Parse(`<section class="section-card stack" aria-labelledby="security-settings-form-heading"><h2 id="security-settings-form-heading">{{.FormTitle}}</h2>{{if .Error}}<p class="alert alert-error" role="alert">{{.Error}}</p>{{end}}{{if .Saved}}<p class="alert alert-success" role="status">{{.Saved}}</p>{{end}}<form class="stack" method="post" action="{{.Path}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="security-settings-json">{{.SettingsLabel}}</label><textarea class="input" id="security-settings-json" name="settings" rows="24" spellcheck="false" required>{{.Settings}}</textarea><p>{{.Help}}</p><button class="btn btn-primary" type="submit" data-loading-text="{{.Loading}}">{{.Save}}</button></form></section>`))

func (s *Server) handleAdminSecuritySettingsPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, serverAdminText(r, "errors.http_405_message"), http.StatusMethodNotAllowed)
		return
	}
	if r.Method == http.MethodPost {
		if !validAdminPagePost(w, r) {
			return
		}
		var settings map[string]json.RawMessage
		if err := json.Unmarshal([]byte(r.FormValue("settings")), &settings); err != nil || settings == nil {
			s.renderAdminSecuritySettings(w, r, "", "invalid")
			return
		}
		body, err := json.Marshal(settings)
		if err != nil {
			s.renderAdminSecuritySettings(w, r, "", "error")
			return
		}
		request, err := http.NewRequestWithContext(r.Context(), http.MethodPatch, r.URL.Path, bytes.NewReader(body))
		if err != nil {
			s.renderAdminSecuritySettings(w, r, "", "error")
			return
		}
		request.Header.Set("Content-Type", "application/json")
		response := &securitySettingsResponse{header: make(http.Header)}
		s.handleAdminSecuritySettingsAPI(response, request)
		if response.status < 200 || response.status >= 300 {
			s.renderAdminSecuritySettings(w, r, "", "invalid")
			return
		}
		http.Redirect(w, r, prefixPagePath(requestPathPrefix(r), r.URL.Path)+"?status=saved", http.StatusSeeOther)
		return
	}
	status := ""
	if r.URL.Query().Get("status") == "saved" {
		status = serverAdminText(r, "admin.security_settings.saved")
	}
	s.renderAdminSecuritySettings(w, r, status, "")
}

type securitySettingsResponse struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (r *securitySettingsResponse) Header() http.Header    { return r.header }
func (r *securitySettingsResponse) WriteHeader(status int) { r.status = status }
func (r *securitySettingsResponse) Write(body []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.body.Write(body)
}

func (s *Server) renderAdminSecuritySettings(w http.ResponseWriter, r *http.Request, saved, failure string) {
	catalog := serverAdminCatalog(r)
	s.configMu.RLock()
	encoded, err := json.MarshalIndent(s.Config.Server.Security, "", "  ")
	s.configMu.RUnlock()
	if err != nil {
		http.Error(w, catalog.T("errors.http_500_message", nil), http.StatusInternalServerError)
		return
	}
	labels := map[string]string{
		"title":       catalog.T("admin.security_settings.title", nil),
		"description": catalog.T("admin.security_settings.description", nil),
		"form":        catalog.T("admin.security_settings.form", nil),
		"settings":    catalog.T("admin.security_settings.settings", nil),
		"help":        catalog.T("admin.security_settings.help", nil),
		"save":        catalog.T("admin.security_settings.save", nil),
		"loading":     catalog.T("common.loading", nil),
		"saved":       catalog.T("admin.security_settings.saved", nil),
		"invalid":     catalog.T("admin.security_settings.invalid", nil),
		"error":       catalog.T("admin.security_settings.error", nil),
	}
	var errorText string
	if failure != "" {
		errorText = labels[failure]
	}
	content := executeTemplate(adminSecuritySettingsPageTemplate, map[string]any{
		"Path": prefixPagePath(requestPathPrefix(r), "/server/"+configuredAdminPath(s.Config)+"/security/settings"),
		"CSRF": s.issuePreferenceCSRF(w, r), "Settings": strings.TrimSpace(string(encoded)),
		"FormTitle": labels["form"], "SettingsLabel": labels["settings"],
		"Help": labels["help"], "Save": labels["save"], "Loading": labels["loading"], "Saved": saved, "Error": errorText,
	})
	s.AdminHandler.RenderContentPage(w, r, labels["title"], labels["description"], content)
}
