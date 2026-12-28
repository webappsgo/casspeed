package server

import (
	"encoding/json"
	"html"
	"html/template"
	"net/http"
	"strings"

	"github.com/casapps/casspeed/src/config"
	"github.com/go-chi/chi/v5"
)

func (s *Server) handlePrivacyPageContentAPI(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.configMu.RLock()
		content := s.Config.Server.Branding.Content.Privacy
		s.configMu.RUnlock()
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"content": content}})
	case http.MethodPatch:
		var patch map[string]json.RawMessage
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 65536))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&patch); err != nil || len(patch) != 1 {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
			return
		}
		var content string
		if err := json.Unmarshal(patch["content"], &content); err != nil {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
			return
		}
		s.configMu.Lock()
		previous := *s.Config
		s.Config.Server.Branding.Content.Privacy = content
		err := s.Config.Validate()
		if err == nil {
			err = config.Save(s.Config, s.ConfigPath)
		}
		if err != nil {
			*s.Config = previous
		}
		s.configMu.Unlock()
		if err != nil {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
			return
		}
		s.auditPrivacyEvent("pages.privacy_updated", map[string]any{"source": "admin_api"})
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"content": content}})
	default:
		w.Header().Set("Allow", "GET, PATCH")
		writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusMethodNotAllowed)})
	}
}

func (s *Server) handleAdminPagePreviewAPI(w http.ResponseWriter, r *http.Request) {
	page := chi.URLParam(r, "page")
	switch page {
	case "about", "privacy", "terms", "help":
	default:
		s.renderPrivatePageError(w, r, http.StatusNotFound)
		return
	}
	var request struct {
		Content string `json:"content"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 65536))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
		return
	}
	rendered, err := renderMarkdown(request.Content)
	if err != nil {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
		return
	}
	writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"html": rendered}})
}

func (s *Server) resetAdminPageContent(w http.ResponseWriter, r *http.Request, page string) {
	s.configMu.Lock()
	previous := *s.Config
	switch page {
	case "about":
		s.Config.Server.Branding.Content.About = ""
	case "privacy":
		s.Config.Server.Branding.Content.Privacy = ""
	case "terms":
		s.Config.Server.Branding.Content.Terms = ""
	case "help":
		s.Config.Server.Pages.Help.Content = ""
	default:
		s.configMu.Unlock()
		s.renderPrivatePageError(w, r, http.StatusNotFound)
		return
	}
	err := s.Config.Validate()
	if err == nil {
		err = config.Save(s.Config, s.ConfigPath)
	}
	if err != nil {
		*s.Config = previous
	}
	s.configMu.Unlock()
	if err != nil {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
		return
	}
	s.auditPrivacyEvent("pages.content_reset", map[string]any{"page": page})
	writeUserJSON(w, http.StatusOK, map[string]any{"ok": true})
}

var helpAdminPageTemplate = template.Must(template.New("help-admin-page").Parse(`<form class="stack" method="post" action="{{.Action}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="help-content">{{index .Labels "help_markdown"}}</label><textarea class="input" id="help-content" name="content" rows="18">{{.Content}}</textarea><p><a href="{{.Preview}}" target="_blank" rel="noopener">{{index .Labels "preview_public_page"}}</a></p><button class="btn btn-primary" type="submit" data-loading-text="{{$.Loading}}">{{index .Labels "save_page_settings"}}</button></form>`))

func (s *Server) handleHelpAdminPage(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		if !sameOriginPageRequest(r) || r.ParseForm() != nil || !validPreferenceCSRF(r) {
			http.Error(w, serverAdminText(r, "admin.legacy.errors.page_settings_security"), http.StatusForbidden)
			return
		}
		s.configMu.Lock()
		previous := *s.Config
		s.Config.Server.Pages.Help.Content = r.FormValue("content")
		err := s.Config.Validate()
		if err == nil {
			err = config.Save(s.Config, s.ConfigPath)
		}
		if err != nil {
			*s.Config = previous
		}
		s.configMu.Unlock()
		if err != nil {
			http.Error(w, serverAdminText(r, "admin.legacy.errors.page_settings_invalid"), http.StatusBadRequest)
			return
		}
		s.auditPrivacyEvent("pages.help_updated", map[string]any{"source": "admin_web"})
		http.Redirect(w, r, prefixPagePath(requestPathPrefix(r), "/server/"+configuredAdminPath(s.Config)+"/pages/help?saved=1"), http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, serverAdminText(r, "errors.http_405_message"), http.StatusMethodNotAllowed)
		return
	}
	csrf := s.issuePreferenceCSRF(w, r)
	s.configMu.RLock()
	content := s.Config.Server.Pages.Help.Content
	s.configMu.RUnlock()
	var body strings.Builder
	if r.URL.Query().Get("saved") == "1" {
		body.WriteString(`<p role="status">` + html.EscapeString(serverAdminText(r, "admin.legacy.pages.help_saved")) + `</p>`)
	}
	catalog := serverAdminCatalog(r)
	if err := helpAdminPageTemplate.Execute(&body, map[string]any{"Loading": serverAdminCatalog(r).T("common.loading", nil), "CSRF": csrf, "Content": content, "Action": r.URL.Path, "Preview": prefixPagePath(requestPathPrefix(r), "/server/help"), "Labels": serverAdminLabels(r, "admin.legacy.pages", "help_markdown", "preview_public_page", "save_page_settings")}); err != nil {
		http.Error(w, serverAdminCatalog(r).T("errors.http_500_message", nil), http.StatusInternalServerError)
		return
	}
	s.AdminHandler.RenderContentPage(w, r, catalog.T("admin.legacy.pages.title", nil), catalog.T("admin.legacy.pages.description", nil), body.String())
}
