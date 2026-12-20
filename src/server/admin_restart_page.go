package server

import (
	"html/template"
	"net/http"
	"strings"

	"github.com/casapps/casspeed/src/common/i18n"
)

var adminRestartStatusTemplate = template.Must(template.New("admin-restart-status").Parse(`<section class="section-card" aria-labelledby="restart-status-title"><h2 id="restart-status-title">{{.Title}}</h2>{{if .Error}}<p class="alert alert-danger" role="alert">{{.Error}}</p>{{end}}</section>`))

func (s *Server) handleAdminServerRestartForm(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, serverAuthText(r, "errors.http_400_message"), http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8*1024)
	if err := r.ParseForm(); err != nil || !sameOriginPageRequest(r) {
		if s.SecurityReports != nil {
			s.SecurityReports.logCSRFFailure(r, "origin_mismatch")
		}
		serverAuthError(w, r, http.StatusForbidden, "auth.pages.security_csrf_failed")
		return
	}
	if !validAdminFormCSRF(r) {
		if s.SecurityReports != nil {
			s.SecurityReports.logCSRFFailure(r, "token_mismatch")
		}
		serverAuthError(w, r, http.StatusForbidden, "auth.pages.security_csrf_failed")
		return
	}
	if len(r.PostForm) != 2 || len(r.PostForm["confirm"]) != 1 || len(r.PostForm["csrf_token"]) != 1 || r.PostForm.Get("confirm") != "RESTART" {
		s.renderAdminServerRestartError(w, r, http.StatusUnprocessableEntity, "admin.restart.invalid")
		return
	}
	if failure := s.requestAdminRestart(r); failure != "" {
		status, key := http.StatusConflict, "admin.restart.no_supervisor"
		switch failure {
		case "RESTART_IN_PROGRESS":
			key = "admin.restart.already_pending"
		case "AUDIT_UNAVAILABLE":
			status, key = http.StatusServiceUnavailable, "admin.restart.unavailable"
		}
		s.renderAdminServerRestartError(w, r, status, key)
		return
	}
	adminRoot := "/server/" + configuredAdminPath(s.Config) + "/"
	http.Redirect(w, r, adminRoot+"?restart=requested", http.StatusSeeOther)
}

func (s *Server) renderAdminServerRestartError(w http.ResponseWriter, r *http.Request, status int, messageKey string) {
	language, _ := requestLanguage(r)
	catalog, err := i18n.Resolve(language)
	if err != nil {
		catalog, _ = i18n.Resolve("en")
	}
	content := new(strings.Builder)
	if err := adminRestartStatusTemplate.Execute(content, map[string]string{
		"Title": catalog.T("admin.restart.title", nil),
		"Error": catalog.T(messageKey, nil),
	}); err != nil {
		http.Error(w, serverAuthText(r, "errors.http_500_message"), http.StatusInternalServerError)
		return
	}
	if s.SecurityReports == nil {
		http.Error(w, catalog.T(messageKey, nil), status)
		return
	}
	statusWriter := &adminRestartStatusWriter{ResponseWriter: w, status: status}
	if !s.SecurityReports.renderAdminPage(statusWriter, r, catalog.T("admin.restart.title", nil), catalog.T("admin.restart.description", nil), content.String()) {
		return
	}
}

type adminRestartStatusWriter struct {
	http.ResponseWriter
	status int
	wrote  bool
}

func (w *adminRestartStatusWriter) WriteHeader(int) {
	if w.wrote {
		return
	}
	w.wrote = true
	w.ResponseWriter.WriteHeader(w.status)
}

func (w *adminRestartStatusWriter) Write(value []byte) (int, error) {
	if !w.wrote {
		w.WriteHeader(w.status)
	}
	return w.ResponseWriter.Write(value)
}
