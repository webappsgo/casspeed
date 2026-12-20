package server

import (
	"html/template"
	"net/http"
	"net/http/httptest"
)

func (s *Server) renderExternalAuthPage(w http.ResponseWriter, r *http.Request, status int, title, lead, sectionID, sectionTitle string, content template.HTML) {
	page := publicPageTemplateData{
		Title:          title,
		Lead:           lead,
		NoIndex:        true,
		ContainerClass: "container-sm",
		Sections: []renderedPageSection{{
			ID:      sectionID,
			Title:   sectionTitle,
			Content: content,
		}},
	}
	if err := s.preparePageChrome(w, r, &page); err != nil {
		s.renderPrivatePageError(w, r, http.StatusInternalServerError)
		return
	}
	response := httptest.NewRecorder()
	response.Header().Set("Content-Type", "text/html; charset=utf-8")
	response.Header().Set("X-Robots-Tag", "noindex, nofollow")
	response.WriteHeader(status)
	if err := renderPublicPage(response, r, page); err != nil {
		s.renderPrivatePageError(w, r, http.StatusInternalServerError)
		return
	}
	copyResponse(w, response)
}

func (s *Server) renderExternalAuthFailure(w http.ResponseWriter, r *http.Request, status int, apiMode bool) {
	if apiMode {
		key := "errors.http_500_message"
		switch status {
		case http.StatusBadRequest, http.StatusMethodNotAllowed:
			key = "errors.http_400_message"
		case http.StatusUnauthorized:
			key = "errors.http_401_message"
		case http.StatusForbidden:
			key = "errors.http_403_message"
		case http.StatusNotFound:
			key = "errors.http_404_message"
		case http.StatusServiceUnavailable:
			key = "errors.http_503_message"
		}
		writeUserJSON(w, status, map[string]any{"ok": false, "error": serverAdminCatalog(r).T(key, nil)})
		return
	}
	s.renderPrivatePageError(w, r, status)
}
