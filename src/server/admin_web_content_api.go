package server

import (
	"fmt"
	"html/template"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/config"
)

var announcementBannersTemplate = template.Must(template.New("site-announcements").Parse(`{{range .}}<div class="site-banner site-banner-{{.Type}}" role="{{.Role}}" data-announcement-id="{{.ID}}"><span class="site-banner-icon" aria-hidden="true">{{.Icon}}</span><span class="site-banner-text">{{if .Title}}<strong>{{.Title}}</strong> {{end}}{{.Message}}</span>{{if .Dismissible}}<form method="post" action="{{.Action}}" class="site-banner-dismiss"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="id" value="{{.ID}}"><button class="site-banner-close" type="submit" aria-label="{{.Dismiss}}" data-loading-text="{{.Loading}}">&times;</button></form>{{end}}</div>{{end}}`))

type announcementBanner struct {
	ID          string
	Type        string
	Role        string
	Icon        string
	Title       string
	Message     string
	Dismissible bool
	Action      string
	CSRF        string
	Dismiss     string
	Loading     string
}

func (s *Server) renderSiteAnnouncements(r *http.Request, csrf, dismiss string) template.HTML {
	if s.Config == nil {
		return ""
	}
	s.configMu.RLock()
	settings := s.Config.Web.Announcements
	s.configMu.RUnlock()
	if !settings.Enabled || len(settings.Messages) == 0 {
		return ""
	}
	dismissed := make(map[string]struct{})
	if cookie, err := r.Cookie("dismissed_announcements"); err == nil {
		for _, id := range strings.Split(cookie.Value, ",") {
			if announcementIDPattern.MatchString(id) {
				dismissed[id] = struct{}{}
			}
		}
	}
	now := time.Now().UTC()
	active := make([]announcementBanner, 0, len(settings.Messages))
	for _, message := range settings.Messages {
		if _, exists := dismissed[message.ID]; exists {
			continue
		}
		if message.Start != "" {
			start, err := time.Parse(time.RFC3339, message.Start)
			if err != nil || now.Before(start) {
				continue
			}
		}
		if message.End != "" {
			end, err := time.Parse(time.RFC3339, message.End)
			if err != nil || !now.Before(end) {
				continue
			}
		}
		role := "status"
		icon := "ℹ"
		if message.Type == "warning" || message.Type == "error" {
			role = "alert"
		}
		switch message.Type {
		case "warning":
			icon = "⚠"
		case "error":
			icon = "×"
		case "success":
			icon = "✓"
		}
		active = append(active, announcementBanner{ID: message.ID, Type: message.Type, Role: role, Icon: icon, Title: message.Title, Message: message.Message, Dismissible: message.Dismissible, Action: prefixPagePath(requestPathPrefix(r), "/server/announcements/dismiss"), CSRF: csrf, Dismiss: dismiss, Loading: serverAdminCatalog(r).T("common.loading", nil)})
	}
	var output strings.Builder
	if err := announcementBannersTemplate.Execute(&output, active); err != nil {
		return ""
	}
	return template.HTML(output.String())
}

func (s *Server) handleAdminFooterAPI(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.configMu.RLock()
		html := s.Config.Server.Branding.Content.Footer
		s.configMu.RUnlock()
		sanitized := SanitizeFooterHTML(html)
		writeUserJSON(w, http.StatusOK, map[string]any{"html": html, "sanitized_preview": sanitized, "rendered_preview": sanitized})
	case http.MethodPatch:
		var input struct {
			HTML *string `json:"html"`
		}
		if err := decodeSetupJSON(w, r, &input); err != nil || input.HTML == nil {
			writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": localizedHTTPMessage(r, http.StatusUnprocessableEntity)})
			return
		}
		sanitized, err := ValidateFooterHTML(*input.HTML)
		if err != nil {
			writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": localizedHTTPMessage(r, http.StatusUnprocessableEntity)})
			return
		}
		s.configMu.Lock()
		previous := *s.Config
		s.Config.Server.Branding.Content.Footer = *input.HTML
		if err := s.saveWebContentConfigLocked(); err != nil {
			*s.Config = previous
			s.configMu.Unlock()
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		s.configMu.Unlock()
		if strings.TrimSpace(*input.HTML) != "" && *input.HTML != sanitized && s.Logger != nil && s.Logger.Server != nil {
			s.Logger.Server.Printf("WARN: branding.content.footer was sanitized")
		}
		if s.Logger != nil {
			s.Logger.AuditLog("config.updated", map[string]any{"section": "footer"})
		}
		writeUserJSON(w, http.StatusOK, map[string]any{"html": *input.HTML, "sanitized_preview": sanitized, "rendered_preview": sanitized})
	default:
		w.Header().Set("Allow", "GET, PATCH")
		writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": localizedHTTPMessage(r, http.StatusMethodNotAllowed)})
	}
}

func (s *Server) handleAdminAnnouncementsAPI(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.configMu.RLock()
		announcements := s.Config.Web.Announcements
		s.configMu.RUnlock()
		if announcements.Messages == nil {
			announcements.Messages = []config.WebAnnouncement{}
		}
		writeUserJSON(w, http.StatusOK, map[string]any{"web": map[string]any{"announcements": announcements}})
	case http.MethodPatch:
		var input struct {
			Web struct {
				Announcements *config.WebAnnouncementsConfig `json:"announcements"`
			} `json:"web"`
		}
		if err := decodeSetupJSON(w, r, &input); err != nil || input.Web.Announcements == nil {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"error": localizedHTTPMessage(r, http.StatusBadRequest)})
			return
		}
		if err := validateAnnouncements(input.Web.Announcements.Messages); err != nil {
			writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": localizedHTTPMessage(r, http.StatusUnprocessableEntity)})
			return
		}
		if input.Web.Announcements.Messages == nil {
			input.Web.Announcements.Messages = []config.WebAnnouncement{}
		}
		s.configMu.Lock()
		previous := *s.Config
		s.Config.Web.Announcements = *input.Web.Announcements
		if err := s.saveWebContentConfigLocked(); err != nil {
			*s.Config = previous
			s.configMu.Unlock()
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		s.configMu.Unlock()
		if s.Logger != nil {
			s.Logger.AuditLog("config.updated", map[string]any{"section": "announcements"})
		}
		writeUserJSON(w, http.StatusOK, map[string]any{"web": map[string]any{"announcements": input.Web.Announcements}})
	default:
		w.Header().Set("Allow", "GET, PATCH")
		writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": localizedHTTPMessage(r, http.StatusMethodNotAllowed)})
	}
}

func validateAnnouncements(messages []config.WebAnnouncement) error {
	seen := make(map[string]struct{}, len(messages))
	validTypes := map[string]struct{}{"warning": {}, "info": {}, "error": {}, "success": {}}
	for index, message := range messages {
		if !announcementIDPattern.MatchString(message.ID) {
			return fmt.Errorf("message %d has an invalid id", index)
		}
		if _, exists := seen[message.ID]; exists {
			return fmt.Errorf("message %d has a duplicate id", index)
		}
		seen[message.ID] = struct{}{}
		if _, exists := validTypes[message.Type]; !exists {
			return fmt.Errorf("message %d has an invalid type", index)
		}
		var start, end time.Time
		var err error
		start, err = time.Parse(time.RFC3339, message.Start)
		if err != nil {
			return fmt.Errorf("message %d start must be ISO 8601", index)
		}
		if _, offset := start.Zone(); offset != 0 {
			return fmt.Errorf("message %d start must use UTC", index)
		}
		end, err = time.Parse(time.RFC3339, message.End)
		if err != nil {
			return fmt.Errorf("message %d end must be ISO 8601", index)
		}
		if _, offset := end.Zone(); offset != 0 {
			return fmt.Errorf("message %d end must use UTC", index)
		}
		if !end.After(start) {
			return fmt.Errorf("message %d end must be after start", index)
		}
	}
	return nil
}

func (s *Server) saveWebContentConfigLocked() error {
	if s.ConfigPath == "" {
		return fmt.Errorf("configuration path is unavailable")
	}
	if err := s.Config.Validate(); err != nil {
		return err
	}
	return config.Save(s.Config, filepath.Clean(s.ConfigPath))
}
