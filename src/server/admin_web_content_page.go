package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/config"
)

var adminFooterPageTemplate = template.Must(template.New("admin-footer-page").Parse(`<form class="stack" method="post" action="{{.Path}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><div><label for="footer-html">{{index .Labels "footer_html"}}</label><textarea class="input" id="footer-html" name="html" rows="12">{{.HTML}}</textarea></div><section class="section-card"><h2>{{index .Labels "preview"}}</h2><pre><code>{{.SanitizedText}}</code></pre><div class="site-footer-custom">{{.SanitizedHTML}}</div></section><button class="btn btn-primary" type="submit" data-loading-text="{{index $.Labels "loading"}}">{{.Save}}</button></form>`))

var adminAnnouncementsPageTemplate = template.Must(template.New("admin-announcements-page").Parse(`<form class="stack" method="post" action="{{.Path}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><div><label><input type="checkbox" name="enabled" value="true" {{if .Enabled}}checked{{end}}> {{index .Labels "announcements_enabled"}}</label></div><div class="table-wrapper announcement-table-wrapper" tabindex="0" aria-label="{{index .Labels "schedule_caption"}}"><table class="data-table announcement-table"><caption>{{index .Labels "schedule_caption"}}</caption><thead><tr><th scope="col">{{index .Labels "id"}}</th><th scope="col">{{index .Labels "type"}}</th><th scope="col">{{index .Labels "title"}}</th><th scope="col">{{index .Labels "message"}}</th><th scope="col">{{index .Labels "start_utc"}}</th><th scope="col">{{index .Labels "end_utc"}}</th><th scope="col">{{index .Labels "dismissible"}}</th><th scope="col">{{index .Labels "action"}}</th></tr></thead><tbody>{{range $index, $row := .Rows}}<tr><td><label class="visually-hidden" for="announcement-id-{{$index}}">{{index $.Labels "id"}}</label><input class="input" id="announcement-id-{{$index}}" name="id" value="{{$row.ID}}"></td><td><label class="visually-hidden" for="announcement-type-{{$index}}">{{index $.Labels "type"}}</label><select class="input" id="announcement-type-{{$index}}" name="type"><option value="info" {{if eq $row.Type "info"}}selected{{end}}>{{index $.Labels "info"}}</option><option value="warning" {{if eq $row.Type "warning"}}selected{{end}}>{{index $.Labels "warning"}}</option><option value="error" {{if eq $row.Type "error"}}selected{{end}}>{{index $.Labels "error"}}</option><option value="success" {{if eq $row.Type "success"}}selected{{end}}>{{index $.Labels "success"}}</option></select></td><td><label class="visually-hidden" for="announcement-title-{{$index}}">{{index $.Labels "title"}}</label><input class="input" id="announcement-title-{{$index}}" name="title" value="{{$row.Title}}"></td><td><label class="visually-hidden" for="announcement-message-{{$index}}">{{index $.Labels "message"}}</label><textarea class="input" id="announcement-message-{{$index}}" name="message" rows="2">{{$row.Message}}</textarea></td><td><label class="visually-hidden" for="announcement-start-{{$index}}">{{index $.Labels "start_utc"}}</label><input class="input" id="announcement-start-{{$index}}" type="datetime-local" name="start" value="{{$row.StartLocal}}"></td><td><label class="visually-hidden" for="announcement-end-{{$index}}">{{index $.Labels "end_utc"}}</label><input class="input" id="announcement-end-{{$index}}" type="datetime-local" name="end" value="{{$row.EndLocal}}"></td><td><label class="visually-hidden" for="announcement-dismissible-{{$index}}">{{index $.Labels "dismissible"}}</label><select class="input" id="announcement-dismissible-{{$index}}" name="dismissible"><option value="true" {{if $row.Dismissible}}selected{{end}}>{{index $.Labels "yes"}}</option><option value="false" {{if not $row.Dismissible}}selected{{end}}>{{index $.Labels "no"}}</option></select></td><td><button class="btn btn-danger" type="button" popovertarget="announcement-delete-{{$index}}">{{index $.Labels "delete"}}</button><div id="announcement-delete-{{$index}}" popover aria-labelledby="announcement-delete-title-{{$index}}"><h3 id="announcement-delete-title-{{$index}}">{{index $.Labels "delete"}}</h3><p>{{index $.Labels "confirm_delete"}}</p><button class="btn btn-secondary" type="button" popovertarget="announcement-delete-{{$index}}" popovertargetaction="hide">{{index $.Labels "cancel"}}</button><button class="btn btn-danger" type="submit" name="delete_index" value="{{$index}}" formnovalidate data-loading-text="{{index $.Labels "loading"}}">{{index $.Labels "delete"}}</button></div></td></tr>{{end}}</tbody></table></div><div class="form-actions"><button class="btn btn-secondary" type="submit" name="add_row" value="1" formnovalidate data-loading-text="{{index $.Labels "loading"}}">{{index .Labels "add_announcement"}}</button><button class="btn btn-primary" type="submit" name="save" value="1" data-loading-text="{{index $.Labels "loading"}}">{{.Save}}</button></div></form>`))

type adminAnnouncementRow struct {
	ID          string
	Type        string
	Title       string
	Message     string
	StartLocal  string
	EndLocal    string
	Dismissible bool
}

func (s *Server) handleAdminFooterPage(w http.ResponseWriter, r *http.Request) {
	path := prefixPagePath(requestPathPrefix(r), "/server/"+configuredAdminPath(s.Config)+"/footer")
	if r.Method == http.MethodPost {
		if !sameOriginPageRequest(r) || r.ParseForm() != nil || !validPreferenceCSRF(r) {
			writeLocalizedPageHTTPError(w, r, http.StatusForbidden)
			return
		}
		body, _ := json.Marshal(map[string]string{"html": r.FormValue("html")})
		recorder := httptest.NewRecorder()
		apiRequest := r.Clone(r.Context())
		apiRequest.Method = http.MethodPatch
		apiRequest.Header = r.Header.Clone()
		apiRequest.Header.Set("Content-Type", "application/json")
		apiRequest.Body = ioNopCloser(body)
		s.handleAdminFooterAPI(recorder, apiRequest)
		if recorder.Code < 200 || recorder.Code >= 300 {
			writeLocalizedPageHTTPError(w, r, recorder.Code)
			return
		}
		http.Redirect(w, r, path+"?saved=1", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		writeLocalizedPageHTTPError(w, r, http.StatusMethodNotAllowed)
		return
	}
	csrf := s.issuePreferenceCSRF(w, r)
	s.configMu.RLock()
	html := s.Config.Server.Branding.Content.Footer
	s.configMu.RUnlock()
	sanitized := SanitizeFooterHTML(html)
	labels := serverAdminLabels(r, "admin.legacy", "footer", "save_settings", "loading")
	labels["loading"] = serverAdminText(r, "common.loading")
	webLabels := serverAdminLabels(r, "admin.legacy.web_content", "footer_html", "preview", "loading")
	webLabels["loading"] = serverAdminText(r, "common.loading")
	content := executeTemplate(adminFooterPageTemplate, map[string]any{"Path": path, "CSRF": csrf, "HTML": html, "SanitizedText": sanitized, "SanitizedHTML": template.HTML(sanitized), "Save": labels["save_settings"], "Labels": webLabels})
	if r.URL.Query().Get("saved") == "1" {
		content = `<p role="status">` + template.HTMLEscapeString(serverAdminCatalog(r).T("admin.legacy.settings_saved", nil)) + `</p>` + content
	}
	s.AdminHandler.RenderContentPage(w, r, labels["footer"], "", content)
}

func (s *Server) handleAdminAnnouncementsPage(w http.ResponseWriter, r *http.Request) {
	path := prefixPagePath(requestPathPrefix(r), "/server/"+configuredAdminPath(s.Config)+"/announcements")
	if r.Method == http.MethodPost {
		if !sameOriginPageRequest(r) || r.ParseForm() != nil || !validPreferenceCSRF(r) {
			writeLocalizedPageHTTPError(w, r, http.StatusForbidden)
			return
		}
		rows, err := announcementRowsFromForm(r)
		if err != nil {
			writeLocalizedPageHTTPError(w, r, http.StatusUnprocessableEntity)
			return
		}
		if r.FormValue("add_row") == "1" {
			rows = append(rows, adminAnnouncementRow{Type: "info"})
			s.renderAdminAnnouncementsForm(w, r, path, r.FormValue("enabled") == "true", rows, "")
			return
		}
		if value := r.FormValue("delete_index"); value != "" {
			index, parseErr := strconv.Atoi(value)
			if parseErr != nil || index < 0 || index >= len(rows) {
				writeLocalizedPageHTTPError(w, r, http.StatusBadRequest)
				return
			}
			rows = append(rows[:index], rows[index+1:]...)
		}
		messages := make([]config.WebAnnouncement, 0, len(rows))
		for _, row := range rows {
			if strings.TrimSpace(row.ID+row.Title+row.Message+row.StartLocal+row.EndLocal) == "" {
				continue
			}
			start, err := parseAnnouncementLocalTime(row.StartLocal)
			if err != nil {
				writeLocalizedPageHTTPError(w, r, http.StatusUnprocessableEntity)
				return
			}
			end, err := parseAnnouncementLocalTime(row.EndLocal)
			if err != nil {
				writeLocalizedPageHTTPError(w, r, http.StatusUnprocessableEntity)
				return
			}
			messages = append(messages, config.WebAnnouncement{ID: strings.TrimSpace(row.ID), Type: row.Type, Title: strings.TrimSpace(row.Title), Message: strings.TrimSpace(row.Message), Start: start, End: end, Dismissible: row.Dismissible})
		}
		payload, _ := json.Marshal(map[string]any{"web": map[string]any{"announcements": config.WebAnnouncementsConfig{Enabled: r.FormValue("enabled") == "true", Messages: messages}}})
		recorder := httptest.NewRecorder()
		apiRequest := r.Clone(r.Context())
		apiRequest.Method = http.MethodPatch
		apiRequest.Header = r.Header.Clone()
		apiRequest.Header.Set("Content-Type", "application/json")
		apiRequest.Body = ioNopCloser(payload)
		s.handleAdminAnnouncementsAPI(recorder, apiRequest)
		if recorder.Code < 200 || recorder.Code >= 300 {
			writeLocalizedPageHTTPError(w, r, recorder.Code)
			return
		}
		http.Redirect(w, r, path+"?saved=1", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		writeLocalizedPageHTTPError(w, r, http.StatusMethodNotAllowed)
		return
	}
	s.configMu.RLock()
	settings := s.Config.Web.Announcements
	s.configMu.RUnlock()
	rows := make([]adminAnnouncementRow, 0, len(settings.Messages)+1)
	for _, message := range settings.Messages {
		rows = append(rows, adminAnnouncementRow{ID: message.ID, Type: message.Type, Title: message.Title, Message: message.Message, StartLocal: announcementTimeInput(message.Start), EndLocal: announcementTimeInput(message.End), Dismissible: message.Dismissible})
	}
	rows = append(rows, adminAnnouncementRow{Type: "info"})
	s.renderAdminAnnouncementsForm(w, r, path, settings.Enabled, rows, r.URL.Query().Get("saved"))
}

func announcementRowsFromForm(r *http.Request) ([]adminAnnouncementRow, error) {
	ids, types, titles := r.Form["id"], r.Form["type"], r.Form["title"]
	messages, starts, ends := r.Form["message"], r.Form["start"], r.Form["end"]
	dismissible := r.Form["dismissible"]
	count := len(ids)
	if len(types) != count || len(titles) != count || len(messages) != count || len(starts) != count || len(ends) != count || len(dismissible) != count {
		return nil, fmt.Errorf("announcement form fields have inconsistent row counts")
	}
	rows := make([]adminAnnouncementRow, count)
	for i := range rows {
		rows[i] = adminAnnouncementRow{ID: ids[i], Type: types[i], Title: titles[i], Message: messages[i], StartLocal: starts[i], EndLocal: ends[i], Dismissible: dismissible[i] == "true"}
	}
	return rows, nil
}

func parseAnnouncementLocalTime(value string) (string, error) {
	parsed, err := time.ParseInLocation("2006-01-02T15:04", value, time.UTC)
	if err != nil {
		return "", fmt.Errorf("invalid UTC date and time")
	}
	return parsed.Format(time.RFC3339), nil
}

func announcementTimeInput(value string) string {
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return ""
	}
	return parsed.UTC().Format("2006-01-02T15:04")
}

func (s *Server) renderAdminAnnouncementsForm(w http.ResponseWriter, r *http.Request, path string, enabled bool, rows []adminAnnouncementRow, saved string) {
	csrf := s.issuePreferenceCSRF(w, r)
	labels := serverAdminLabels(r, "admin.legacy", "announcements", "save_settings", "settings_saved", "loading")
	labels["loading"] = serverAdminText(r, "common.loading")
	webLabels := serverAdminLabels(r, "admin.legacy.web_content", "announcements_enabled", "schedule_caption", "id", "type", "title", "message", "start_utc", "end_utc", "dismissible", "action", "info", "warning", "error", "success", "yes", "no", "delete", "cancel", "confirm_delete", "add_announcement", "description", "loading")
	webLabels["loading"] = serverAdminText(r, "common.loading")
	content := executeTemplate(adminAnnouncementsPageTemplate, map[string]any{"Path": path, "CSRF": csrf, "Enabled": enabled, "Rows": rows, "Save": labels["save_settings"], "Labels": webLabels})
	if saved == "1" {
		content = `<p role="status">` + template.HTMLEscapeString(labels["settings_saved"]) + `</p>` + content
	}
	content = `<p>` + template.HTMLEscapeString(webLabels["description"]) + `</p>` + content
	s.AdminHandler.RenderContentPage(w, r, labels["announcements"], "", content)
}

func ioNopCloser(body []byte) io.ReadCloser {
	return io.NopCloser(bytes.NewReader(body))
}
