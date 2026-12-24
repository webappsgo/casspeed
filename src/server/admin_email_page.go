package server

import (
	"errors"
	"html/template"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type adminEmailTemplateRow struct {
	Name     string
	Subject  string
	Custom   bool
	Selected bool
	EditURL  string
}

type adminEmailPageData struct {
	Path         string
	CSRF         string
	Rows         []adminEmailTemplateRow
	Name         string
	Subject      string
	Body         string
	To           string
	Preview      *adminEmailTemplate
	Status       string
	Error        string
	Variables    []string
	SMTPReady    bool
	Custom       bool
	SMTPURL      string
	ConfirmReset bool
	Title        string
	Description  string
	EditTitle    string
	Labels       map[string]string
}

var adminEmailPageTemplate = template.Must(template.New("admin-email-templates").Parse(`
<section class="admin-email-templates" aria-labelledby="email-templates-title">
  <h2 id="email-templates-title">{{index .Labels "templates_heading"}}</h2>
  <p>{{index .Labels "introduction"}}</p>
  {{if .Status}}<p role="status">{{.Status}}</p>{{end}}
  {{if .Error}}<p role="alert">{{.Error}}</p>{{end}}
  <p>{{if .SMTPReady}}{{index .Labels "smtp_configured"}}{{else}}{{index .Labels "smtp_unavailable"}} <a href="{{.SMTPURL}}">{{index .Labels "configure_smtp"}}</a>.{{end}}</p>
  <div class="table-wrapper">
    <table class="data-table">
      <caption>{{index .Labels "templates_heading"}}</caption>
      <thead><tr><th scope="col">{{index .Labels "col_name"}}</th><th scope="col">{{index .Labels "col_status"}}</th><th scope="col">{{index .Labels "col_subject"}}</th><th scope="col">{{index .Labels "col_action"}}</th></tr></thead>
      <tbody>{{range .Rows}}
        <tr><th scope="row">{{.Name}}</th><td>{{if .Custom}}{{index $.Labels "custom"}}{{else}}{{index $.Labels "default"}}{{end}}</td><td class="long-string">{{.Subject}}</td><td><a class="btn btn-secondary" href="{{.EditURL}}">{{if .Selected}}{{index $.Labels "editing"}}{{else}}{{index $.Labels "edit"}}{{end}}</a></td></tr>
      {{end}}</tbody>
    </table>
  </div>
  {{if .Name}}
  <section aria-labelledby="template-editor-title">
    <h2 id="template-editor-title">{{.EditTitle}}</h2>
    <p>{{if .Custom}}{{index .Labels "edit_custom_lead"}}{{else}}{{index .Labels "edit_default_lead"}}{{end}}</p>
    <form class="stack" method="post" action="{{.Path}}">
      <input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="name" value="{{.Name}}"><input type="hidden" name="action" value="save">
      <label for="template-subject">{{index .Labels "subject"}}</label><input class="input" id="template-subject" name="subject" value="{{.Subject}}" maxlength="998" required>
      <label for="template-body">{{index .Labels "body"}}</label><textarea class="input" id="template-body" name="body" rows="18" spellcheck="false" autocapitalize="off" required>{{.Body}}</textarea>
      <button class="btn btn-primary" type="submit" data-loading-text="{{index $.Labels "loading"}}">{{index .Labels "save"}}</button>
    </form>
    <aside aria-labelledby="template-variables-title">
      <h3 id="template-variables-title">{{index .Labels "variables_heading"}}</h3>
      <ul>{{range .Variables}}<li><code>{{.}}</code></li>{{end}}</ul>
    </aside>
    <form class="stack" method="post" action="{{.Path}}">
      <input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="name" value="{{.Name}}"><input type="hidden" name="subject" value="{{.Subject}}"><input type="hidden" name="body" value="{{.Body}}">
      <label for="preview-to">{{index .Labels "preview_recipient"}}</label><input class="input" id="preview-to" name="to" type="email" autocomplete="email" value="{{.To}}">
      <button class="btn btn-secondary" name="action" value="preview" type="submit" data-loading-text="{{index $.Labels "loading"}}">{{index .Labels "preview_button"}}</button>
    </form>
    {{if .Preview}}<section aria-labelledby="preview-title"><h3 id="preview-title">{{index .Labels "preview_heading"}}</h3><p><strong>{{index .Labels "preview_subject"}}</strong> {{.Preview.Subject}}</p><pre class="long-string">{{.Preview.Body}}</pre></section>{{end}}
    <form class="stack" method="post" action="{{.Path}}">
      <input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="name" value="{{.Name}}"><input type="hidden" name="subject" value="{{.Subject}}"><input type="hidden" name="body" value="{{.Body}}">
      <label for="test-to">{{index .Labels "test_email_heading"}}</label><input class="input" id="test-to" name="to" type="email" autocomplete="email" aria-describedby="test-email-help" value="{{.To}}" required>
      <p id="test-email-help">{{index .Labels "test_email_help"}}</p>
      <button class="btn btn-secondary" name="action" value="test" type="submit" {{if not .SMTPReady}}disabled{{end}} data-loading-text="{{index $.Labels "loading"}}">{{index .Labels "send_test"}}</button>
    </form>
    {{if .ConfirmReset}}<section aria-labelledby="confirm-reset-title"><h3 id="confirm-reset-title">{{index .Labels "reset_confirm_heading"}}</h3><p>{{index .Labels "reset_confirm_copy"}}</p><form class="stack" method="post" action="{{.Path}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="name" value="{{.Name}}"><input type="hidden" name="confirm_reset" value="yes"><button class="btn btn-danger" name="action" value="reset" type="submit" data-loading-text="{{index $.Labels "loading"}}">{{index .Labels "confirm_reset"}}</button></form><p><a class="btn btn-secondary" href="{{.Path}}?name={{.Name}}">{{index .Labels "cancel"}}</a></p></section>
    {{else}}<form class="stack" method="post" action="{{.Path}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="name" value="{{.Name}}"><button class="btn btn-secondary" name="action" value="reset" type="submit" data-loading-text="{{index $.Labels "loading"}}">{{index .Labels "reset_button"}}</button></form>{{end}}
  </section>
  {{end}}
</section>`))

// handleAdminEmailTemplatesPage renders and processes the session-authenticated email template editor.
func (s *Server) handleAdminEmailTemplatesPage(w http.ResponseWriter, r *http.Request) {
	catalog := serverAdminCatalog(r)
	basePath := prefixPagePath(requestPathPrefix(r), "/server/"+configuredAdminPath(s.Config)+"/email/templates")
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, catalog.T("admin.email_templates.method_not_allowed", nil), http.StatusMethodNotAllowed)
		return
	}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		if !sameOriginPageRequest(r) || r.ParseForm() != nil || !validPreferenceCSRF(r) {
			http.Error(w, catalog.T("admin.email_templates.invalid_request", nil), http.StatusForbidden)
			return
		}
		name := strings.TrimSpace(r.FormValue("name"))
		if !emailTemplateNamePattern.MatchString(name) {
			http.Error(w, catalog.T("admin.email_templates.unknown_template", nil), http.StatusNotFound)
			return
		}
		if _, ok := defaultAdminEmailTemplates[name]; !ok {
			http.Error(w, catalog.T("admin.email_templates.unknown_template", nil), http.StatusNotFound)
			return
		}
		value := adminEmailTemplate{Subject: r.FormValue("subject"), Body: r.FormValue("body")}
		switch r.FormValue("action") {
		case "save":
			if err := validateAdminEmailTemplate(name, value); err != nil {
				s.renderAdminEmailTemplatesPage(w, r, basePath, name, value, nil, "", adminEmailValidationMessage(catalog, err))
				return
			}
			if err := s.saveAdminEmailTemplate(name, value); err != nil {
				s.renderAdminEmailTemplatesPage(w, r, basePath, name, value, nil, "", catalog.T("admin.email_templates.save_failed", nil))
				return
			}
			http.Redirect(w, r, basePath+"?name="+name+"&saved=1", http.StatusSeeOther)
		case "reset":
			if r.FormValue("confirm_reset") != "yes" {
				current, err := s.loadAdminEmailTemplate(name)
				if err != nil {
					current = defaultAdminEmailTemplates[name]
				}
				s.renderAdminEmailTemplatesPage(w, r, basePath, name, current, nil, "confirm-reset", "")
				return
			}
			if err := os.Remove(s.adminEmailTemplatePath(name)); err != nil && !errors.Is(err, os.ErrNotExist) {
				s.renderAdminEmailTemplatesPage(w, r, basePath, name, value, nil, "", catalog.T("admin.email_templates.reset_failed", nil))
				return
			}
			http.Redirect(w, r, basePath+"?name="+name+"&reset=1", http.StatusSeeOther)
		case "preview":
			if err := validateAdminEmailTemplate(name, value); err != nil {
				s.renderAdminEmailTemplatesPage(w, r, basePath, name, value, nil, "", adminEmailValidationMessage(catalog, err))
				return
			}
			to := r.FormValue("to")
			if !validEmailAddress(to) {
				to = "user@example.com"
			}
			data := s.emailSampleData(to)
			preview := &adminEmailTemplate{Subject: renderAdminEmailText(value.Subject, data), Body: renderAdminEmailText(value.Body, data)}
			s.renderAdminEmailTemplatesPage(w, r, basePath, name, value, preview, "", "")
		case "test":
			if err := validateAdminEmailTemplate(name, value); err != nil {
				s.renderAdminEmailTemplatesPage(w, r, basePath, name, value, nil, "", adminEmailValidationMessage(catalog, err))
				return
			}
			to := strings.TrimSpace(r.FormValue("to"))
			if !validEmailAddress(to) {
				s.renderAdminEmailTemplatesPage(w, r, basePath, name, value, nil, "", catalog.T("admin.email_templates.invalid_recipient", nil))
				return
			}
			s.configMu.RLock()
			service := s.EmailService
			s.configMu.RUnlock()
			if service == nil || !service.Available() {
				s.renderAdminEmailTemplatesPage(w, r, basePath, name, value, nil, "", catalog.T("admin.email_templates.smtp_required", nil))
				return
			}
			data := s.emailSampleData(to)
			subject := "[TEST] " + renderAdminEmailText(value.Subject, data)
			if err := service.SendMessage(to, "", subject, renderAdminEmailText(value.Body, data)); err != nil {
				s.renderAdminEmailTemplatesPage(w, r, basePath, name, value, nil, "", catalog.T("admin.email_templates.test_failed", nil))
				return
			}
			if s.Logger != nil && s.Logger.Audit != nil {
				s.Logger.Audit.Printf("email.test_sent template=%s recipient=%s", name, to)
			}
			http.Redirect(w, r, basePath+"?name="+name+"&tested=1", http.StatusSeeOther)
		default:
			http.Error(w, catalog.T("admin.email_templates.unknown_action", nil), http.StatusBadRequest)
		}
		return
	}
	name := strings.TrimSpace(r.URL.Query().Get("name"))
	status := ""
	switch r.URL.Query().Get("saved") {
	case "1":
		status = catalog.T("admin.email_templates.saved", nil)
	}
	if r.URL.Query().Get("reset") == "1" {
		status = catalog.T("admin.email_templates.reset", nil)
	}
	if r.URL.Query().Get("tested") == "1" {
		status = catalog.T("admin.email_templates.test_sent", nil)
	}
	var value adminEmailTemplate
	if name != "" {
		if _, ok := defaultAdminEmailTemplates[name]; !ok {
			s.renderPrivatePageError(w, r, http.StatusNotFound)
			return
		}
		loaded, err := s.loadAdminEmailTemplate(name)
		if err != nil {
			http.Error(w, catalog.T("admin.email_templates.load_failed", nil), http.StatusInternalServerError)
			return
		}
		value = loaded
	}
	s.renderAdminEmailTemplatesPage(w, r, basePath, name, value, nil, status, "")
}

func (s *Server) renderAdminEmailTemplatesPage(w http.ResponseWriter, r *http.Request, basePath, name string, value adminEmailTemplate, preview *adminEmailTemplate, status, pageError string) {
	catalog := serverAdminCatalog(r)
	csrf := s.issuePreferenceCSRF(w, r)
	s.configMu.RLock()
	service := s.EmailService
	s.configMu.RUnlock()
	names := make([]string, 0, len(defaultAdminEmailTemplates))
	for templateName := range defaultAdminEmailTemplates {
		names = append(names, templateName)
	}
	sort.Strings(names)
	rows := make([]adminEmailTemplateRow, 0, len(names))
	for _, templateName := range names {
		_, err := os.Stat(s.adminEmailTemplatePath(templateName))
		current := defaultAdminEmailTemplates[templateName]
		if custom, loadErr := s.loadAdminEmailTemplate(templateName); loadErr == nil && err == nil {
			current = custom
		}
		rows = append(rows, adminEmailTemplateRow{Name: templateName, Subject: current.Subject, Custom: err == nil, Selected: templateName == name, EditURL: basePath + "?name=" + templateName})
	}
	s.configMu.RLock()
	to := strings.TrimSpace(s.Config.Server.Admin.Email)
	s.configMu.RUnlock()
	if to == "" {
		s.configMu.RLock()
		to = strings.TrimSpace(s.Config.Server.Admin.Email)
		s.configMu.RUnlock()
	}
	_, statErr := os.Stat(s.adminEmailTemplatePath(name))
	labels := serverAdminLabels(r, "admin.email_templates", "introduction", "smtp_configured", "smtp_unavailable", "configure_smtp", "templates_heading", "col_name", "col_status", "col_subject", "col_action", "custom", "default", "editing", "edit", "edit_custom_lead", "edit_default_lead", "subject", "body", "save", "variables_heading", "preview_recipient", "preview_button", "preview_heading", "preview_subject", "test_email_heading", "test_email_help", "send_test", "reset_confirm_heading", "reset_confirm_copy", "confirm_reset", "cancel", "reset_button")
	labels["loading"] = catalog.T("common.loading", nil)
	data := adminEmailPageData{
		Path: basePath, CSRF: csrf, Rows: rows, Name: name, Subject: value.Subject, Body: value.Body, To: to, Preview: preview,
		Status: status, Error: pageError, Variables: emailPageVariableNames(), SMTPReady: service != nil && service.Available(),
		SMTPURL: prefixPagePath(requestPathPrefix(r), "/server/"+configuredAdminPath(s.Config)+"/email"), ConfirmReset: status == "confirm-reset",
		Custom: name != "" && statErr == nil, Title: catalog.T("admin.email_templates.title", nil),
		Description: catalog.T("admin.email_templates.description", nil),
		EditTitle:   catalog.T("admin.email_templates.edit_title", map[string]string{"name": name}), Labels: labels,
	}
	if data.ConfirmReset {
		data.Status = ""
	}
	content := executeTemplate(adminEmailPageTemplate, data)
	s.AdminHandler.RenderContentPage(w, r, data.Title, data.Description, content)
}

func adminEmailValidationMessage(catalog interface {
	T(string, map[string]string) string
}, err error) string {
	if err == nil {
		return ""
	}
	message := err.Error()
	key := "invalid_template"
	values := map[string]string(nil)
	switch {
	case message == "subject cannot be empty":
		key = "subject_required"
	case message == "body cannot be empty":
		key = "body_required"
	case message == "invalid template variable syntax":
		key = "invalid_variable_syntax"
	case strings.HasPrefix(message, "unknown variable: {"):
		key = "unknown_variable"
		values = map[string]string{"variable": strings.TrimSuffix(strings.TrimPrefix(message, "unknown variable: {"), "}")}
	case message == "account emails must include {recipient_email}":
		key = "account_email_required"
	case strings.HasPrefix(message, "breach notification template must include {"):
		key = "breach_variable_required"
		values = map[string]string{"variable": strings.TrimSuffix(strings.TrimPrefix(message, "breach notification template must include {"), "}")}
	case message == "subject cannot contain line breaks":
		key = "subject_line_breaks"
	}
	return catalog.T("admin.email_templates."+key, values)
}

func (s *Server) saveAdminEmailTemplate(name string, value adminEmailTemplate) error {
	if s.ConfigPath == "" {
		return errors.New("configuration directory is unavailable")
	}
	path := s.adminEmailTemplatePath(name)
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0700); err != nil {
		return err
	}
	if err := os.Chmod(directory, 0700); err != nil {
		return err
	}
	data := []byte("Subject: " + value.Subject + "\n---\n" + value.Body + "\n")
	temporary, err := os.CreateTemp(directory, ".email-template-*")
	if err != nil {
		return err
	}
	temporaryName := temporary.Name()
	if err = temporary.Chmod(0600); err == nil {
		_, err = temporary.Write(data)
	}
	if err == nil {
		err = temporary.Sync()
	}
	closeErr := temporary.Close()
	if err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(temporaryName, path)
	}
	if err != nil {
		_ = os.Remove(temporaryName)
	}
	return err
}

func emailPageVariableNames() []string {
	variables := make([]string, 0, len(allowedEmailVariables))
	for name := range allowedEmailVariables {
		variables = append(variables, "{"+name+"}")
	}
	sort.Strings(variables)
	return variables
}
