package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/server/store"
	"github.com/go-chi/chi/v5"
)

var complianceBreachesTemplate = template.Must(template.New("compliance-breaches").Parse(`<section><h2>{{.T "active_breaches"}}</h2><ul>{{range .Breaches}}<li><a href="{{$.Base}}/{{.ID}}">{{.Summary}}</a> — {{$.T (printf "severity_%s" .Severity)}}, {{$.T (printf "status_%s" .Status)}}; {{$.T "affected_count"}}: {{.AffectedUsers}}</li>{{else}}<li>{{.T "no_breaches"}}</li>{{end}}</ul></section>
<section><h2>{{.T "breach_history"}}</h2><ul>{{range .History}}<li><a href="{{$.Base}}/{{.ID}}">{{.Summary}}</a> — {{$.T (printf "severity_%s" .Severity)}}, {{$.T (printf "status_%s" .Status)}}; {{$.T "affected_count"}}: {{.AffectedUsers}}</li>{{else}}<li>{{.T "no_breaches"}}</li>{{end}}</ul></section>
<section><h2>{{.T "report_new_breach"}}</h2><form class="stack" method="post" action="{{.Base}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label>{{.T "severity"}} <select class="input" name="severity" required><option value="critical">{{.T "severity_critical"}}</option><option value="high">{{.T "severity_high"}}</option><option value="medium">{{.T "severity_medium"}}</option><option value="low">{{.T "severity_low"}}</option></select></label><label>{{.T "type"}} <select class="input" name="type" required><option value="unauthorized_access">{{.T "type_unauthorized_access"}}</option><option value="data_exposure">{{.T "type_data_exposure"}}</option><option value="system_compromise">{{.T "type_system_compromise"}}</option><option value="policy_violation">{{.T "type_policy_violation"}}</option><option value="other">{{.T "type_other"}}</option></select></label><label>{{.T "summary"}} <input class="input" name="summary" required maxlength="500"></label><label>{{.T "description"}} <textarea class="input" name="description" required maxlength="10000"></textarea></label><label>{{.T "affected_data"}} <select class="input" name="affected_data" multiple required><option value="credentials">{{.T "category_credentials"}}</option><option value="email">{{.T "category_email"}}</option><option value="profile">{{.T "category_profile"}}</option><option value="payment">{{.T "category_payment"}}</option><option value="health">{{.T "category_health"}}</option><option value="other">{{.T "category_other"}}</option></select></label><label>{{.T "detection_method"}} <select class="input" name="detection_method" required><option value="automated">{{.T "detection_automated"}}</option><option value="manual">{{.T "detection_manual"}}</option><option value="external">{{.T "detection_external"}}</option></select></label><label>{{.T "occurred_at"}} <input class="input" type="datetime-local" name="occurred_at" required></label><label>{{.T "discovered_at"}} <input class="input" type="datetime-local" name="discovered_at" required></label><label>{{.T "affected_count"}} <input class="input" type="number" min="0" max="100000000" name="affected_count" value="0"></label><label>{{.T "containment"}} <textarea class="input" name="containment" maxlength="4000"></textarea></label><button class="btn btn-primary" type="submit" data-loading-text="{{.T "loading"}}">{{.T "report_breach"}}</button></form></section>
{{if .Breach}}<section><h2>{{.Breach.Summary}}</h2><p>{{.Breach.Description}}</p><dl><dt>{{.T "status"}}</dt><dd>{{.T (printf "status_%s" .Breach.Status)}}</dd><dt>{{.T "severity"}}</dt><dd>{{.T (printf "severity_%s" .Breach.Severity)}}</dd><dt>{{.T "occurred_at"}}</dt><dd><time>{{.Breach.OccurredAt.Format "2006-01-02T15:04:05Z07:00"}}</time></dd><dt>{{.T "discovered_at"}}</dt><dd><time>{{.Breach.DiscoveredAt.Format "2006-01-02T15:04:05Z07:00"}}</time></dd><dt>{{.T "affected_count"}}</dt><dd>{{.Breach.AffectedUsers}}</dd></dl><h3>{{.T "affected_data"}}</h3><ul>{{range .Categories}}<li>{{.}}</li>{{end}}</ul><h3>{{.T "notification_status"}}</h3><ul><li>{{.T "queued"}}: {{.Queued}}</li><li>{{.T "sent"}}: {{.Sent}}</li><li>{{.T "failed"}}: {{.Failed}}</li></ul><h3>{{.T "timeline"}}</h3><ol>{{range .Breach.Timeline}}<li><time>{{.At.Format "2006-01-02T15:04:05Z07:00"}}</time> — {{.Action}}</li>{{end}}</ol>{{if eq .Breach.Status "resolved"}}<dl><dt>{{.T "containment"}}</dt><dd>{{.Breach.Containment}}</dd><dt>{{.T "root_cause"}}</dt><dd>{{.Breach.RootCause}}</dd><dt>{{.T "remediation"}}</dt><dd>{{.Breach.Remediation}}</dd></dl>{{else}}<form class="stack" method="post" action="{{.Base}}/{{.Breach.ID}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label>{{.T "status"}} <select class="input" name="status">{{range .Statuses}}<option {{if eq . $.Breach.Status}}selected{{end}} value="{{.}}">{{$.T (printf "status_%s" .)}}</option>{{end}}</select></label><label>{{.T "containment"}} <textarea class="input" name="containment" maxlength="4000">{{.Breach.Containment}}</textarea></label><label>{{.T "root_cause"}} <textarea class="input" name="root_cause" maxlength="4000">{{.Breach.RootCause}}</textarea></label><label>{{.T "remediation"}} <textarea class="input" name="remediation" maxlength="4000">{{.Breach.Remediation}}</textarea></label><button class="btn btn-primary" type="submit" data-loading-text="{{.T "loading"}}">{{.T "save"}}</button></form>{{end}}{{range .Actions}}<form class="stack" method="post" action="{{$.Base}}/{{$.Breach.ID}}/{{.}}"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><button class="btn btn-primary" type="submit" data-loading-text="{{$.T "loading"}}">{{$.T .}}</button></form>{{end}}</section>{{end}}`))

var complianceBreachAuthorityReportForm = template.Must(template.New("breach-authority-report-form").Parse(`<section class="section-card" aria-labelledby="breach-authority-report"><h2 id="breach-authority-report">{{.StandardLabel}}</h2><form class="stack" method="get" action="{{.Action}}"><label for="breach-report-authority">{{.StandardLabel}}</label><select class="input" id="breach-report-authority" name="authority" required>{{range .Standards}}<option value="{{.}}">{{.}}</option>{{end}}</select><label for="breach-report-format">{{.FormatLabel}}</label><select class="input" id="breach-report-format" name="format"><option value="json">JSON</option><option value="md">Markdown</option></select><button class="btn btn-secondary" type="submit" data-loading-text="{{.Loading}}">{{.SubmitLabel}}</button></form></section>`))

type complianceBreachesTemplateData struct {
	Base       string
	CSRF       string
	Labels     map[string]string
	Breaches   []adminBreach
	History    []adminBreach
	Breach     *adminBreach
	Categories []string
	Statuses   []string
	Actions    []string
	Queued     int
	Sent       int
	Failed     int
	Standards  []string
}

func (data complianceBreachesTemplateData) T(key string) string {
	if label := data.Labels[key]; label != "" {
		return label
	}
	return key
}

func (s *Server) handleAdminComplianceBreachesPage(w http.ResponseWriter, r *http.Request) {
	basePath := "/server/" + configuredAdminPath(s.Config) + "/compliance/breaches"
	base := prefixPagePath(requestPathPrefix(r), basePath)
	if r.Method == http.MethodPost {
		if r.ParseForm() != nil || !sameOriginPageRequest(r) || !validPreferenceCSRF(r) {
			http.Error(w, serverAdminCatalog(r).T("errors.http_403_message", nil), http.StatusForbidden)
			return
		}
		createdID, err := s.submitComplianceBreachForm(r)
		if err != nil {
			http.Error(w, serverAdminCatalog(r).T("errors.http_400_message", nil), http.StatusUnprocessableEntity)
			return
		}
		if createdID != "" {
			http.Redirect(w, r, base+"/"+createdID, http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, base, http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, serverAdminCatalog(r).T("errors.http_405_message", nil), http.StatusMethodNotAllowed)
		return
	}
	csrf := s.issuePreferenceCSRF(w, r)
	complianceFileMu.Lock()
	data, err := s.loadAdminBreaches()
	complianceFileMu.Unlock()
	if err != nil {
		http.Error(w, serverAdminCatalog(r).T("errors.http_500_message", nil), http.StatusInternalServerError)
		return
	}
	labels := serverAdminLabels(r, "admin.compliance", "title", "active_breaches", "breach_history", "no_breaches", "report_new_breach", "severity", "type", "summary", "description", "affected_data", "detection_method", "occurred_at", "discovered_at", "affected_count", "containment", "root_cause", "remediation", "report_breach", "status", "save", "notification_status", "queued", "sent", "failed", "category_credentials", "category_email", "category_profile", "category_payment", "category_health", "category_other", "timeline", "investigate", "contain", "notify", "resolve", "report_standard", "report_format", "generate_report", "severity_critical", "severity_high", "severity_medium", "severity_low", "status_detected", "status_investigating", "status_contained", "status_notifying", "status_remediated", "status_resolved", "type_unauthorized_access", "type_data_exposure", "type_system_compromise", "type_policy_violation", "type_other", "detection_automated", "detection_manual", "detection_external", "loading")
	labels["loading"] = serverAdminText(r, "common.loading")
	breachID := chi.URLParam(r, "breach_id")
	if breachID == "" {
		parts := strings.Split(strings.Trim(strings.TrimPrefix(r.URL.Path, basePath), "/"), "/")
		if len(parts) > 0 && parts[0] != "" {
			breachID = parts[0]
		}
	}
	var selected *adminBreach
	for index := range data.Breaches {
		if data.Breaches[index].ID == breachID {
			selected = &data.Breaches[index]
			break
		}
	}
	if breachID != "" && selected == nil {
		s.renderPrivatePageError(w, r, http.StatusNotFound)
		return
	}
	if selected != nil && strings.HasSuffix(strings.TrimSuffix(r.URL.Path, "/"), "/report") {
		s.writeBreachAuthorityReport(w, r, *selected)
		return
	}
	activeBreaches := make([]adminBreach, 0, len(data.Breaches))
	history := make([]adminBreach, 0)
	for _, breach := range data.Breaches {
		if breach.Status == "resolved" {
			history = append(history, breach)
		} else {
			activeBreaches = append(activeBreaches, breach)
		}
	}
	categoryCounts := map[string]int{"queued": 0, "sent": 0, "failed": 0}
	var categories []string
	if selected != nil {
		categories = append(categories, selected.AffectedData...)
		for index, category := range categories {
			if translated := labels["category_"+strings.ToLower(category)]; translated != "" {
				categories[index] = translated
			}
		}
		notifications, ok := s.Store.(store.BreachNotificationStore)
		if !ok {
			http.Error(w, serverAdminCatalog(r).T("errors.http_503_message", nil), http.StatusServiceUnavailable)
			return
		}
		counts, countErr := notifications.CountBreachNotifications(r.Context(), selected.ID)
		if countErr != nil {
			http.Error(w, serverAdminCatalog(r).T("errors.http_503_message", nil), http.StatusServiceUnavailable)
			return
		}
		categoryCounts = counts
	}
	sort.Strings(categories)
	queued, sent, failed := categoryCounts["queued"], categoryCounts["sent"], categoryCounts["failed"]
	standards := make([]string, 0)
	for _, standard := range s.complianceStandards() {
		if standard.Enabled {
			standards = append(standards, standard.ID)
		}
	}
	content := executeTemplate(complianceBreachesTemplate, complianceBreachesTemplateData{Base: base, CSRF: csrf, Labels: labels, Breaches: activeBreaches, History: history, Breach: selected, Categories: categories, Queued: queued, Sent: sent, Failed: failed, Standards: standards, Statuses: []string{"detected", "investigating", "contained", "notifying", "remediated", "resolved"}, Actions: []string{"investigate", "contain", "notify", "resolve"}})
	if selected != nil && len(standards) > 0 {
		content += executeTemplate(complianceBreachAuthorityReportForm, map[string]any{
			"Action": base + "/" + selected.ID + "/report", "Standards": standards,
			"StandardLabel": labels["report_standard"], "FormatLabel": labels["report_format"], "SubmitLabel": labels["generate_report"], "Loading": labels["loading"],
		})
	}
	title := labels["title"]
	s.AdminHandler.RenderContentPage(w, r, title, title, content)
}

func (s *Server) submitComplianceBreachForm(r *http.Request) (string, error) {
	formPath := strings.TrimSuffix(r.URL.Path, "/")
	base := strings.TrimSuffix(configuredAdminAPIPath(s.Config), "/") + "/compliance/breaches"
	var payload map[string]any
	var target string
	pageBase := "/server/" + configuredAdminPath(s.Config) + "/compliance/breaches"
	if formPath == pageBase {
		occurred, err := time.ParseInLocation("2006-01-02T15:04", r.FormValue("occurred_at"), time.UTC)
		if err != nil {
			return "", err
		}
		discovered, err := time.ParseInLocation("2006-01-02T15:04", r.FormValue("discovered_at"), time.UTC)
		if err != nil {
			return "", err
		}
		affectedCount, err := strconv.Atoi(r.FormValue("affected_count"))
		if err != nil {
			return "", err
		}
		payload = map[string]any{"occurred_at": occurred.Format(time.RFC3339), "discovered_at": discovered.Format(time.RFC3339), "severity": r.FormValue("severity"), "type": r.FormValue("type"), "summary": r.FormValue("summary"), "description": r.FormValue("description"), "affected_data": r.Form["affected_data"], "affected_count": affectedCount, "detection_method": r.FormValue("detection_method"), "containment": r.FormValue("containment")}
		target = base
	} else {
		id := chi.URLParam(r, "breach_id")
		if id == "" {
			parts := strings.Split(strings.Trim(strings.TrimPrefix(formPath, pageBase), "/"), "/")
			if len(parts) > 0 {
				id = parts[0]
			}
		}
		if id == "" {
			return "", http.ErrMissingFile
		}
		target = base + "/" + id
		if action := strings.TrimPrefix(strings.TrimPrefix(formPath, pageBase+"/"+id), "/"); action != "" {
			target += "/" + action
			payload = map[string]any{}
		} else {
			payload = map[string]any{"status": r.FormValue("status"), "containment": r.FormValue("containment"), "root_cause": r.FormValue("root_cause"), "remediation": r.FormValue("remediation")}
		}
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	request := r.Clone(r.Context())
	request.Method = http.MethodPost
	if r.FormValue("status") != "" {
		request.Method = http.MethodPatch
	}
	request.URL = &url.URL{Path: target}
	request.Body = io.NopCloser(bytes.NewReader(body))
	request.ContentLength = int64(len(body))
	response := httptest.NewRecorder()
	s.handleAdminBreachesAPI(response, request)
	if response.Code < 200 || response.Code >= 300 {
		return "", fmt.Errorf("breach action failed: %d", response.Code)
	}
	if response.Code == http.StatusCreated {
		var result struct {
			Breach adminBreach `json:"breach"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil || result.Breach.ID == "" {
			return "", fmt.Errorf("created breach response did not include an id")
		}
		return result.Breach.ID, nil
	}
	return "", nil
}
