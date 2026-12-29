package server

import (
	"context"
	"encoding/json"
	"html/template"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/admin"
	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/server/store"
	"github.com/go-chi/chi/v5"
)

var complianceAdminPageTemplate = template.Must(template.New("compliance-admin").Parse(`
{{if .Flash}}<p role="{{.FlashRole}}">{{.Flash}}</p>{{end}}
<section class="section-card" aria-labelledby="compliance-standards-heading">
  <h2 id="compliance-standards-heading">{{index .Labels "standards"}}</h2>
  {{range .Standards}}
  <form class="admin-form" method="post" action="{{$.Path}}/standards">
    <input type="hidden" name="csrf_token" value="{{$.CSRF}}">
    <input type="hidden" name="standard" value="{{.ID}}">
    <h3>{{.PageName}} <code class="long-string">{{.ID}}</code></h3>
    <div class="form-group">
      <label for="enabled-{{.ID}}">{{index $.Labels "enabled"}}</label>
      <select class="input" id="enabled-{{.ID}}" name="enabled">
        <option value="false" {{if not .Enabled}}selected{{end}}>{{index $.Labels "no"}}</option>
        <option value="true" {{if .Enabled}}selected{{end}}>{{index $.Labels "yes"}}</option>
      </select>
    </div>
    <button class="btn btn-primary" type="submit" data-loading-text="{{index $.Labels "loading"}}">{{index $.Labels "save"}}</button>
  </form>
  {{end}}
</section>
<section class="section-card" aria-labelledby="compliance-score-heading">
  <h2 id="compliance-score-heading">{{index .Labels "score"}}</h2>
  <p>{{index .Labels "disclaimer"}}</p>
  {{range .ScoreRows}}
  <article aria-labelledby="score-{{.ID}}">
    <h3 id="score-{{.ID}}">{{.Name}}</h3>
    {{if .Enabled}}
      {{if .Score}}<p><strong>{{.Score}}%</strong></p>{{else}}<p>{{index $.Labels "not_scored"}}</p>{{end}}
      <ul>
        <li>{{index $.Labels "status_pass"}}: {{.Pass}}</li>
        <li>{{index $.Labels "status_partial"}}: {{.Partial}}</li>
        <li>{{index $.Labels "status_fail"}}: {{.Fail}}</li>
        <li>{{index $.Labels "status_not_assessed"}}: {{.NotAssessed}}</li>
      </ul>
    {{else}}
      <p>{{index $.Labels "disabled"}}</p>
    {{end}}
  </article>
  {{else}}
    <p>{{index .Labels "no_standards"}}</p>
  {{end}}
</section>
<section class="section-card" aria-labelledby="compliance-issues-heading">
  <h2 id="compliance-issues-heading">{{index .Labels "issues"}}</h2>
  <ul>
    {{range .Findings}}
    <li><strong>{{index $.StatusLabels .Severity}}</strong> <code>{{.ControlID}}</code>
      <details><summary>{{index $.Labels "finding_details"}}</summary>
        <p><strong>{{index $.Labels "requirement"}}</strong> {{.Requirement}}</p>
        <p><strong>{{index $.Labels "evidence_source"}}</strong> {{.EvidenceSource}}</p>
        <p><strong>{{index $.Labels "evidence"}}</strong> {{.Evidence}}</p>
        <p><strong>{{index $.Labels "remediation"}}</strong> {{.Remediation}}</p>
      </details>
    </li>
    {{else}}<li>{{index .Labels "no_findings"}}</li>{{end}}
  </ul>
</section>
<section class="section-card" aria-labelledby="compliance-data-requests-heading">
  <h2 id="compliance-data-requests-heading">{{index .Labels "data_requests"}}</h2>
  {{if .DataRequestsError}}<p role="alert">{{.DataRequestsError}}</p>{{else}}<p>{{index .Labels "pending_data_requests"}}: {{.DataRequests}}</p>{{end}}
</section>
<section class="section-card" aria-labelledby="compliance-breaches-heading">
  <h2 id="compliance-breaches-heading">{{index .Labels "breach_log"}}</h2>
  <div class="table-wrapper admin-table-wrap" role="region" aria-label="{{index .Labels "breach_log"}}" tabindex="0"><table class="admin-table"><caption>{{index .Labels "breach_log"}}</caption>
    <thead><tr><th scope="col">{{index .Labels "id"}}</th><th scope="col">{{index .Labels "status"}}</th><th scope="col">{{index .Labels "summary"}}</th><th scope="col">{{index .Labels "detected"}}</th></tr></thead>
    <tbody>{{range .Breaches}}<tr><td><a href="{{$.BreachPath}}/{{.ID}}"><code class="long-string">{{.ID}}</code></a></td><td>{{.Status}}</td><td><a href="{{$.BreachPath}}/{{.ID}}">{{.Summary}}</a></td><td><time>{{.DiscoveredAt}}</time></td></tr>{{else}}<tr><td colspan="4">{{index $.Labels "no_breaches"}}</td></tr>{{end}}</tbody>
  </table></div>
</section>
<section class="section-card" aria-labelledby="compliance-reports-heading">
  <h2 id="compliance-reports-heading">{{index .Labels "reports"}}</h2>
  <form class="admin-form" method="post" action="{{.Path}}/report">
    <input type="hidden" name="csrf_token" value="{{.CSRF}}">
    <div class="form-group">
      <label for="report-standard">{{index .Labels "report_standard"}}</label>
      <select class="input" id="report-standard" name="standard"><option value="">{{index .Labels "all_standards"}}</option>{{range .Standards}}<option value="{{.ID}}">{{.PageName}}</option>{{end}}</select>
    </div>
    <button class="btn btn-primary" type="submit" data-loading-text="{{index $.Labels "loading"}}">{{index .Labels "generate_report"}}</button>
  </form>
  <ul>{{range .ReportRows}}<li><a href="{{.ViewPath}}"><code class="long-string">{{.ID}}</code></a> {{if eq .Status "queued"}}{{index $.Labels "queued"}}{{else}}<time>{{.GeneratedAt}}</time> <a href="{{.DownloadPath}}">{{index $.Labels "download_json"}}</a>{{end}}</li>{{else}}<li>{{index .Labels "no_reports"}}</li>{{end}}</ul>
</section>
<section class="section-card" aria-labelledby="compliance-upcoming-heading">
  <h2 id="compliance-upcoming-heading">{{index .Labels "upcoming"}}</h2>
  <ul>{{range .Upcoming}}<li>{{.Name}} — <time>{{.NextRun}}</time></li>{{else}}<li>{{index .Labels "no_upcoming"}}</li>{{end}}</ul>
</section>`))

func (s *Server) handleAdminCompliancePage(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		if !sameOriginPageRequest(r) || r.ParseForm() != nil || !validPreferenceCSRF(r) {
			http.Error(w, serverAdminCatalog(r).T("errors.http_403_message", nil), http.StatusForbidden)
			return
		}
		switch strings.TrimSuffix(r.URL.Path, "/") {
		case "/server/" + configuredAdminPath(s.Config) + "/compliance/standards":
			s.handleComplianceStandardForm(w, r)
		case "/server/" + configuredAdminPath(s.Config) + "/compliance/report":
			s.handleComplianceReportForm(w, r)
		default:
			s.renderPrivatePageError(w, r, http.StatusNotFound)
		}
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, serverAdminCatalog(r).T("errors.http_405_message", nil), http.StatusMethodNotAllowed)
		return
	}
	if strings.Contains(r.URL.Path, "/compliance/report/") {
		s.handleComplianceReportPage(w, r)
		return
	}
	csrf := s.issuePreferenceCSRF(w, r)
	complianceFileMu.Lock()
	stored, err := s.loadAdminBreaches()
	complianceFileMu.Unlock()
	if err != nil {
		http.Error(w, serverAdminCatalog(r).T("errors.http_500_message", nil), http.StatusInternalServerError)
		return
	}
	labels := serverAdminLabels(r, "admin.compliance", "title", "description", "standards", "enabled", "no", "yes", "save", "score", "disclaimer", "not_scored", "disabled", "no_standards", "issues", "finding_details", "requirement", "evidence_source", "evidence", "remediation", "no_findings", "data_requests", "pending_data_requests", "data_requests_unavailable", "breach_log", "id", "status", "summary", "detected", "no_breaches", "reports", "report_standard", "all_standards", "generate_report", "download_json", "no_reports", "upcoming", "no_upcoming", "error_invalid_standard", "error_save_failed", "error_report_failed", "updated", "report_generated", "report_snapshot", "queued", "standard_gdpr", "standard_ccpa", "standard_hipaa", "standard_soc2", "standard_pci_dss", "standard_iso27001", "standard_fedramp", "standard_lgpd", "standard_pipeda", "standard_appi", "standard_pdpa", "status_pass", "status_partial", "status_fail", "status_operator", "status_not_applicable", "status_not_assessed", "severity_high", "severity_medium", "loading")
	labels["loading"] = serverAdminText(r, "common.loading")
	standards := s.complianceStandards()
	pageStandards := make([]map[string]any, 0, len(standards))
	scores, findings := s.complianceAssessment(standards)
	scoreRows := make([]map[string]any, 0, len(standards))
	for _, standard := range standards {
		pageName := labels["standard_"+standard.ID]
		pageStandards = append(pageStandards, map[string]any{"ID": standard.ID, "PageName": pageName, "Enabled": standard.Enabled})
		score := scores[standard.ID]
		scoreRows = append(scoreRows, map[string]any{"ID": standard.ID, "Name": pageName, "Enabled": standard.Enabled, "Score": score.Score, "Pass": score.Pass, "Partial": score.Partial, "Fail": score.Fail, "NotAssessed": score.NotAssessed})
	}
	sort.Slice(stored.Reports, func(i, j int) bool { return stored.Reports[i].GeneratedAt.After(stored.Reports[j].GeneratedAt) })
	openRequests, requestErr := 0, ""
	if requestStore, ok := s.Store.(store.UserDataRequestStore); ok {
		if count, countErr := requestStore.CountOpenUserDataRequests(r.Context()); countErr != nil {
			requestErr = "Unable to read pending data request count"
		} else {
			openRequests = count
		}
	} else {
		requestErr = "Data request status is unavailable"
	}
	upcoming := make([]map[string]any, 0)
	if s.Scheduler != nil {
		for _, task := range s.Scheduler.GetAllTasks() {
			if task.Enabled && task.NextRun.After(time.Now()) {
				upcoming = append(upcoming, map[string]any{"Name": task.Name, "NextRun": formatRequestTime(r, task.NextRun), "NextRunSort": task.NextRun.UTC().Format(time.RFC3339)})
			}
		}
	}
	sort.Slice(upcoming, func(i, j int) bool { return upcoming[i]["NextRunSort"].(string) < upcoming[j]["NextRunSort"].(string) })
	for _, item := range upcoming {
		delete(item, "NextRunSort")
	}
	base := prefixPagePath(requestPathPrefix(r), "/server/"+configuredAdminPath(s.Config)+"/compliance")
	reportRows := make([]map[string]any, 0, len(stored.Reports))
	for _, report := range stored.Reports {
		reportPath := base + "/report/" + report.ID
		reportRows = append(reportRows, map[string]any{"ID": report.ID, "Status": report.Status, "GeneratedAt": formatRequestTime(r, report.GeneratedAt), "ViewPath": reportPath, "DownloadPath": reportPath + "?download=1"})
	}
	if requestErr != "" {
		requestErr = labels["data_requests_unavailable"]
	}
	flash, flashRole := compliancePageFlash(labels, r.URL.Query())
	statusLabels := map[string]string{"pass": labels["status_pass"], "partial": labels["status_partial"], "fail": labels["status_fail"], "operator": labels["status_operator"], "not_applicable": labels["status_not_applicable"], "not_assessed": labels["status_not_assessed"], "high": labels["severity_high"], "medium": labels["severity_medium"]}
	content := executeTemplate(complianceAdminPageTemplate, map[string]any{"Path": base, "BreachPath": prefixPagePath(requestPathPrefix(r), "/server/"+configuredAdminPath(s.Config)+"/compliance/breaches"), "CSRF": csrf, "Labels": labels, "StatusLabels": statusLabels, "Standards": pageStandards, "ScoreRows": scoreRows, "Findings": findings, "Breaches": stored.Breaches, "ReportRows": reportRows, "DataRequests": openRequests, "DataRequestsError": requestErr, "Upcoming": upcoming, "Flash": flash, "FlashRole": flashRole})
	s.AdminHandler.RenderContentPage(w, r, labels["title"], labels["description"], content)
}

func compliancePageFlash(labels map[string]string, query url.Values) (string, string) {
	if value := query.Get("error"); value != "" {
		switch value {
		case "invalid_standard":
			return labels["error_invalid_standard"], "alert"
		case "save_failed":
			return labels["error_save_failed"], "alert"
		case "report_failed":
			return labels["error_report_failed"], "alert"
		}
	}
	if value := query.Get("updated"); value != "" {
		return labels["updated"] + " " + value, "status"
	}
	if value := query.Get("report"); value != "" {
		return labels["report_generated"] + " " + value, "status"
	}
	return "", "status"
}

func (s *Server) handleComplianceStandardForm(w http.ResponseWriter, r *http.Request) {
	standard := strings.TrimSpace(r.FormValue("standard"))
	enabled, err := config.ParseBool(strings.TrimSpace(r.FormValue("enabled")), false)
	if !knownComplianceStandard(standard) || err != nil || s.Config == nil || s.ConfigPath == "" {
		http.Redirect(w, r, prefixPagePath(requestPathPrefix(r), "/server/"+configuredAdminPath(s.Config)+"/compliance?error=invalid_standard"), http.StatusSeeOther)
		return
	}
	s.configMu.Lock()
	previous := s.Config.Server.Compliance[standard]
	if s.Config.Server.Compliance == nil {
		s.Config.Server.Compliance = make(map[string]bool)
	}
	s.Config.Server.Compliance[standard] = enabled
	if err := config.Save(s.Config, s.ConfigPath); err != nil {
		s.Config.Server.Compliance[standard] = previous
		s.configMu.Unlock()
		http.Redirect(w, r, prefixPagePath(requestPathPrefix(r), "/server/"+configuredAdminPath(s.Config)+"/compliance?error=save_failed"), http.StatusSeeOther)
		return
	}
	s.configMu.Unlock()
	if previous != enabled {
		event := "compliance.standard_disabled"
		if enabled {
			event = "compliance.standard_enabled"
		}
		s.auditCompliancePageEvent(r, event, standard, boolWord(previous), boolWord(enabled))
	}
	http.Redirect(w, r, prefixPagePath(requestPathPrefix(r), "/server/"+configuredAdminPath(s.Config)+"/compliance?updated="+standard), http.StatusSeeOther)
}

func (s *Server) handleComplianceReportForm(w http.ResponseWriter, r *http.Request) {
	standard := strings.TrimSpace(r.FormValue("standard"))
	if standard != "" && !knownComplianceStandard(standard) {
		http.Redirect(w, r, prefixPagePath(requestPathPrefix(r), "/server/"+configuredAdminPath(s.Config)+"/compliance?error=invalid_standard"), http.StatusSeeOther)
		return
	}
	adminID, _ := adminIDFromRequest(r)
	id, err := s.createAdminComplianceReportFor(standard, strconv.Itoa(adminID))
	if err != nil {
		http.Redirect(w, r, prefixPagePath(requestPathPrefix(r), "/server/"+configuredAdminPath(s.Config)+"/compliance?error=report_failed"), http.StatusSeeOther)
		return
	}
	s.auditCompliancePageEvent(r, "compliance.report_queued", id, "", "queued")
	go s.generateAdminComplianceReport(id, standard)
	base := prefixPagePath(requestPathPrefix(r), "/server/"+configuredAdminPath(s.Config)+"/compliance")
	http.Redirect(w, r, base+"?report="+id, http.StatusSeeOther)
}

func (s *Server) handleComplianceReportPage(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "reportID")
	if id == "" {
		id = strings.TrimPrefix(strings.TrimSuffix(r.URL.Path, "/"), prefixPagePath(requestPathPrefix(r), "/server/"+configuredAdminPath(s.Config)+"/compliance/report/"))
	}
	complianceFileMu.Lock()
	data, err := s.loadAdminBreaches()
	complianceFileMu.Unlock()
	if err != nil {
		http.Error(w, serverAdminCatalog(r).T("errors.http_500_message", nil), http.StatusInternalServerError)
		return
	}
	for _, report := range data.Reports {
		if report.ID != id {
			continue
		}
		if report.ExpiresAt != nil && !report.ExpiresAt.After(time.Now().UTC()) {
			s.renderPrivatePageError(w, r, http.StatusNotFound)
			return
		}
		if report.Status == "queued" || report.Status == "running" {
			labels := serverAdminLabels(r, "admin.compliance", "report_snapshot_title", "report_snapshot_description", "queued", "loading")
			labels["loading"] = serverAdminText(r, "common.loading")
			content := "<p role=\"status\">" + template.HTMLEscapeString(labels["queued"]) + "</p>"
			s.AdminHandler.RenderContentPage(w, r, labels["report_snapshot_title"], labels["report_snapshot_description"], content)
			return
		}
		if report.Status == "failed" {
			http.Error(w, serverAdminCatalog(r).T("errors.http_500_message", nil), http.StatusInternalServerError)
			return
		}
		if report.Status != "ready" {
			http.Error(w, serverAdminCatalog(r).T("errors.http_503_message", nil), http.StatusServiceUnavailable)
			return
		}
		if r.URL.Query().Get("download") == "1" {
			w.Header().Set("Content-Disposition", "attachment; filename=\"compliance-"+id+".json\"")
			writeUserJSON(w, http.StatusOK, report.Snapshot)
			return
		}
		encoded, marshalErr := json.MarshalIndent(report.Snapshot, "", "  ")
		if marshalErr != nil {
			http.Error(w, serverAdminCatalog(r).T("errors.http_500_message", nil), http.StatusInternalServerError)
			return
		}
		labels := serverAdminLabels(r, "admin.compliance", "report_snapshot_title", "report_snapshot_description", "download_json", "loading")
		labels["loading"] = serverAdminText(r, "common.loading")
		content := "<pre>" + template.HTMLEscapeString(string(encoded)) + "</pre><p><a href=\"?download=1\">" + template.HTMLEscapeString(labels["download_json"]) + "</a></p>"
		s.AdminHandler.RenderContentPage(w, r, labels["report_snapshot_title"], labels["report_snapshot_description"], content)
		return
	}
	s.renderPrivatePageError(w, r, http.StatusNotFound)
}

func boolWord(value bool) string {
	if value {
		return "true"
	}
	return "false"
}

func (s *Server) auditCompliancePageEvent(r *http.Request, event, id, oldStatus, newStatus string) {
	if adminID, ok := admin.AdminIDFromContext(r.Context()); ok {
		identity := apiTokenIdentity{Admin: true, Owner: "admin:" + strconv.Itoa(adminID)}
		r = r.WithContext(context.WithValue(r.Context(), apiTokenContextKey{}, identity))
	}
	s.auditComplianceEvent(r, event, id, oldStatus, newStatus)
}
