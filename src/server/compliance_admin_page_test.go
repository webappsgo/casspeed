package server

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/logging"
)

func TestComplianceAdminTemplateRendersAccessibleNoJavaScriptControls(t *testing.T) {
	labels := map[string]string{
		"standards": "Enabled standards", "enabled": "Enabled", "no": "No", "yes": "Yes", "save": "Save",
		"score": "Compliance score", "disclaimer": "Implementation checklist", "not_scored": "Not scored",
		"disabled": "Disabled", "no_standards": "No standards", "issues": "Issues", "finding_details": "Details",
		"requirement": "Requirement", "evidence_source": "Evidence source", "evidence": "Evidence", "remediation": "Remediation", "no_findings": "No findings", "data_requests": "Data requests",
		"status_pass": "Pass", "status_partial": "Partial", "status_fail": "Fail", "status_not_assessed": "Not assessed",
		"pending_data_requests": "Pending requests", "breach_log": "Breach log", "id": "ID", "status": "Status",
		"summary": "Summary", "detected": "Detected", "no_breaches": "No breaches", "reports": "Reports",
		"report_standard": "Standard", "all_standards": "All standards", "generate_report": "Generate report",
		"download_json": "Download JSON", "no_reports": "No reports", "queued": "Queued", "upcoming": "Upcoming", "no_upcoming": "None", "loading": "Saving…",
	}
	data := map[string]any{
		"Path": "/server/administration/compliance", "CSRF": "csrf-value", "Labels": labels,
		"StatusLabels": map[string]string{"pass": "Pass", "partial": "Partial", "fail": "Fail", "operator": "Operator responsibility", "not_applicable": "Not applicable", "not_assessed": "Not assessed", "high": "High", "medium": "Medium"},
		"Standards":    []map[string]any{{"ID": "gdpr", "PageName": "GDPR", "Enabled": true}},
		"ScoreRows":    []map[string]any{{"ID": "gdpr", "Name": "GDPR", "Enabled": true, "Score": intPointer(75), "Pass": 5, "Partial": 2, "Fail": 1, "NotAssessed": 3}},
		"Findings":     []complianceFinding{{ControlID: "gdpr/data-export", Requirement: "Data export", Severity: "high", EvidenceSource: "/users/data/export", Evidence: "route present", Remediation: "Provide Data export: /users/data/export endpoint enabled"}},
		"Breaches":     []adminBreach{{ID: "br_test", Status: "detected", Summary: "<script>alert(1)</script>", DiscoveredAt: time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)}},
		"ReportRows":   []map[string]any{{"ID": "cr_test", "Status": "ready", "GeneratedAt": "2026-11-30T00:00:00Z", "ViewPath": "/server/administration/compliance/report/cr_test", "DownloadPath": "/server/administration/compliance/report/cr_test?download=1"}, {"ID": "cr_queued", "Status": "queued", "ViewPath": "/server/administration/compliance/report/cr_queued", "DownloadPath": "/server/administration/compliance/report/cr_queued?download=1"}},
		"DataRequests": 2, "Upcoming": []map[string]any{{"Name": "SSL renewal", "NextRun": "2026-12-01T00:00:00Z"}}, "Flash": "Updated", "FlashRole": "status",
	}
	var rendered bytes.Buffer
	if err := complianceAdminPageTemplate.Execute(&rendered, data); err != nil {
		t.Fatalf("render compliance page: %v", err)
	}
	content := rendered.String()
	for _, expected := range []string{
		`role="status"`, `aria-labelledby="compliance-standards-heading"`, `name="csrf_token"`, `name="standard"`,
		`name="enabled"`, `method="post"`, `<details>`, `scope="col"`, `Pending requests: 2`, `SSL renewal`,
		`/report/cr_test?download=1`,
		`/report/cr_queued`, `Queued`,
		`Pass: 5`, `Partial: 2`, `Fail: 1`, `Not assessed: 3`, `gdpr/data-export`, `Evidence source`, `route present`,
	} {
		if !strings.Contains(content, expected) {
			t.Errorf("rendered compliance page is missing %q", expected)
		}
	}
	if strings.Contains(content, "<script>alert(1)</script>") || strings.Contains(content, "<script>") {
		t.Fatal("breach summary was rendered as executable HTML")
	}
}

func TestComplianceBreachesTemplateRendersProtectedPrivacySafeForms(t *testing.T) {
	labels := make(map[string]string)
	for _, key := range []string{"active_breaches", "breach_history", "affected_count", "no_breaches", "report_new_breach", "severity", "type", "summary", "description", "affected_data", "detection_method", "occurred_at", "discovered_at", "containment", "root_cause", "remediation", "report_breach", "status", "save", "notification_status", "queued", "sent", "failed", "timeline", "investigate", "contain", "notify", "resolve", "severity_high", "severity_critical", "severity_medium", "severity_low", "type_unauthorized_access", "type_data_exposure", "type_system_compromise", "type_policy_violation", "type_other", "detection_automated", "detection_manual", "detection_external", "status_detected", "status_investigating", "status_contained", "status_notifying", "status_remediated", "status_resolved", "loading"} {
		labels[key] = key
	}
	data := complianceBreachesTemplateData{
		Base: "/server/administration/compliance/breaches", CSRF: "csrf-token", Labels: labels,
		Breaches:   []adminBreach{{ID: "br_example", Status: "detected", Severity: "high", Summary: "Credential exposure", AffectedUsers: 5}},
		Breach:     &adminBreach{ID: "br_example", Status: "detected", Severity: "high", Summary: "Credential exposure", Description: "Internal details", AffectedUsers: 5, AffectedData: []string{"credentials"}, RootCause: "credential reuse", Remediation: "reset credentials", Timeline: []adminBreachEvent{{Action: "detected", At: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}}},
		Categories: []string{"credentials"},
		Statuses:   []string{"detected", "investigating", "contained", "notifying", "remediated", "resolved"},
		Actions:    []string{"investigate", "contain", "notify", "resolve"},
	}
	var rendered bytes.Buffer
	if err := complianceBreachesTemplate.Execute(&rendered, data); err != nil {
		t.Fatalf("render breach pages: %v", err)
	}
	content := rendered.String()
	for _, expected := range []string{
		`action="/server/administration/compliance/breaches"`,
		`action="/server/administration/compliance/breaches/br_example/investigate"`,
		`name="csrf_token"`, `name="occurred_at"`, `name="discovered_at"`,
		`name="root_cause" maxlength="4000">credential reuse</textarea>`, `name="remediation" maxlength="4000">reset credentials</textarea>`,
		`name="affected_count"`, `notification_status`, `severity_high`, `status_detected`, `type_unauthorized_access`,
	} {
		if !strings.Contains(content, expected) {
			t.Errorf("rendered breach page is missing %q", expected)
		}
	}
	if strings.Contains(content, "user@example.com") || strings.Contains(content, "affected_user_id") {
		t.Fatal("breach page exposed an affected user's identity")
	}
	data.Breach.Status = "resolved"
	rendered.Reset()
	if err := complianceBreachesTemplate.Execute(&rendered, data); err != nil {
		t.Fatalf("render resolved breach page: %v", err)
	}
	if strings.Contains(rendered.String(), `name="root_cause"`) || strings.Contains(rendered.String(), `name="remediation"`) || !strings.Contains(rendered.String(), "credential reuse") || !strings.Contains(rendered.String(), "reset credentials") {
		t.Fatal("resolved breach page did not show locked notes without editable fields")
	}
}

func TestBreachAuthorityReportFormOffersOnlyEnabledAuthorities(t *testing.T) {
	var rendered bytes.Buffer
	data := map[string]any{
		"Action":    "/server/administration/compliance/breaches/br_example/report",
		"Loading":   "Generating report…",
		"Standards": []string{"gdpr", "hipaa"}, "StandardLabel": "Standard", "FormatLabel": "Format", "SubmitLabel": "Generate report",
	}
	if err := complianceBreachAuthorityReportForm.Execute(&rendered, data); err != nil {
		t.Fatal(err)
	}
	content := rendered.String()
	for _, expected := range []string{`method="get"`, `name="authority"`, `value="gdpr"`, `value="hipaa"`, `name="format"`, `value="md"`, `action="/server/administration/compliance/breaches/br_example/report"`} {
		if !strings.Contains(content, expected) {
			t.Errorf("authority report form missing %q", expected)
		}
	}
}

func TestComplianceBreachFormUsesCanonicalAPIPath(t *testing.T) {
	server := &Server{Config: &config.Config{}, ConfigPath: filepath.Join(t.TempDir(), "server.yml"), encryptionKey: []byte("0123456789abcdef0123456789abcdef")}
	logger, err := logging.New(filepath.Join(t.TempDir(), "logs"))
	if err != nil {
		t.Fatal(err)
	}
	server.Logger = logger
	t.Cleanup(func() { _ = logger.Close(context.Background()) })
	form := url.Values{
		"occurred_at":      {"2026-12-01T10:00"},
		"discovered_at":    {"2026-12-01T10:30"},
		"severity":         {"high"},
		"type":             {"data_exposure"},
		"summary":          {"Customer records exposed"},
		"description":      {"Investigation started"},
		"affected_data":    {"email", "profile"},
		"affected_count":   {"12"},
		"detection_method": {"manual"},
		"containment":      {"Access revoked"},
	}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/compliance/breaches", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request = withBreachAdminIdentity(request)
	if err := request.ParseForm(); err != nil {
		t.Fatalf("parse breach form: %v", err)
	}
	id, err := server.submitComplianceBreachForm(request)
	if err != nil {
		t.Fatalf("submit breach form: %v", err)
	}
	if !strings.HasPrefix(id, "br_") {
		t.Fatalf("created breach id = %q", id)
	}
	stored, err := server.loadAdminBreaches()
	if err != nil {
		t.Fatalf("read breach store: %v", err)
	}
	breach := findAdminBreach(stored.Breaches, id)
	if breach == nil || breach.AffectedUsers != 12 || len(breach.AffectedData) != 2 {
		t.Fatalf("stored breach = %#v", breach)
	}
}
