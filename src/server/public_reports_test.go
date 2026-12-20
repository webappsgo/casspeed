package server

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestDecodePublicReportsSanitizesLegacyCSPPayload(t *testing.T) {
	payload := []byte(`{"csp-report":{"document-uri":"https://public.example/page?token=secret","blocked-uri":"https://cdn.example/script.js?access_token=secret","script-sample":"<script>" ,"unknown":"discard me"}}`)
	reports, err := decodePublicReports("csp", payload)
	if err != nil {
		t.Fatal(err)
	}
	if len(reports) != 1 {
		t.Fatalf("got %d report entries, want 1", len(reports))
	}
	encoded, err := json.Marshal(reports[0])
	if err != nil {
		t.Fatal(err)
	}
	result := string(encoded)
	if strings.Contains(result, "secret") || strings.Contains(result, "unknown") || !strings.Contains(result, "https://public.example/page") {
		t.Fatalf("sanitized report = %s", result)
	}
}

func TestDecodePublicErrorReportsAllowOnlySpecifiedFields(t *testing.T) {
	reports, err := decodePublicReports("error", []byte(`{"message":"failed","source":"https://example.test/app.js?token=x","lineno":4,"colno":2,"stack":"/srv/app/main.go:12","user_id":"private"}`))
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(reports[0])
	if err != nil {
		t.Fatal(err)
	}
	result := string(encoded)
	if strings.Contains(result, "user_id") || strings.Contains(result, "token=x") || strings.Contains(result, "/srv/app/") || !strings.Contains(result, "main.go") {
		t.Fatalf("sanitized error report = %s", result)
	}
}

func TestPublicReportContentTypes(t *testing.T) {
	cases := []struct {
		reportType string
		mime       string
		want       bool
	}{
		{"csp", "application/csp-report", true},
		{"csp", "application/reports+json", true},
		{"csp", "application/json", false},
		{"nel", "application/reports+json", true},
		{"nel", "application/json", false},
		{"error", "application/json", true},
		{"error", "application/reports+json", false},
	}
	for _, test := range cases {
		t.Run(test.reportType+"/"+test.mime, func(t *testing.T) {
			if got := validPublicReportContentType(test.reportType, test.mime); got != test.want {
				t.Fatalf("validPublicReportContentType() = %t, want %t", got, test.want)
			}
		})
	}
}
