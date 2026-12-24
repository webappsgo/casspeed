package server

import (
	"bytes"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/casapps/casspeed/src/logging"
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

func TestPublicReportLogKeepsFullSourceIP(t *testing.T) {
	var output bytes.Buffer
	server := &Server{Logger: &logging.Logger{Server: log.New(&output, "", 0)}}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/reports/crash", strings.NewReader(`[]`))
	request.RemoteAddr = "203.0.113.77:41234"
	request.Header.Set("Content-Type", "application/reports+json")
	response := httptest.NewRecorder()
	server.publicReportHandler("crash")(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("report status = %d, want %d", response.Code, http.StatusNoContent)
	}
	if !strings.Contains(output.String(), `"source_ip":"203.0.113.77"`) {
		t.Fatalf("report log did not retain the resolved full source IP: %s", output.String())
	}
}

func TestPublicReportResponsesAreStatusOnly(t *testing.T) {
	server := &Server{}
	tests := []struct {
		name        string
		method      string
		contentType string
		body        string
		wantStatus  int
	}{
		{name: "unsupported media type", method: http.MethodPost, contentType: "application/json", wantStatus: http.StatusUnsupportedMediaType},
		{name: "malformed supported payload", method: http.MethodPost, contentType: "application/reports+json", body: "{bad", wantStatus: http.StatusNoContent},
		{name: "unsupported method", method: http.MethodGet, contentType: "application/reports+json", wantStatus: http.StatusMethodNotAllowed},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(test.method, "/api/v1/server/reports/crash", strings.NewReader(test.body))
			request.RemoteAddr = "203.0.113.78:41234"
			request.Header.Set("Content-Type", test.contentType)
			response := httptest.NewRecorder()
			server.publicReportHandler("crash")(response, request)
			if response.Code != test.wantStatus || response.Body.Len() != 0 || response.Header().Get("Content-Length") != "0" {
				t.Fatalf("response = %d %q length=%q, want status-only %d", response.Code, response.Body.String(), response.Header().Get("Content-Length"), test.wantStatus)
			}
		})
	}
}
