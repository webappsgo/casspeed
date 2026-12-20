package logging

import (
	"strings"
	"testing"
)

func TestFormatSecurityLineSupportsConfiguredFormats(t *testing.T) {
	line := `2026-12-03T12:00:00Z [INFO] {"event":"auth.login_failed","timestamp":"2026-12-03T12:00:00Z","remote_ip":"192.0.2.4"}`
	tests := []struct {
		format string
		want   string
	}{
		{format: "fail2ban", want: "2026-12-03T12:00:00Z [security] auth.login_failed"},
		{format: "syslog", want: "<13>1 2026-12-03T12:00:00Z"},
		{format: "cef", want: "CEF:0|CasSpeed|CasSpeed|1|auth.login_failed"},
		{format: "json", want: `"event":"auth.login_failed"`},
		{format: "text", want: "[SECURITY] auth.login_failed"},
	}
	for _, test := range tests {
		t.Run(test.format, func(t *testing.T) {
			got := formatSecurityLine(test.format, line)
			if !strings.Contains(got, test.want) {
				t.Fatalf("formatted security line = %q, want substring %q", got, test.want)
			}
			if strings.ContainsRune(got, '\n') || strings.ContainsRune(got, '\r') {
				t.Fatalf("security format contains a line break: %q", got)
			}
		})
	}
}

func TestSecurityFormatWriterFormatsEachLine(t *testing.T) {
	var output strings.Builder
	writer := securityFormatWriter{writer: &output, format: "cef"}
	input := "2026-12-03T12:00:00Z [INFO] {\"event\":\"security.test\"}\n"
	if n, err := writer.Write([]byte(input)); err != nil || n != len(input) {
		t.Fatalf("Write() = (%d, %v), want (%d, nil)", n, err, len(input))
	}
	if got := output.String(); !strings.HasPrefix(got, "CEF:0|") || !strings.HasSuffix(got, "\n") {
		t.Fatalf("formatted writer output = %q", got)
	}
}
