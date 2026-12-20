package banner

import (
	"strings"
	"testing"
)

func TestRenderServerStartupBannerWidthVariants(t *testing.T) {
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "xterm")
	info := ServerBannerInfo{AppName: "CasSpeed", Version: "1.2.3", AppMode: "production", URLs: []string{"https://speed.example:8443/app"}, StartupDatetime: "January 02, 2026 at 03:04:05 EST"}
	tests := []struct {
		name    string
		columns int
		want    []string
		absent  []string
	}{
		{name: "full", columns: 80, want: []string{"CasSpeed · 1.2.3", "speed.example:8443/app", "January 02"}},
		{name: "compact", columns: 60, want: []string{"🚀 CasSpeed v1.2.3", "Listening on", "January 02"}},
		{name: "minimal", columns: 40, want: []string{"CasSpeed 1.2.3", "production", "speed.example:8443"}, absent: []string{"January 02"}},
		{name: "micro", columns: 39, want: []string{"CasSpeed :8443"}, absent: []string{"speed.example", "January 02"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			output := RenderServerStartupBanner(info, test.columns, false)
			for _, expected := range test.want {
				if !strings.Contains(output, expected) {
					t.Errorf("banner missing %q: %s", expected, output)
				}
			}
			for _, unexpected := range test.absent {
				if strings.Contains(output, unexpected) {
					t.Errorf("banner unexpectedly contains %q: %s", unexpected, output)
				}
			}
		})
	}
}

func TestSetupTokenIsPrintedInPlainAndNarrowBanners(t *testing.T) {
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "xterm")
	info := ServerBannerInfo{AppName: "CasSpeed", Version: "1.2.3", SetupToken: "one-time-token"}
	for _, columns := range []int{20, 50, 70, 90} {
		output := RenderServerStartupBanner(info, columns, true)
		if strings.Count(output, "Setup Token: one-time-token") != 1 {
			t.Errorf("width %d did not print token exactly once: %q", columns, output)
		}
	}
}

func TestMicroFirstRunBannerKeepsBannerNarrowAndPrintsTokenOnce(t *testing.T) {
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "xterm")
	info := ServerBannerInfo{AppName: "CasSpeed", URLs: []string{"http://speed.example:8080"}, SetupToken: "one-time-token"}
	output := RenderServerStartupBanner(info, 39, false)
	if strings.Count(output, "\n") != 2 || !strings.Contains(output, "CasSpeed :8080 [SETUP]") || !strings.Contains(output, "Setup Token: one-time-token") || strings.Count(output, "one-time-token") != 1 {
		t.Fatalf("micro first-run banner must keep the banner on one line and print the token once outside it: %q", output)
	}
}
