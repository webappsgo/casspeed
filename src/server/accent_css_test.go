package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDeriveAccentColorsMeetsThemeContrast(t *testing.T) {
	for _, value := range []string{"#7950d8", "#007bff", "#5a8be6", "#ffffff", "#000000"} {
		t.Run(value, func(t *testing.T) {
			dark, light, ok := deriveAccentColors(value)
			if !ok {
				t.Fatal("valid accent was rejected")
			}
			if got := contrastRatio(dark.rgb(), [3]float64{40.0 / 255, 42.0 / 255, 54.0 / 255}); got < 4.5 {
				t.Errorf("emitted dark theme contrast = %.2f, want at least 4.5", got)
			}
			if got := contrastRatio(light.rgb(), [3]float64{1, 1, 1}); got < 4.5 {
				t.Errorf("emitted light theme contrast = %.2f, want at least 4.5", got)
			}
		})
	}
	if _, _, ok := deriveAccentColors("blue"); ok {
		t.Fatal("invalid accent was accepted")
	}
}

func TestAccentCSSIsConditionalOnValidConfiguredAccent(t *testing.T) {
	s := minimalServer()
	s.Config.Web.UI.Accent = ""
	response := httptest.NewRecorder()
	s.handleAccentCSS(response, httptest.NewRequest(http.MethodGet, "/static/css/accent.css", nil))
	if response.Code != http.StatusNotFound {
		t.Fatalf("unset accent CSS status = %d, want 404", response.Code)
	}
	s.Config.Web.UI.Accent = "#7950d8"
	response = httptest.NewRecorder()
	s.handleAccentCSS(response, httptest.NewRequest(http.MethodGet, "/static/css/accent.css", nil))
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "text/css; charset=utf-8" {
		t.Fatalf("accent CSS response = %d %v", response.Code, response.Header())
	}
	if body := response.Body.String(); body == "" || !containsAll(body, "--color-primary", "--color-primary-bg", "prefers-color-scheme:light") {
		t.Fatalf("accent CSS did not include all theme variables: %s", body)
	}
	head := httptest.NewRecorder()
	s.handleAccentCSS(head, httptest.NewRequest(http.MethodHead, "/static/css/accent.css", nil))
	if head.Code != http.StatusOK || head.Body.Len() != 0 {
		t.Fatalf("accent CSS HEAD response = %d body=%q", head.Code, head.Body.String())
	}
}

func containsAll(value string, parts ...string) bool {
	for _, part := range parts {
		if !strings.Contains(value, part) {
			return false
		}
	}
	return true
}
