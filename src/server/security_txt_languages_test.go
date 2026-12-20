package server

import (
	"context"
	"net/http/httptest"
	"testing"

	"github.com/casapps/casspeed/src/config"
)

func TestSecurityTxtPreferredLanguages(t *testing.T) {
	server := &Server{Config: config.Default()}
	server.Config.Server.I18n.AvailableLanguages = []string{"fr", "de", "es"}
	server.Config.Server.I18n.DefaultLanguage = "de"

	if got := server.securityTxtPreferredLanguages(httptest.NewRequest("GET", "https://example.test/.well-known/security.txt", nil)); got != "de,fr,es" {
		t.Fatalf("Preferred-Languages = %q, want default language first", got)
	}

	server.Config.Server.I18n.AvailableLanguages = []string{"de"}
	if got := server.securityTxtPreferredLanguages(httptest.NewRequest("GET", "https://example.test/.well-known/security.txt", nil)); got != "" {
		t.Fatalf("single-language Preferred-Languages = %q, want omitted", got)
	}

	server.Config.Server.I18n.AvailableLanguages = []string{"en", "fr"}
	for _, host := range []string{"service.onion", "service.i2p"} {
		request := httptest.NewRequest("GET", "https://"+host+"/.well-known/security.txt", nil)
		if got := server.securityTxtPreferredLanguages(request); got != "" {
			t.Errorf("overlay host %q Preferred-Languages = %q, want omitted", host, got)
		}
	}

	torRequest := httptest.NewRequest("GET", "https://example.test/.well-known/security.txt", nil)
	torRequest = torRequest.WithContext(context.WithValue(torRequest.Context(), overlayRequestKey{}, "tor"))
	if got := server.securityTxtPreferredLanguages(torRequest); got != "" {
		t.Fatalf("overlay-context Preferred-Languages = %q, want omitted", got)
	}
}
