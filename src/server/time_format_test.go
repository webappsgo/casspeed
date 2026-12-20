package server

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/server/model"
)

func TestRequestTimeZoneUsesTorThenUserThenServer(t *testing.T) {
	t.Setenv("TZ", "America/Chicago")
	user := &model.User{Timezone: "Europe/Berlin"}
	identity := &pageIdentity{User: user}

	torRequest := httptest.NewRequest("GET", "http://service.onion", nil)
	torRequest = torRequest.WithContext(context.WithValue(torRequest.Context(), pageIdentityContextKey{}, identity))
	if got := requestTimeZone(torRequest).String(); got != "UTC" {
		t.Fatalf("Tor timezone = %q, want UTC", got)
	}

	userRequest := httptest.NewRequest("GET", "http://service.example", nil)
	userRequest = userRequest.WithContext(context.WithValue(userRequest.Context(), pageIdentityContextKey{}, identity))
	if got := requestTimeZone(userRequest).String(); got != "Europe/Berlin" {
		t.Fatalf("user timezone = %q, want Europe/Berlin", got)
	}

	user.Timezone = "Invalid/Zone"
	if got := requestTimeZone(userRequest).String(); got != "America/Chicago" {
		t.Fatalf("invalid user timezone fallback = %q, want America/Chicago", got)
	}
}

func TestFormatTimeAppliesAccountDisplayPreferences(t *testing.T) {
	t.Setenv("TZ", "UTC")
	request := httptest.NewRequest("GET", "http://service.example", nil)
	request = request.WithContext(context.WithValue(request.Context(), timePreferenceContextKey{}, timePreferences{date: "DD/MM/YYYY", time: "12h"}))
	value := time.Date(2024, time.December, 31, 14, 30, 0, 0, time.UTC)
	if got := FormatTime(request, value, "en"); got != "31/12/2024 2:30 PM UTC" {
		t.Fatalf("formatted timestamp = %q", got)
	}
}
