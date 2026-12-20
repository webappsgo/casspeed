package server

import (
	"context"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/common/i18n"
	"github.com/casapps/casspeed/src/server/store"
)

type timePreferenceContextKey struct{}

type timePreferences struct {
	date string
	time string
}

// FormatTime formats a user-facing timestamp in the request's language and
// resolved timezone, applying the signed-in user's explicit format choices.
func FormatTime(r *http.Request, value time.Time, language string) string {
	preferences, _ := r.Context().Value(timePreferenceContextKey{}).(timePreferences)
	return i18n.FormatTimeWithPreferencesInZone(value, language, requestTimeZone(r), preferences.date, preferences.time)
}

// FormatDate formats a user-facing date in the request's language and timezone.
func FormatDate(r *http.Request, value time.Time, language string) string {
	preferences, _ := r.Context().Value(timePreferenceContextKey{}).(timePreferences)
	return i18n.FormatDateInZone(value, language, requestTimeZone(r), preferences.date)
}

// FormatClock formats a user-facing clock time in the request's language and timezone.
func FormatClock(r *http.Request, value time.Time, language string) string {
	preferences, _ := r.Context().Value(timePreferenceContextKey{}).(timePreferences)
	return i18n.FormatClockInZone(value, language, requestTimeZone(r), preferences.time)
}

func formatRequestTime(r *http.Request, value time.Time) string {
	language, _ := requestLanguage(r)
	return FormatTime(r, value, language)
}

func formatRequestDate(r *http.Request, value time.Time) string {
	language, _ := requestLanguage(r)
	return FormatDate(r, value, language)
}

func requestTimeZone(r *http.Request) *time.Location {
	if requestIsTorOrI2P(r) {
		return time.UTC
	}
	if r != nil {
		if identity := pageIdentityFromRequest(r); identity != nil && identity.User != nil {
			if location, err := time.LoadLocation(strings.TrimSpace(identity.User.Timezone)); err == nil {
				return location
			}
		}
	}
	return serverTimeZone()
}

func serverTimeZone() *time.Location {
	zone := strings.TrimSpace(os.Getenv("TZ"))
	if zone == "" {
		zone = "America/New_York"
	}
	location, err := time.LoadLocation(zone)
	if err != nil {
		location, _ = time.LoadLocation("America/New_York")
	}
	if location == nil {
		return time.UTC
	}
	return location
}

func (s *Server) formatEmailTime(ctx context.Context, userID string, adminID int, value time.Time) string {
	language := "en"
	if s != nil {
		s.configMu.RLock()
		if s.Config != nil && strings.TrimSpace(s.Config.Server.I18n.DefaultLanguage) != "" {
			language = s.Config.Server.I18n.DefaultLanguage
		}
		s.configMu.RUnlock()
	}
	zone := serverTimeZone()
	datePreference, timePreference := "auto", "auto"
	if s != nil && s.Store != nil && userID != "" {
		if user, err := s.Store.GetUser(ctx, userID); err == nil && user != nil {
			if location, err := time.LoadLocation(strings.TrimSpace(user.Timezone)); err == nil {
				zone = location
			}
			if settingsStore, ok := s.Store.(store.UserSettingsReader); ok {
				if settings, err := settingsStore.GetUserSettings(ctx, userID); err == nil && settings != nil {
					datePreference, timePreference = settings.DateFormat, settings.TimeFormat
				}
			}
		}
	} else if s != nil && s.Store != nil && adminID > 0 {
		if preferences, ok := s.Store.(store.AdminPreferenceStore); ok {
			if date, err := preferences.GetAdminPreference(ctx, adminID, "date_format"); err == nil && date != "" {
				datePreference = date
			}
			if clock, err := preferences.GetAdminPreference(ctx, adminID, "time_format"); err == nil && clock != "" {
				timePreference = clock
			}
		}
	}
	return i18n.FormatTimeWithPreferencesInZone(value, language, zone, datePreference, timePreference)
}

func requestIsTorOrI2P(r *http.Request) bool {
	if r == nil {
		return false
	}
	host := strings.TrimSpace(strings.ToLower(r.Host))
	if parsed, _, err := net.SplitHostPort(host); err == nil {
		host = parsed
	}
	host = strings.Trim(host, "[]")
	return strings.HasSuffix(host, ".onion") || strings.HasSuffix(host, ".i2p")
}
