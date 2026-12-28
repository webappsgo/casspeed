package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/common/i18n"
	"github.com/casapps/casspeed/src/server/handler"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
)

func TestUserNotificationPreferencesAreEventScoped(t *testing.T) {
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	user := &model.User{Username: "notification-owner", Email: "notification-owner@example.test", Approved: true, EmailVerified: true}
	if err := database.CreateUser(context.Background(), user); err != nil {
		t.Fatal(err)
	}
	userID := model.UserIDString(user.ID)
	settings, err := database.GetOrCreateUserSettings(context.Background(), userID)
	if err != nil {
		t.Fatal(err)
	}
	settings.NotificationWebUI["profile_updated"] = false
	if err := database.UpdateUserSettings(context.Background(), settings); err != nil {
		t.Fatal(err)
	}
	server := minimalServer()
	server.Store = database
	if err := server.createUserNotification(context.Background(), userID, "success", "notifications.profile_updated", "notifications.settings_saved", "/users"); err != nil {
		t.Fatal(err)
	}
	items, err := database.GetUserNotifications(context.Background(), userID, 10)
	if err != nil || len(items) != 0 {
		t.Fatalf("disabled optional event created notifications %#v, err=%v", items, err)
	}
	if err := server.createUserNotification(context.Background(), userID, "security", "notifications.password_changed", "notifications.password_changed_message", "/users/security"); err != nil {
		t.Fatal(err)
	}
	items, err = database.GetUserNotifications(context.Background(), userID, 10)
	if err != nil || len(items) != 1 || items[0].Title != "notifications.password_changed" {
		t.Fatalf("required security event was not retained: %#v, err=%v", items, err)
	}
}

func TestUserStateNoticeRendersAsServerRenderedBanner(t *testing.T) {
	catalog, err := i18n.Resolve("en")
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range []struct{ title, message string }{
		{"notifications.account_suspended", "notifications.account_suspended_message"},
		{"notifications.password_reset_required", "notifications.password_reset_required_message"},
	} {
		rendered := string(renderUserStateNotice(catalog, event.title, event.message))
		if !strings.Contains(rendered, `class="banner banner-warning"`) || !strings.Contains(rendered, `role="status"`) || strings.Contains(rendered, "{{.") {
			t.Errorf("state notice %q did not render as an accessible banner: %s", event.title, rendered)
		}
	}
}

func TestForcedPasswordChangePageShowsPersistedResetStateBanner(t *testing.T) {
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	user := &model.User{Username: "reset-banner-owner", Email: "reset-banner-owner@example.test", PasswordHash: "hash", MustChangePassword: true, Approved: true, EmailVerified: true}
	if err := database.CreateUser(t.Context(), user); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateSession(t.Context(), &model.Session{ID: "reset-banner-session", UserID: model.UserIDString(user.ID), MustChangePassword: true, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	server := minimalServer()
	server.Store = database
	request := httptest.NewRequest(http.MethodGet, "https://casspeed.test/server/auth/password/change-required", nil)
	request.AddCookie(&http.Cookie{Name: "user_session", Value: "reset-banner-session"})
	response := httptest.NewRecorder()
	server.handlePasswordChangeRequired(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Password reset required") || !strings.Contains(response.Body.String(), "administrator started a password reset") {
		t.Fatalf("forced password change page = %d %s", response.Code, response.Body.String())
	}
	if response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("forced password change cache policy = %q, want no-store", response.Header().Get("Cache-Control"))
	}
}

func TestUserNotificationSettingsPageListsEventAndChannelPreferences(t *testing.T) {
	catalog, err := i18n.Resolve("en")
	if err != nil {
		t.Fatal(err)
	}
	settings := &model.UserSettings{NotificationWebUI: map[string]bool{
		"api_token_created": true, "api_token_revoked": false, "profile_updated": true,
	}}
	server := minimalServer()
	fields := server.userSettingsFields(catalog, &model.User{}, settings, "notifications")
	if len(fields) != 9 {
		t.Fatalf("notification settings fields = %#v", fields)
	}
	byEvent := make(map[string]userSettingsField, len(fields))
	for _, field := range fields {
		byEvent[field.Name] = field
	}
	for _, event := range []string{"password_changed", "two_factor_changed", "login_alert", "recovery_key_used", "recovery_keys_low"} {
		field, ok := byEvent[event]
		if !ok || field.Type != "notification" || !field.Disabled || !field.Checked {
			t.Errorf("required event field %q = %#v, want locked-on notification row", event, field)
		}
	}
	for _, event := range []string{"password_changed", "two_factor_changed", "login_alert", "recovery_key_used", "recovery_keys_low"} {
		if !byEvent[event].HasEmail {
			t.Errorf("event %q should expose email because an embedded template exists", event)
		}
	}
	for _, event := range []string{"api_token_created", "api_token_revoked", "profile_updated"} {
		if byEvent[event].HasEmail {
			t.Errorf("event %q should not expose an email preference without an email template", event)
		}
	}
	if field, ok := byEvent["agent_status"]; !ok || field.Type != "notification" || field.HasEmail {
		t.Errorf("agent status preference = %#v, want a WebUI-only notification row", field)
	}
}

func TestApplyUserNotificationFormPersistsBothChannelsAndLocksSecurityEvents(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/users/settings/notifications", strings.NewReader("webui.api_token_created=false&webui.api_token_revoked=true&webui.profile_updated=false&email.password_changed=false&email.two_factor_changed=true&email.login_alert=false"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	user := &model.User{}
	settings := &model.UserSettings{}
	if err := minimalServer().applyUserSettingsForm(request, user, settings, "notifications"); err != nil {
		t.Fatal(err)
	}
	if settings.NotificationWebUI["api_token_created"] || !settings.NotificationWebUI["api_token_revoked"] || settings.NotificationWebUI["profile_updated"] {
		t.Fatalf("optional WebUI preferences = %#v", settings.NotificationWebUI)
	}
	if !settings.NotificationWebUI["password_changed"] || !settings.NotificationWebUI["login_alert"] || !settings.NotificationWebUI["two_factor_changed"] {
		t.Fatalf("required WebUI preferences were not locked on: %#v", settings.NotificationWebUI)
	}
	if !settings.NotificationEmail["password_changed"] || !settings.NotificationEmail["two_factor_changed"] || !settings.NotificationEmail["login_alert"] || !settings.NotificationEmail["recovery_key_used"] || !settings.NotificationEmail["recovery_keys_low"] {
		t.Fatalf("required security email preferences were not locked on: %#v", settings.NotificationEmail)
	}
}

func TestUserHandlerHonorsOptionalNotificationPreferences(t *testing.T) {
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	user := &model.User{Username: "token-owner", Email: "token-owner@example.test", Approved: true, EmailVerified: true}
	if err := database.CreateUser(context.Background(), user); err != nil {
		t.Fatal(err)
	}
	userID := model.UserIDString(user.ID)
	settings, err := database.GetOrCreateUserSettings(context.Background(), userID)
	if err != nil {
		t.Fatal(err)
	}
	settings.NotificationWebUI["api_token_created"] = false
	if err := database.UpdateUserSettings(context.Background(), settings); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateSession(context.Background(), &model.Session{ID: "notification-session", UserID: userID, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/users/tokens", strings.NewReader(`{"name":"test token"}`))
	request.AddCookie(&http.Cookie{Name: "user_session", Value: "notification-session"})
	response := httptest.NewRecorder()
	handler.NewUserHandler(database).CreateToken(response, request)
	if response.Code != http.StatusCreated {
		t.Fatalf("create token response = %d: %s", response.Code, response.Body.String())
	}
	items, err := database.GetUserNotifications(context.Background(), userID, 10)
	if err != nil || len(items) != 0 {
		t.Fatalf("disabled API-token event created notifications %#v, err=%v", items, err)
	}
}
