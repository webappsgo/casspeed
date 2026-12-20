package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/server/handler"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
)

func TestUserNotificationsAPIListsAndClearsOnlyTheCurrentUser(t *testing.T) {
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	user := &model.User{Username: "notification-api", Email: "notification-api@example.test", Approved: true, EmailVerified: true}
	other := &model.User{Username: "notification-other", Email: "notification-other@example.test", Approved: true, EmailVerified: true}
	for _, account := range []*model.User{user, other} {
		if err := database.CreateUser(context.Background(), account); err != nil {
			t.Fatal(err)
		}
	}
	user, err = database.GetUserByUsername(context.Background(), user.Username)
	if err != nil {
		t.Fatal(err)
	}
	other, err = database.GetUserByUsername(context.Background(), other.Username)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for _, notification := range []*model.Notification{
		{ID: "owned-notification", UserID: model.UserIDString(user.ID), Type: "info", Title: "notifications.api_token_created", Message: "notifications.api_token_created_message", Link: "/users/tokens", CreatedAt: now},
		{ID: "other-notification", UserID: model.UserIDString(other.ID), Type: "info", Title: "private", Message: "private", Link: "/users", CreatedAt: now},
	} {
		if err := database.CreateUserNotification(context.Background(), notification); err != nil {
			t.Fatal(err)
		}
	}
	s := minimalServer()
	s.Store = database
	s.UserHandler = handler.NewUserHandler(database)
	userToken := addTestUserBearer(t, database, model.UserIDString(user.ID))
	request := httptest.NewRequest(http.MethodGet, "http://casspeed.test/api/v1/users/notifications?unread=true", nil)
	request.AddCookie(&http.Cookie{Name: "user_session", Value: "notification-session"})
	request.Header.Set("Authorization", "Bearer "+userToken)
	if err := database.CreateSession(context.Background(), &model.Session{ID: "notification-session", UserID: model.UserIDString(user.ID), ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	s.handleUserNotificationsAPI(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("notification list returned %d: %s", response.Code, response.Body.String())
	}
	var payload struct {
		Data struct {
			Items []map[string]any `json:"items"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if len(payload.Data.Items) != 1 || payload.Data.Items[0]["id"] != "owned-notification" {
		t.Fatalf("notification list exposed wrong records: %#v", payload.Data.Items)
	}
	if payload.Data.Items[0]["title"] != "API token created" || payload.Data.Items[0]["message"] != "A new API token was created." {
		t.Fatalf("notification list did not localize display text: %#v", payload.Data.Items[0])
	}
	clear := httptest.NewRequest(http.MethodDelete, "http://casspeed.test/api/v1/users/notifications", nil)
	clear.AddCookie(&http.Cookie{Name: "user_session", Value: "notification-session"})
	clear.Header.Set("Authorization", "Bearer "+userToken)
	clear.AddCookie(&http.Cookie{Name: preferenceCSRFCookie, Value: "csrf-value"})
	clear.Header.Set("Origin", "http://casspeed.test")
	clear.Header.Set("X-CSRF-Token", "csrf-value")
	cleared := httptest.NewRecorder()
	s.handleUserNotificationsAPI(cleared, clear)
	if cleared.Code != http.StatusOK {
		t.Fatalf("notification clear returned %d: %s", cleared.Code, cleared.Body.String())
	}
	remaining, err := database.GetUserNotifications(context.Background(), model.UserIDString(other.ID), 10)
	if err != nil || len(remaining) != 1 || remaining[0].ID != "other-notification" {
		t.Fatalf("clearing one user's notifications changed another user's records: %#v err=%v", remaining, err)
	}
}

func TestUserNotificationPreferencesAPIPreservesRequiredEvents(t *testing.T) {
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	user := &model.User{Username: "notification-preferences-api", Email: "notification-preferences-api@example.test", Approved: true, EmailVerified: true}
	if err := database.CreateUser(context.Background(), user); err != nil {
		t.Fatal(err)
	}
	user, err = database.GetUserByUsername(context.Background(), user.Username)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CreateSession(context.Background(), &model.Session{ID: "notification-preferences-session", UserID: model.UserIDString(user.ID), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	s := minimalServer()
	s.Store = database
	s.UserHandler = handler.NewUserHandler(database)
	userToken := addTestUserBearer(t, database, model.UserIDString(user.ID))
	makeRequest := func(method, body string) *http.Request {
		request := httptest.NewRequest(method, "http://casspeed.test/api/v1/users/notifications/preferences", strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", "http://casspeed.test")
		request.Header.Set("X-CSRF-Token", "csrf-value")
		request.Header.Set("Authorization", "Bearer "+userToken)
		request.AddCookie(&http.Cookie{Name: "user_session", Value: "notification-preferences-session"})
		request.AddCookie(&http.Cookie{Name: preferenceCSRFCookie, Value: "csrf-value"})
		return request
	}
	read := httptest.NewRecorder()
	s.handleUserNotificationPreferencesAPI(read, makeRequest(http.MethodGet, ""))
	if read.Code != http.StatusOK {
		t.Fatalf("notification preferences GET returned %d: %s", read.Code, read.Body.String())
	}
	optional := httptest.NewRecorder()
	s.handleUserNotificationPreferencesAPI(optional, makeRequest(http.MethodPatch, `{"webui":{"profile_updated":false}}`))
	if optional.Code != http.StatusOK {
		t.Fatalf("optional preference update returned %d: %s", optional.Code, optional.Body.String())
	}
	locked := httptest.NewRecorder()
	s.handleUserNotificationPreferencesAPI(locked, makeRequest(http.MethodPatch, `{"email":{"login_alert":false}}`))
	if locked.Code != http.StatusBadRequest {
		t.Fatalf("required security preference update returned %d: %s", locked.Code, locked.Body.String())
	}
	settings, err := database.GetOrCreateUserSettings(context.Background(), model.UserIDString(user.ID))
	if err != nil {
		t.Fatal(err)
	}
	if settings.NotificationWebUI["profile_updated"] || !settings.NotificationEmail["login_alert"] {
		t.Fatalf("notification preferences differ from the required choices: webui=%#v email=%#v", settings.NotificationWebUI, settings.NotificationEmail)
	}
}
