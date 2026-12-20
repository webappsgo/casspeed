package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/server/handler"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
)

func TestUserPrivacyAndAppearanceSettingsAPIsAreSeparateAndStrict(t *testing.T) {
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	user := &model.User{Username: "category-owner", Email: "category-owner@example.test", Approved: true, EmailVerified: true, Visibility: "private"}
	if err := database.CreateUser(context.Background(), user); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateSession(context.Background(), &model.Session{ID: "category-session", UserID: model.UserIDString(user.ID), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	s := minimalServer()
	s.Store = database
	s.UserHandler = handler.NewUserHandler(database)
	token := addTestUserBearer(t, database, model.UserIDString(user.ID))
	request := func(method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://example.test"+path, strings.NewReader(body))
		r.AddCookie(&http.Cookie{Name: "user_session", Value: "category-session"})
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", "application/json")
		if method == http.MethodPatch {
			r.AddCookie(&http.Cookie{Name: preferenceCSRFCookie, Value: "csrf-value"})
			r.Header.Set("X-CSRF-Token", "csrf-value")
			r.Header.Set("Origin", "http://example.test")
		}
		response := httptest.NewRecorder()
		if strings.Contains(path, "/privacy") {
			s.handleUserPrivacySettingsAPI(response, r)
		} else {
			s.handleUserAppearanceSettingsAPI(response, r)
		}
		return response
	}
	privacy := request(http.MethodGet, "/api/v1/users/settings/privacy", "")
	if privacy.Code != http.StatusOK || !strings.Contains(privacy.Body.String(), `"visibility":"private"`) || strings.Contains(privacy.Body.String(), `"account"`) {
		t.Fatalf("privacy GET = %d: %s", privacy.Code, privacy.Body.String())
	}
	privacyPatch := request(http.MethodPatch, "/api/v1/users/settings/privacy", `{"visibility":"public","show_email":true}`)
	if privacyPatch.Code != http.StatusOK || !strings.Contains(privacyPatch.Body.String(), `"visibility":"public"`) {
		t.Fatalf("privacy PATCH = %d: %s", privacyPatch.Code, privacyPatch.Body.String())
	}
	appearance := request(http.MethodPatch, "/api/v1/users/settings/appearance", `{"theme":"light","date_format":"DD/MM/YYYY","reduce_motion":true}`)
	if appearance.Code != http.StatusOK || !strings.Contains(appearance.Body.String(), `"date_format":"DD/MM/YYYY"`) || !strings.Contains(appearance.Body.String(), `"theme":"light"`) {
		t.Fatalf("appearance PATCH = %d: %s", appearance.Code, appearance.Body.String())
	}
	unknown := request(http.MethodPatch, "/api/v1/users/settings/appearance", `{"language":"fr"}`)
	if unknown.Code != http.StatusBadRequest {
		t.Fatalf("unknown appearance field status=%d body=%s", unknown.Code, unknown.Body.String())
	}
	invalid := request(http.MethodPatch, "/api/v1/users/settings/appearance", `{"theme":"sepia"}`)
	if invalid.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid appearance value status=%d body=%s", invalid.Code, invalid.Body.String())
	}
}
