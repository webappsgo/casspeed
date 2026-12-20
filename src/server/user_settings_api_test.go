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

func TestUserSettingsAPIExposesOnlyAccountSettingsAndAppliesPartialPatch(t *testing.T) {
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	user := &model.User{Username: "settings-owner", Email: "settings-owner@example.test", Approved: true, EmailVerified: true, Visibility: "private", DisplayName: "Settings Owner"}
	if err := database.CreateUser(context.Background(), user); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateSession(context.Background(), &model.Session{ID: "settings-session", UserID: model.UserIDString(user.ID), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	s := minimalServer()
	s.Store = database
	s.UserHandler = handler.NewUserHandler(database)
	userToken := addTestUserBearer(t, database, model.UserIDString(user.ID))
	request := httptest.NewRequest(http.MethodGet, "/api/v1/users/settings", nil)
	request.AddCookie(&http.Cookie{Name: "user_session", Value: "settings-session"})
	request.Header.Set("Authorization", "Bearer "+userToken)
	response := httptest.NewRecorder()
	s.handleUserSettingsAPI(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("settings GET = %d: %s", response.Code, response.Body.String())
	}
	var getPayload struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &getPayload); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"display_name", "bio", "location", "website", "timezone"} {
		if _, ok := getPayload.Data[key]; !ok {
			t.Errorf("settings GET is missing %q: %s", key, response.Body.String())
		}
	}
	for _, key := range []string{"account", "privacy", "notifications", "appearance", "language"} {
		if _, ok := getPayload.Data[key]; ok {
			t.Errorf("settings GET exposes out-of-contract field %q", key)
		}
	}
	patch := httptest.NewRequest(http.MethodPatch, "http://example.test/api/v1/users/settings", strings.NewReader(`{"bio":"Updated bio","website":"https://example.test/profile","timezone":null}`))
	patch.AddCookie(&http.Cookie{Name: "user_session", Value: "settings-session"})
	patch.Header.Set("Authorization", "Bearer "+userToken)
	patch.AddCookie(&http.Cookie{Name: preferenceCSRFCookie, Value: "csrf-value"})
	patch.Header.Set("Content-Type", "application/json")
	patch.Header.Set("X-CSRF-Token", "csrf-value")
	patch.Header.Set("Origin", "http://example.test")
	patched := httptest.NewRecorder()
	s.handleUserSettingsAPI(patched, patch)
	if patched.Code != http.StatusOK || !strings.Contains(patched.Body.String(), `"timezone":null`) {
		t.Fatalf("settings PATCH = %d: %s", patched.Code, patched.Body.String())
	}
	updated, err := database.GetUser(context.Background(), model.UserIDString(user.ID))
	if err != nil || updated.Bio != "Updated bio" || updated.Website != "https://example.test/profile" || updated.Timezone != "" {
		t.Fatalf("updated user = %#v, err=%v", updated, err)
	}
	unknown := httptest.NewRequest(http.MethodPatch, "http://example.test/api/v1/users/settings", strings.NewReader(`{"language":"fr"}`))
	unknown.AddCookie(&http.Cookie{Name: "user_session", Value: "settings-session"})
	unknown.Header.Set("Authorization", "Bearer "+userToken)
	unknown.AddCookie(&http.Cookie{Name: preferenceCSRFCookie, Value: "csrf-value"})
	unknown.Header.Set("Content-Type", "application/json")
	unknown.Header.Set("X-CSRF-Token", "csrf-value")
	unknown.Header.Set("Origin", "http://example.test")
	unknownResponse := httptest.NewRecorder()
	s.handleUserSettingsAPI(unknownResponse, unknown)
	if unknownResponse.Code != http.StatusBadRequest {
		t.Fatalf("unknown settings PATCH = %d: %s", unknownResponse.Code, unknownResponse.Body.String())
	}
}
