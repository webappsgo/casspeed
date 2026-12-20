package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/server/handler"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
	"github.com/go-chi/chi/v5"
)

func TestUserSessionsAPIListsAndRevokesOnlyOwnSessions(t *testing.T) {
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	owner := &model.User{Username: "session-owner", Email: "session-owner@example.test", Approved: true, EmailVerified: true}
	other := &model.User{Username: "session-other", Email: "session-other@example.test", Approved: true, EmailVerified: true}
	for _, user := range []*model.User{owner, other} {
		if err := database.CreateUser(context.Background(), user); err != nil {
			t.Fatal(err)
		}
	}
	ownerID, otherID := model.UserIDString(owner.ID), model.UserIDString(other.ID)
	for _, session := range []*model.Session{
		{ID: "owner-current", UserID: ownerID, ExpiresAt: time.Now().Add(time.Hour), CreatedAt: time.Now()},
		{ID: "owner-other", UserID: ownerID, ExpiresAt: time.Now().Add(time.Hour), CreatedAt: time.Now()},
		{ID: "foreign-session", UserID: otherID, ExpiresAt: time.Now().Add(time.Hour), CreatedAt: time.Now()},
	} {
		if err := database.CreateSession(context.Background(), session); err != nil {
			t.Fatal(err)
		}
	}
	ownerSessions, err := database.ListUserSessions(context.Background(), ownerID)
	if err != nil || len(ownerSessions) != 2 {
		t.Fatalf("fixture owner sessions = %d, err=%v, owner ID=%q", len(ownerSessions), err, ownerID)
	}
	s := minimalServer()
	s.Store = database
	s.UserHandler = handler.NewUserHandler(database)
	userToken := addTestUserBearer(t, database, ownerID)
	list := httptest.NewRecorder()
	listRequest := httptest.NewRequest(http.MethodGet, "/api/v1/users/security/sessions", nil)
	listRequest.AddCookie(&http.Cookie{Name: "user_session", Value: "owner-current"})
	listRequest.Header.Set("Authorization", "Bearer "+userToken)
	s.handleUserSessionsAPI(list, listRequest)
	if list.Code != http.StatusOK {
		t.Fatalf("list status = %d: %s", list.Code, list.Body.String())
	}
	if list.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("session list cache policy = %q", list.Header().Get("Cache-Control"))
	}
	var payload struct {
		OK   bool `json:"ok"`
		Data struct {
			Sessions []struct {
				ID      string `json:"id"`
				Current bool   `json:"current"`
			} `json:"sessions"`
		} `json:"data"`
	}
	if err := json.Unmarshal(list.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if !payload.OK || len(payload.Data.Sessions) != 2 {
		t.Fatalf("session list response = %s", list.Body.String())
	}
	currentHash := sha256.Sum256([]byte("owner-current"))
	currentID := hex.EncodeToString(currentHash[:])
	foundCurrent := false
	for _, session := range payload.Data.Sessions {
		if session.ID == currentID && session.Current {
			foundCurrent = true
		}
	}
	if !foundCurrent {
		t.Fatalf("current session was not identified: %s", list.Body.String())
	}

	foreignHash := sha256.Sum256([]byte("foreign-session"))
	foreignID := hex.EncodeToString(foreignHash[:])
	deleteRequest := httptest.NewRequest(http.MethodDelete, "http://example.test/api/v1/users/security/sessions/"+foreignID, nil)
	deleteRequest.AddCookie(&http.Cookie{Name: "user_session", Value: "owner-current"})
	deleteRequest.Header.Set("Authorization", "Bearer "+userToken)
	deleteRequest.AddCookie(&http.Cookie{Name: preferenceCSRFCookie, Value: "csrf-value"})
	deleteRequest.Header.Set("X-CSRF-Token", "csrf-value")
	deleteRequest.Header.Set("Origin", "http://example.test")
	chiContext := chi.NewRouteContext()
	chiContext.URLParams.Add("session_id", foreignID)
	deleteRequest = deleteRequest.WithContext(context.WithValue(deleteRequest.Context(), chi.RouteCtxKey, chiContext))
	foreignResponse := httptest.NewRecorder()
	s.handleUserSessionsAPI(foreignResponse, deleteRequest)
	if foreignResponse.Code != http.StatusNotFound {
		t.Fatalf("foreign session revoke status = %d: %s", foreignResponse.Code, foreignResponse.Body.String())
	}

	ownerHash := sha256.Sum256([]byte("owner-other"))
	ownerSessionID := hex.EncodeToString(ownerHash[:])
	deleteRequest = httptest.NewRequest(http.MethodDelete, "http://example.test/api/v1/users/security/sessions/"+ownerSessionID, strings.NewReader(""))
	deleteRequest.AddCookie(&http.Cookie{Name: "user_session", Value: "owner-current"})
	deleteRequest.Header.Set("Authorization", "Bearer "+userToken)
	deleteRequest.AddCookie(&http.Cookie{Name: preferenceCSRFCookie, Value: "csrf-value"})
	deleteRequest.Header.Set("X-CSRF-Token", "csrf-value")
	deleteRequest.Header.Set("Origin", "http://example.test")
	chiContext = chi.NewRouteContext()
	chiContext.URLParams.Add("session_id", ownerSessionID)
	deleteRequest = deleteRequest.WithContext(context.WithValue(deleteRequest.Context(), chi.RouteCtxKey, chiContext))
	response := httptest.NewRecorder()
	s.handleUserSessionsAPI(response, deleteRequest)
	if response.Code != http.StatusOK {
		t.Fatalf("owner session revoke status = %d: %s", response.Code, response.Body.String())
	}
	remaining, err := database.ListUserSessions(context.Background(), ownerID)
	if err != nil || len(remaining) != 1 {
		t.Fatalf("remaining owner sessions = %d, err=%v", len(remaining), err)
	}

	currentRequest := httptest.NewRequest(http.MethodDelete, "http://example.test/api/v1/users/security/sessions/"+currentID, nil)
	currentRequest.AddCookie(&http.Cookie{Name: "user_session", Value: "owner-current"})
	currentRequest.AddCookie(&http.Cookie{Name: preferenceCSRFCookie, Value: "csrf-value"})
	currentRequest.Header.Set("Authorization", "Bearer "+userToken)
	currentRequest.Header.Set("X-CSRF-Token", "csrf-value")
	currentRequest.Header.Set("Origin", "http://example.test")
	chiContext = chi.NewRouteContext()
	chiContext.URLParams.Add("session_id", currentID)
	currentRequest = currentRequest.WithContext(context.WithValue(currentRequest.Context(), chi.RouteCtxKey, chiContext))
	currentResponse := httptest.NewRecorder()
	s.handleUserSessionsAPI(currentResponse, currentRequest)
	if currentResponse.Code != http.StatusOK || currentResponse.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("current session revoke status/cache = %d/%q: %s", currentResponse.Code, currentResponse.Header().Get("Cache-Control"), currentResponse.Body.String())
	}
	cleared := false
	for _, cookie := range currentResponse.Result().Cookies() {
		if cookie.Name == "user_session" && cookie.MaxAge < 0 {
			cleared = true
		}
	}
	if !cleared {
		t.Fatal("current session revoke did not clear the browser session cookie")
	}
	remaining, err = database.ListUserSessions(context.Background(), ownerID)
	if err != nil || len(remaining) != 0 {
		t.Fatalf("remaining owner sessions after current-session revoke = %d, err=%v", len(remaining), err)
	}
}

func TestUserSessionPageRevokingCurrentSessionSignsOut(t *testing.T) {
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	user := &model.User{Username: "session-page-owner", Email: "session-page-owner@example.test", Approved: true, EmailVerified: true}
	if err := database.CreateUser(context.Background(), user); err != nil {
		t.Fatal(err)
	}
	const secret = "current-page-session"
	if err := database.CreateSession(context.Background(), &model.Session{ID: secret, UserID: model.UserIDString(user.ID), ExpiresAt: time.Now().Add(time.Hour), CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(secret))
	sessionID := hex.EncodeToString(digest[:])
	s := minimalServer()
	s.Store = database
	getRequest := httptest.NewRequest(http.MethodGet, "http://example.test/users/security/sessions", nil)
	getRequest.AddCookie(&http.Cookie{Name: "user_session", Value: secret})
	getRequest = getRequest.WithContext(context.WithValue(getRequest.Context(), pageIdentityContextKey{}, &pageIdentity{User: user}))
	getResponse := httptest.NewRecorder()
	s.handleUserSecurityPage(getResponse, getRequest)
	if getResponse.Code != http.StatusOK || getResponse.Header().Get("Cache-Control") != "no-store" || !strings.Contains(getResponse.Body.String(), "/users/security/sessions/"+sessionID+"/revoke") {
		t.Fatalf("current session page action/status/cache = %d/%q; body contains revoke action=%t", getResponse.Code, getResponse.Header().Get("Cache-Control"), strings.Contains(getResponse.Body.String(), "/users/security/sessions/"+sessionID+"/revoke"))
	}
	r := httptest.NewRequest(http.MethodPost, "http://example.test/users/security/sessions/"+sessionID+"/revoke", strings.NewReader("csrf_token=csrf-value"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", "http://example.test")
	r.AddCookie(&http.Cookie{Name: "user_session", Value: secret})
	r.AddCookie(&http.Cookie{Name: preferenceCSRFCookie, Value: "csrf-value"})
	chiContext := chi.NewRouteContext()
	chiContext.URLParams.Add("sessionID", sessionID)
	r = r.WithContext(context.WithValue(r.Context(), pageIdentityContextKey{}, &pageIdentity{User: user}))
	r = r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, chiContext))
	w := httptest.NewRecorder()
	s.handleUserSecurityPage(w, r)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/server/auth/login" {
		t.Fatalf("current session revoke redirect = %d %q", w.Code, w.Header().Get("Location"))
	}
	cleared := false
	for _, cookie := range w.Result().Cookies() {
		if cookie.Name == "user_session" && cookie.MaxAge < 0 {
			cleared = true
		}
	}
	if !cleared {
		t.Fatal("current session revoke page did not clear the browser session cookie")
	}
	remaining, err := database.ListUserSessions(context.Background(), model.UserIDString(user.ID))
	if err != nil || len(remaining) != 0 {
		t.Fatalf("remaining sessions = %d, err=%v", len(remaining), err)
	}
}
