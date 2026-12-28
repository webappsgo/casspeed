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

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/server/handler"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
	"github.com/go-chi/chi/v5"
)

func TestRotateUserTokenPreservesSettingsAndInvalidatesOldValue(t *testing.T) {
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = database.Close() }()
	user := &model.User{Username: "rotate-owner", Email: "rotate-owner@example.test", Approved: true, EmailVerified: true, CreatedAt: time.Now().UTC()}
	if err := database.CreateUser(context.Background(), user); err != nil {
		t.Fatal(err)
	}
	userID := model.UserIDString(user.ID)
	expiry := time.Now().UTC().Add(24 * time.Hour).Truncate(time.Second)
	oldSecret := "usr_" + strings.Repeat("a", 32)
	oldHash := sha256.Sum256([]byte(oldSecret))
	token := &model.APIToken{ID: "rotate-token", UserID: userID, Token: hex.EncodeToString(oldHash[:]), TokenPrefix: oldSecret[:8], Name: "deployment", Scope: "read-write", ExpiresAt: &expiry, CreatedAt: time.Now().UTC()}
	if err := database.CreateAPIToken(context.Background(), token); err != nil {
		t.Fatal(err)
	}
	s := minimalServer()
	s.Store = database
	s.UserHandler = handler.NewUserHandler(database)
	r := httptest.NewRequest(http.MethodPost, "/users/tokens/rotate-token/rotate", nil)
	r.Header.Set("Authorization", "Bearer "+oldSecret)
	route := chi.NewRouteContext()
	route.URLParams.Add("token_id", token.ID)
	r = r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, route))
	w := httptest.NewRecorder()
	s.handleRotateUserTokenAPI(w, r)
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("rotation status=%d body=%s", w.Code, w.Body.String())
	}
	var response struct {
		Data struct {
			ID    string `json:"id"`
			Token string `json:"token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil || response.Data.Token == "" {
		t.Fatalf("rotation response did not include token once: %s (%v)", w.Body.String(), err)
	}
	var responseFields map[string]json.RawMessage
	var dataFields map[string]json.RawMessage
	if err := json.Unmarshal(w.Body.Bytes(), &responseFields); err != nil || json.Unmarshal(responseFields["data"], &dataFields) != nil || len(dataFields) != 2 || dataFields["id"] == nil || dataFields["token"] == nil {
		t.Fatalf("rotation response must contain exactly id and token: %s", w.Body.String())
	}
	if response.Data.ID != token.ID {
		t.Fatalf("rotation ID = %q, want %q", response.Data.ID, token.ID)
	}
	updated, err := database.GetAPITokenByToken(context.Background(), response.Data.Token)
	if err != nil || updated == nil {
		t.Fatalf("new token lookup = %+v, %v", updated, err)
	}
	if updated.Name != token.Name || updated.Scope != token.Scope || updated.ExpiresAt == nil || !updated.ExpiresAt.Equal(expiry) || updated.TokenLast4 != response.Data.Token[len(response.Data.Token)-4:] {
		t.Fatalf("rotation changed token settings: %+v", updated)
	}
	old, err := database.GetAPITokenByToken(context.Background(), oldSecret)
	if err != nil || old != nil {
		t.Fatalf("old token remained valid: %+v, %v", old, err)
	}
}

func TestCreateUserTokenPersistsDisplayMetadataWithoutPlaintext(t *testing.T) {
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	user := &model.User{Username: "token-metadata-owner", Email: "token-metadata@example.test", Approved: true, EmailVerified: true, CreatedAt: time.Now().UTC()}
	if err := database.CreateUser(context.Background(), user); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateSession(context.Background(), &model.Session{ID: "token-metadata-session", UserID: model.UserIDString(user.ID), ExpiresAt: time.Now().Add(time.Hour), CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/users/tokens", strings.NewReader(`{"name":"metadata","scope":"read"}`))
	r.Header.Set("Content-Type", "application/json")
	r.AddCookie(&http.Cookie{Name: "user_session", Value: "token-metadata-session"})
	s := minimalServer()
	s.Config = config.Default()
	s.Config.Server.Security.Tokens.DefaultExpiry = "24h"
	s.Config.Server.Security.Tokens.MaxExpiry = "48h"
	s.Store = database
	s.UserHandler = handler.NewUserHandler(database)
	w := httptest.NewRecorder()
	s.handleCreateUserTokenAPI(w, r)
	if w.Code != http.StatusCreated || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("create token status/cache = %d/%q: %s", w.Code, w.Header().Get("Cache-Control"), w.Body.String())
	}
	var response model.OneTimeUserTokenEnvelope
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil || response.Data.Token == "" {
		t.Fatalf("one-time token response = %s (%v)", w.Body.String(), err)
	}
	stored, err := database.GetAPIToken(context.Background(), response.Data.ID)
	if err != nil || stored == nil {
		t.Fatalf("stored token lookup = %+v, %v", stored, err)
	}
	if stored.Token == response.Data.Token || stored.TokenLast4 != response.Data.Token[len(response.Data.Token)-4:] || stored.TokenPrefix != response.Data.Token[:8] {
		t.Fatalf("stored token metadata/hash = prefix %q last4 %q", stored.TokenPrefix, stored.TokenLast4)
	}
	if stored.ExpiresAt == nil || absDuration(stored.ExpiresAt.Sub(stored.CreatedAt)-24*time.Hour) > time.Second {
		t.Fatalf("configured default expiry = %v (created %v), want 24 hours", stored.ExpiresAt, stored.CreatedAt)
	}
}

func absDuration(value time.Duration) time.Duration {
	if value < 0 {
		return -value
	}
	return value
}

func TestHandleUserTokenAPIScopesTokensToAuthenticatedOwner(t *testing.T) {
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = database.Close() }()
	users := []*model.User{
		{Username: "token-owner", Email: "token-owner@example.test", Approved: true, EmailVerified: true, CreatedAt: time.Now().UTC()},
		{Username: "token-other", Email: "token-other@example.test", Approved: true, EmailVerified: true, CreatedAt: time.Now().UTC()},
	}
	for _, user := range users {
		if err := database.CreateUser(context.Background(), user); err != nil {
			t.Fatal(err)
		}
	}
	ownerID := model.UserIDString(users[0].ID)
	otherID := model.UserIDString(users[1].ID)
	ownerSecret := "usr_" + strings.Repeat("o", 32)
	otherSecret := "usr_" + strings.Repeat("x", 32)
	ownerHash := sha256.Sum256([]byte(ownerSecret))
	otherHash := sha256.Sum256([]byte(otherSecret))
	token := &model.APIToken{ID: "owner-token", UserID: ownerID, Token: hex.EncodeToString(ownerHash[:]), TokenPrefix: ownerSecret[:8], Name: "owner", Scope: "read-write", CreatedAt: time.Now().UTC()}
	if err := database.CreateAPIToken(context.Background(), token); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateAPIToken(context.Background(), &model.APIToken{ID: "other-token", UserID: otherID, Token: hex.EncodeToString(otherHash[:]), TokenPrefix: otherSecret[:8], Name: "other", Scope: "read", CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	s := minimalServer()
	s.Store = database
	s.UserHandler = handler.NewUserHandler(database)
	request := func(secret, tokenID string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/users/tokens/"+tokenID, nil)
		if secret != "" {
			r.Header.Set("Authorization", "Bearer "+secret)
		}
		route := chi.NewRouteContext()
		route.URLParams.Add("token_id", tokenID)
		return r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, route))
	}
	for _, test := range []struct {
		name       string
		secret     string
		tokenID    string
		wantStatus int
	}{
		{name: "owner can read own token", secret: ownerSecret, tokenID: token.ID, wantStatus: http.StatusOK},
		{name: "other owner cannot read token", secret: otherSecret, tokenID: token.ID, wantStatus: http.StatusNotFound},
		{name: "missing token is not found", secret: ownerSecret, tokenID: "missing", wantStatus: http.StatusNotFound},
		{name: "unauthenticated request is rejected", tokenID: token.ID, wantStatus: http.StatusUnauthorized},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			s.handleUserTokenAPI(response, request(test.secret, test.tokenID))
			if response.Code != test.wantStatus {
				t.Fatalf("token read status = %d; want %d: %s", response.Code, test.wantStatus, response.Body.String())
			}
		})
	}
}

func TestHandleAuthCheckAPIReportsBearerIdentity(t *testing.T) {
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = database.Close() }()
	user := &model.User{Username: "auth-check", Email: "auth-check@example.test", Approved: true, EmailVerified: true, CreatedAt: time.Now().UTC()}
	if err := database.CreateUser(context.Background(), user); err != nil {
		t.Fatal(err)
	}
	secret := "usr_" + strings.Repeat("c", 32)
	digest := sha256.Sum256([]byte(secret))
	if err := database.CreateAPIToken(context.Background(), &model.APIToken{ID: "auth-check-token", UserID: model.UserIDString(user.ID), Token: hex.EncodeToString(digest[:]), TokenPrefix: secret[:8], Name: "check", Scope: "agent", AgentID: "test-agent", CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	missingAgentIDSecret := "usr_" + strings.Repeat("m", 32)
	missingAgentIDHash := sha256.Sum256([]byte(missingAgentIDSecret))
	if err := database.CreateAPIToken(context.Background(), &model.APIToken{ID: "missing-agent-id-token", UserID: model.UserIDString(user.ID), Token: hex.EncodeToString(missingAgentIDHash[:]), TokenPrefix: missingAgentIDSecret[:8], Name: "invalid agent", Scope: "agent", CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	s := minimalServer()
	s.Store = database
	for _, test := range []struct {
		name       string
		header     string
		wantStatus int
	}{
		{name: "valid bearer token", header: "Bearer " + secret, wantStatus: http.StatusOK},
		{name: "missing bearer token", wantStatus: http.StatusUnauthorized},
		{name: "empty bearer token", header: "Bearer   ", wantStatus: http.StatusUnauthorized},
		{name: "invalid bearer token", header: "Bearer usr_invalid", wantStatus: http.StatusUnauthorized},
		{name: "agent token without an agent ID", header: "Bearer " + missingAgentIDSecret, wantStatus: http.StatusUnauthorized},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/api/auth/check", nil)
			r.Header.Set("Authorization", test.header)
			response := httptest.NewRecorder()
			s.handleAuthCheckAPI(response, r)
			if response.Code != test.wantStatus {
				t.Fatalf("auth check status = %d; want %d: %s", response.Code, test.wantStatus, response.Body.String())
			}
			if test.wantStatus == http.StatusOK && !strings.Contains(response.Body.String(), `"scope":"agent"`) {
				t.Fatalf("auth check omitted token scope: %s", response.Body.String())
			}
		})
	}
	for _, test := range []struct {
		path       string
		wantStatus int
	}{
		{path: "/api/v1/server/auth/check", wantStatus: http.StatusNoContent},
		{path: "/api/v1/users/agents/register", wantStatus: http.StatusNoContent},
		{path: "/api/v1/users/agents/heartbeat", wantStatus: http.StatusNoContent},
		{path: "/api/v1/users/agents/report", wantStatus: http.StatusNoContent},
		{path: "/api/v1/users/agents/agent/binaries/casspeed-agent-linux-amd64", wantStatus: http.StatusNoContent},
		{path: "/api/v1/users/tokens", wantStatus: http.StatusForbidden},
		{path: "/api/v1/users/agents/test-agent/heartbeat", wantStatus: http.StatusForbidden},
		{path: "/api/v1/users/agents/another-agent/heartbeat", wantStatus: http.StatusForbidden},
	} {
		r := httptest.NewRequest(http.MethodGet, test.path, nil)
		r.Header.Set("Authorization", "Bearer "+secret)
		response := httptest.NewRecorder()
		s.apiTokenMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		})).ServeHTTP(response, r)
		if response.Code != test.wantStatus {
			t.Errorf("agent token request %s status = %d; want %d: %s", test.path, response.Code, test.wantStatus, response.Body.String())
		}
	}
	s.Config.Server.APIVersion = "v2"
	r := httptest.NewRequest(http.MethodGet, "/api/v2/server/auth/check", nil)
	r.Header.Set("Authorization", "Bearer "+secret)
	response := httptest.NewRecorder()
	s.apiTokenMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})).ServeHTTP(response, r)
	if response.Code != http.StatusNoContent {
		t.Fatalf("v2 agent token auth check status = %d; want %d: %s", response.Code, http.StatusNoContent, response.Body.String())
	}
}

func TestUserAPITokenMiddlewareCountsDailyAuthenticatedRequests(t *testing.T) {
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})
	user := &model.User{Username: "api-count-user", Email: "api-count@example.test", Approved: true, EmailVerified: true}
	if err := database.CreateUser(context.Background(), user); err != nil {
		t.Fatal(err)
	}
	secret := "usr_" + strings.Repeat("q", 32)
	digest := sha256.Sum256([]byte(secret))
	userID := model.UserIDString(user.ID)
	if err := database.CreateAPIToken(context.Background(), &model.APIToken{ID: "api-count-token", UserID: userID, Token: hex.EncodeToString(digest[:]), TokenPrefix: secret[:8], Name: "test", Scope: "read-write", CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	s := minimalServer()
	s.Store = database
	h := s.apiTokenMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	for range 3 {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/users/profile", nil)
		r.Header.Set("Authorization", "Bearer "+secret)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusNoContent {
			t.Fatalf("authenticated request status = %d: %s", w.Code, w.Body.String())
		}
	}
	daily, err := database.GetUserAPIDailyActivity(context.Background(), userID, time.Now().UTC().Format("2006-01-02"))
	if err != nil || len(daily) != 1 || daily[0].RequestCount != 3 {
		t.Fatalf("daily authenticated API count = %#v, err=%v; want 3", daily, err)
	}
}
