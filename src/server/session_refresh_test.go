package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/admin"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
)

func TestRefreshUserSessionRotatesCookieAndRejectsReplay(t *testing.T) {
	db, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	now := time.Now().UTC()
	user := &model.User{Username: "refresh-user", PasswordHash: "unusable", Role: "user", Approved: true, CreatedAt: now, UpdatedAt: now}
	if err := db.CreateUser(context.Background(), user); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateSession(context.Background(), &model.Session{ID: "old-user-session", UserID: model.UserIDString(user.ID), CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	s := &Server{Store: db}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/refresh", nil)
	request.AddCookie(&http.Cookie{Name: "user_session", Value: "old-user-session"})
	response := httptest.NewRecorder()
	s.handleWebSessionRefresh(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("refresh status = %d, body=%s", response.Code, response.Body.String())
	}
	var payload struct {
		Data struct {
			ExpiresAt time.Time `json:"expires_at"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil || payload.Data.ExpiresAt.IsZero() {
		t.Fatalf("refresh response = %s, err=%v", response.Body.String(), err)
	}
	var replacement *http.Cookie
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "user_session" {
			replacement = cookie
		}
	}
	if replacement == nil || replacement.Value == "old-user-session" || replacement.Expires.IsZero() {
		t.Fatalf("replacement cookie = %+v", replacement)
	}
	if old, err := db.GetSession(context.Background(), "old-user-session"); err != nil || old != nil {
		t.Fatalf("old session remains: session=%+v err=%v", old, err)
	}
	if current, err := db.GetSession(context.Background(), replacement.Value); err != nil || current == nil {
		t.Fatalf("replacement session missing: session=%+v err=%v", current, err)
	}
	replay := httptest.NewRecorder()
	s.handleWebSessionRefresh(replay, request)
	if replay.Code != http.StatusUnauthorized {
		t.Fatalf("replayed refresh status = %d, want 401", replay.Code)
	}
}

func TestRefreshRejectsBearerTokens(t *testing.T) {
	s := &Server{}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/refresh", nil)
	request.Header.Set("Authorization", "Bearer adm_example")
	response := httptest.NewRecorder()
	s.handleWebSessionRefresh(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("bearer refresh status = %d, want 400", response.Code)
	}
}

func TestRefreshAdminSessionRotatesCookie(t *testing.T) {
	db, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	now := time.Now().UTC()
	account := &model.Admin{Username: "refresh-admin", Password: admin.HashPassword("Old password 123!"), Role: "admin", Enabled: true, CreatedAt: now, UpdatedAt: now}
	if err := db.CreateAdmin(context.Background(), account); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateAdminSession(context.Background(), &model.AdminSession{ID: "old-admin-session", AdminID: account.ID, IPAddress: "127.0.0.1", CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	s := &Server{Store: db}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/refresh", nil)
	request.AddCookie(&http.Cookie{Name: "admin_session", Value: "old-admin-session"})
	response := httptest.NewRecorder()
	s.handleWebSessionRefresh(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("refresh status = %d, body=%s", response.Code, response.Body.String())
	}
	var replacement *http.Cookie
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "admin_session" {
			replacement = cookie
		}
	}
	if replacement == nil || replacement.Value == "old-admin-session" {
		t.Fatalf("replacement cookie = %+v", replacement)
	}
	if old, err := db.GetAdminSession(context.Background(), "old-admin-session"); err != nil || old != nil {
		t.Fatalf("old admin session remains: session=%+v err=%v", old, err)
	}
	if current, err := db.GetAdminSession(context.Background(), replacement.Value); err != nil || current == nil {
		t.Fatalf("replacement admin session missing: session=%+v err=%v", current, err)
	}
}
