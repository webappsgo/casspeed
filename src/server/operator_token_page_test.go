package server

import (
	"context"
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/admin"
	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
)

func TestOperatorTokenPageRotatesAndRevokesOnlyOperatorSessions(t *testing.T) {
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	account := &model.Admin{Username: "primary", Password: admin.HashPassword("fresh-password"), Role: "primary", Enabled: true}
	if err := database.CreateAdmin(context.Background(), account); err != nil {
		t.Fatal(err)
	}
	account, err = database.GetAdminByUsername(context.Background(), account.Username)
	if err != nil {
		t.Fatal(err)
	}
	passwordSession := &model.AdminSession{ID: "password-session", AdminID: account.ID, AuthMethod: "password", ExpiresAt: time.Now().Add(time.Hour)}
	if err := database.CreateAdminSession(context.Background(), passwordSession); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateAdminSession(context.Background(), &model.AdminSession{ID: "operator-session", AdminID: account.ID, AuthMethod: "server_token", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	secretsPath := filepath.Join(t.TempDir(), "secrets.yml")
	secrets, err := config.LoadOrCreateSecrets(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	operatorToken := secrets.ServerToken
	s := minimalServer()
	s.Store = database
	s.SecretsPath = secretsPath
	s.operatorTokenHash = sha256.Sum256([]byte(operatorToken))
	s.AdminHandler = admin.NewHandler(database)
	protected := s.AdminHandler.RequireAuth(s.handleAdminOperatorTokenPage)
	post := func(sessionID, field, value string) *httptest.ResponseRecorder {
		t.Helper()
		form := url.Values{"csrf_token": {sessionID}, field: {value}}
		request := httptest.NewRequest(http.MethodPost, "https://casspeed.test/server/administration/security", strings.NewReader(form.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Header.Set("Origin", "https://casspeed.test")
		request.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionID})
		response := httptest.NewRecorder()
		protected(response, request)
		return response
	}
	get := httptest.NewRequest(http.MethodGet, "https://casspeed.test/server/administration/security", nil)
	get.AddCookie(&http.Cookie{Name: "admin_session", Value: passwordSession.ID})
	getResponse := httptest.NewRecorder()
	protected(getResponse, get)
	if getResponse.Code != http.StatusOK || !strings.Contains(getResponse.Body.String(), "adm_••••••••") {
		t.Fatalf("operator-token page GET = %d body=%s", getResponse.Code, getResponse.Body.String())
	}
	rotatedResponse := post(passwordSession.ID, "current_password", "fresh-password")
	if rotatedResponse.Code != http.StatusOK {
		t.Fatalf("password-session rotation = %d body=%s", rotatedResponse.Code, rotatedResponse.Body.String())
	}
	rotated := regexp.MustCompile(`adm_[A-Za-z0-9]{32}`).FindString(rotatedResponse.Body.String())
	if rotated == "" || rotated == operatorToken {
		t.Fatalf("new operator token was not shown once: %s", rotatedResponse.Body.String())
	}
	loaded, err := config.LoadOrCreateSecrets(secretsPath)
	if err != nil || loaded.ServerToken != rotated {
		t.Fatalf("persisted operator token = %q, err=%v", loaded.ServerToken, err)
	}
	if session, err := database.GetAdminSession(context.Background(), passwordSession.ID); err != nil || session == nil || session.AuthMethod != "password" {
		t.Fatalf("password session was revoked or changed: %#v, %v", session, err)
	}
	if session, err := database.GetAdminSession(context.Background(), "operator-session"); err != nil || session == nil {
		t.Fatalf("password-session rotation revoked operator session early: %#v, %v", session, err)
	}

	s.operatorTokenMu.Lock()
	s.operatorTokenHash = sha256.Sum256([]byte(rotated))
	s.operatorTokenMu.Unlock()
	operatorResponse := post("operator-session", "server_token", rotated)
	if operatorResponse.Code != http.StatusOK {
		t.Fatalf("operator-session rotation = %d body=%s", operatorResponse.Code, operatorResponse.Body.String())
	}
	if session, err := database.GetAdminSession(context.Background(), "operator-session"); err != nil || session != nil {
		t.Fatalf("operator-token session survived its credential rotation: %#v, %v", session, err)
	}
	if session, err := database.GetAdminSession(context.Background(), passwordSession.ID); err != nil || session == nil {
		t.Fatalf("operator-token rotation revoked password session: %#v, %v", session, err)
	}
}
