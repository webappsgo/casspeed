package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/auth"
	"github.com/casapps/casspeed/src/server/handler"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
)

func TestUserRecoveryPageShowsStatusAndRegeneratesKeysWithCSRF(t *testing.T) {
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	passwordHash, err := auth.HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	user := &model.User{Username: "recovery-owner", Email: "recovery@example.test", PasswordHash: passwordHash, Approved: true, EmailVerified: true}
	if err := database.CreateUser(context.Background(), user); err != nil {
		t.Fatal(err)
	}
	secret, err := auth.NewTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	s := minimalServer()
	s.Store = database
	s.UserHandler = handler.NewUserHandler(database)
	s.encryptionKey = []byte(strings.Repeat("K", 32))
	encrypted, err := s.encryptTOTPSecret([]byte(secret))
	if err != nil {
		t.Fatal(err)
	}
	userID := userIDString(user.ID)
	if err := database.SaveUserTOTP(context.Background(), &model.TOTPSecret{UserID: userID, EncryptedSecret: encrypted, Enabled: true, RecoveryCodeHashes: []string{"existing-hash"}}); err != nil {
		t.Fatal(err)
	}
	identity := &pageIdentity{User: user}
	requestWithIdentity := func(request *http.Request) *http.Request {
		return request.WithContext(context.WithValue(request.Context(), pageIdentityContextKey{}, identity))
	}
	page := httptest.NewRecorder()
	get := requestWithIdentity(httptest.NewRequest(http.MethodGet, "https://casspeed.test/users/security/recovery", nil))
	s.handleUserRecoveryPage(page, get)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "recovery-password") || !strings.Contains(page.Body.String(), `action="/users/security/recovery/regenerate"`) || !strings.Contains(page.Body.String(), `name="current_password"`) || !strings.Contains(page.Body.String(), `name="totp_code"`) || strings.Contains(page.Body.String(), "existing-hash") {
		t.Fatalf("recovery page status/body = %d, %s", page.Code, page.Body.String())
	}
	csrf := "csrf-recovery-token"
	body := "csrf_token=" + csrf + "&current_password=" + url.QueryEscape("correct horse battery staple") + "&totp_code=" + testTOTPCode(t, secret, time.Now().UTC())
	post := httptest.NewRequest(http.MethodPost, "https://casspeed.test/users/security/recovery/regenerate", strings.NewReader(body))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.Header.Set("Origin", "https://casspeed.test")
	post.AddCookie(&http.Cookie{Name: preferenceCSRFCookie, Value: csrf})
	post = requestWithIdentity(post)
	response := httptest.NewRecorder()
	s.handleUserRecoveryPage(response, post)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Save these recovery keys now") {
		t.Fatalf("recovery regeneration status/body = %d, %s", response.Code, response.Body.String())
	}
	updated, err := database.GetUserTOTP(context.Background(), userID)
	if err != nil || updated == nil || len(updated.RecoveryCodeHashes) != 10 || updated.RecoveryCodeHashes[0] == "existing-hash" {
		t.Fatalf("stored recovery-key hashes = %+v, %v", updated, err)
	}
}
