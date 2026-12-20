package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/auth"
	"github.com/casapps/casspeed/src/server/handler"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
)

func TestUserPasswordAPIRequiresWriteScopeAndRevokesSessions(t *testing.T) {
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = database.Close() }()
	passwordHash, err := auth.HashPassword("CurrentPassword123!")
	if err != nil {
		t.Fatal(err)
	}
	user := &model.User{Username: "password-api", Email: "password-api@example.test", PasswordHash: passwordHash, Approved: true, EmailVerified: true, CreatedAt: time.Now().UTC()}
	if err := database.CreateUser(context.Background(), user); err != nil {
		t.Fatal(err)
	}
	userID := model.UserIDString(user.ID)
	createToken := func(id, scope string) string {
		secret := "usr_" + strings.Repeat(id, 32)
		digest := sha256.Sum256([]byte(secret))
		if err := database.CreateAPIToken(context.Background(), &model.APIToken{ID: id, UserID: userID, Token: hex.EncodeToString(digest[:]), TokenPrefix: secret[:8], Name: id, Scope: scope, CreatedAt: time.Now().UTC()}); err != nil {
			t.Fatal(err)
		}
		return secret
	}
	writeToken := createToken("w", "read-write")
	readToken := createToken("r", "read")
	if err := database.CreateSession(context.Background(), &model.Session{ID: "old-session", UserID: userID, ExpiresAt: time.Now().UTC().Add(time.Hour), CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	s := minimalServer()
	s.Store = database
	s.UserHandler = handler.NewUserHandler(database)
	call := func(secret, scope, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/users/password", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+secret)
		r = r.WithContext(context.WithValue(r.Context(), apiTokenContextKey{}, apiTokenIdentity{UserID: userID, ID: "token", Owner: "user:" + userID, Scope: scope}))
		response := httptest.NewRecorder()
		s.handleUserPasswordAPI(response, r)
		return response
	}
	if response := call(readToken, "read", `{"current_password":"CurrentPassword123!","new_password":"UpdatedPassword456!","confirm_password":"UpdatedPassword456!"}`); response.Code != http.StatusForbidden {
		t.Fatalf("read-scope password change = %d %s", response.Code, response.Body.String())
	}
	if response := call(writeToken, "read-write", `{"current_password":"wrong","new_password":"UpdatedPassword456!","confirm_password":"UpdatedPassword456!"}`); response.Code != http.StatusUnauthorized {
		t.Fatalf("wrong current password = %d %s", response.Code, response.Body.String())
	}
	if response := call(writeToken, "read-write", `{"current_password":"CurrentPassword123!","new_password":"short","confirm_password":"short"}`); response.Code != http.StatusBadRequest {
		t.Fatalf("weak new password = %d %s", response.Code, response.Body.String())
	}
	if response := call(writeToken, "read-write", `{"current_password":"CurrentPassword123!","new_password":"UpdatedPassword456!","confirm_password":"different"}`); response.Code != http.StatusBadRequest {
		t.Fatalf("mismatched confirmation = %d %s", response.Code, response.Body.String())
	}
	response := call(writeToken, "read-write", `{"current_password":"CurrentPassword123!","new_password":"UpdatedPassword456!","confirm_password":"UpdatedPassword456!"}`)
	if response.Code != http.StatusOK {
		t.Fatalf("password update = %d %s", response.Code, response.Body.String())
	}
	if len(response.Result().Cookies()) == 0 || response.Result().Cookies()[0].MaxAge >= 0 {
		t.Fatalf("password update did not expire the user session cookie: %#v", response.Result().Cookies())
	}
	updated, err := database.GetUser(context.Background(), userID)
	if err != nil || !auth.VerifyPassword("UpdatedPassword456!", updated.PasswordHash) {
		t.Fatalf("updated password verification failed: err=%v", err)
	}
	if session, err := database.GetSession(context.Background(), "old-session"); err != nil || session != nil {
		t.Fatalf("old session remained active: %+v, err=%v", session, err)
	}
}
