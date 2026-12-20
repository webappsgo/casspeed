package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/casapps/casspeed/src/auth"
	"github.com/casapps/casspeed/src/server/handler"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
)

func mustJSONTestString(t *testing.T, value string) string {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

func TestUserReauthenticationCreatesSessionBoundSingleUseProof(t *testing.T) {
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = database.Close() }()
	passwordHash, err := auth.HashPassword("Correct horse battery staple 123!")
	if err != nil {
		t.Fatal(err)
	}
	user := &model.User{Username: "reauth", Email: "reauth@example.test", PasswordHash: passwordHash, Approved: true, EmailVerified: true}
	if err := database.CreateUser(context.Background(), user); err != nil {
		t.Fatal(err)
	}
	s := minimalServer()
	s.Store = database
	s.UserHandler = handler.NewUserHandler(database)
	userID := model.UserIDString(user.ID)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/users/reauthenticate", strings.NewReader(`{"password":"Correct horse battery staple 123!"}`))
	request = request.WithContext(context.WithValue(request.Context(), apiTokenContextKey{}, apiTokenIdentity{UserID: userID, ID: "token-a", Owner: "user:" + userID}))
	response := httptest.NewRecorder()
	s.handleUserReauthentication(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"verified":true`) {
		t.Fatalf("reauthentication response = %d: %s", response.Code, response.Body.String())
	}
	if !s.consumeUserReauthentication(request, userID) {
		t.Fatal("fresh proof was not consumable by its token")
	}
	if s.consumeUserReauthentication(request, userID) {
		t.Fatal("proof was consumed more than once")
	}
	foreign := request.WithContext(context.WithValue(request.Context(), apiTokenContextKey{}, apiTokenIdentity{UserID: userID, ID: "token-b", Owner: "user:" + userID}))
	if s.consumeUserReauthentication(foreign, userID) {
		t.Fatal("proof transferred to another token")
	}
}
