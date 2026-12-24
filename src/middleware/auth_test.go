package middleware

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
)

func TestAuthMiddlewareAuthenticatesSessionWithoutInjectedClock(t *testing.T) {
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	user := &model.User{Username: "reader", Email: "reader@example.test"}
	if err := database.CreateUser(context.Background(), user); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateSession(context.Background(), &model.Session{ID: "session-token", UserID: model.UserIDString(user.ID), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := GetUserFromContext(r.Context()); got == nil || got.ID != user.ID {
			t.Errorf("authenticated context user = %#v, want id %d", got, user.ID)
		}
		w.WriteHeader(http.StatusNoContent)
	})
	handler := AuthMiddleware(database)(next)
	request := httptest.NewRequest(http.MethodGet, "/private", nil)
	request.AddCookie(&http.Cookie{Name: "session", Value: "session-token"})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("authenticated response = %d %q", response.Code, response.Body.String())
	}
}

func TestAuthMiddlewareRejectsMissingAndExpiredSessions(t *testing.T) {
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	user := &model.User{Username: "reader", Email: "reader@example.test"}
	if err := database.CreateUser(context.Background(), user); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateSession(context.Background(), &model.Session{ID: "expired-token", UserID: model.UserIDString(user.ID), ExpiresAt: time.Now().Add(-time.Hour)}); err != nil {
		t.Fatal(err)
	}
	handler := AuthMiddleware(database)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("unauthenticated request reached the protected handler")
	}))
	for _, test := range []struct {
		name        string
		cookieValue string
		wantBody    string
	}{
		{name: "missing cookie", wantBody: "Sign in to continue."},
		{name: "expired session", cookieValue: "expired-token", wantBody: "Sign in to continue."},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/private", nil)
			if test.cookieValue != "" {
				request.AddCookie(&http.Cookie{Name: "session", Value: test.cookieValue})
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != http.StatusUnauthorized || response.Body.String() != test.wantBody+"\n" {
				t.Fatalf("unauthenticated response = %d %q", response.Code, response.Body.String())
			}
		})
	}
}

func TestGetUserFromContextHandlesMissingAndWrongValues(t *testing.T) {
	if GetUserFromContext(context.Background()) != nil {
		t.Fatal("GetUserFromContext returned a user from an empty context")
	}
	ctx := context.WithValue(context.Background(), UserContextKey, "not a user")
	if GetUserFromContext(ctx) != nil {
		t.Fatal("GetUserFromContext returned a value with the wrong type")
	}
}
