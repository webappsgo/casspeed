package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/admin"
	"github.com/casapps/casspeed/src/auth"
	"github.com/casapps/casspeed/src/server/handler"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
	"github.com/go-chi/chi/v5"
)

func TestModerationUserDetailsRenderLoginAndAPIActivity(t *testing.T) {
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})
	if err := database.InitializeUserRoles(t.Context(), []model.ServerRole{{Name: "support", Permissions: []string{"read"}}}); err != nil {
		t.Fatalf("initialize support role fixture: %v", err)
	}
	user := &model.User{Username: "activity-detail", Email: "activity-detail@example.test", Role: "support", Approved: true, EmailVerified: true}
	if err := database.CreateUser(t.Context(), user); err != nil {
		t.Fatal(err)
	}
	userID := model.UserIDString(user.ID)
	now := time.Now().UTC().Truncate(time.Second)
	if err := database.RecordUserLoginActivity(t.Context(), userID, "failure", now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := database.RecordUserLoginActivity(t.Context(), userID, "success", now); err != nil {
		t.Fatal(err)
	}
	if err := database.RecordUserAPIRequest(t.Context(), userID, now); err != nil {
		t.Fatal(err)
	}
	s := minimalServer()
	s.Store = database
	s.AdminHandler = admin.NewHandler(database)
	r := httptest.NewRequest(http.MethodGet, "/server/administration/moderation/users/"+userID, nil)
	routeContext := chi.NewRouteContext()
	routeContext.URLParams.Add("id", userID)
	r = r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, routeContext))
	w := httptest.NewRecorder()
	s.handleAdminUsersPage(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("moderation detail status = %d: %s", w.Code, w.Body.String())
	}
	for _, expected := range []string{"support", "Login activity", "Successful", "Failed", "Authenticated API requests (last 30 days)", "2026"} {
		if !strings.Contains(w.Body.String(), expected) {
			t.Errorf("moderation detail missing %q", expected)
		}
	}
}

func TestUserPasswordLoginPersistsCoarseSuccessAndFailureActivity(t *testing.T) {
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})
	passwordHash, err := auth.HashPassword("Correct horse battery staple 8!")
	if err != nil {
		t.Fatal(err)
	}
	user := &model.User{Username: "login-activity", Email: "login-activity@example.test", PasswordHash: passwordHash, Approved: true, EmailVerified: true}
	if err := database.CreateUser(t.Context(), user); err != nil {
		t.Fatal(err)
	}
	authHandler := handler.NewAuthHandler(database)
	for _, password := range []string{"wrong password", "Correct horse battery staple 8!"} {
		body := `{"identifier":"login-activity","password":"` + password + `"}`
		request := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/login", strings.NewReader(body))
		response := httptest.NewRecorder()
		authHandler.Login(response, request)
	}
	activities, err := database.GetRecentUserLoginActivity(t.Context(), model.UserIDString(user.ID), 20)
	if err != nil || len(activities) != 2 || activities[0].Result != "success" || activities[1].Result != "failure" {
		t.Fatalf("login events = %#v, err=%v", activities, err)
	}
}
