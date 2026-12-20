package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	adminauth "github.com/casapps/casspeed/src/admin"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
)

func TestAdminAccountsPageShowsOwnIdentityAndAggregateCountOnly(t *testing.T) {
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	current := &model.Admin{Username: "private-admin-name", Password: adminauth.HashPassword("correct horse battery"), Role: "primary", Enabled: true}
	other := &model.Admin{Username: "other-private-admin", Password: adminauth.HashPassword("another correct horse"), Role: "admin", Enabled: true}
	for _, account := range []*model.Admin{current, other} {
		if err := database.CreateAdmin(context.Background(), account); err != nil {
			t.Fatal(err)
		}
	}
	if err := database.CreateAdminSession(context.Background(), &model.AdminSession{ID: "admin-account-page-session", AdminID: current.ID, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	s := minimalServer()
	s.Store = database
	s.AdminHandler = adminauth.NewHandler(database)
	s.AdminHandler.ConfigureChrome(nil, nil)
	request := httptest.NewRequest(http.MethodGet, "http://casspeed.test/server/administration/admins", nil)
	request.AddCookie(&http.Cookie{Name: "admin_session", Value: "admin-account-page-session"})
	response := httptest.NewRecorder()
	s.AdminHandler.RequireAuth(s.handleAdminAccountsPage)(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("administrator accounts page status = %d: %s", response.Code, response.Body.String())
	}
	body := response.Body.String()
	if !strings.Contains(body, "private-admin-name") || !strings.Contains(body, "2") || !strings.Contains(body, "/server/administration/admins/invite") {
		t.Fatalf("administrator accounts page omitted its own identity, aggregate count, or invite link: %s", body)
	}
	if strings.Contains(body, "other-private-admin") {
		t.Fatal("administrator accounts page exposed another administrator's identity")
	}
}
