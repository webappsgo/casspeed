package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
)

func TestAdminAccountAPIProtectsCurrentAndPrimaryAccounts(t *testing.T) {
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = database.Close() }()
	primary := &model.Admin{Username: "primary-admin", Password: "hash", Role: "admin", Enabled: true}
	secondary := &model.Admin{Username: "secondary-admin", Password: "hash", Role: "admin", Enabled: true}
	if err := database.CreateAdmin(context.Background(), primary); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateAdmin(context.Background(), secondary); err != nil {
		t.Fatal(err)
	}
	s := minimalServer()
	s.Store = database
	identity := apiTokenIdentity{ID: "admin-" + strconv.Itoa(primary.ID), Owner: "admin:" + strconv.Itoa(primary.ID), Admin: true, Scope: "global"}
	call := func(method, path, username string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, nil)
		r.SetPathValue("username", username)
		r = r.WithContext(context.WithValue(r.Context(), apiTokenContextKey{}, identity))
		response := httptest.NewRecorder()
		s.handleAdminAccountAPI(response, r)
		return response
	}
	if response := call(http.MethodPost, "/api/v1/server/administration/accounts/secondary-admin/disable", "secondary-admin"); response.Code != http.StatusOK {
		t.Fatalf("disable secondary admin = %d %s", response.Code, response.Body.String())
	}
	if response := call(http.MethodPost, "/api/v1/server/administration/accounts/primary-admin/disable", "primary-admin"); response.Code != http.StatusConflict {
		t.Fatalf("disable current primary admin = %d %s", response.Code, response.Body.String())
	}
	if response := call(http.MethodDelete, "/api/v1/server/administration/accounts/primary-admin", "primary-admin"); response.Code != http.StatusConflict {
		t.Fatalf("delete current primary admin = %d %s", response.Code, response.Body.String())
	}
	if response := call(http.MethodPost, "/api/v1/server/administration/accounts/secondary-admin/enable", "secondary-admin"); response.Code != http.StatusOK {
		t.Fatalf("enable secondary admin = %d %s", response.Code, response.Body.String())
	}
	if response := call(http.MethodDelete, "/api/v1/server/administration/accounts/secondary-admin", "secondary-admin"); response.Code != http.StatusOK {
		t.Fatalf("delete secondary admin = %d %s", response.Code, response.Body.String())
	}
	if response := call(http.MethodGet, "/api/v1/server/administration/accounts/secondary-admin", "secondary-admin"); response.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET admin account = %d %s", response.Code, response.Body.String())
	}
	if response := call(http.MethodDelete, "/api/v1/server/administration/accounts/invite", "invite"); response.Code != http.StatusBadRequest {
		t.Fatalf("delete reserved administrator username = %d %s", response.Code, response.Body.String())
	}
}
