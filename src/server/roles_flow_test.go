package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
	"github.com/go-chi/chi/v5"
)

func TestRoleLifecycleValidatesPersistsAndReassignsUsers(t *testing.T) {
	st, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	configPath := filepath.Join(t.TempDir(), "server.yml")
	cfg := config.Default()
	s := &Server{Config: cfg, ConfigPath: configPath, Store: st}
	if err := s.createRole("x", []string{"read"}); err == nil {
		t.Fatal("role names shorter than two characters were accepted")
	}
	if err := s.createRole("reviewer", []string{"write", "read", "read"}); err != nil {
		t.Fatalf("create role: %v", err)
	}
	if err := s.createRole("reviewer", []string{"read"}); err == nil {
		t.Fatal("duplicate role was accepted")
	}
	if got := cfg.Server.Users.Roles.Permissions["reviewer"]; !reflect.DeepEqual(got, []string{"read", "write"}) {
		t.Fatalf("stored role permissions = %v", got)
	}
	if err := st.InitializeUserRoles(context.Background(), nil); err != nil {
		t.Fatalf("reload role records: %v", err)
	}
	roles, err := st.ListUserRoles(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(roles) != 4 || !reflect.DeepEqual(roles[2].Permissions, []string{"read", "write"}) {
		t.Fatalf("persisted role records = %#v", roles)
	}
	if err := s.updateRole("admin", []string{"read"}); err == nil {
		t.Fatal("protected admin role was editable")
	}
	if err := s.updateRole("reviewer", []string{"moderate"}); err != nil {
		t.Fatalf("update role: %v", err)
	}
	if err := s.deleteRole(context.Background(), cfg.Server.Users.Roles.Default); err == nil {
		t.Fatal("default role was deleted")
	}
	if err := s.deleteRole(context.Background(), "user"); err == nil {
		t.Fatal("protected user role was deleted")
	}
	if err := s.deleteRoleAndReassign(context.Background(), "reviewer", "user"); err != nil {
		t.Fatalf("delete unassigned role: %v", err)
	}
	if roles := s.rolesLocked(); len(roles) == 0 {
		t.Fatal("built-in roles disappeared")
	}
}

func TestRoleDetailPageShowsEditableRoleAndSafeDeleteForm(t *testing.T) {
	server := newRouteDriftServer(t)
	server.ConfigPath = filepath.Join(t.TempDir(), "server.yml")
	if err := server.createRole("reviewer", []string{"read"}); err != nil {
		t.Fatal(err)
	}
	path := "/server/administration/users/roles/reviewer"
	request := httptest.NewRequest(http.MethodGet, "http://casspeed.test"+path, nil)
	routeContext := chi.NewRouteContext()
	routeContext.URLParams.Add("id", "reviewer")
	request = request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeContext))
	response := httptest.NewRecorder()
	server.handleRolesPage(response, request)
	body := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(body, "reviewer") || !strings.Contains(body, `name="replacement_role_id"`) || !strings.Contains(body, `name="confirm"`) || !strings.Contains(body, `method="post"`) {
		t.Fatalf("role detail returned %d or omitted its edit/delete controls: %s", response.Code, body)
	}
}

func TestRoleDeletionReassignsUsersTransactionally(t *testing.T) {
	st, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	cfg := config.Default()
	cfg.Server.Users.Roles.Available = append(cfg.Server.Users.Roles.Available, "reviewer")
	cfg.Server.Users.Roles.Default = "user"
	cfg.Server.Users.Roles.Permissions["reviewer"] = []string{"read"}
	configuredRoles := []model.ServerRole{{Name: "admin", Permissions: []string{"read", "write", "delete", "moderate"}, BuiltIn: true}, {Name: "moderator", Permissions: []string{"read", "write", "moderate"}, BuiltIn: true}, {Name: "user", Permissions: []string{"read"}, BuiltIn: true}, {Name: "reviewer", Permissions: []string{"read"}}}
	if err := st.InitializeUserRoles(context.Background(), configuredRoles); err != nil {
		t.Fatal(err)
	}
	s := &Server{Config: cfg, Store: st}
	if err := s.createRole("reviewer", []string{"read"}); err == nil {
		t.Fatal("duplicate role was accepted")
	}
	if err := st.CreateUser(context.Background(), &model.User{Username: "assigned", Email: "assigned@example.test", Role: "reviewer", Approved: true, EmailVerified: true}); err != nil {
		t.Fatal(err)
	}
	if err := s.deleteRoleAndReassign(context.Background(), "reviewer", "user"); err != nil {
		t.Fatalf("assigned role reassignment failed: %v", err)
	}
	updated, err := st.GetUser(context.Background(), "1")
	if err != nil || updated == nil || updated.Role != "user" {
		t.Fatalf("assigned user was not transactionally reassigned: user=%#v err=%v", updated, err)
	}
	if err := s.deleteRole(context.Background(), "missing"); err == nil {
		t.Fatal("unknown role was deleted")
	}
}

func TestBuiltInRolePermissionsMatchAIContract(t *testing.T) {
	server := &Server{Config: config.Default()}
	want := map[string][]string{
		"admin":     {"delete", "moderate", "read", "write"},
		"moderator": {"moderate", "read", "write"},
		"user":      {"read"},
	}
	for _, role := range server.rolesLocked() {
		name := role["name"].(string)
		permissions := role["permissions"].([]string)
		if !reflect.DeepEqual(permissions, want[name]) {
			t.Errorf("%s permissions = %v, want %v", name, permissions, want[name])
		}
	}
	for _, check := range []struct {
		role, permission string
		want             bool
	}{
		{role: "admin", permission: "delete", want: true},
		{role: "moderator", permission: "moderate", want: true},
		{role: "moderator", permission: "delete"},
		{role: "user", permission: "write"},
		{role: "user", permission: "own_profile", want: true},
		{role: "readonly", permission: "write"},
	} {
		if got := server.userRoleAllows(check.role, check.permission); got != check.want {
			t.Errorf("userRoleAllows(%q, %q) = %t, want %t", check.role, check.permission, got, check.want)
		}
	}
	if validRolePermissions([]string{"own_profile"}) || validRolePermissions([]string{"read", "unknown"}) {
		t.Fatal("custom role accepted a permission outside the canonical catalogue")
	}
}

type permissionLookupStore struct {
	store.Store
	user *model.User
	err  error
}

func (s permissionLookupStore) GetUser(context.Context, string) (*model.User, error) {
	return s.user, s.err
}

func TestUserPermissionMiddlewareFailsClosedWhenUserLookupFails(t *testing.T) {
	for _, test := range []struct {
		name       string
		user       *model.User
		err        error
		wantStatus int
	}{
		{name: "store error", err: errors.New("database unavailable"), wantStatus: http.StatusInternalServerError},
		{name: "missing account", wantStatus: http.StatusUnauthorized},
	} {
		t.Run(test.name, func(t *testing.T) {
			called := false
			s := &Server{Config: config.Default(), Store: permissionLookupStore{user: test.user, err: test.err}}
			next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true })
			handler := s.userPermissionMiddleware(next)
			request := httptest.NewRequest(http.MethodGet, "/api/v1/users/settings", nil)
			request = request.WithContext(context.WithValue(request.Context(), apiTokenContextKey{}, apiTokenIdentity{UserID: "user-123"}))
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != test.wantStatus || called {
				t.Fatalf("middleware status=%d called_next=%t body=%q, want status %d and no next call", response.Code, called, response.Body.String(), test.wantStatus)
			}
			if test.err != nil && strings.Contains(response.Body.String(), test.err.Error()) {
				t.Fatalf("storage error leaked to caller: %q", response.Body.String())
			}
		})
	}
}
