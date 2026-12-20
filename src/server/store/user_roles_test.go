package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/server/model"
)

func TestPersistedUserRolesSeedStableIDsAndDeleteTransactionally(t *testing.T) {
	ctx := context.Background()
	st, err := NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.InitializeUserRoles(ctx, []model.ServerRole{{Name: "reviewer", Permissions: []string{"read", "moderate"}}}); err != nil {
		t.Fatal(err)
	}
	roles, err := st.ListUserRoles(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(roles) != 4 {
		t.Fatalf("roles = %#v", roles)
	}
	stableIDs := map[string]int64{"admin": 1, "moderator": 2, "user": 3}
	for _, role := range roles {
		if expected, ok := stableIDs[role.Name]; ok && role.ID != expected {
			t.Fatalf("%s role ID = %d, want %d", role.Name, role.ID, expected)
		}
	}
	var reviewer model.ServerRole
	for _, role := range roles {
		if role.Name == "reviewer" {
			reviewer = role
		}
	}
	if reviewer.ID <= 3 || reviewer.BuiltIn || len(reviewer.Permissions) != 2 {
		t.Fatalf("reviewer = %#v", reviewer)
	}
	user := &model.User{Username: "role-owner", Email: "role-owner@example.test", PasswordHash: "hash", Role: "reviewer", Source: "local", CreatedAt: time.Now().UTC()}
	if err := st.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	if user.RoleID != reviewer.ID {
		t.Fatalf("created role ID = %d, want %d", user.RoleID, reviewer.ID)
	}
	if _, err := st.db.ExecContext(ctx, `UPDATE users SET role='admin' WHERE id=?`, user.ID); err != nil {
		t.Fatal(err)
	}
	loaded, err := st.GetUser(ctx, model.UserIDString(user.ID))
	if err != nil || loaded == nil || loaded.Role != "reviewer" || loaded.RoleID != reviewer.ID {
		t.Fatalf("authorization role did not come from role_id: user=%#v err=%v", loaded, err)
	}
	if err := st.DeleteUserRoleAndReassign(ctx, reviewer.ID, 3); err != nil {
		t.Fatal(err)
	}
	updated, err := st.GetUser(ctx, model.UserIDString(user.ID))
	if err != nil {
		t.Fatal(err)
	}
	if updated.Role != "user" || updated.RoleID != 3 {
		t.Fatalf("reassigned user = %#v", updated)
	}
	if err := st.DeleteUserRoleAndReassign(ctx, 3, 1); err == nil {
		t.Fatal("built-in role deletion succeeded")
	}
}

func TestInitializeUserRolesRejectsUnknownLegacyRoleWithoutChangingUser(t *testing.T) {
	ctx := context.Background()
	st, err := NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if _, err := st.db.Exec(`INSERT INTO users(username,email,password_hash,role,role_id) VALUES('legacy-role','legacy-role@example.test','hash','missing-role',3)`); err != nil {
		t.Fatal(err)
	}
	if err := st.InitializeUserRoles(ctx, nil); err == nil {
		t.Fatal("unknown legacy role was accepted")
	}
	var role string
	var roleID sql.NullInt64
	if err := st.db.QueryRow(`SELECT role,role_id FROM users WHERE username='legacy-role'`).Scan(&role, &roleID); err != nil {
		t.Fatal(err)
	}
	if role != "missing-role" || !roleID.Valid || roleID.Int64 != 3 {
		t.Fatalf("legacy role changed: role=%q role_id=%v", role, roleID)
	}
}

func TestUserRoleConfigurationSeedRunsOnlyOnce(t *testing.T) {
	ctx := context.Background()
	databasePath := filepath.Join(t.TempDir(), "users.db")
	st, err := NewSQLiteStore(databasePath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	configured := []model.ServerRole{{Name: "custom", Permissions: []string{"read"}}}
	if err := st.InitializeUserRoles(ctx, configured); err != nil {
		t.Fatal(err)
	}
	roles, err := st.ListUserRoles(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var custom model.ServerRole
	for _, role := range roles {
		if role.Name == "custom" {
			custom = role
		}
	}
	custom.Permissions = []string{"write"}
	if err := st.UpdateUserRole(ctx, &custom); err != nil {
		t.Fatal(err)
	}
	if err := st.InitializeUserRoles(ctx, configured); err != nil {
		t.Fatal(err)
	}
	roles, err = st.ListUserRoles(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range roles {
		if role.Name == "custom" && (len(role.Permissions) != 1 || role.Permissions[0] != "write") {
			t.Fatalf("YAML seeding overwrote persisted custom permissions: %v", role.Permissions)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st, err = NewSQLiteStore(databasePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`DELETE FROM server_roles WHERE name='custom'`); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st, err = NewSQLiteStore(databasePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.InitializeUserRoles(ctx, configured); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := st.db.QueryRow(`SELECT COUNT(*) FROM server_roles WHERE name='custom'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("deleted YAML-seeded role was restored %d times", count)
	}
}
