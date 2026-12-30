package store

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/server/model"
)

func TestOIDCBackchannelSessionMatchAndLegacyCompatibility(t *testing.T) {
	st, err := NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	ctx := context.Background()
	user := &model.User{Username: "logout-user", PasswordHash: "x", Approved: true, Visibility: "public", Language: "en", CreatedAt: time.Now(), UpdatedAt: time.Now()}
	if err := st.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	for _, session := range []*model.Session{
		{ID: "sid-match", UserID: model.UserIDString(user.ID), Source: "oidc:provider", IDPSID: "sid-1", IDPSub: "sub-1", ExpiresAt: time.Now().Add(time.Hour)},
		{ID: "sub-match", UserID: model.UserIDString(user.ID), Source: "oidc:provider", IDPSub: "sub-1", ExpiresAt: time.Now().Add(time.Hour)},
		{ID: "legacy", UserID: model.UserIDString(user.ID), ExpiresAt: time.Now().Add(time.Hour)},
	} {
		if err := st.CreateSession(ctx, session); err != nil {
			t.Fatal(err)
		}
	}
	sidUsers, _, err := st.ListOIDCBackchannelSessions(ctx, "provider", "sid-1", true)
	if err != nil || len(sidUsers) != 1 {
		t.Fatalf("sid match got %d ids, err=%v", len(sidUsers), err)
	}
	subUsers, _, err := st.ListOIDCBackchannelSessions(ctx, "provider", "sub-1", false)
	if err != nil || len(subUsers) != 2 {
		t.Fatalf("sub match got %d ids, err=%v", len(subUsers), err)
	}
	if err := st.DeleteOIDCBackchannelSessions(ctx, sidUsers, nil); err != nil {
		t.Fatal(err)
	}
	remaining, _, err := st.ListOIDCBackchannelSessions(ctx, "provider", "sid-1", true)
	if err != nil || len(remaining) != 0 {
		t.Fatalf("sid match remained after revoke: %v", err)
	}
	legacy, err := st.GetSession(ctx, "legacy")
	if err != nil || legacy == nil || legacy.Source != "local" {
		t.Fatalf("legacy session was not preserved: session=%+v err=%v", legacy, err)
	}
}

func TestOIDCBackchannelSessionDeletionIsAtomicPerDatabase(t *testing.T) {
	st, err := NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	ctx := context.Background()
	user := &model.User{Username: "atomic-logout-user", PasswordHash: "x", Approved: true, Visibility: "public", Language: "en", CreatedAt: time.Now(), UpdatedAt: time.Now()}
	if err := st.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"logout-first", "logout-second"} {
		if err := st.CreateSession(ctx, &model.Session{ID: id, UserID: model.UserIDString(user.ID), Source: "oidc:provider", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	trigger := `CREATE TRIGGER reject_second_logout BEFORE DELETE ON sessions WHEN OLD.id='` + tokenHash("logout-second") + `' BEGIN SELECT RAISE(ABORT,'test logout failure'); END`
	if _, err := st.db.ExecContext(ctx, trigger); err != nil {
		t.Fatal(err)
	}
	ids := []string{tokenHash("logout-first"), tokenHash("logout-second")}
	if err := st.DeleteOIDCBackchannelSessions(ctx, ids, nil); err == nil {
		t.Fatal("session deletion succeeded despite the second delete failure")
	}
	for _, id := range []string{"logout-first", "logout-second"} {
		if session, err := st.GetSession(ctx, id); err != nil || session == nil {
			t.Fatalf("session %s was partially deleted: session=%+v err=%v", id, session, err)
		}
	}
	if _, err := st.db.ExecContext(ctx, `DROP TRIGGER reject_second_logout`); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteOIDCBackchannelSessions(ctx, ids, nil); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"logout-first", "logout-second"} {
		if session, err := st.GetSession(ctx, id); err != nil || session != nil {
			t.Fatalf("session %s remained after successful deletion: session=%+v err=%v", id, session, err)
		}
	}
}

func TestOIDCBackchannelSessionDeletionUsesOneTransactionForSharedDatabase(t *testing.T) {
	st, err := NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	ctx := context.Background()
	user := &model.User{Username: "shared-logout-user", PasswordHash: "x", Approved: true, Visibility: "public", Language: "en", CreatedAt: time.Now(), UpdatedAt: time.Now()}
	if err := st.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateSession(ctx, &model.Session{ID: "shared-user-session", UserID: model.UserIDString(user.ID), Source: "oidc:provider", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	admin := &model.Admin{Username: "shared-logout-admin", Password: "x", Role: "admin", Enabled: true}
	if err := st.CreateAdmin(ctx, admin); err != nil {
		t.Fatal(err)
	}
	adminSessionID := "shared-admin-session"
	if err := st.CreateAdminSession(ctx, &model.AdminSession{ID: adminSessionID, AdminID: admin.ID, Source: "oidc:provider", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.ExecContext(ctx, `CREATE TRIGGER reject_shared_admin_logout BEFORE DELETE ON admin_sessions WHEN OLD.id='shared-admin-session' BEGIN SELECT RAISE(ABORT,'test admin logout failure'); END`); err != nil {
		t.Fatal(err)
	}
	userSessionID := tokenHash("shared-user-session")
	if err := st.DeleteOIDCBackchannelSessions(ctx, []string{userSessionID}, []string{adminSessionID}); err == nil {
		t.Fatal("session deletion succeeded despite the admin-session failure")
	}
	if session, err := st.GetSession(ctx, "shared-user-session"); err != nil || session == nil {
		t.Fatalf("user session was partially deleted: session=%+v err=%v", session, err)
	}
	if err := st.server().QueryRowContext(ctx, `SELECT id FROM admin_sessions WHERE id=?`, adminSessionID).Scan(&adminSessionID); err != nil {
		t.Fatalf("admin session was deleted despite the rollback: %v", err)
	}
	if _, err := st.db.ExecContext(ctx, `DROP TRIGGER reject_shared_admin_logout`); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteOIDCBackchannelSessions(ctx, []string{userSessionID}, []string{adminSessionID}); err != nil {
		t.Fatal(err)
	}
	if session, err := st.GetSession(ctx, "shared-user-session"); err != nil || session != nil {
		t.Fatalf("user session remained after successful deletion: session=%+v err=%v", session, err)
	}
	if err := st.server().QueryRowContext(ctx, `SELECT 1 FROM admin_sessions WHERE id=?`, adminSessionID).Scan(new(int)); err != sql.ErrNoRows {
		if err != nil {
			t.Fatalf("checking deleted admin session: %v", err)
		}
		t.Fatal("admin session remained after successful deletion")
	}
}
