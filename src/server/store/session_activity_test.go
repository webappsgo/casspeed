package store

import (
	"context"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/server/model"
)

func TestTouchUserSessionExtendsOnlyActiveSession(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	user := &model.User{Username: "session-user", Email: "session@example.test", PasswordHash: "hash", CreatedAt: time.Now().UTC()}
	if err := st.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	session := &model.Session{ID: "user-session", UserID: model.UserIDString(user.ID), CreatedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour)}
	if err := st.CreateSession(ctx, session); err != nil {
		t.Fatal(err)
	}
	extended := now.Add(2 * time.Hour)
	if touched, err := st.TouchUserSession(ctx, session.ID, now, extended); err != nil || !touched {
		t.Fatalf("active user session touch = %t, %v", touched, err)
	}
	loaded, err := st.GetSession(ctx, session.ID)
	if err != nil || loaded == nil || !loaded.ExpiresAt.Equal(extended) {
		t.Fatalf("user session expiry = %#v, %v", loaded, err)
	}
	if touched, err := st.TouchUserSession(ctx, session.ID, extended.Add(time.Second), extended.Add(3*time.Hour)); err != nil || touched {
		t.Fatalf("expired user session touch = %t, %v", touched, err)
	}
}

func TestTouchAdminSessionUpdatesExpiryAndActivity(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	account := &model.Admin{Username: "session-admin", Password: "hash", Role: "admin", Enabled: true}
	if err := st.CreateAdmin(ctx, account); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	session := &model.AdminSession{ID: "admin-session", AdminID: account.ID, CreatedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour)}
	if err := st.CreateAdminSession(ctx, session); err != nil {
		t.Fatal(err)
	}
	extended := now.Add(2 * time.Hour).Truncate(time.Second)
	if touched, err := st.TouchAdminSession(ctx, session.ID, now, extended); err != nil || !touched {
		t.Fatalf("active admin session touch = %t, %v", touched, err)
	}
	if err := st.FlushHotCounters(ctx); err != nil {
		t.Fatalf("flush queued admin session activity: %v", err)
	}
	loaded, err := st.GetAdminSession(ctx, session.ID)
	if err != nil || loaded == nil || !loaded.ExpiresAt.Equal(extended) || loaded.LastActive.Before(now.Add(-time.Second)) {
		t.Fatalf("admin session after touch = %#v, %v", loaded, err)
	}
	if touched, err := st.TouchAdminSession(ctx, session.ID, extended.Add(time.Second), extended.Add(3*time.Hour)); err != nil || touched {
		t.Fatalf("expired admin session touch = %t, %v", touched, err)
	}
}
