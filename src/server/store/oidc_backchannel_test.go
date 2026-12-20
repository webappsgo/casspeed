package store

import (
	"context"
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
