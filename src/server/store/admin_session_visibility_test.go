package store

import (
	"context"
	"reflect"
	"testing"
	"time"
)

func TestListActiveAdminUsernamesExposesOnlyEnabledUnexpiredNames(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	for _, account := range []struct {
		name    string
		enabled int
	}{
		{name: "alice", enabled: 1},
		{name: "bob", enabled: 1},
		{name: "disabled", enabled: 0},
	} {
		if _, err := st.db.ExecContext(ctx, `INSERT INTO admins(username,password,role,enabled) VALUES(?,?,?,?)`, account.name, "hash", "admin", account.enabled); err != nil {
			t.Fatal(err)
		}
	}
	for _, session := range []struct {
		id      string
		admin   string
		expires time.Time
	}{
		{id: "alice-1", admin: "alice", expires: now.Add(time.Hour)},
		{id: "alice-2", admin: "alice", expires: now.Add(time.Hour)},
		{id: "bob-expired", admin: "bob", expires: now.Add(-time.Second)},
		{id: "disabled-active", admin: "disabled", expires: now.Add(time.Hour)},
	} {
		if _, err := st.db.ExecContext(ctx, `INSERT INTO admin_sessions(id,admin_id,ip_address,expires_at) SELECT ?,id,'127.0.0.1',? FROM admins WHERE username=?`, session.id, session.expires.Unix(), session.admin); err != nil {
			t.Fatal(err)
		}
	}

	got, err := st.ListActiveAdminUsernames(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"alice"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("active admin usernames = %#v, want %#v", got, want)
	}
}
