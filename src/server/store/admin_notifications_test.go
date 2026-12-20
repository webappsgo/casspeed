package store

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/server/model"
)

func TestAdminNotificationsAreOwnerScopedBoundedAndUnreadAware(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	first := &model.Admin{Username: "notify-first", Password: "hash", Role: "admin", Enabled: true}
	second := &model.Admin{Username: "notify-second", Password: "hash", Role: "admin", Enabled: true}
	if err := st.CreateAdmin(ctx, first); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateAdmin(ctx, second); err != nil {
		t.Fatal(err)
	}
	created := time.Now().UTC().Truncate(time.Microsecond)
	for index := 0; index < 102; index++ {
		item := &model.AdminNotification{ID: fmt.Sprintf("notif-%03d", index), AdminID: first.ID, Type: "info", Title: "title", Message: "message", Link: "/server/administration/info", CreatedAt: created.Add(time.Duration(index) * time.Second)}
		if err := st.CreateAdminNotification(ctx, item); err != nil {
			t.Fatalf("create notification %d: %v", index, err)
		}
	}
	firstItems, err := st.GetAdminNotifications(ctx, first.ID, 100, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(firstItems) != 100 || firstItems[0].ID != "notif-101" || firstItems[99].ID != "notif-002" {
		t.Fatalf("bounded notification history = len %d, newest %q, oldest %q", len(firstItems), firstItems[0].ID, firstItems[len(firstItems)-1].ID)
	}
	secondItems, err := st.GetAdminNotifications(ctx, second.ID, 100, false)
	if err != nil || len(secondItems) != 0 {
		t.Fatalf("second admin history = %#v, %v; want empty", secondItems, err)
	}
	if updated, err := st.MarkAdminNotificationRead(ctx, second.ID, "notif-101", created); err != nil || updated {
		t.Fatalf("cross-owner mark read = %t, %v; want false", updated, err)
	}
	if updated, err := st.MarkAdminNotificationRead(ctx, first.ID, "notif-101", created); err != nil || !updated {
		t.Fatalf("owner mark read = %t, %v; want true", updated, err)
	}
	unread, err := st.GetAdminNotifications(ctx, first.ID, 100, true)
	if err != nil || len(unread) != 99 {
		t.Fatalf("unread notification count = %d, %v; want 99", len(unread), err)
	}
	count, err := st.CountUnreadAdminNotifications(ctx, first.ID)
	if err != nil || count != 99 {
		t.Fatalf("unread badge count = %d, %v; want 99", count, err)
	}
	if err := st.MarkAllAdminNotificationsRead(ctx, first.ID, created.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	count, err = st.CountUnreadAdminNotifications(ctx, first.ID)
	if err != nil || count != 0 {
		t.Fatalf("unread count after mark-all = %d, %v; want 0", count, err)
	}
	if err := st.ClearAdminNotifications(ctx, first.ID); err != nil {
		t.Fatal(err)
	}
	remaining, err := st.GetAdminNotifications(ctx, first.ID, 100, false)
	if err != nil || len(remaining) != 0 {
		t.Fatalf("history after clear = %#v, %v; want empty", remaining, err)
	}
}

func TestListEnabledAdminIDsReturnsOnlyEnabledAdminsInOrder(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	first := &model.Admin{Username: "directory-first", Password: "hash", Role: "admin", Enabled: true}
	second := &model.Admin{Username: "directory-disabled", Password: "hash", Role: "admin", Enabled: true}
	third := &model.Admin{Username: "directory-last", Password: "hash", Role: "admin", Enabled: true}
	for _, account := range []*model.Admin{first, second, third} {
		if err := st.CreateAdmin(ctx, account); err != nil {
			t.Fatal(err)
		}
	}
	if changed, err := st.SetAdminEnabled(ctx, second.Username, false); err != nil || !changed {
		t.Fatalf("disable second admin = %t, %v", changed, err)
	}
	ids, err := st.ListEnabledAdminIDs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := []int{first.ID, third.ID}
	if fmt.Sprint(ids) != fmt.Sprint(want) {
		t.Fatalf("enabled admin IDs = %v, want %v", ids, want)
	}
}
