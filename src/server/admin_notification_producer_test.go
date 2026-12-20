package server

import (
	"testing"

	"github.com/casapps/casspeed/src/server/store"
)

func TestAdminAccountSecurityEventCreatesOwnerScopedNotification(t *testing.T) {
	server, adminID := newAdminNotificationAPITestServer(t)
	if err := server.notifyAdminAccountSecurityEvent(t.Context(), adminID, "recovery_key_used", "Recovery key used", "One key was used.", "/server/administration/security", map[string]string{"remaining_keys": "3"}); err != nil {
		t.Fatal(err)
	}
	notifications := server.Store.(store.AdminNotificationStore)
	items, err := notifications.GetAdminNotifications(t.Context(), adminID, 10, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].Title != "Recovery key used" || items[0].Message != "One key was used." {
		t.Fatalf("administrator security event notifications = %#v", items)
	}
}
