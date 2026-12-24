package server

import (
	"strings"
	"testing"

	adminauth "github.com/casapps/casspeed/src/admin"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
)

func TestAdminNotificationPreferencesFollowEventAndTemplateKeys(t *testing.T) {
	for _, event := range []string{
		"agent_connected", "agent_disconnected",
		"login_alert", "security_alert", "password_changed", "2fa_enabled", "2fa_disabled", "token_regenerated",
		"ssl_expiring", "ssl_renewed", "ssl_renewal_failed", "update_available", "disk_low",
		"update_installed", "update_failed", "update_staged",
		"database_error", "geoip_outdated", "backup_complete", "backup_failed", "scheduler_error",
		"scheduler_manual_run", "admin_login", "admin_logout",
	} {
		if _, ok := adminNotificationPreferenceDefaults[event]; !ok {
			t.Errorf("notification event %q is missing from the admin preferences schema", event)
		}
	}
	for event := range adminNotificationPreferenceDefaults {
		if adminNotificationPreferenceLabels[event] == "" {
			t.Errorf("notification event %q has no preference label", event)
		}
	}
	preferences := mergeAdminNotificationPreferences(model.AdminNotificationPreferences{
		"login_alert":       {WebUI: false, Email: false},
		"2fa_enabled":       {WebUI: false, Email: false},
		"2fa_disabled":      {WebUI: false, Email: false},
		"token_regenerated": {WebUI: false, Email: false},
	})
	for _, event := range []string{"login_alert", "2fa_enabled", "2fa_disabled", "token_regenerated"} {
		if !preferences[event].WebUI || !preferences[event].Email {
			t.Errorf("required security event %q was disabled: %#v", event, preferences[event])
		}
	}
	if !preferences["backup_complete"].WebUI || preferences["backup_complete"].Email {
		t.Errorf("backup_complete defaults = %#v, want WebUI on and Email off", preferences["backup_complete"])
	}
	if !preferences["update_available"].WebUI || preferences["update_available"].Email {
		t.Errorf("update_available defaults = %#v, want WebUI on and Email off", preferences["update_available"])
	}
	if preferences["geoip_outdated"].Email || preferences["admin_login"].Email {
		t.Errorf("WebUI-only events must not expose email preferences: %#v, %#v", preferences["geoip_outdated"], preferences["admin_login"])
	}
}

func TestAdminNotificationEmailPreferenceUsesServerPolicyAsDefault(t *testing.T) {
	policies := map[string]bool{"backup_failed": false, "two_factor_changed": false}
	for _, test := range []struct {
		name   string
		event  string
		stored model.AdminNotificationPreferences
		want   bool
	}{
		{name: "server policy default", event: "backup_failed", want: false},
		{name: "admin preference overrides server default", event: "backup_failed", stored: model.AdminNotificationPreferences{"backup_failed": {Email: true}}, want: true},
		{name: "required two factor event remains on", event: "2fa_enabled", want: true},
		{name: "required security event remains on", event: "recovery_key_used", stored: model.AdminNotificationPreferences{"recovery_key_used": {}}, want: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := adminNotificationEmailPreferenceEnabled(test.event, test.stored, policies); got != test.want {
				t.Errorf("admin email preference for %q = %t, want %t", test.event, got, test.want)
			}
		})
	}
}

func TestAgentConnectionPublishesAdminNotification(t *testing.T) {
	server, adminID := newAdminNotificationAPITestServer(t)
	agent := store.ManagedAgent{ID: "agent-event-01", Name: "web-server-01", Scope: "admin"}
	server.notifyAgentConnectionContext(t.Context(), "en", agent, true)
	notifications := server.Store.(store.AdminNotificationStore)
	items, err := notifications.GetAdminNotifications(t.Context(), adminID, 10, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].Title != "Agent connected" || !strings.Contains(items[0].Message, "web-server-01 has connected") {
		t.Fatalf("agent connection notification = %#v", items)
	}
}

func TestUpdateAvailableDeliversToAdminWebUIWithoutDefaultEmail(t *testing.T) {
	server, actorID := newAdminNotificationAPITestServer(t)
	recipient := &model.Admin{Username: "update-notification-recipient", Password: adminauth.HashPassword("correct horse battery"), Role: "admin", Enabled: true}
	if err := server.Store.CreateAdmin(t.Context(), recipient); err != nil {
		t.Fatal(err)
	}
	preferencesStore := server.Store.(store.AdminNotificationStore)
	preferences := mergeAdminNotificationPreferences(nil)
	if preferences["update_available"].Email || !preferences["update_available"].WebUI {
		t.Fatalf("update_available default channels = %#v, want WebUI on and Email off", preferences["update_available"])
	}
	if err := preferencesStore.UpdateAdminNotificationPreferences(t.Context(), recipient.ID, preferences); err != nil {
		t.Fatal(err)
	}
	server.Config.Server.Notifications.UpdateAvailable = true
	if err := server.NotifyAdminEvent(t.Context(), "update_available", "info", "Update available", "Version 1.2.4 is available.", "/server/administration/updates"); err != nil {
		t.Fatal(err)
	}
	items, err := preferencesStore.GetAdminNotifications(t.Context(), recipient.ID, 10, false)
	if err != nil || len(items) != 1 || items[0].Title != "Update available" {
		t.Fatalf("update notification for enabled admin = %#v err=%v", items, err)
	}
	actorItems, err := preferencesStore.GetAdminNotifications(t.Context(), actorID, 10, false)
	if err != nil || len(actorItems) != 1 {
		t.Fatalf("update event did not notify the existing admin %#v err=%v", actorItems, err)
	}
}
