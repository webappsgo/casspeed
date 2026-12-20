package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/server/model"
)

func TestUserRecoveryKeyLowEventIncludesZeroThroughThree(t *testing.T) {
	for _, test := range []struct {
		remaining int
		want      bool
	}{{4, false}, {3, true}, {2, true}, {1, true}, {0, true}, {-1, false}} {
		if got := userRecoveryKeysLow(test.remaining); got != test.want {
			t.Errorf("userRecoveryKeysLow(%d) = %t, want %t", test.remaining, got, test.want)
		}
	}
}

func TestUserNotificationEmailRecipientSeparatesSecurityAndGeneralMail(t *testing.T) {
	user := &model.User{
		Email: "account@example.test", EmailVerified: true,
		NotificationEmail: "updates@example.test", NotificationEmailVerified: true,
	}
	if got := userNotificationEmailRecipient("password_changed", user); got != user.Email {
		t.Fatalf("security notification recipient = %q, want account email", got)
	}
	if got := userNotificationEmailRecipient("profile_updated", user); got != user.NotificationEmail {
		t.Fatalf("general notification recipient = %q, want notification email", got)
	}

	user.NotificationEmailVerified = false
	if got := userNotificationEmailRecipient("profile_updated", user); got != user.Email {
		t.Fatalf("unverified notification address fallback = %q, want account email", got)
	}
	user.NotificationEmail = ""
	if got := userNotificationEmailRecipient("profile_updated", user); got != user.Email {
		t.Fatalf("general fallback recipient = %q, want verified account email", got)
	}
	user.EmailVerified = false
	if got := userNotificationEmailRecipient("login_alert", user); got != "" {
		t.Fatalf("unverified security recipient = %q, want none", got)
	}
}

func TestUserNotificationEmailTemplateUsesSecurityTemplateNames(t *testing.T) {
	for title, want := range map[string]string{
		"notifications.password_changed":  "password_changed",
		"notifications.mfa_enabled":       "2fa_enabled",
		"notifications.mfa_disabled":      "2fa_disabled",
		"notifications.session_started":   "login_alert",
		"notifications.recovery_key_used": "recovery_key_used",
		"notifications.recovery_keys_low": "recovery_keys_low",
	} {
		event := userNotificationEventKey(title)
		if got := userNotificationEmailTemplate(event, title); got != want {
			t.Errorf("template for %q = %q, want %q", title, got, want)
		}
	}
}

func TestUserNotificationEmailPreferenceAndServerDefaultPrecedence(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Notifications.Email.Events = map[string]bool{
		"backup_failed":    false,
		"update_installed": true,
		"login_alert":      false,
	}
	settings := &model.UserSettings{NotificationEmail: map[string]bool{
		"backup_failed":    true,
		"update_installed": false,
		"login_alert":      false,
	}}
	for _, test := range []struct {
		event    string
		settings *model.UserSettings
		want     bool
	}{
		{event: "login_alert", settings: settings, want: true},
		{event: "backup_failed", settings: settings, want: true},
		{event: "update_installed", settings: settings, want: false},
		{event: "backup_failed", want: false},
		{event: "update_installed", want: true},
		{event: "unknown_event", want: false},
	} {
		if got := userNotificationEmailEnabled(test.event, test.settings, cfg); got != test.want {
			t.Errorf("email enabled for %q = %t, want %t", test.event, got, test.want)
		}
	}
}

func TestUserNotificationEmailUsesCustomTemplateAndEmbeddedFallback(t *testing.T) {
	root := t.TempDir()
	server := &Server{ConfigPath: filepath.Join(root, "server.yml")}
	defaultTemplate, err := server.loadAdminEmailTemplate("password_changed")
	if err != nil || defaultTemplate.Subject == "" || defaultTemplate.Body == "" {
		t.Fatalf("embedded password template = %#v, err=%v", defaultTemplate, err)
	}
	templatePath := filepath.Join(root, "template", "email", "password_changed.tmpl")
	if err := os.MkdirAll(filepath.Dir(templatePath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(templatePath, []byte("Subject: Custom {app_name}\n---\nThis message was sent to {recipient_email}. Custom body for {recipient_username}.\n"), 0600); err != nil {
		t.Fatal(err)
	}
	custom, err := server.loadAdminEmailTemplate("password_changed")
	if err != nil || custom.Subject != "Custom {app_name}" || !strings.Contains(custom.Body, "Custom body") {
		t.Fatalf("custom password template = %#v, err=%v", custom, err)
	}
}

func TestLoginNotificationEmailDataUsesResolvedAddressAndSanitizedDevice(t *testing.T) {
	if got := sanitizeLoginNotificationDevice(" Browser\r\nInjected: value "); got != "BrowserInjected: value" {
		t.Fatalf("sanitized device = %q", got)
	}
	if got := sanitizeLoginNotificationDevice(strings.Repeat("a", 300)); len(got) != 256 {
		t.Fatalf("sanitized device length = %d, want 256", len(got))
	}
}

func TestMaintenanceRecoveryEmailTemplateIncludesRecoveryTimeAndStatus(t *testing.T) {
	templateValue, ok := defaultAdminEmailTemplates["maintenance_recovered"]
	if !ok {
		t.Fatal("maintenance recovery template is missing")
	}
	values := map[string]string{"app_name": "CasSpeed", "timestamp": "2026-11-30T12:00:00Z", "details": "healthy after 30s"}
	subject := renderAdminEmailText(templateValue.Subject, values)
	body := renderAdminEmailText(templateValue.Body, values)
	if !strings.Contains(subject, "CasSpeed") || !strings.Contains(body, values["timestamp"]) || !strings.Contains(body, values["details"]) {
		t.Fatalf("maintenance recovery email lacks required fields: subject=%q body=%q", subject, body)
	}
}

func TestRecoveryKeyEmailTemplatesReportCountWithoutKeyMaterial(t *testing.T) {
	for _, name := range []string{"recovery_key_used", "recovery_keys_low"} {
		templateValue, ok := defaultAdminEmailTemplates[name]
		if !ok {
			t.Fatalf("%s template is missing", name)
		}
		body := renderAdminEmailText(templateValue.Body, map[string]string{"remaining_keys": "2", "timestamp": "2026-12-01T12:00:00Z"})
		if !strings.Contains(body, "2 recovery keys remain") || strings.Contains(body, "{remaining_keys}") || strings.Contains(body, "secret-recovery-key") {
			t.Errorf("%s template did not safely render remaining-key count: %q", name, body)
		}
	}
}
