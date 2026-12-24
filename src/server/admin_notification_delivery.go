package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
)

type adminNotificationEvent struct {
	Key     string
	Type    string
	Title   string
	Message string
	Link    string
	LinkFor func(int) string
}

// notifyOtherAdmins records a WebUI event for each enabled admin except its actor.
func (s *Server) notifyOtherAdmins(ctx context.Context, actorID int, event adminNotificationEvent) error {
	directory, ok := s.Store.(store.AdminDirectoryStore)
	if !ok {
		return fmt.Errorf("administrator directory is unavailable")
	}
	notifications, ok := s.Store.(store.AdminNotificationStore)
	if !ok {
		return fmt.Errorf("administrator notification storage is unavailable")
	}
	if _, ok := adminNotificationPreferenceDefaults[event.Key]; !ok {
		return fmt.Errorf("unknown administrator notification event %q", event.Key)
	}
	webhookErr := s.enqueueWebhookEvent(ctx, "admin", event.Key, event.Title, event.Message, event.Type, "")
	if errors.Is(webhookErr, errWebhookNotConfigured) {
		webhookErr = nil
	}
	if webhookErr != nil && s.Logger != nil && s.Logger.Error != nil {
		s.Logger.Error.Printf("WARN: notify.webhook_enqueue_failed role=admin event=%s", event.Key)
	}
	adminIDs, err := directory.ListEnabledAdminIDs(ctx)
	if err != nil {
		return fmt.Errorf("list administrator notification recipients: %w", err)
	}
	for _, adminID := range adminIDs {
		if adminID == actorID {
			continue
		}
		preferences, err := notifications.GetAdminNotificationPreferences(ctx, adminID)
		if err != nil {
			return fmt.Errorf("load notification preferences for admin %d: %w", adminID, err)
		}
		if !mergeAdminNotificationPreferences(preferences)[event.Key].WebUI {
		} else {
			idBytes := make([]byte, 16)
			if _, err := rand.Read(idBytes); err != nil {
				return fmt.Errorf("generate administrator notification ID: %w", err)
			}
			link := event.Link
			if event.LinkFor != nil {
				link = event.LinkFor(adminID)
			}
			notification := &model.AdminNotification{
				ID: hex.EncodeToString(idBytes), AdminID: adminID, Type: event.Type,
				Title: event.Title, Message: event.Message, Link: link, CreatedAt: time.Now().UTC(),
			}
			if err := notifications.CreateAdminNotification(ctx, notification); err != nil {
				return fmt.Errorf("store administrator notification for admin %d: %w", adminID, err)
			}
			s.publishAdminNotification(notification)
		}
		if adminNotificationEmailPreferenceEnabled(event.Key, preferences, s.notificationEmailEventPolicies()) && s.EmailService != nil && s.EmailService.Available() {
			if accounts, ok := s.Store.(interface {
				GetAdminByID(context.Context, int) (*model.Admin, error)
			}); ok {
				account, err := accounts.GetAdminByID(ctx, adminID)
				if err != nil {
					return fmt.Errorf("load administrator email recipient %d: %w", adminID, err)
				}
				if account != nil {
					recipient := account.NotificationEmail
					verified := account.NotificationEmail != "" && account.NotificationEmailVerified
					if isAdminSecurityEmail(event.Key) || !verified {
						recipient, verified = account.Email, account.EmailVerified
					}
					if verified && recipient != "" {
						body := event.Message
						if event.Link != "" {
							body += "\n\n" + event.Link
						}
						if err := s.EmailService.SendMessage(recipient, "", event.Title, body); err != nil {
							return fmt.Errorf("send administrator notification email %d: %w", adminID, err)
						}
					}
				}
			}
		}
	}
	return webhookErr
}

func (s *Server) notificationEmailEventPolicies() map[string]bool {
	s.configMu.RLock()
	configured := s.Config.Server.Notifications.Email.Events
	policies := make(map[string]bool, len(config.DefaultEmailEventPolicies()))
	for event, enabled := range config.DefaultEmailEventPolicies() {
		policies[event] = enabled
	}
	for event, enabled := range configured {
		if _, supported := policies[event]; supported {
			policies[event] = enabled
		}
	}
	s.configMu.RUnlock()
	return policies
}

func adminNotificationEmailPreferenceEnabled(event string, stored model.AdminNotificationPreferences, policies map[string]bool) bool {
	if isRequiredAdminNotification(event) {
		return true
	}
	if preference, configured := stored[event]; configured {
		return preference.Email
	}
	policyEvent := event
	if event == "2fa_enabled" || event == "2fa_disabled" {
		policyEvent = "two_factor_changed"
	}
	if enabled, configured := policies[policyEvent]; configured {
		return enabled
	}
	return adminNotificationPreferenceDefaults[event].Email
}

func isAdminSecurityEmail(event string) bool {
	switch event {
	case "password_changed", "2fa_enabled", "2fa_disabled", "login_alert", "admin_login", "admin_logout", "recovery_key_used", "recovery_keys_low", "security_alert", "security_alerts":
		return true
	default:
		return false
	}
}

func (s *Server) notifyAdminAccountSecurityEvent(ctx context.Context, adminID int, key, title, message, link string, values map[string]string) error {
	preferencesStore, ok := s.Store.(store.AdminNotificationStore)
	if !ok {
		return fmt.Errorf("administrator notification storage is unavailable")
	}
	accounts, ok := s.Store.(interface {
		GetAdminByID(context.Context, int) (*model.Admin, error)
	})
	if !ok {
		return fmt.Errorf("administrator directory is unavailable")
	}
	preferences, err := preferencesStore.GetAdminNotificationPreferences(ctx, adminID)
	if err != nil {
		return err
	}
	preference, known := mergeAdminNotificationPreferences(preferences)[key]
	if !known {
		return fmt.Errorf("unknown administrator security event %q", key)
	}
	if preference.WebUI {
		id := make([]byte, 16)
		if _, err := rand.Read(id); err != nil {
			return fmt.Errorf("generate administrator notification ID: %w", err)
		}
		item := &model.AdminNotification{ID: hex.EncodeToString(id), AdminID: adminID, Type: "security", Title: title, Message: message, Link: link, CreatedAt: time.Now().UTC()}
		if err := preferencesStore.CreateAdminNotification(ctx, item); err != nil {
			return err
		}
		s.publishAdminNotification(item)
	}
	if !adminNotificationEmailPreferenceEnabled(key, preferences, s.notificationEmailEventPolicies()) || s.EmailService == nil || !s.EmailService.Available() {
		return nil
	}
	account, err := accounts.GetAdminByID(ctx, adminID)
	if err != nil {
		return err
	}
	if account == nil || !account.EmailVerified || account.Email == "" {
		return nil
	}
	templateName := key
	if key == "2fa_enabled" || key == "2fa_disabled" {
		templateName = key
	}
	templateValue, err := s.loadAdminEmailTemplate(templateName)
	if err != nil {
		return err
	}
	data := s.emailSampleData(account.Email)
	data["recipient_username"] = account.Username
	for name, value := range values {
		data[name] = value
	}
	data["timestamp"] = s.formatEmailTime(ctx, "", adminID, time.Now())
	return s.EmailService.SendMessage(account.Email, "", renderAdminEmailText(templateValue.Subject, data), renderAdminEmailText(templateValue.Body, data))
}

// NotifyAdminEvent stores one configured WebUI event for every enabled administrator.
func (s *Server) NotifyAdminEvent(ctx context.Context, key, kind, title, message, link string) error {
	s.configMu.RLock()
	policy := s.Config.Server.Notifications
	s.configMu.RUnlock()
	switch key {
	case "backup_complete":
		if !policy.BackupSuccess {
			return nil
		}
	case "backup_failed":
		if !policy.BackupFailure {
			return nil
		}
	case "ssl_expiring":
		if !policy.SSLExpiring {
			return nil
		}
	case "ssl_renewal_failed":
		if !policy.SSLRenewalFailure {
			return nil
		}
	case "update_available":
		if !policy.UpdateAvailable {
			return nil
		}
	case "security_alerts", "security_alert", "database_error", "disk_low":
		if !policy.SecurityAlerts {
			return nil
		}
	}
	return s.notifyOtherAdmins(ctx, 0, adminNotificationEvent{
		Key: key, Type: kind, Title: title, Message: message, Link: link,
	})
}

func (s *Server) notifyOtherAdminsOfLogin(ctx context.Context, actorID int) error {
	adminPath := strings.Trim(s.Config.Server.AdminPath, "/")
	if adminPath == "" {
		adminPath = "administration"
	}
	adminStore, ok := s.Store.(store.AdminUsernameStore)
	if !ok {
		return fmt.Errorf("administrator username storage is unavailable")
	}
	return s.notifyOtherAdmins(ctx, actorID, adminNotificationEvent{
		Key: "admin_login", Type: "info", Title: "Another administrator signed in",
		Message: "An administrator signed in to the server.",
		LinkFor: func(recipientID int) string {
			username, err := adminStore.GetAdminUsername(ctx, recipientID)
			if err != nil || username == "" {
				return "/server/" + adminPath
			}
			return "/server/" + adminPath + "/" + url.PathEscape(username) + "/notifications"
		},
	})
}

func (s *Server) notifyOtherAdminsOfLogout(ctx context.Context, actorID int) error {
	adminPath := strings.Trim(s.Config.Server.AdminPath, "/")
	if adminPath == "" {
		adminPath = "administration"
	}
	return s.notifyOtherAdmins(ctx, actorID, adminNotificationEvent{
		Key: "admin_logout", Type: "info", Title: "An administrator signed out",
		Message: "An administrator signed out of the server.",
		Link:    "/server/" + adminPath,
	})
}
