package server

import (
	"context"
	"fmt"
	"net/mail"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
)

func (s *Server) snapshotBreachNotificationRecipients(ctx context.Context, breachID string, queuedAt time.Time) (int, int, error) {
	notifications, ok := s.Store.(store.BreachNotificationStore)
	if !ok {
		return 0, 0, fmt.Errorf("breach notification storage is unavailable")
	}
	users, ok := s.Store.(store.UserLifecycleStore)
	if !ok {
		return 0, 0, fmt.Errorf("user listing is unavailable for breach notifications")
	}
	userIDs := make([]string, 0)
	total, offset := 0, 0
	for {
		batch, count, err := users.ListUsers(ctx, 100, offset, "")
		if err != nil {
			return 0, 0, err
		}
		total = count
		for _, user := range batch {
			if user != nil && !user.Disabled && user.EmailVerified && deliverableEmail(user.Email) {
				userIDs = append(userIDs, model.UserIDString(user.ID))
			}
		}
		offset += len(batch)
		if len(batch) == 0 || offset >= total {
			break
		}
	}
	queued, err := notifications.QueueBreachNotifications(ctx, breachID, userIDs, queuedAt)
	return len(userIDs), queued, err
}

func deliverableEmail(value string) bool {
	value = strings.TrimSpace(value)
	if value == "" || strings.ContainsAny(value, "\r\n") {
		return false
	}
	address, err := mail.ParseAddress(value)
	return err == nil && address.Name == "" && address.Address == value
}

func (s *Server) processBreachNotifications(ctx context.Context) error {
	if s == nil {
		return fmt.Errorf("breach notification worker is unavailable")
	}
	s.breachNotificationWorkerMu.Lock()
	defer s.breachNotificationWorkerMu.Unlock()
	notifications, ok := s.Store.(store.BreachNotificationStore)
	if !ok {
		return fmt.Errorf("breach notification storage is unavailable")
	}
	if err := s.retryPendingBreachAudits(); err != nil {
		return err
	}
	queue, err := notifications.ListQueuedBreachNotifications(ctx, "", 1000)
	if err != nil {
		return err
	}
	for _, item := range queue {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := s.ensureBreachNotificationSnapshotAudited(item.BreachID); err != nil {
			return err
		}
		user, getErr := s.Store.GetUser(ctx, item.UserID)
		status, failureCode := "sent", ""
		if getErr != nil || user == nil || user.Disabled || !user.EmailVerified || !deliverableEmail(user.Email) {
			status, failureCode = "failed", "recipient_unavailable"
		} else if sendErr := s.sendBreachNotificationToUser(ctx, item.BreachID, user); sendErr != nil {
			status, failureCode = "failed", "delivery_failed"
		}
		var sentAt time.Time
		if status == "sent" {
			sentAt = time.Now().UTC()
		}
		if err := notifications.UpdateBreachNotification(ctx, item.BreachID, item.UserID, status, sentAt, failureCode); err != nil {
			return err
		}
	}
	after := ""
	for {
		breachIDs, err := notifications.ListBreachNotificationBreachIDs(ctx, after, 500)
		if err != nil {
			return err
		}
		for _, breachID := range breachIDs {
			if err := s.recordBreachNotificationCounts(ctx, breachID); err != nil {
				return err
			}
		}
		if len(breachIDs) == 0 {
			break
		}
		after = breachIDs[len(breachIDs)-1]
	}
	return nil
}

func (s *Server) retryPendingBreachAudits() error {
	complianceFileMu.Lock()
	defer complianceFileMu.Unlock()
	data, err := s.loadAdminBreaches()
	if err != nil {
		return err
	}
	changed := false
	for index := range data.Breaches {
		breach := &data.Breaches[index]
		if len(breach.PendingAuditEvents) == 0 {
			continue
		}
		if s.Logger == nil {
			return fmt.Errorf("audit logging is unavailable")
		}
		for _, event := range breach.PendingAuditEvents {
			if err := s.Logger.AuditLogError(event.Event, event.Data); err != nil {
				return err
			}
		}
		breach.PendingAuditEvents = nil
		changed = true
	}
	if !changed {
		return nil
	}
	return s.saveAdminBreaches(data)
}

func (s *Server) ensureBreachNotificationSnapshotAudited(breachID string) error {
	complianceFileMu.Lock()
	defer complianceFileMu.Unlock()
	data, err := s.loadAdminBreaches()
	if err != nil {
		return err
	}
	breach := findAdminBreach(data.Breaches, breachID)
	if breach == nil {
		return fmt.Errorf("breach notification references an unknown breach")
	}
	if breach.NotificationSnapshotAudited {
		return nil
	}
	if err := s.auditBreachNotificationSnapshot(breach); err != nil {
		return err
	}
	return s.saveAdminBreaches(data)
}

func (s *Server) auditBreachNotificationSnapshot(breach *adminBreach) error {
	if breach.NotificationSnapshotAudited {
		return nil
	}
	var event *adminBreachEvent
	for index := len(breach.Timeline) - 1; index >= 0; index-- {
		if breach.Timeline[index].Action == "notification_queued" {
			event = &breach.Timeline[index]
			break
		}
	}
	if event == nil {
		return fmt.Errorf("breach notification snapshot has no audit timeline entry")
	}
	var snapshotSize, queued, sent, failed int
	if _, err := fmt.Sscanf(event.Details, "snapshot_size=%d queued=%d sent=%d failed=%d", &snapshotSize, &queued, &sent, &failed); err != nil {
		return fmt.Errorf("breach notification snapshot counts are invalid")
	}
	if s.Logger == nil {
		return fmt.Errorf("audit logging is unavailable")
	}
	if err := s.Logger.AuditLogError("compliance.breach.notification_snapshot", map[string]interface{}{
		"breach_id": breach.ID, "snapshot_size": snapshotSize, "queued": queued, "sent": sent,
		"failed": failed, "actor": event.Actor, "source_ip": event.SourceIP,
	}); err != nil {
		return err
	}
	breach.NotificationSnapshotAudited = true
	return nil
}

func (s *Server) sendBreachNotificationToUser(ctx context.Context, breachID string, user *model.User) error {
	if s.EmailService == nil || !s.EmailService.Available() {
		return fmt.Errorf("email service unavailable")
	}
	breach, err := s.getAdminBreach(breachID)
	if err != nil {
		return err
	}
	if breach == nil {
		return fmt.Errorf("breach is unavailable")
	}
	templateValue, err := s.loadAdminEmailTemplate("breach_notification")
	if err != nil {
		return err
	}
	data := s.emailSampleData(user.Email)
	data["recipient_username"] = user.Username
	data["breach_id"] = breach.ID
	data["breach_date"] = s.formatEmailTime(ctx, userIDString(user.ID), 0, breach.DiscoveredAt)
	data["breach_type"] = breach.Type
	data["affected_data"] = strings.Join(breach.AffectedData, ", ")
	data["breach_summary"] = breach.Summary
	data["recommended_actions"] = "Change your password if you reused it elsewhere, review recent account activity, and enable two-factor authentication."
	s.configMu.RLock()
	contact := s.Config.Server.Contact
	adminPath := configuredAdminPath(s.Config)
	s.configMu.RUnlock()
	data["contact_email"] = contact.Security.Email
	data["dpo_contact"] = contact.DPO.Email
	data["notification_deadline"] = "Notification deadline: " + s.formatEmailTime(ctx, userIDString(user.ID), 0, breach.NotifyDeadline)
	data["regulatory_notice"] = s.breachRegulatoryNotices(breach.Compliance)
	adminURL := strings.TrimRight(data["app_url"], "/") + "/server/" + adminPath + "/compliance/breaches/" + breach.ID
	data["admin_url"] = adminURL
	if breach.Compliance == nil {
		for _, standard := range s.complianceStandards() {
			if standard.Enabled {
				breach.Compliance = append(breach.Compliance, standard.ID)
			}
		}
		data["regulatory_notice"] = s.breachRegulatoryNotices(breach.Compliance)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.EmailService.SendMessage(user.Email, "", renderAdminEmailText(templateValue.Subject, data), renderAdminEmailText(templateValue.Body, data))
}

func (s *Server) breachRegulatoryNotices(standards []string) string {
	notices := map[string]string{
		"gdpr":   "This notification is provided under Article 34 of the GDPR. You may lodge a complaint with your local data protection authority.",
		"hipaa":  "This notification is provided under the HIPAA Breach Notification Rule (45 CFR §§ 164.400-414). Contact the HHS Office for Civil Rights for information about your rights.",
		"ccpa":   "Under the CCPA, you may request information about personal data collected and request deletion. See the privacy page for details.",
		"lgpd":   "Esta notificação é fornecida de acordo com a LGPD. Você pode apresentar uma reclamação à ANPD.",
		"pipeda": "This notification is provided under PIPEDA. You may contact the Office of the Privacy Commissioner of Canada.",
		"appi":   "This notification is provided under Japan's APPI. You may contact the Personal Information Protection Commission.",
		"pdpa":   "This notification is provided under Singapore's PDPA. You may contact the Personal Data Protection Commission.",
	}
	lines := make([]string, 0, len(standards))
	for _, standard := range standards {
		if notice := notices[standard]; notice != "" {
			lines = append(lines, notice)
		}
	}
	return strings.Join(lines, "\n")
}

func (s *Server) getAdminBreach(id string) (*adminBreach, error) {
	complianceFileMu.Lock()
	defer complianceFileMu.Unlock()
	data, err := s.loadAdminBreaches()
	if err != nil {
		return nil, err
	}
	return findAdminBreach(data.Breaches, id), nil
}

func (s *Server) recordBreachNotificationCounts(ctx context.Context, breachID string) error {
	notifications, ok := s.Store.(store.BreachNotificationStore)
	if !ok {
		return fmt.Errorf("breach notification storage is unavailable")
	}
	counts, err := notifications.CountBreachNotifications(ctx, breachID)
	if err != nil {
		return err
	}
	complianceFileMu.Lock()
	defer complianceFileMu.Unlock()
	data, err := s.loadAdminBreaches()
	if err != nil {
		return err
	}
	breach := findAdminBreach(data.Breaches, breachID)
	if breach == nil {
		return nil
	}
	details := fmt.Sprintf("queued=%d sent=%d failed=%d", counts["queued"], counts["sent"], counts["failed"])
	if breach.NotificationCounts == details && breach.NotificationCountsAudited {
		return nil
	}
	if s.Logger == nil {
		return fmt.Errorf("audit logging is unavailable")
	}
	if err := s.Logger.AuditLogError("compliance.breach.notifications", map[string]interface{}{"breach_id": breachID, "queued": counts["queued"], "sent": counts["sent"], "failed": counts["failed"]}); err != nil {
		return err
	}
	if counts["queued"] == 0 && counts["sent"]+counts["failed"] > 0 && breach.NotifiedAt == nil {
		now := time.Now().UTC()
		breach.NotifiedAt = &now
	}
	breach.NotificationCounts = details
	breach.NotificationCountsAudited = true
	breach.Timeline = append(breach.Timeline, adminBreachEvent{At: time.Now().UTC(), Actor: "system", Action: "notification_counts_updated", Details: details})
	if err := s.saveAdminBreaches(data); err != nil {
		return err
	}
	return nil
}
