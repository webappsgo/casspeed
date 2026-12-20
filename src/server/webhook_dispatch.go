package server

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/notify"
	"github.com/casapps/casspeed/src/server/store"
)

const webhookDeliveryBatchSize = 50

var errWebhookNotConfigured = errors.New("webhook is not configured")

var webhookHTTPClient = &http.Client{
	Timeout: 10 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

// webhookFailureLogs rate-limits permanent error lines by role and transport.
var webhookFailureLogs = struct {
	sync.Mutex
	last map[string]time.Time
}{last: make(map[string]time.Time)}

// enqueueWebhookEvent persists privacy-safe summaries for every configured resolved recipient.
func (s *Server) enqueueWebhookEvent(ctx context.Context, role, event, subject, body, severity, trackingID string) error {
	entries, err := s.prepareWebhookEntries(role, event, subject, body, severity, trackingID)
	if err != nil {
		return err
	}
	if len(entries) == 0 {
		return errWebhookNotConfigured
	}
	for _, entry := range entries {
		if err := s.SchedulerStore.EnqueueWebhookDelivery(ctx, entry); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) prepareWebhookEntries(role, event, subject, body, severity, trackingID string) ([]store.WebhookOutboxEntry, error) {
	if s == nil || s.SchedulerStore == nil || s.Config == nil {
		return nil, errors.New("webhook delivery storage is unavailable")
	}
	if role == "privacy" {
		role = "general"
	}
	s.configMu.RLock()
	contact := s.Config.Server.Contact
	version := s.version
	fqdn := s.Config.Server.FQDN
	baseURL := s.Config.Server.BaseURL
	s.configMu.RUnlock()
	if baseURL == "" && fqdn != "" {
		baseURL = "https://" + fqdn
	}
	resolved := resolveWebhookRole(contact, role)
	if len(resolved) == 0 {
		return nil, nil
	}
	created := time.Now().UTC().Truncate(time.Second)
	message := sanitizeWebhookSummary(body)
	title := sanitizeWebhookSummary(subject)
	entries := make([]store.WebhookOutboxEntry, 0, len(resolved))
	for transport, endpoint := range resolved {
		id, err := notify.NewWebhookID(created)
		if err != nil {
			return nil, err
		}
		secretBytes, err := hex.DecodeString(endpoint.secret)
		if err != nil || len(secretBytes) != 32 {
			return nil, fmt.Errorf("webhook signing secret for %s.%s is invalid", endpoint.role, transport)
		}
		_ = secretBytes
		eventPayload := notify.WebhookEvent{
			Role: endpoint.role, Event: event, Subject: title, Body: message,
			Severity: webhookSeverity(severity), Timestamp: created, ProjectName: "casspeed",
			ProjectVersion: version, AppURL: baseURL, TrackingID: safeTrackingID(trackingID),
		}
		encoded, err := json.Marshal(eventPayload)
		if err != nil {
			return nil, fmt.Errorf("encode webhook summary: %w", err)
		}
		entries = append(entries, store.WebhookOutboxEntry{
			ID: id, Role: endpoint.role, Transport: transport, Event: event,
			Payload: string(encoded), NextAttempt: created, CreatedAt: created,
		})
	}
	return entries, nil
}

type resolvedWebhook struct {
	role   string
	secret string
}

func resolveWebhookRole(contact config.ContactConfig, role string) map[string]resolvedWebhook {
	fallbacks := map[string][]string{
		"admin":    {"admin"},
		"security": {"security", "admin"},
		"abuse":    {"abuse", "general", "admin"},
		"general":  {"general", "admin"},
	}
	chain := fallbacks[role]
	if len(chain) == 0 {
		return nil
	}
	roles := map[string]config.ContactRoleConfig{
		"admin": contact.Admin, "security": contact.Security, "abuse": contact.Abuse, "general": contact.General,
	}
	result := make(map[string]resolvedWebhook)
	for _, candidate := range chain {
		settings := roles[candidate]
		for transport, rawURL := range settings.Webhooks {
			if strings.HasSuffix(transport, "_secret") || strings.TrimSpace(rawURL) == "" {
				continue
			}
			if _, exists := result[transport]; exists {
				continue
			}
			secret := settings.Webhooks[transport+"_secret"]
			if len(secret) == 64 {
				result[transport] = resolvedWebhook{role: candidate, secret: secret}
			}
		}
	}
	return result
}

func sanitizeWebhookSummary(value string) string {
	value = strings.Join(strings.Fields(strings.Map(func(character rune) rune {
		if character < 0x20 && character != '\n' && character != '\t' {
			return -1
		}
		return character
	}, value)), " ")
	runes := []rune(value)
	if len(runes) > 1024 {
		value = string(runes[:1024])
	}
	return value
}

func webhookSeverity(value string) string {
	switch strings.ToLower(value) {
	case "error", "critical":
		return "critical"
	case "warning", "warn":
		return "warning"
	default:
		return "info"
	}
}

func safeTrackingID(value string) string {
	if len(value) > 128 {
		return ""
	}
	for _, character := range value {
		if (character < 'a' || character > 'z') && (character < 'A' || character > 'Z') && (character < '0' || character > '9') && character != '-' && character != '_' {
			return ""
		}
	}
	return value
}

func (s *Server) processWebhookDeliveries(ctx context.Context) error {
	if s == nil || s.SchedulerStore == nil {
		return errors.New("webhook delivery storage is unavailable")
	}
	now := time.Now().UTC()
	entries, err := s.SchedulerStore.ClaimDueWebhookDeliveries(ctx, now, webhookDeliveryBatchSize)
	if err != nil {
		return err
	}
	var failures []error
	for _, entry := range entries {
		if err := s.sendWebhookDelivery(ctx, entry, now); err != nil {
			failures = append(failures, err)
		}
	}
	if _, err := s.SchedulerStore.CleanupWebhookDeliveries(ctx, now.Add(-30*24*time.Hour)); err != nil {
		failures = append(failures, err)
	}
	return errors.Join(failures...)
}

func (s *Server) sendWebhookDelivery(ctx context.Context, entry store.WebhookOutboxEntry, now time.Time) error {
	var event notify.WebhookEvent
	if err := json.Unmarshal([]byte(entry.Payload), &event); err != nil {
		if finishErr := s.SchedulerStore.FailWebhookDelivery(ctx, entry.ID, "invalid_payload", now); finishErr != nil {
			return finishErr
		}
		s.logWebhookFailure(entry.Role, entry.Transport, "invalid_payload", now)
		return fmt.Errorf("invalid queued webhook payload")
	}
	s.configMu.RLock()
	roles := map[string]config.ContactRoleConfig{
		"admin": s.Config.Server.Contact.Admin, "security": s.Config.Server.Contact.Security,
		"abuse": s.Config.Server.Contact.Abuse, "general": s.Config.Server.Contact.General,
	}
	s.configMu.RUnlock()
	settings := roles[entry.Role]
	endpoint := settings.Webhooks[entry.Transport]
	secret, decodeErr := hex.DecodeString(settings.Webhooks[entry.Transport+"_secret"])
	if strings.TrimSpace(endpoint) == "" || decodeErr != nil || len(secret) != 32 {
		if err := s.SchedulerStore.FailWebhookDelivery(ctx, entry.ID, "transport_unconfigured", now); err != nil {
			return err
		}
		s.logWebhookFailure(entry.Role, entry.Transport, "transport_unconfigured", now)
		return nil
	}
	result, sendErr := notify.SendWebhook(webhookHTTPClient, notify.WebhookDelivery{
		URL: endpoint, Transport: entry.Transport, Secret: secret, Event: event, ID: entry.ID,
	}, now)
	if result.Delivered {
		return s.SchedulerStore.CompleteWebhookDelivery(ctx, entry.ID, now)
	}
	failureCode := "network_error"
	if result.StatusCode > 0 {
		failureCode = "http_" + strconv.Itoa(result.StatusCode)
	}
	if sendErr != nil && strings.HasPrefix(sendErr.Error(), "read webhook response:") {
		failureCode = "response_read_error"
	}
	if result.Retryable {
		delay, retry := notify.WebhookRetryDelay(entry.Attempts, result.RetryAfter)
		if retry {
			if err := s.SchedulerStore.RetryWebhookDelivery(ctx, entry.ID, entry.Attempts+1, now.Add(delay), failureCode, now); err != nil {
				return err
			}
			return nil
		}
	}
	if err := s.SchedulerStore.FailWebhookDelivery(ctx, entry.ID, failureCode, now); err != nil {
		return err
	}
	s.logWebhookFailure(entry.Role, entry.Transport, failureCode, now)
	return nil
}

func (s *Server) logWebhookFailure(role, transport, code string, now time.Time) {
	key := role + "." + transport
	webhookFailureLogs.Lock()
	defer webhookFailureLogs.Unlock()
	if previous := webhookFailureLogs.last[key]; !previous.IsZero() && now.Sub(previous) < time.Minute {
		return
	}
	webhookFailureLogs.last[key] = now
	if s.Logger != nil && s.Logger.Server != nil {
		s.Logger.Server.Printf("WARN: notify.webhook_failed role=%s transport=%s code=%s", role, transport, code)
	}
}

func (s *Server) auditGeneratedWebhookSecrets(cfg *config.Config) {
	if s == nil || cfg == nil || s.Logger == nil {
		return
	}
	for _, key := range cfg.Runtime.GeneratedWebhookSecrets {
		s.Logger.AuditLog("config.secret_generated", map[string]interface{}{"key": key})
	}
	cfg.Runtime.GeneratedWebhookSecrets = nil
}
