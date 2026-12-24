package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/notify"
	"github.com/casapps/casspeed/src/server/store"
)

func TestWebhookEventEnqueueUsesConfiguredFallbackAndSafePayload(t *testing.T) {
	state, err := store.NewSchedulerSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = state.Close() }()
	cfg := config.Default()
	cfg.Server.Contact.Admin.Webhooks = map[string]string{
		"generic": "https://hooks.example.test/admin", "generic_secret": strings.Repeat("a", 64),
	}
	server := &Server{Config: cfg, SchedulerStore: state, version: "1.2.3"}
	if err := server.enqueueWebhookEvent(context.Background(), "security", "security.report_received", "Security report received", "Review the report tracker.", "critical", "track-123"); err != nil {
		t.Fatal(err)
	}
	entries, err := state.ClaimDueWebhookDeliveries(context.Background(), time.Now().UTC(), 10)
	if err != nil || len(entries) != 1 {
		t.Fatalf("entries=%#v err=%v", entries, err)
	}
	entry := entries[0]
	if entry.Role != "admin" || entry.Transport != "generic" || entry.Event != "security.report_received" {
		t.Fatalf("queued role/transport/event = %s/%s/%s", entry.Role, entry.Transport, entry.Event)
	}
	var event notify.WebhookEvent
	if err := json.Unmarshal([]byte(entry.Payload), &event); err != nil {
		t.Fatal(err)
	}
	if event.Role != "admin" || event.TrackingID != "track-123" || event.Timestamp.IsZero() || strings.Contains(entry.Payload, strings.Repeat("a", 64)) || strings.Contains(entry.Payload, "https://hooks.example.test") {
		t.Fatalf("queued webhook payload contains incorrect or sensitive values: %#v", event)
	}
}

func TestSecurityAlertNotificationEnqueuesConfiguredAdminWebhook(t *testing.T) {
	state, err := store.NewSchedulerSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = state.Close() }()
	server, _ := newAdminNotificationAPITestServer(t)
	server.SchedulerStore = state
	server.Config.Server.Notifications.SecurityAlerts = true
	server.Config.Server.Contact.Admin.Webhooks = map[string]string{
		"generic": "https://hooks.example.test/admin", "generic_secret": strings.Repeat("c", 64),
	}
	if err := server.NotifyAdminEvent(context.Background(), "security_alert", "warning", "Security event detected", "An unusual access was blocked.", "/server/administration/security"); err != nil {
		t.Fatal(err)
	}
	entries, err := state.ClaimDueWebhookDeliveries(context.Background(), time.Now().UTC(), 10)
	if err != nil || len(entries) != 1 || entries[0].Role != "admin" || entries[0].Event != "security_alert" {
		t.Fatalf("security alert webhook entries=%#v err=%v", entries, err)
	}
}

func TestWebhookWorkerRetriesWithStableIDThenCompletes(t *testing.T) {
	state, err := store.NewSchedulerSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = state.Close() }()
	cfg := config.Default()
	cfg.Server.Contact.Admin.Webhooks = map[string]string{
		"generic": "https://hooks.example.test/admin", "generic_secret": strings.Repeat("b", 64),
	}
	server := &Server{Config: cfg, SchedulerStore: state}
	created := time.Now().UTC().Truncate(time.Second)
	id, err := notify.NewWebhookID(created)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(notify.WebhookEvent{Role: "admin", Event: "backup_failed", Subject: "Backup failed", Body: "Review logs.", Severity: "critical", Timestamp: created, ProjectName: "casspeed", ProjectVersion: "1.2.3", AppURL: "https://example.test"})
	if err != nil {
		t.Fatal(err)
	}
	if err := state.EnqueueWebhookDelivery(context.Background(), store.WebhookOutboxEntry{ID: id, Role: "admin", Transport: "generic", Event: "backup_failed", Payload: string(payload), CreatedAt: created}); err != nil {
		t.Fatal(err)
	}
	status := http.StatusBadGateway
	var ids []string
	originalClient := webhookHTTPClient
	webhookHTTPClient = &http.Client{Transport: webhookRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		ids = append(ids, request.Header.Get("X-Webhook-ID"))
		return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("")), Request: request}, nil
	})}
	defer func() { webhookHTTPClient = originalClient }()
	entries, err := state.ClaimDueWebhookDeliveries(context.Background(), created, 10)
	if err != nil || len(entries) != 1 {
		t.Fatalf("initial entries=%#v err=%v", entries, err)
	}
	if err := server.sendWebhookDelivery(context.Background(), entries[0], created); err != nil {
		t.Fatal(err)
	}
	if len(ids) != 1 || ids[0] != id {
		t.Fatalf("initial delivery ids=%v, want %s", ids, id)
	}
	retryAt := created.Add(10 * time.Minute)
	entries, err = state.ClaimDueWebhookDeliveries(context.Background(), retryAt, 10)
	if err != nil || len(entries) != 1 || entries[0].Attempts != 1 {
		t.Fatalf("retry entries=%#v err=%v", entries, err)
	}
	status = http.StatusNoContent
	if err := server.sendWebhookDelivery(context.Background(), entries[0], retryAt); err != nil {
		t.Fatal(err)
	}
	if len(ids) != 2 || ids[0] != id || ids[1] != id {
		t.Fatalf("retry ids=%v, want stable id %s", ids, id)
	}
	if entries, err := state.ClaimDueWebhookDeliveries(context.Background(), retryAt.Add(time.Minute), 10); err != nil || len(entries) != 0 {
		t.Fatalf("completed entry was claimable: %#v err=%v", entries, err)
	}
}

type webhookRoundTripFunc func(*http.Request) (*http.Response, error)

func (roundTrip webhookRoundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return roundTrip(request)
}
