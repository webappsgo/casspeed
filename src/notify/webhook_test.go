package notify

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestBuildWebhookRequestSignsStableIdempotentPayload(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 1, 2, 345000000, time.UTC)
	id, err := NewWebhookID(now)
	if err != nil {
		t.Fatal(err)
	}
	secret := []byte(strings.Repeat("s", 32))
	delivery := WebhookDelivery{URL: "https://hooks.example.test/notify", Transport: "generic", Secret: secret, ID: id, Event: WebhookEvent{
		Role: "admin", Event: "backup_failed", Subject: "Backup failed", Body: "Review the admin panel.", Severity: "critical", Timestamp: now,
		ProjectName: "casspeed", ProjectVersion: "1.2.3", AppURL: "https://example.test",
	}}
	request, err := BuildWebhookRequest(delivery, now)
	if err != nil {
		t.Fatal(err)
	}
	if request.Header.Get("X-Webhook-ID") != id || request.Header.Get("X-Webhook-Event") != "backup_failed" {
		t.Fatalf("id/event headers = %q/%q", request.Header.Get("X-Webhook-ID"), request.Header.Get("X-Webhook-Event"))
	}
	if request.Header.Get("X-Webhook-Timestamp") != strconv.FormatInt(now.Unix(), 10) {
		t.Fatalf("attempt timestamp = %q", request.Header.Get("X-Webhook-Timestamp"))
	}
	var body map[string]any
	if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if body["timestamp"] != "2026-12-03T12:01:02Z" {
		t.Fatalf("event timestamp = %#v", body["timestamp"])
	}
	if !VerifyWebhookSignature(secret, mustJSON(t, body), request.Header.Get("X-Webhook-Signature")) {
		t.Fatal("signature did not verify for canonical payload")
	}
	if VerifyWebhookSignature([]byte("wrong"), mustJSON(t, body), request.Header.Get("X-Webhook-Signature")) {
		t.Fatal("signature verified with the wrong secret")
	}
}

func TestWebhookTransportFormats(t *testing.T) {
	target, _ := url.Parse("https://api.telegram.org/bot123/sendMessage?chat_id=42")
	body, err := encodeTransportBody("telegram", target, map[string]any{"subject": "Title", "body": "Message"})
	if err != nil || len(body) != 0 {
		t.Fatalf("telegram body = %q, %v", body, err)
	}
	form, _ := url.ParseQuery("user=u&token=t")
	_ = form
	for _, transport := range []string{"discord", "slack", "mattermost", "generic", "gotify"} {
		body, err := encodeTransportBody(transport, target, map[string]any{"subject": "Title", "body": "Message", "severity": "critical", "project_name": "cas"})
		if err != nil || len(body) == 0 {
			t.Errorf("encode %s = %q, %v", transport, body, err)
		}
	}
}

func TestSendWebhookClassifiesRetryAndPermanentResponses(t *testing.T) {
	for _, test := range []struct {
		status int
		retry  bool
		delay  string
	}{
		{status: http.StatusNoContent},
		{status: http.StatusTooManyRequests, retry: true, delay: "120"},
		{status: http.StatusBadGateway, retry: true},
		{status: http.StatusBadRequest},
	} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Retry-After", test.delay)
			w.WriteHeader(test.status)
		}))
		parsed, _ := url.Parse(server.URL)
		parsed.Scheme = "https"
		client := &http.Client{Transport: rewriteWebhookTransport{target: server.URL}}
		result, err := SendWebhook(client, WebhookDelivery{URL: parsed.String(), Transport: "generic", Secret: []byte(strings.Repeat("s", 32)), ID: "0193f74a-7b00-7000-8000-000000000001", Event: WebhookEvent{Role: "admin", Event: "backup_failed", Timestamp: time.Now().UTC()}}, time.Now().UTC())
		if test.status >= 200 && test.status < 300 && (err != nil || !result.Delivered) {
			t.Errorf("status %d result=%#v err=%v", test.status, result, err)
		} else if test.status < 200 || test.status >= 300 {
			if err == nil || result.Retryable != test.retry {
				t.Errorf("status %d result=%#v err=%v", test.status, result, err)
			}
		}
		if test.delay != "" && result.RetryAfter != 2*time.Minute {
			t.Errorf("Retry-After parsed as %s", result.RetryAfter)
		}
		server.Close()
	}
}

type rewriteWebhookTransport struct {
	target string
}

func (transport rewriteWebhookTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	request.URL.Scheme = "http"
	request.URL.Host = strings.TrimPrefix(transport.target, "http://")
	return http.DefaultTransport.RoundTrip(request)
}

func TestWebhookRetryScheduleAndRetryAfter(t *testing.T) {
	want := []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute, time.Hour, 6 * time.Hour, 24 * time.Hour}
	for attempt, delay := range want {
		got, ok := WebhookRetryDelay(attempt, 0)
		if !ok || got != delay {
			t.Errorf("attempt %d delay = %s, %t; want %s", attempt, got, ok, delay)
		}
	}
	if delay, ok := WebhookRetryDelay(0, 2*time.Minute); !ok || delay != 2*time.Minute {
		t.Fatalf("long Retry-After delay = %s, %t", delay, ok)
	}
	if delay, ok := WebhookRetryDelay(6, 0); ok || delay != 0 {
		t.Fatalf("exhausted retry schedule = %s, %t", delay, ok)
	}
}

func TestNewWebhookIDIsUUIDv7(t *testing.T) {
	now := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
	id, err := NewWebhookID(now)
	if err != nil {
		t.Fatal(err)
	}
	if len(id) != 36 || id[14] != '7' || id[19] < '8' || id[19] > 'b' {
		t.Fatalf("UUID v7 id = %q", id)
	}
}

func mustJSON(t *testing.T, value any) []byte {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}
