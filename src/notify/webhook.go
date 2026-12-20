package notify

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const webhookResponseLimit = 4096

var webhookRetryDelays = [...]time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute, time.Hour, 6 * time.Hour, 24 * time.Hour}

// WebhookEvent is the privacy-safe summary sent to an operator-configured transport.
type WebhookEvent struct {
	Role           string    `json:"role"`
	Event          string    `json:"event"`
	Subject        string    `json:"subject"`
	Body           string    `json:"body"`
	Severity       string    `json:"severity"`
	Timestamp      time.Time `json:"timestamp"`
	ProjectName    string    `json:"project_name"`
	ProjectVersion string    `json:"project_version"`
	AppURL         string    `json:"app_url"`
	TrackingID     string    `json:"tracking_id,omitempty"`
}

// WebhookDelivery identifies a single event and transport attempt sequence.
type WebhookDelivery struct {
	URL       string
	Transport string
	Secret    []byte
	Event     WebhookEvent
	ID        string
}

// WebhookResult describes whether a failed attempt is permanent or may be retried.
type WebhookResult struct {
	Delivered  bool
	Retryable  bool
	RetryAfter time.Duration
	StatusCode int
}

// NewWebhookID creates a UUID v7 idempotency key for receiver-side deduplication.
func NewWebhookID(now time.Time) (string, error) {
	if now.IsZero() {
		return "", errors.New("webhook event time is required")
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", fmt.Errorf("generate webhook id: %w", err)
	}
	millis := uint64(now.UTC().UnixMilli())
	for index := 5; index >= 0; index-- {
		id[index] = byte(millis)
		millis >>= 8
	}
	id[6] = (id[6] & 0x0f) | 0x70
	id[8] = (id[8] & 0x3f) | 0x80
	encoded := hex.EncodeToString(id[:])
	return encoded[:8] + "-" + encoded[8:12] + "-" + encoded[12:16] + "-" + encoded[16:20] + "-" + encoded[20:], nil
}

// BuildWebhookRequest formats and signs one outbound request for a configured transport.
func BuildWebhookRequest(delivery WebhookDelivery, now time.Time) (*http.Request, error) {
	if !validWebhookRole(delivery.Event.Role) || !validWebhookName(delivery.Event.Event) || !validWebhookName(delivery.Transport) || len(delivery.Secret) < 32 {
		return nil, errors.New("invalid webhook delivery identity or signing secret")
	}
	if !validWebhookID(delivery.ID) {
		return nil, errors.New("webhook idempotency key is required")
	}
	target, err := url.Parse(delivery.URL)
	if err != nil || target.Scheme != "https" || target.Host == "" || target.User != nil || target.Fragment != "" {
		return nil, errors.New("webhook URL must be an absolute HTTPS URL without user information or fragment")
	}
	eventAt := delivery.Event.Timestamp.UTC().Truncate(time.Second)
	if eventAt.IsZero() {
		return nil, errors.New("webhook event timestamp is required")
	}
	payload := map[string]any{
		"role": delivery.Event.Role, "event": delivery.Event.Event, "subject": delivery.Event.Subject,
		"body": delivery.Event.Body, "severity": delivery.Event.Severity,
		"timestamp": eventAt.Format(time.RFC3339), "project_name": delivery.Event.ProjectName,
		"project_version": delivery.Event.ProjectVersion, "app_url": delivery.Event.AppURL,
	}
	if delivery.Event.TrackingID != "" {
		payload["tracking_id"] = delivery.Event.TrackingID
	}
	body, err := encodeTransportBody(delivery.Transport, target, payload)
	if err != nil {
		return nil, err
	}
	requestURL := target.String()
	contentType := "application/json"
	switch delivery.Transport {
	case "telegram":
		query := target.Query()
		query.Set("text", delivery.Event.Subject+"\n\n"+delivery.Event.Body)
		target.RawQuery = query.Encode()
		requestURL = target.String()
	case "pushover":
		contentType = "application/x-www-form-urlencoded"
	case "gotify":
		if !strings.HasSuffix(strings.TrimRight(target.Path, "/"), "/message") {
			target.Path = strings.TrimRight(target.Path, "/") + "/message"
		}
		requestURL = target.String()
	}
	request, err := http.NewRequest(http.MethodPost, requestURL, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("build webhook request: %w", err)
	}
	request.Header.Set("Content-Type", contentType)
	request.Header.Set("X-Webhook-Signature", "sha256="+webhookSignature(delivery.Secret, body))
	request.Header.Set("X-Webhook-Timestamp", strconv.FormatInt(now.UTC().Unix(), 10))
	request.Header.Set("X-Webhook-ID", delivery.ID)
	request.Header.Set("X-Webhook-Event", delivery.Event.Event)
	if delivery.Event.ProjectName != "" {
		request.Header.Set("User-Agent", delivery.Event.ProjectName+"/"+delivery.Event.ProjectVersion+" (+"+delivery.Event.AppURL+")")
	}
	return request, nil
}

// SendWebhook performs one bounded HTTP attempt and classifies retryable failures.
func SendWebhook(client *http.Client, delivery WebhookDelivery, now time.Time) (WebhookResult, error) {
	if client == nil {
		return WebhookResult{}, errors.New("webhook HTTP client is required")
	}
	request, err := BuildWebhookRequest(delivery, now)
	if err != nil {
		return WebhookResult{}, err
	}
	response, err := client.Do(request)
	if err != nil {
		return WebhookResult{Retryable: true}, fmt.Errorf("send webhook: %w", err)
	}
	_, readErr := io.Copy(io.Discard, io.LimitReader(response.Body, webhookResponseLimit+1))
	closeErr := response.Body.Close()
	if readErr != nil {
		return WebhookResult{Retryable: true, StatusCode: response.StatusCode}, fmt.Errorf("read webhook response: %w", readErr)
	}
	if closeErr != nil {
		return WebhookResult{Retryable: true, StatusCode: response.StatusCode}, fmt.Errorf("read webhook response: close: %w", closeErr)
	}
	if response.StatusCode >= 200 && response.StatusCode < 300 {
		return WebhookResult{Delivered: true, StatusCode: response.StatusCode}, nil
	}
	result := WebhookResult{StatusCode: response.StatusCode, Retryable: response.StatusCode == http.StatusRequestTimeout || response.StatusCode == http.StatusTooManyRequests || response.StatusCode >= 500}
	if result.Retryable {
		result.RetryAfter = parseWebhookRetryAfter(response.Header.Get("Retry-After"), now)
	}
	return result, fmt.Errorf("webhook returned HTTP %d", response.StatusCode)
}

// WebhookRetryDelay returns the configured exponential retry delay, honoring a longer Retry-After.
func WebhookRetryDelay(attempt int, retryAfter time.Duration) (time.Duration, bool) {
	if attempt < 0 {
		return 0, false
	}
	if attempt >= len(webhookRetryDelays) {
		return 0, false
	}
	delay := webhookRetryDelays[attempt]
	if retryAfter > delay {
		delay = retryAfter
	}
	return delay, true
}

func encodeTransportBody(transport string, target *url.URL, payload map[string]any) ([]byte, error) {
	var value any
	switch transport {
	case "telegram":
		return []byte{}, nil
	case "discord":
		value = map[string]string{"content": fmt.Sprint(payload["subject"]) + "\n\n" + fmt.Sprint(payload["body"]), "username": fmt.Sprint(payload["project_name"])}
	case "slack", "mattermost":
		value = map[string]string{"text": fmt.Sprint(payload["subject"]) + "\n\n" + fmt.Sprint(payload["body"])}
	case "generic":
		value = payload
	case "pushover":
		query := target.Query()
		form := url.Values{}
		form.Set("user", query.Get("user"))
		form.Set("token", query.Get("token"))
		form.Set("title", fmt.Sprint(payload["subject"]))
		form.Set("message", fmt.Sprint(payload["body"]))
		form.Set("priority", strconv.Itoa(pushoverPriority(fmt.Sprint(payload["severity"]))))
		return []byte(form.Encode()), nil
	case "gotify":
		value = map[string]any{"title": payload["subject"], "message": payload["body"], "priority": gotifyPriority(fmt.Sprint(payload["severity"]))}
	default:
		return nil, fmt.Errorf("unsupported webhook transport %q", transport)
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return nil, fmt.Errorf("encode webhook payload: %w", err)
	}
	return encoded, nil
}

func webhookSignature(secret, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

func parseWebhookRetryAfter(value string, now time.Time) time.Duration {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0
	}
	if seconds, err := strconv.ParseInt(value, 10, 64); err == nil && seconds > 0 {
		return time.Duration(seconds) * time.Second
	}
	if when, err := http.ParseTime(value); err == nil && when.After(now) {
		return when.Sub(now)
	}
	return 0
}

func gotifyPriority(severity string) int {
	switch severity {
	case "critical":
		return 8
	case "warning":
		return 5
	default:
		return 2
	}
}

func pushoverPriority(severity string) int {
	if severity == "critical" {
		return 1
	}
	return 0
}

func validWebhookRole(value string) bool {
	switch value {
	case "admin", "security", "abuse", "general":
		return true
	default:
		return false
	}
}

func validWebhookName(value string) bool {
	if value == "" || len(value) > 128 || strings.TrimSpace(value) != value {
		return false
	}
	for _, char := range value {
		if char != '.' && char != '_' && char != '-' && (char < 'a' || char > 'z') && (char < '0' || char > '9') {
			return false
		}
	}
	return true
}

func validWebhookID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' || value[14] != '7' {
		return false
	}
	if value[19] != '8' && value[19] != '9' && value[19] != 'a' && value[19] != 'b' {
		return false
	}
	return strings.Trim(value, "0123456789abcdef-") == ""
}

// VerifyWebhookSignature verifies the canonical outbound body signature in constant time.
func VerifyWebhookSignature(secret, body []byte, header string) bool {
	want := "sha256=" + webhookSignature(secret, body)
	return len(secret) >= 32 && hmac.Equal([]byte(header), []byte(want))
}
