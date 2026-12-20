package server

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"mime"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	publicReportBodyLimit = 64 << 10
)

var (
	reportStackPathPattern = regexp.MustCompile(`(?:[A-Za-z]:)?[/\\][^\s:]+`)
	reportLocalIPPattern   = regexp.MustCompile(`(?:10\.|127\.|169\.254\.|192\.168\.|172\.(?:1[6-9]|2[0-9]|3[01])\.)[0-9.]+`)
	reportRateMu           sync.Mutex
	reportRateBuckets      = make(map[string][]time.Time)
	reportIPHashKey        [32]byte
)

func init() {
	_, _ = rand.Read(reportIPHashKey[:])
}

func (s *Server) publicReportHandler(reportType string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		clientIP := peerIP(r.RemoteAddr)
		limit, burst := s.publicReportLimits()
		if clientIP == "" || !allowPublicReport(clientIP, time.Now(), limit, burst) {
			w.Header().Set("Retry-After", "60")
			writeUserJSON(w, http.StatusTooManyRequests, map[string]any{"error": "report rate limit exceeded"})
			return
		}
		payload, err := readPublicReportBody(w, r)
		if err != nil {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid report body"})
			return
		}
		contentType, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if !validPublicReportContentType(reportType, contentType) {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"error": "unsupported report content type"})
			return
		}
		reports, err := decodePublicReports(reportType, payload)
		if err != nil {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"error": "malformed report body"})
			return
		}
		sourceIP := clientIP
		if s.Config != nil {
			s.configMu.RLock()
			hashIP := s.Config.Server.Privacy.HashReportIPs
			s.configMu.RUnlock()
			if hashIP {
				sourceIP = s.hashPublicReportIP(clientIP, time.Now())
			}
		}
		fields := map[string]any{
			"event":      publicReportEvent(reportType),
			"type":       reportType,
			"timestamp":  time.Now().UTC().Format(time.RFC3339Nano),
			"source_ip":  sourceIP,
			"user_agent": truncatePublicReportString(r.UserAgent(), 256),
			"reports":    reports,
		}
		if origin := sanitizeReportURL(r.Header.Get("Origin")); origin != "" {
			fields["origin"] = origin
		}
		encoded, err := json.Marshal(fields)
		if err != nil {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"error": "malformed report body"})
			return
		}
		var destination *log.Logger
		if s.Logger != nil {
			if reportType == "csp" || reportType == "nel" || reportType == "error" {
				destination = s.Logger.Security
			} else {
				destination = s.Logger.Server
			}
		}
		if destination != nil && (reportType != "csp" || s.sampleCSPReport()) {
			destination.Printf("%s\n", encoded)
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) publicReportLimits() (int, int) {
	if s.Config == nil {
		return 60, 10
	}
	s.configMu.RLock()
	defer s.configMu.RUnlock()
	limit := s.Config.Web.Reports.RateLimitPerMinute
	burst := s.Config.Web.Reports.RateLimitPerIPBurst
	if limit < 1 {
		limit = 60
	}
	if burst < 1 {
		burst = 10
	}
	return limit, burst
}

func (s *Server) sampleCSPReport() bool {
	if s.Config == nil {
		return true
	}
	s.configMu.RLock()
	rate := s.Config.Web.CSP.ReportsSampleRate
	s.configMu.RUnlock()
	if rate >= 100 {
		return true
	}
	if rate <= 0 {
		return false
	}
	var sample [1]byte
	if _, err := rand.Read(sample[:]); err != nil {
		return false
	}
	return int(sample[0])%100 < rate
}

func allowPublicReport(ip string, now time.Time, limit, burst int) bool {
	reportRateMu.Lock()
	defer reportRateMu.Unlock()
	cutoff := now.Add(-time.Minute)
	for address, seen := range reportRateBuckets {
		active := seen[:0]
		for _, item := range seen {
			if item.After(cutoff) {
				active = append(active, item)
			}
		}
		if len(active) == 0 {
			delete(reportRateBuckets, address)
		} else {
			reportRateBuckets[address] = active
		}
	}
	seen := reportRateBuckets[ip]
	burstCutoff := now.Add(-10 * time.Second)
	burstCount := 0
	for _, item := range seen {
		if item.After(burstCutoff) {
			burstCount++
		}
	}
	if len(seen) >= limit || burstCount >= burst || len(reportRateBuckets) >= 10000 && len(seen) == 0 {
		return false
	}
	reportRateBuckets[ip] = append(seen, now)
	return true
}

func readPublicReportBody(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	reader := http.MaxBytesReader(w, r.Body, publicReportBodyLimit)
	defer func() { _ = reader.Close() }()
	body, err := io.ReadAll(reader)
	if err != nil {
		return nil, err
	}
	if len(body) == 0 || len(body) > publicReportBodyLimit || !utf8.Valid(body) {
		return nil, errors.New("empty, oversized, or invalid UTF-8 body")
	}
	return body, nil
}

func validPublicReportContentType(reportType, contentType string) bool {
	if reportType == "error" {
		return contentType == "application/json"
	}
	if reportType == "csp" {
		return contentType == "application/csp-report" || contentType == "application/reports+json"
	}
	return contentType == "application/reports+json"
}

func decodePublicReports(reportType string, payload []byte) ([]map[string]any, error) {
	var decoded any
	decoder := json.NewDecoder(strings.NewReader(string(payload)))
	decoder.UseNumber()
	if err := decoder.Decode(&decoded); err != nil {
		return nil, err
	}
	if decoder.Decode(new(any)) != io.EOF {
		return nil, errors.New("trailing JSON data")
	}
	if reportType == "error" {
		object, ok := decoded.(map[string]any)
		if !ok {
			return nil, errors.New("error report must be an object")
		}
		return []map[string]any{sanitizeReportObject(object, reportType)}, nil
	}
	if reportType == "csp" {
		if object, ok := decoded.(map[string]any); ok {
			if legacy, found := object["csp-report"]; found {
				legacyObject, ok := legacy.(map[string]any)
				if !ok {
					return nil, errors.New("legacy CSP report must be an object")
				}
				return []map[string]any{sanitizeReportObject(legacyObject, reportType)}, nil
			}
		}
	}
	if list, ok := decoded.([]any); ok {
		if len(list) > 100 {
			return nil, errors.New("too many reports")
		}
		result := make([]map[string]any, 0, len(list))
		for _, item := range list {
			object, ok := item.(map[string]any)
			if !ok {
				return nil, errors.New("report entry must be an object")
			}
			result = append(result, sanitizeReportObject(object, reportType))
		}
		if len(result) == 0 {
			return nil, errors.New("empty report list")
		}
		return result, nil
	}
	object, ok := decoded.(map[string]any)
	if !ok {
		return nil, errors.New("report must be an object or array")
	}
	return []map[string]any{sanitizeReportObject(object, reportType)}, nil
}

func sanitizeReportObject(input map[string]any, reportType string) map[string]any {
	allowed := reportFieldAllowlist(reportType)
	output := make(map[string]any)
	for key, value := range input {
		canonical := strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(key, "_", "-"), " ", ""))
		if _, ok := allowed[canonical]; !ok {
			continue
		}
		sanitized, ok := sanitizeReportValue(canonical, value, allowed)
		if ok {
			output[key] = sanitized
		}
	}
	return output
}

func sanitizeReportValue(key string, value any, allowed map[string]struct{}) (any, bool) {
	switch typed := value.(type) {
	case string:
		if strings.Contains(key, "url") || key == "document-uri" || key == "referrer" || key == "blocked-uri" || key == "source-file" || key == "source" {
			return sanitizeReportURL(typed), true
		}
		if strings.Contains(key, "stack") {
			return sanitizeReportStack(typed), true
		}
		return truncatePublicReportString(typed, 200), true
	case json.Number, bool, nil:
		return typed, true
	case map[string]any:
		return sanitizeReportObject(typed, "nested"), true
	case []any:
		if key != "reports" {
			return nil, false
		}
		result := make([]any, 0, min(len(typed), 100))
		for _, item := range typed {
			if object, ok := item.(map[string]any); ok {
				result = append(result, sanitizeReportObject(object, "default"))
			}
		}
		return result, true
	default:
		return nil, false
	}
}

func reportFieldAllowlist(reportType string) map[string]struct{} {
	fields := []string{"type", "age", "url", "user-agent", "body", "message", "source", "lineno", "colno", "stack", "document-uri", "documenturl", "referrer", "blocked-uri", "blockedurl", "effective-directive", "effectivedirective", "original-policy", "originalpolicy", "disposition", "script-sample", "sample", "source-file", "sourcefile", "line-number", "linenumber", "column-number", "columnnumber", "status-code", "statuscode", "violated-directive", "violateddirective", "server-ip", "serverip", "protocol", "method", "elapsed-time", "elapsedtime", "phase", "sampling-fraction", "samplingfraction", "report-to", "reportto", "id", "anticipated-removal", "anticipatedremoval", "reason", "error", "name", "description"}
	if reportType == "error" {
		fields = []string{"message", "source", "lineno", "colno", "stack"}
	}
	allowed := make(map[string]struct{}, len(fields))
	for _, field := range fields {
		allowed[field] = struct{}{}
	}
	return allowed
}

func sanitizeReportURL(raw string) string {
	raw = strings.TrimSpace(raw)
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return truncatePublicReportString(reportLocalIPPattern.ReplaceAllString(raw, "[redacted]"), 256)
	}
	parsed.RawQuery = ""
	parsed.ForceQuery = false
	parsed.Fragment = ""
	return truncatePublicReportString(reportLocalIPPattern.ReplaceAllString(parsed.String(), "[redacted]"), 256)
}

func sanitizeReportStack(raw string) string {
	redacted := reportStackPathPattern.ReplaceAllStringFunc(raw, func(path string) string {
		return filepath.Base(strings.ReplaceAll(path, "\\", "/"))
	})
	return truncatePublicReportString(reportLocalIPPattern.ReplaceAllString(redacted, "[redacted]"), 2048)
}

func truncatePublicReportString(value string, limit int) string {
	if len(value) <= limit {
		return value
	}
	value = value[:limit]
	for !utf8.ValidString(value) && len(value) > 0 {
		value = value[:len(value)-1]
	}
	return value
}

func publicReportEvent(reportType string) string {
	switch reportType {
	case "csp":
		return "security.csp_violation"
	case "nel":
		return "security.nel_report"
	case "error":
		return "security.frontend_error"
	default:
		return "browser." + reportType + "_report"
	}
}

func (s *Server) hashPublicReportIP(ip string, now time.Time) string {
	key := reportIPHashKey[:]
	activeKey := s.currentEncryptionKey()
	if len(activeKey) >= 32 {
		key = activeKey[:32]
	}
	if len(key) == 0 {
		return ""
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(now.UTC().Format("2006-01-02")))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(ip))
	return hex.EncodeToString(mac.Sum(nil))
}
