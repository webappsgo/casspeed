package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/casapps/casspeed/src/common/i18n"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
)

const (
	bruteForceWindow        = 5 * time.Minute
	credentialStuffWindow   = 10 * time.Minute
	bruteForceThreshold     = 10
	credentialStuffCount    = 50
	securityDetectorMaxKeys = 10000
)

type failedLoginEvent struct {
	at        time.Time
	accountID string
}

type securityBreachDetector struct {
	mu            sync.Mutex
	byIP          map[string][]failedLoginEvent
	global        []failedLoginEvent
	triggered     map[string]time.Time
	throttle      map[string]time.Time
	apiEvents     map[string][]time.Time
	apiTriggered  map[string]time.Time
	apiThrottle   map[string]time.Time
	sessions      map[string]sessionSecurityObservation
	stepUpPending map[string]time.Time
}

type sessionSecurityObservation struct {
	ip      string
	country string
	seenAt  time.Time
}

func (s *Server) recordFailedLogin(r *http.Request, identifier string) {
	if s == nil || r == nil {
		return
	}
	if s.Config != nil {
		s.recordFailedAuthentication(r)
	}
	ip := peerIP(r.RemoteAddr)
	if ip == "" || isOverlayRequest(r) {
		return
	}
	account := strings.ToLower(strings.TrimSpace(identifier))
	if account == "" {
		account = "unknown"
	}
	digest := sha256.Sum256([]byte(account))
	event := failedLoginEvent{at: time.Now().UTC(), accountID: hex.EncodeToString(digest[:])}

	detector := &s.securityBreaches
	detector.mu.Lock()
	if detector.byIP == nil {
		detector.byIP = make(map[string][]failedLoginEvent)
	}
	if detector.triggered == nil {
		detector.triggered = make(map[string]time.Time)
	}
	if detector.throttle == nil {
		detector.throttle = make(map[string]time.Time)
	}
	detector.byIP[ip] = appendRecentLoginFailure(detector.byIP[ip], event, bruteForceWindow)
	detector.global = appendRecentLoginFailure(detector.global, event, credentialStuffWindow)
	if len(detector.global) > securityDetectorMaxKeys*5 {
		detector.global = detector.global[len(detector.global)-securityDetectorMaxKeys*5:]
	}
	detector.pruneLoginState(event.at)
	ipCount := countLoginEvents(detector.byIP[ip], bruteForceWindow, event.at)
	accountCount := countDistinctLoginAccounts(detector.global, credentialStuffWindow, event.at)
	globalCount := len(detector.global)
	bruteKey := "brute_force:" + ip
	stuffKey := "credential_stuffing"
	triggerBrute := ipCount >= bruteForceThreshold && !detector.triggeredWithin(bruteKey, bruteForceWindow, event.at)
	triggerStuffing := len(detector.global) >= credentialStuffCount && accountCount > 1 && !detector.triggeredWithin(stuffKey, credentialStuffWindow, event.at)
	if triggerBrute {
		detector.triggered[bruteKey] = event.at
	}
	if triggerStuffing {
		detector.triggered[stuffKey] = event.at
	}
	detector.mu.Unlock()

	if triggerBrute {
		s.handleLoginBreach(r, "brute_force", "medium", ip, ipCount, bruteForceWindow, "Block IP")
	}
	if triggerStuffing {
		s.handleLoginBreach(r, "credential_stuffing", "high", ip, globalCount, credentialStuffWindow, "Rate limit")
	}
}

func (detector *securityBreachDetector) pruneLoginState(now time.Time) {
	if len(detector.byIP) > securityDetectorMaxKeys {
		cutoff := now.Add(-bruteForceWindow)
		for ip, events := range detector.byIP {
			if len(events) == 0 || events[len(events)-1].at.Before(cutoff) {
				delete(detector.byIP, ip)
			}
		}
		for ip := range detector.byIP {
			if len(detector.byIP) <= securityDetectorMaxKeys {
				break
			}
			delete(detector.byIP, ip)
		}
	}
	if len(detector.triggered) > securityDetectorMaxKeys {
		for key, triggeredAt := range detector.triggered {
			if now.Sub(triggeredAt) > credentialStuffWindow {
				delete(detector.triggered, key)
			}
		}
		for key := range detector.triggered {
			if len(detector.triggered) <= securityDetectorMaxKeys {
				break
			}
			delete(detector.triggered, key)
		}
	}
	if len(detector.throttle) > securityDetectorMaxKeys {
		for ip, until := range detector.throttle {
			if !until.After(now) {
				delete(detector.throttle, ip)
			}
		}
		for ip := range detector.throttle {
			if len(detector.throttle) <= securityDetectorMaxKeys {
				break
			}
			delete(detector.throttle, ip)
		}
	}
}

func (detector *securityBreachDetector) triggeredWithin(key string, window time.Duration, now time.Time) bool {
	last, ok := detector.triggered[key]
	if ok && now.Sub(last) < window {
		return true
	}
	if ok {
		delete(detector.triggered, key)
	}
	return false
}

func appendRecentLoginFailure(events []failedLoginEvent, next failedLoginEvent, window time.Duration) []failedLoginEvent {
	cutoff := next.at.Add(-window)
	kept := events[:0]
	for _, event := range events {
		if !event.at.Before(cutoff) {
			kept = append(kept, event)
		}
	}
	return append(kept, next)
}

func countLoginEvents(events []failedLoginEvent, window time.Duration, now time.Time) int {
	cutoff := now.Add(-window)
	count := 0
	for _, event := range events {
		if !event.at.Before(cutoff) {
			count++
		}
	}
	return count
}

func countDistinctLoginAccounts(events []failedLoginEvent, window time.Duration, now time.Time) int {
	cutoff := now.Add(-window)
	accounts := make(map[string]struct{})
	for _, event := range events {
		if !event.at.Before(cutoff) {
			accounts[event.accountID] = struct{}{}
		}
	}
	return len(accounts)
}

func (s *Server) handleLoginBreach(r *http.Request, detection, severity, ip string, count int, window time.Duration, action string) {
	details := map[string]any{
		"detection_type": detection,
		"severity":       severity,
		"source_ip":      ip,
		"attempts":       count,
		"window":         window.String(),
	}
	if s.Logger != nil {
		s.Logger.AuditLog("security.breach_detected", details)
		s.Logger.AuditLog("security.anomaly_detected", map[string]any{"anomaly_type": detection, "score": count, "source_ip": ip, "window": window.String()})
	}
	acted := false
	if action == "Rate limit" {
		s.securityBreaches.mu.Lock()
		if s.securityBreaches.throttle == nil {
			s.securityBreaches.throttle = make(map[string]time.Time)
		}
		s.securityBreaches.throttle[ip] = time.Now().UTC().Add(time.Hour)
		s.securityBreaches.mu.Unlock()
		acted = true
	}
	if action == "Block IP" {
		expires := time.Now().UTC().Add(time.Hour)
		_, err := s.addAdminIPBlock(r, ip, "temporary", "Automated brute-force detection", expires.Format(time.RFC3339), count)
		acted = err == nil || err == errAdminIPBlockExists
	}
	if s.Logger != nil && acted {
		s.Logger.AuditLog("security.breach_auto_action", map[string]any{"action": action, "target": ip, "reason": detection, "duration": time.Hour.String()})
		s.Logger.AuditLog("security.threat_blocked", map[string]any{"threat_type": detection, "source_ip": ip, "target": ip})
	}
	s.recordAutomatedDetection(r.Context(), detection, severity, "unauthorized_access", "Automated security detection: "+strings.ReplaceAll(detection, "_", " "), fmt.Sprintf("%d failed login attempts were detected within %s.", count, window), ip, "source_ip:"+ip, action, 0)
	if s.Config != nil {
		adminPath := "/server/" + configuredAdminPath(s.Config) + "/security"
		messageKey := "notifications.security_failed_logins"
		if action == "Block IP" {
			messageKey = "notifications.security_brute_force_blocked"
		}
		_ = s.NotifyAdminEvent(r.Context(), "security_alert", "warning", serverAdminText(r, "notifications.admin_event_security_alert"), serverAdminText(r, messageKey), adminPath)
	}
}

func (s *Server) loginThreatThrottleRetry(ip string, now time.Time) int {
	s.securityBreaches.mu.Lock()
	defer s.securityBreaches.mu.Unlock()
	until := s.securityBreaches.throttle[ip]
	if !until.After(now) {
		delete(s.securityBreaches.throttle, ip)
		return 0
	}
	return max(1, int(until.Sub(now).Seconds()))
}

func (s *Server) apiThreatThrottleRetry(tokenHash string, now time.Time) int {
	s.securityBreaches.mu.Lock()
	defer s.securityBreaches.mu.Unlock()
	until := s.securityBreaches.apiThrottle[tokenHash]
	if !until.After(now) {
		delete(s.securityBreaches.apiThrottle, tokenHash)
		return 0
	}
	return max(1, int(until.Sub(now).Seconds()))
}

func (s *Server) observeUserSession(r *http.Request) bool {
	if s == nil || s.Store == nil || r == nil || r.Header.Get("Authorization") != "" {
		return false
	}
	cookie, err := r.Cookie("user_session")
	if err != nil || cookie.Value == "" {
		return false
	}
	session, err := s.Store.GetSession(r.Context(), cookie.Value)
	if err != nil || session == nil {
		return false
	}
	ip := peerIP(r.RemoteAddr)
	if ip == "" || isOverlayRequest(r) {
		return false
	}
	country := ""
	if signal, ok := GeoIPRiskSignalFromContext(r.Context()); ok {
		country = strings.ToUpper(strings.TrimSpace(signal.CountryCode))
	} else if s.GeoIP != nil {
		if value, available, found := s.GeoIP.Country(net.ParseIP(resolveClientIP(r, trustedProxyConfig(r)))); available && found {
			country = strings.ToUpper(strings.TrimSpace(value))
		}
	}
	id := sha256.Sum256([]byte(cookie.Value))
	key := hex.EncodeToString(id[:])
	now := time.Now().UTC()
	s.securityBreaches.mu.Lock()
	if s.securityBreaches.sessions == nil {
		s.securityBreaches.sessions = make(map[string]sessionSecurityObservation)
	}
	previous, exists := s.securityBreaches.sessions[key]
	s.securityBreaches.sessions[key] = sessionSecurityObservation{ip: ip, country: country, seenAt: now}
	pruneSessionObservations(s.securityBreaches.sessions, now)
	withinObservationWindow := exists && now.Sub(previous.seenAt) <= 24*time.Hour
	anomalous := withinObservationWindow && (previous.ip != ip || previous.country != "" && country != "" && previous.country != country)
	if len(s.securityBreaches.sessions) > 10000 {
		for storedKey, observation := range s.securityBreaches.sessions {
			if now.Sub(observation.seenAt) > 24*time.Hour {
				delete(s.securityBreaches.sessions, storedKey)
			}
		}
	}
	s.securityBreaches.mu.Unlock()
	if !anomalous {
		return false
	}
	_ = s.Store.DeleteSession(r.Context(), cookie.Value)
	if s.Logger != nil {
		s.Logger.AuditLog("security.breach_detected", map[string]any{"detection_type": "session_anomaly", "severity": "high", "session_hash": key, "source_ip": ip})
		s.Logger.AuditLog("security.anomaly_detected", map[string]any{"anomaly_type": "session_ip_location_change", "score": 80, "session_hash": key})
		s.Logger.AuditLog("security.breach_auto_action", map[string]any{"action": "invalidate_session", "target_hash": key, "reason": "session_anomaly"})
		s.Logger.AuditLog("security.threat_blocked", map[string]any{"threat_type": "session_anomaly", "target_hash": key})
	}
	s.recordAutomatedDetection(r.Context(), "session_anomaly", "high", "unauthorized_access", "Session location anomaly detected", "A user session was observed from multiple network locations and was invalidated.", ip, "session:"+key, "invalidate_session", 1)
	if notificationStore, ok := s.Store.(store.UserNotificationStore); ok {
		id := make([]byte, 16)
		if _, err := rand.Read(id); err == nil {
			notification := &model.Notification{ID: hex.EncodeToString(id), UserID: session.UserID, Type: "warning", Title: "notifications.login_alert", Message: "notifications.security_session_ended", Link: "/users/security", CreatedAt: now}
			if err := notificationStore.CreateUserNotification(r.Context(), notification); err == nil {
				s.publishUserNotification(notification)
			}
		}
	}
	return true
}

func (s *Server) newCountrySensitiveUser(r *http.Request) (string, bool) {
	if s == nil || s.Store == nil || r == nil || r.Header.Get("Authorization") != "" || !isSensitiveSecurityAction(r) {
		return "", false
	}
	cookie, err := r.Cookie("user_session")
	if err != nil || cookie.Value == "" {
		return "", false
	}
	country := ""
	if signal, ok := GeoIPRiskSignalFromContext(r.Context()); ok {
		country = strings.ToUpper(strings.TrimSpace(signal.CountryCode))
	} else if s.GeoIP != nil {
		if value, available, found := s.GeoIP.Country(net.ParseIP(resolveClientIP(r, trustedProxyConfig(r)))); available && found {
			country = strings.ToUpper(strings.TrimSpace(value))
		}
	}
	if country == "" {
		return "", false
	}
	digest := sha256.Sum256([]byte(cookie.Value))
	key := hex.EncodeToString(digest[:])
	s.securityBreaches.mu.Lock()
	previous, exists := s.securityBreaches.sessions[key]
	s.securityBreaches.mu.Unlock()
	if !exists || previous.country == "" || previous.country == country || time.Since(previous.seenAt) > 24*time.Hour {
		return "", false
	}
	session, err := s.Store.GetSession(r.Context(), cookie.Value)
	if err != nil || session == nil {
		return "", false
	}
	return session.UserID, true
}

func isSensitiveSecurityAction(r *http.Request) bool {
	if r == nil || r.Method == http.MethodGet || r.Method == http.MethodHead {
		return false
	}
	path := strings.ToLower(r.URL.Path)
	for _, marker := range []string{"/export", "/backup", "/tokens", "/password", "/security/2fa", "/admin", "/users/roles", "/users/permissions"} {
		if strings.Contains(path, marker) {
			return true
		}
	}
	return false
}

func (s *Server) requireUserStepUp(w http.ResponseWriter, r *http.Request, userID string) bool {
	totpStore, ok := s.Store.(store.UserTOTPStore)
	if !ok {
		return s.requireUserMFAEnrollment(w, r, userID)
	}
	totp, err := totpStore.GetUserTOTP(r.Context(), userID)
	if err != nil {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable), "code": "MFA_UNAVAILABLE"})
		return true
	}
	if totp == nil || !totp.Enabled {
		return s.requireUserMFAEnrollment(w, r, userID)
	}
	cookie, err := r.Cookie("user_session")
	if err != nil || cookie.Value == "" {
		return false
	}
	partial, err := s.createPartialAuthentication(r.Context(), userID, "user", false)
	if err != nil {
		return false
	}
	_ = s.Store.DeleteSession(r.Context(), cookie.Value)
	s.securityBreaches.mu.Lock()
	delete(s.securityBreaches.stepUpPending, hashSecurityIdentifier(cookie.Value))
	s.securityBreaches.mu.Unlock()
	if s.Logger != nil {
		s.Logger.AuditLog("security.breach_detected", map[string]any{"detection_type": "unusual_access_pattern", "severity": "medium", "account_hash": hashSecurityIdentifier(userID)})
		s.Logger.AuditLog("security.anomaly_detected", map[string]any{"anomaly_type": "new_country_sensitive_action", "score": 60, "account_hash": hashSecurityIdentifier(userID)})
		s.Logger.AuditLog("security.breach_auto_action", map[string]any{"action": "require_2fa", "target_hash": hashSecurityIdentifier(userID), "reason": "unusual_access_pattern"})
		s.Logger.AuditLog("security.threat_blocked", map[string]any{"threat_type": "unusual_access_pattern", "target_hash": hashSecurityIdentifier(userID)})
	}
	s.recordAutomatedDetection(r.Context(), "unusual_access", "medium", "unauthorized_access", "Unusual account access detected", "A sensitive action from a new country requires two-factor verification.", peerIP(r.RemoteAddr), "account:"+hashSecurityIdentifier(userID), "require_2fa", 1)
	if s.Config != nil {
		_ = s.NotifyAdminEvent(r.Context(), "security_alert", "warning", serverAdminText(r, "notifications.admin_event_security_alert"), serverAdminText(r, "notifications.security_unusual_access_paused"), "/server/"+configuredAdminPath(s.Config)+"/security")
	}
	if strings.Contains(r.Header.Get("Content-Type"), "application/json") || strings.HasPrefix(r.URL.Path, "/api/") {
		writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnauthorized), "code": "MFA_REQUIRED", "partial_token": partial})
	} else {
		http.SetCookie(w, &http.Cookie{Name: "partial_session", Value: partial, Path: "/", HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteLaxMode, MaxAge: 300})
		http.Redirect(w, r, prefixPagePath(requestPathPrefix(r), "/server/auth/2fa"), http.StatusSeeOther)
	}
	return true
}

func (s *Server) requireUserMFAEnrollment(w http.ResponseWriter, r *http.Request, userID string) bool {
	cookie, err := r.Cookie("user_session")
	if err != nil || cookie.Value == "" {
		return false
	}
	key := hashSecurityIdentifier(cookie.Value)
	s.securityBreaches.mu.Lock()
	if s.securityBreaches.stepUpPending == nil {
		s.securityBreaches.stepUpPending = make(map[string]time.Time)
	}
	s.securityBreaches.stepUpPending[key] = time.Now().UTC().Add(15 * time.Minute)
	s.securityBreaches.mu.Unlock()
	accountHash := hashSecurityIdentifier(userID)
	if s.Logger != nil {
		s.Logger.AuditLog("security.breach_detected", map[string]any{"detection_type": "unusual_access_pattern", "severity": "medium", "account_hash": accountHash})
		s.Logger.AuditLog("security.anomaly_detected", map[string]any{"anomaly_type": "new_country_sensitive_action", "score": 60, "account_hash": accountHash})
		s.Logger.AuditLog("security.breach_auto_action", map[string]any{"action": "require_mfa_enrollment", "target_hash": accountHash, "reason": "unusual_access_pattern"})
		s.Logger.AuditLog("security.threat_blocked", map[string]any{"threat_type": "unusual_access_pattern", "target_hash": accountHash})
	}
	s.recordAutomatedDetection(r.Context(), "unusual_access", "medium", "unauthorized_access", "Unusual account access detected", "A sensitive action from a new country requires two-factor enrollment.", peerIP(r.RemoteAddr), "account:"+accountHash, "require_mfa_enrollment", 1)
	if s.Config != nil {
		_ = s.NotifyAdminEvent(r.Context(), "security_alert", "warning", serverAdminText(r, "notifications.admin_event_security_alert"), serverAdminText(r, "notifications.security_unusual_access_enrollment"), "/server/"+configuredAdminPath(s.Config)+"/security")
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writeUserJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusForbidden), "code": "MFA_ENROLLMENT_REQUIRED", "action": "/users/security/2fa"})
	} else {
		http.Redirect(w, r, prefixPagePath(requestPathPrefix(r), "/users/security/2fa"), http.StatusSeeOther)
	}
	return true
}

func (s *Server) userStepUpPending(r *http.Request) bool {
	if r == nil {
		return false
	}
	cookie, err := r.Cookie("user_session")
	if err != nil || cookie.Value == "" {
		return false
	}
	key := hashSecurityIdentifier(cookie.Value)
	now := time.Now().UTC()
	s.securityBreaches.mu.Lock()
	defer s.securityBreaches.mu.Unlock()
	until := s.securityBreaches.stepUpPending[key]
	if !until.After(now) {
		delete(s.securityBreaches.stepUpPending, key)
		return false
	}
	return true
}

func isUserMFAEnrollmentRoute(r *http.Request) bool {
	if r == nil {
		return false
	}
	path := strings.TrimSuffix(r.URL.Path, "/")
	if r.Method == http.MethodGet && path == "/users/security/2fa" {
		return true
	}
	if r.Method == http.MethodPost {
		switch path {
		case "/users/security/2fa/start", "/users/security/2fa/verify", "/api/v1/users/security/2fa/start", "/api/v1/users/security/2fa/verify", "/api/v1/users/security/2fa/enable":
			return true
		}
	}
	return false
}

func hashSecurityIdentifier(value string) string {
	digest := sha256.Sum256([]byte(value))
	return hex.EncodeToString(digest[:])
}

func (s *Server) notifyUserSecurityEvent(ctx context.Context, userID, message, link string) {
	notifications, ok := s.Store.(store.UserNotificationStore)
	if !ok {
		return
	}
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return
	}
	notification := &model.Notification{ID: hex.EncodeToString(id), UserID: userID, Type: "warning", Title: "notifications.login_alert", Message: message, Link: link, CreatedAt: time.Now().UTC()}
	if notifications.CreateUserNotification(ctx, notification) == nil {
		s.publishUserNotification(notification)
	}
}

func (s *Server) recordAutomatedBreach(ctx context.Context, trigger, severity, breachType, summary, description, sourceIP, scope, autoAction string, affectedUsers int) error {
	if s == nil || s.Store == nil {
		return fmt.Errorf("automated breach storage is unavailable")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	trigger = normalizedBreachTrigger(trigger)
	scopeHash := hashSecurityIdentifier(scope)
	dedupeKey := "breach_record:" + trigger + ":" + scopeHash
	now := time.Now().UTC()
	s.securityBreaches.mu.Lock()
	if s.securityBreaches.triggered == nil {
		s.securityBreaches.triggered = make(map[string]time.Time)
	}
	duplicate := s.securityBreaches.triggeredWithin(dedupeKey, time.Hour, now)
	if !duplicate {
		s.securityBreaches.triggered[dedupeKey] = now
	}
	s.securityBreaches.mu.Unlock()
	if duplicate {
		return nil
	}
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		s.clearAutomatedBreachDedup(dedupeKey)
		return err
	}
	breachID := "br_" + hex.EncodeToString(random[:])
	enabledStandards := make([]string, 0)
	for _, standard := range s.complianceStandards() {
		if standard.Enabled {
			enabledStandards = append(enabledStandards, standard.ID)
		}
	}
	breach := adminBreach{
		ID: breachID, Status: "detected", Severity: severity, Type: breachType,
		Summary: summary, Description: description, OccurredAt: now, DiscoveredAt: now,
		DetectedAt: now, DetectedBy: "system", DetectionMethod: "automated",
		AffectedData: breachDataCategories(trigger), AffectedUsers: affectedUsers,
		Timeline:   []adminBreachEvent{{At: now, Actor: "system", Action: "detected", Details: "trigger=" + trigger, SourceIP: complianceSourceIP(sourceIP)}},
		Compliance: enabledStandards, NotifyDeadline: breachDeadline(severity, now),
	}
	breach.PendingAuditEvents = []adminBreachAuditEvent{{Event: "compliance.breach.created", Data: map[string]any{"breach_id": breachID, "actor_id": "system", "source": "automated", "trigger": trigger}}}
	complianceFileMu.Lock()
	data, err := s.loadAdminBreaches()
	if err == nil {
		data.Breaches = append(data.Breaches, breach)
		err = s.saveAdminBreaches(data)
	}
	if err == nil {
		err = s.flushBreachAuditEvents(&data, &data.Breaches[len(data.Breaches)-1])
	}
	complianceFileMu.Unlock()
	if err != nil {
		s.clearAutomatedBreachDedup(dedupeKey)
		return fmt.Errorf("persist automated breach: %w", err)
	}
	if err := s.queueAutomatedBreachAlert(ctx, breach, trigger, sourceIP, scope, autoAction); err != nil {
		s.clearAutomatedBreachDedup(dedupeKey)
		return fmt.Errorf("queue automated breach alert: %w", err)
	}
	return nil
}

func (s *Server) clearAutomatedBreachDedup(key string) {
	s.securityBreaches.mu.Lock()
	delete(s.securityBreaches.triggered, key)
	s.securityBreaches.mu.Unlock()
}

func (s *Server) recordAutomatedDetection(ctx context.Context, trigger, severity, breachType, summary, description, sourceIP, scope, autoAction string, affectedUsers int) {
	if err := s.recordAutomatedBreach(ctx, trigger, severity, breachType, summary, description, sourceIP, scope, autoAction, affectedUsers); err != nil && s.Logger != nil && s.Logger.Error != nil {
		s.Logger.Error.Printf("automated breach persistence or alert queue failed trigger=%s", normalizedBreachTrigger(trigger))
	}
}

func (s *Server) securityBreachAdminText(key string) string {
	language := "en"
	if s != nil && s.Config != nil && strings.TrimSpace(s.Config.Server.I18n.DefaultLanguage) != "" {
		language = s.Config.Server.I18n.DefaultLanguage
	}
	catalog, err := i18n.Resolve(language)
	if err != nil {
		catalog, _ = i18n.Resolve("en")
	}
	return catalog.T(key, nil)
}

func normalizedBreachTrigger(value string) string {
	switch value {
	case "unusual_access_pattern":
		return "unusual_access"
	case "mass_data_export":
		return "mass_export"
	default:
		return value
	}
}

func breachDataCategories(trigger string) []string {
	switch trigger {
	case "credential_stuffing", "brute_force", "unusual_access", "session_anomaly":
		return []string{"profile", "credentials"}
	case "mass_export", "file_access_anomaly":
		return []string{"profile", "email"}
	case "privilege_escalation", "database_anomaly", "config_tampering":
		return []string{"other"}
	default:
		return []string{"other"}
	}
}

func (s *Server) queueAutomatedBreachAlert(ctx context.Context, breach adminBreach, trigger, sourceIP, scope, autoAction string) error {
	directory, ok := s.Store.(store.AdminDirectoryStore)
	if !ok {
		return fmt.Errorf("administrator directory is unavailable")
	}
	notifications, ok := s.Store.(store.AdminNotificationStore)
	if !ok {
		return fmt.Errorf("administrator notification storage is unavailable")
	}
	adminIDs, err := directory.ListEnabledAdminIDs(ctx)
	if err != nil {
		return err
	}
	adminURL := "/server/" + configuredAdminPath(s.Config) + "/compliance/breaches/" + breach.ID
	dataCategories := strings.Join(breach.AffectedData, ", ")
	complianceRequirements := strings.Join(breach.Compliance, ", ")
	details := fmt.Sprintf("trigger=%s; source_ip=%s; scope=%s; affected_users=%d; affected_data=%s; auto_actions=%s; compliance=%s; notify_deadline=%s", trigger, complianceSourceIP(sourceIP), scope, breach.AffectedUsers, dataCategories, autoAction, complianceRequirements, breach.NotifyDeadline.Format(time.RFC3339))
	title := "[" + strings.ToUpper(breach.Severity) + "] Security Breach Detected"
	message := breach.Summary + ". " + details
	for _, adminID := range adminIDs {
		id := make([]byte, 16)
		if _, err := rand.Read(id); err != nil {
			return err
		}
		item := &model.AdminNotification{ID: hex.EncodeToString(id), AdminID: adminID, Type: "security", Title: title, Message: message, Link: adminURL, CreatedAt: time.Now().UTC()}
		if err := notifications.CreateAdminNotification(ctx, item); err != nil {
			return err
		}
		s.publishAdminNotification(item)
	}
	if s.EmailService == nil || !s.EmailService.Available() || !s.notificationEmailEventPolicies()["security_alert"] {
		return nil
	}
	accounts, ok := s.Store.(interface {
		GetAdminByID(context.Context, int) (*model.Admin, error)
	})
	if !ok {
		return fmt.Errorf("administrator account lookup is unavailable")
	}
	templateValue, err := s.loadAdminEmailTemplate("breach_admin_alert")
	if err != nil {
		return err
	}
	for _, adminID := range adminIDs {
		preferences, err := notifications.GetAdminNotificationPreferences(ctx, adminID)
		if err != nil {
			return err
		}
		if !adminNotificationEmailPreferenceEnabled("security_alert", preferences, s.notificationEmailEventPolicies()) {
			continue
		}
		account, err := accounts.GetAdminByID(ctx, adminID)
		if err != nil {
			return err
		}
		if account == nil || !account.EmailVerified || account.Email == "" {
			continue
		}
		values := s.emailSampleData(account.Email)
		values["severity"] = strings.ToUpper(breach.Severity)
		values["details"] = details + "; breach_id=" + breach.ID + "; summary=" + breach.Summary
		values["action"] = autoAction
		values["admin_url"] = adminURL
		values["timestamp"] = s.formatEmailTime(ctx, "", adminID, time.Now())
		if err := s.EmailService.SendMessage(account.Email, "", renderAdminEmailText(templateValue.Subject, values), renderAdminEmailText(templateValue.Body, values)); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) enterDatabaseAnomaly(signal string) {
	if s == nil {
		return
	}
	s.observeMaintenance("database_anomaly")
	if s.Logger != nil {
		s.Logger.AuditLog("security.breach_detected", map[string]any{"detection_type": "database_anomaly", "severity": "critical", "signal": signal})
		s.Logger.AuditLog("security.anomaly_detected", map[string]any{"anomaly_type": "database_integrity", "score": 100, "signal": signal})
		s.Logger.AuditLog("security.breach_auto_action", map[string]any{"action": "reject_write_and_enter_maintenance", "reason": "database_anomaly"})
		s.Logger.AuditLog("security.threat_blocked", map[string]any{"threat_type": "database_anomaly", "target": "active_database"})
	}
	s.recordAutomatedDetection(context.Background(), "database_anomaly", "critical", "system_compromise", "Database integrity anomaly detected", "A structured database integrity signal failed and the affected database entered maintenance.", "", "database", "reject_write_and_enter_maintenance", 0)
	if s.Config != nil {
		_ = s.NotifyAdminEvent(context.Background(), "security_alert", "error", s.securityBreachAdminText("notifications.security_database_anomaly_title"), s.securityBreachAdminText("notifications.security_database_anomaly_message"), "/server/"+configuredAdminPath(s.Config)+"/maintenance")
	}
}

func (s *Server) recordFileAccessAnomaly(r *http.Request, userID, resourceID string) {
	if s == nil || r == nil {
		return
	}
	ip := peerIP(r.RemoteAddr)
	userHash := hashSecurityIdentifier(userID)
	resourceHash := hashSecurityIdentifier(resourceID)
	key := "file_access:" + hashSecurityIdentifier(ip+"\x00"+userHash)
	now := time.Now().UTC()
	s.securityBreaches.mu.Lock()
	if s.securityBreaches.triggered == nil {
		s.securityBreaches.triggered = make(map[string]time.Time)
	}
	duplicate := s.securityBreaches.triggeredWithin(key, time.Hour, now)
	if !duplicate {
		s.securityBreaches.triggered[key] = now
	}
	s.securityBreaches.pruneLoginState(now)
	s.securityBreaches.mu.Unlock()
	if duplicate {
		return
	}
	details := map[string]any{"detection_type": "file_access_anomaly", "severity": "critical", "source_ip": ip, "account_hash": userHash, "resource_hash": resourceHash}
	if s.Logger != nil {
		s.Logger.AuditLog("security.breach_detected", details)
		s.Logger.AuditLog("security.anomaly_detected", map[string]any{"anomaly_type": "unrequested_export_file_access", "score": 100, "account_hash": userHash, "resource_hash": resourceHash})
		s.Logger.AuditLog("security.breach_auto_action", map[string]any{"action": "block_unrequested_file_access", "target_hash": resourceHash, "reason": "file_access_anomaly"})
		s.Logger.AuditLog("security.threat_blocked", map[string]any{"threat_type": "file_access_anomaly", "source_ip": ip, "target_hash": resourceHash})
	}
	s.recordAutomatedDetection(r.Context(), "file_access_anomaly", "critical", "data_exposure", "Unrequested export file access blocked", "An export file access did not have an authorized export request and was blocked.", ip, "resource:"+resourceHash, "block_unrequested_file_access", 0)
	if s.Config != nil {
		_ = s.NotifyAdminEvent(r.Context(), "security_alert", "error", serverAdminText(r, "notifications.security_file_access_anomaly_title"), serverAdminText(r, "notifications.security_file_access_anomaly_message"), "/server/"+configuredAdminPath(s.Config)+"/security")
	}
}

func (s *Server) observeAPITokenSession(r *http.Request, identity apiTokenIdentity) bool {
	if s == nil || s.Store == nil || r == nil || identity.TokenID == "" || identity.TokenID == "operator" || identity.TokenID == "cluster_api_key" {
		return false
	}
	ip := peerIP(r.RemoteAddr)
	if ip == "" || isOverlayRequest(r) {
		return false
	}
	country := ""
	if signal, ok := GeoIPRiskSignalFromContext(r.Context()); ok {
		country = strings.ToUpper(strings.TrimSpace(signal.CountryCode))
	}
	digest := sha256.Sum256([]byte(identity.TokenID))
	key := hex.EncodeToString(digest[:])
	now := time.Now().UTC()
	s.securityBreaches.mu.Lock()
	if s.securityBreaches.sessions == nil {
		s.securityBreaches.sessions = make(map[string]sessionSecurityObservation)
	}
	previous, exists := s.securityBreaches.sessions[key]
	s.securityBreaches.sessions[key] = sessionSecurityObservation{ip: ip, country: country, seenAt: now}
	pruneSessionObservations(s.securityBreaches.sessions, now)
	anomalous := exists && now.Sub(previous.seenAt) <= 24*time.Hour && (previous.ip != ip || previous.country != "" && country != "" && previous.country != country)
	s.securityBreaches.mu.Unlock()
	if !anomalous {
		return false
	}
	if err := s.Store.DeleteAPIToken(r.Context(), identity.TokenID); err != nil {
		return false
	}
	if s.Logger != nil {
		s.Logger.AuditLog("security.breach_detected", map[string]any{"detection_type": "session_anomaly", "severity": "high", "session_hash": key, "source_ip": ip})
		s.Logger.AuditLog("security.anomaly_detected", map[string]any{"anomaly_type": "session_ip_location_change", "score": 80, "session_hash": key})
		s.Logger.AuditLog("security.breach_auto_action", map[string]any{"action": "revoke_api_token", "target_hash": key, "reason": "session_anomaly"})
		s.Logger.AuditLog("security.threat_blocked", map[string]any{"threat_type": "session_anomaly", "target_hash": key})
	}
	s.recordAutomatedDetection(r.Context(), "session_anomaly", "high", "unauthorized_access", "API session location anomaly detected", "An API credential was observed from multiple network locations and was revoked.", ip, "token:"+key, "revoke_api_token", 1)
	if identity.UserID != "" {
		if notifications, ok := s.Store.(store.UserNotificationStore); ok {
			id := make([]byte, 16)
			if _, err := rand.Read(id); err == nil {
				notification := &model.Notification{ID: hex.EncodeToString(id), UserID: identity.UserID, Type: "warning", Title: "notifications.login_alert", Message: "notifications.security_api_credential_revoked", Link: "/users/tokens", CreatedAt: now}
				if notifications.CreateUserNotification(r.Context(), notification) == nil {
					s.publishUserNotification(notification)
				}
			}
		}
	}
	return true
}

func pruneSessionObservations(observations map[string]sessionSecurityObservation, now time.Time) {
	if len(observations) <= securityDetectorMaxKeys {
		return
	}
	for key, observation := range observations {
		if now.Sub(observation.seenAt) > 24*time.Hour {
			delete(observations, key)
		}
	}
	for key := range observations {
		if len(observations) <= securityDetectorMaxKeys {
			break
		}
		delete(observations, key)
	}
}

func (s *Server) requireAPITokenStepUp(w http.ResponseWriter, r *http.Request, identity apiTokenIdentity) bool {
	if s == nil || r == nil || identity.UserID == "" || !isSensitiveSecurityAction(r) {
		return false
	}
	signal, ok := GeoIPRiskSignalFromContext(r.Context())
	if !ok || strings.TrimSpace(signal.CountryCode) == "" {
		return false
	}
	key := hashSecurityIdentifier(identity.TokenID)
	s.securityBreaches.mu.Lock()
	previous, exists := s.securityBreaches.sessions[key]
	s.securityBreaches.mu.Unlock()
	country := strings.ToUpper(strings.TrimSpace(signal.CountryCode))
	if !exists || previous.country == "" || previous.country == country || time.Since(previous.seenAt) > 24*time.Hour {
		return false
	}
	totpStore, available := s.Store.(store.UserTOTPStore)
	if !available {
		_ = s.Store.DeleteAPIToken(r.Context(), identity.TokenID)
		s.recordUnusualAccessStepUp(r, identity.UserID, "require_mfa_enrollment")
		s.notifyUserSecurityEvent(r.Context(), identity.UserID, "notifications.security_enable_2fa_before_sensitive", "/users/security/2fa")
		writeUserJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusForbidden), "code": "MFA_ENROLLMENT_REQUIRED", "action": "/users/security/2fa"})
		return true
	}
	totp, err := totpStore.GetUserTOTP(r.Context(), identity.UserID)
	if err != nil {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable), "code": "MFA_UNAVAILABLE"})
		return true
	}
	if totp == nil || !totp.Enabled {
		_ = s.Store.DeleteAPIToken(r.Context(), identity.TokenID)
		s.recordUnusualAccessStepUp(r, identity.UserID, "require_mfa_enrollment")
		s.notifyUserSecurityEvent(r.Context(), identity.UserID, "notifications.security_enable_2fa_before_sensitive", "/users/security/2fa")
		writeUserJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusForbidden), "code": "MFA_ENROLLMENT_REQUIRED", "action": "/users/security/2fa"})
		return true
	}
	partial, err := s.createPartialAuthentication(r.Context(), identity.UserID, "user", false)
	if err != nil {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable), "code": "MFA_UNAVAILABLE"})
		return true
	}
	_ = s.Store.DeleteAPIToken(r.Context(), identity.TokenID)
	accountHash := hashSecurityIdentifier(identity.UserID)
	if s.Logger != nil {
		s.Logger.AuditLog("security.breach_detected", map[string]any{"detection_type": "unusual_access_pattern", "severity": "medium", "account_hash": accountHash})
		s.Logger.AuditLog("security.anomaly_detected", map[string]any{"anomaly_type": "new_country_sensitive_action", "score": 60, "account_hash": accountHash})
		s.Logger.AuditLog("security.breach_auto_action", map[string]any{"action": "require_2fa", "target_hash": accountHash, "reason": "unusual_access_pattern"})
		s.Logger.AuditLog("security.threat_blocked", map[string]any{"threat_type": "unusual_access_pattern", "target_hash": accountHash})
	}
	s.recordAutomatedDetection(r.Context(), "unusual_access", "medium", "unauthorized_access", "Unusual account access detected", "A sensitive API action from a new country requires two-factor verification.", peerIP(r.RemoteAddr), "account:"+accountHash, "require_2fa", 1)
	if s.Config != nil {
		_ = s.NotifyAdminEvent(r.Context(), "security_alert", "warning", serverAdminText(r, "notifications.admin_event_security_alert"), serverAdminText(r, "notifications.security_unusual_access_paused"), "/server/"+configuredAdminPath(s.Config)+"/security")
	}
	s.notifyUserSecurityEvent(r.Context(), identity.UserID, "notifications.security_api_2fa_required", "/users/security")
	writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnauthorized), "code": "MFA_REQUIRED", "partial_token": partial})
	return true
}

func (s *Server) recordUnusualAccessStepUp(r *http.Request, userID, action string) {
	accountHash := hashSecurityIdentifier(userID)
	if s.Logger != nil {
		s.Logger.AuditLog("security.breach_detected", map[string]any{"detection_type": "unusual_access_pattern", "severity": "medium", "account_hash": accountHash})
		s.Logger.AuditLog("security.anomaly_detected", map[string]any{"anomaly_type": "new_country_sensitive_action", "score": 60, "account_hash": accountHash})
		s.Logger.AuditLog("security.breach_auto_action", map[string]any{"action": action, "target_hash": accountHash, "reason": "unusual_access_pattern"})
		s.Logger.AuditLog("security.threat_blocked", map[string]any{"threat_type": "unusual_access_pattern", "target_hash": accountHash})
	}
	s.recordAutomatedDetection(r.Context(), "unusual_access", "medium", "unauthorized_access", "Unusual account access detected", "A sensitive API action from a new country was paused pending two-factor verification.", peerIP(r.RemoteAddr), "account:"+accountHash, action, 1)
	if s.Config != nil {
		_ = s.NotifyAdminEvent(r.Context(), "security_alert", "warning", serverAdminText(r, "notifications.admin_event_security_alert"), serverAdminText(r, "notifications.security_unusual_access_paused"), "/server/"+configuredAdminPath(s.Config)+"/security")
	}
}

func (s *Server) recordAPIRateAbuse(r *http.Request) string {
	if s == nil || s.Config == nil || r == nil || !strings.HasPrefix(r.URL.Path, "/api/") {
		return ""
	}
	authorization := r.Header.Get("Authorization")
	if !strings.HasPrefix(authorization, "Bearer ") {
		return ""
	}
	token := strings.TrimPrefix(authorization, "Bearer ")
	if s.Store == nil && !s.validOperatorToken(token) {
		return ""
	}
	storedToken, identity, valid := s.validateBearerToken(r.Context(), token)
	if !valid || storedToken == nil {
		return ""
	}
	tokenHash := strings.ToLower(strings.TrimSpace(storedToken.Token))
	if tokenHash == "" {
		tokenID := identity.TokenID
		if tokenID == "" {
			tokenID = identity.ID
		}
		if tokenID == "" {
			return ""
		}
		tokenHash = hashSecurityIdentifier(tokenID)
	}
	limit := s.Config.Server.RateLimit.Write
	class := "write"
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		limit = s.Config.Server.RateLimit.Read
		class = "read"
	}
	if limit.Requests <= 0 || limit.Window <= 0 {
		return ""
	}
	ip := peerIP(r.RemoteAddr)
	now := time.Now().UTC()
	eventKey := tokenHash + ":" + class
	s.securityBreaches.mu.Lock()
	if s.securityBreaches.apiEvents == nil {
		s.securityBreaches.apiEvents = make(map[string][]time.Time)
	}
	if s.securityBreaches.apiTriggered == nil {
		s.securityBreaches.apiTriggered = make(map[string]time.Time)
	}
	if s.securityBreaches.apiThrottle == nil {
		s.securityBreaches.apiThrottle = make(map[string]time.Time)
	}
	if len(s.securityBreaches.apiEvents) > securityDetectorMaxKeys {
		for storedKey, storedEvents := range s.securityBreaches.apiEvents {
			if len(storedEvents) == 0 || storedEvents[len(storedEvents)-1].Before(now.Add(-time.Minute)) {
				delete(s.securityBreaches.apiEvents, storedKey)
			}
		}
		for storedKey := range s.securityBreaches.apiEvents {
			if len(s.securityBreaches.apiEvents) <= securityDetectorMaxKeys {
				break
			}
			delete(s.securityBreaches.apiEvents, storedKey)
		}
	}
	if len(s.securityBreaches.apiTriggered) > securityDetectorMaxKeys {
		for storedKey, triggeredAt := range s.securityBreaches.apiTriggered {
			if now.Sub(triggeredAt) > time.Hour {
				delete(s.securityBreaches.apiTriggered, storedKey)
			}
		}
	}
	if len(s.securityBreaches.apiThrottle) > securityDetectorMaxKeys {
		for storedKey, until := range s.securityBreaches.apiThrottle {
			if !until.After(now) {
				delete(s.securityBreaches.apiThrottle, storedKey)
			}
		}
		for storedKey := range s.securityBreaches.apiThrottle {
			if len(s.securityBreaches.apiThrottle) <= securityDetectorMaxKeys {
				break
			}
			delete(s.securityBreaches.apiThrottle, storedKey)
		}
	}
	events := s.securityBreaches.apiEvents[eventKey]
	cutoff := now.Add(-time.Minute)
	kept := events[:0]
	for _, event := range events {
		if !event.Before(cutoff) {
			kept = append(kept, event)
		}
	}
	kept = append(kept, now)
	s.securityBreaches.apiEvents[eventKey] = kept
	threshold := limit.Requests * 10
	trigger := len(kept) >= threshold
	shouldAlert := trigger && now.Sub(s.securityBreaches.apiTriggered[tokenHash]) >= time.Hour
	if trigger {
		s.securityBreaches.apiThrottle[tokenHash] = now.Add(15 * time.Minute)
	}
	if shouldAlert {
		s.securityBreaches.apiTriggered[tokenHash] = now
	}
	count := len(kept)
	s.securityBreaches.mu.Unlock()
	if !trigger {
		return tokenHash
	}
	if !shouldAlert {
		return tokenHash
	}
	details := map[string]any{"detection_type": "api_abuse", "severity": "medium", "source_ip": ip, "token_hash": tokenHash, "endpoint_class": class, "rate_limited_requests": count, "normal_limit": limit.Requests, "window": time.Minute.String()}
	if s.Logger != nil {
		s.Logger.AuditLog("security.breach_detected", details)
		s.Logger.AuditLog("security.anomaly_detected", map[string]any{"anomaly_type": "api_abuse", "score": count, "token_hash": tokenHash, "endpoint_class": class, "window": time.Minute.String()})
		s.Logger.AuditLog("security.breach_auto_action", map[string]any{"action": "throttle_token", "target_hash": tokenHash, "reason": "api_abuse", "duration": (15 * time.Minute).String()})
		s.Logger.AuditLog("security.threat_blocked", map[string]any{"threat_type": "api_abuse", "source_ip": ip, "target_hash": tokenHash})
	}
	s.recordAutomatedDetection(r.Context(), "api_abuse", "medium", "policy_violation", "API abuse detected", "A token exceeded ten times the configured "+class+" request rate and was throttled for 15 minutes.", ip, "token:"+tokenHash, "throttle_token", 0)
	_ = s.NotifyAdminEvent(r.Context(), "security_alert", "warning", serverAdminText(r, "notifications.admin_event_security_alert"), serverAdminText(r, "notifications.security_api_abuse_throttled"), "/server/"+configuredAdminPath(s.Config)+"/security")
	return tokenHash
}

func (s *Server) recordMassExportBreach(r *http.Request, userID string) {
	if s == nil || s.Config == nil || r == nil {
		return
	}
	ip := peerIP(r.RemoteAddr)
	digest := sha256.Sum256([]byte(userID))
	target := hex.EncodeToString(digest[:])
	details := map[string]any{"detection_type": "mass_data_export", "severity": "high", "account_hash": target, "source_ip": ip, "attempts": userDataExportThreshold + 1, "window": userDataExportWindow.String()}
	if s.Logger != nil {
		s.Logger.AuditLog("security.breach_detected", details)
		s.Logger.AuditLog("security.anomaly_detected", map[string]any{"anomaly_type": "mass_data_export", "score": userDataExportThreshold + 1, "account_hash": target, "source_ip": ip})
		s.Logger.AuditLog("security.breach_auto_action", map[string]any{"action": "rate_limit_export_for_review", "target": target, "reason": "mass_data_export"})
		s.Logger.AuditLog("security.threat_blocked", map[string]any{"threat_type": "mass_data_export", "source_ip": ip, "target": target})
	}
	s.recordAutomatedDetection(r.Context(), "mass_export", "high", "data_exposure", "High data export request volume", "An account exceeded the fixed data export request threshold and further requests were rate limited.", ip, "account:"+target, "rate_limit_export_for_review", 1)
	_ = s.NotifyAdminEvent(r.Context(), "security_alert", "warning", serverAdminText(r, "notifications.admin_event_security_alert"), serverAdminText(r, "notifications.security_mass_export_limited"), "/server/"+configuredAdminPath(s.Config)+"/privacy")
}

func (s *Server) recordPrivilegeEscalation(r *http.Request, identity apiTokenIdentity) {
	if s == nil || r == nil {
		return
	}
	ip := peerIP(r.RemoteAddr)
	digest := sha256.Sum256([]byte(identity.TokenID + identity.Owner))
	target := hex.EncodeToString(digest[:])
	details := map[string]any{"detection_type": "privilege_escalation", "severity": "critical", "source_ip": ip, "target_hash": target, "route": r.URL.Path, "method": r.Method}
	if s.Logger != nil {
		s.Logger.AuditLog("security.breach_detected", details)
		s.Logger.AuditLog("security.anomaly_detected", map[string]any{"anomaly_type": "privilege_escalation", "score": 100, "source_ip": ip, "target_hash": target})
	}
	actionTaken := false
	if identity.TokenID != "" && identity.TokenID != "operator" && identity.TokenID != "cluster_api_key" && s.Store != nil {
		if err := s.Store.DeleteAPIToken(r.Context(), identity.TokenID); err == nil {
			actionTaken = true
		}
	}
	if s.Logger != nil && actionTaken {
		s.Logger.AuditLog("security.breach_auto_action", map[string]any{"action": "revoke_token", "target_hash": target, "reason": "privilege_escalation"})
		s.Logger.AuditLog("security.threat_blocked", map[string]any{"threat_type": "privilege_escalation", "source_ip": ip, "target_hash": target})
	}
	s.recordAutomatedDetection(r.Context(), "privilege_escalation", "critical", "system_compromise", "Privilege escalation attempt blocked", "A non-administrator credential attempted an administrator operation.", ip, "credential:"+target, "revoke_token", 0)
	if s.Config != nil {
		messageKey := "notifications.security_privilege_escalation_attempt"
		if actionTaken {
			messageKey = "notifications.security_privilege_escalation_revoked"
		}
		_ = s.NotifyAdminEvent(r.Context(), "security_alert", "error", serverAdminText(r, "notifications.admin_event_security_alert"), serverAdminText(r, messageKey), "/server/"+configuredAdminPath(s.Config)+"/security")
	}
}

func isLoginAttemptPath(path string) bool {
	return path == "/api/v1/users/login" || strings.HasSuffix(path, "/api/v1/users/login") || strings.HasSuffix(path, "/users/login") || strings.HasSuffix(path, "/server/auth/login")
}

func loginAttemptIdentifier(r *http.Request) string {
	if r == nil || r.Body == nil {
		return ""
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	r.Body = io.NopCloser(strings.NewReader(string(body)))
	if err != nil {
		return ""
	}
	var payload struct {
		Identifier string `json:"identifier"`
		Username   string `json:"username"`
		UserID     string `json:"user_id"`
	}
	if json.Unmarshal(body, &payload) == nil {
		for _, value := range []string{payload.Identifier, payload.Username, payload.UserID} {
			if strings.TrimSpace(value) != "" {
				return value
			}
		}
	}
	form, _ := url.ParseQuery(string(body))
	for _, key := range []string{"identifier", "username", "user_id"} {
		if value := strings.TrimSpace(form.Get(key)); value != "" {
			return value
		}
	}
	return ""
}
