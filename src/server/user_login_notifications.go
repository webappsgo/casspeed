package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/casapps/casspeed/src/server/store"
)

type userLoginFingerprint struct {
	IPHash     string `json:"ip_hash"`
	DeviceHash string `json:"device_hash"`
}

func (s *Server) newUserLoginFingerprint(ctx context.Context, userID, ip, userAgent string) (string, bool) {
	hash := func(value string) string {
		digest := sha256.Sum256([]byte(value))
		return hex.EncodeToString(digest[:])
	}
	fingerprint := userLoginFingerprint{IPHash: hash(strings.TrimSpace(ip)), DeviceHash: hash(strings.TrimSpace(userAgent))}
	data, _ := json.Marshal(fingerprint)
	sessions, ok := s.Store.(store.UserSessionStore)
	if !ok {
		return string(data), true
	}
	previous, err := sessions.ListUserSessions(ctx, userID)
	if err != nil {
		return string(data), true
	}
	for _, session := range previous {
		var prior userLoginFingerprint
		if session == nil || json.Unmarshal([]byte(session.Data), &prior) != nil {
			continue
		}
		if prior.IPHash == fingerprint.IPHash && prior.DeviceHash == fingerprint.DeviceHash {
			return string(data), false
		}
	}
	return string(data), true
}

func (s *Server) notifyNewUserLogin(ctx context.Context, userID string, isNew bool, ip, userAgent string) {
	if !isNew {
		return
	}
	data := map[string]string{"ip": "", "location": "", "device": sanitizeLoginNotificationDevice(userAgent)}
	if address := net.ParseIP(strings.TrimSpace(ip)); address != nil {
		data["ip"] = address.String()
		if s.GeoIP != nil {
			if location, available := s.GeoIP.Lookup(address); available {
				data["location"] = strings.Join(nonEmptyLoginLocation(location.City, location.State1, location.CountryCode), ", ")
			}
		}
	}
	if err := s.createUserNotificationWithEmailData(ctx, userID, "security", "notifications.login_alert", "notifications.login_alert_message", "/users/security/sessions", data); err != nil && s.Logger != nil && s.Logger.Error != nil {
		s.Logger.Error.Printf("user login notification failed: %v", err)
	}
}

func (s *Server) notifyNewAPILogin(ctx context.Context, userID, ip, userAgent string) {
	store, ok := s.Store.(store.APILoginFingerprintStore)
	if !ok {
		return
	}
	hash := func(value string) string {
		digest := sha256.Sum256([]byte(strings.TrimSpace(value)))
		return hex.EncodeToString(digest[:])
	}
	isNew, err := store.TrackAPILoginFingerprint(ctx, userID, hash(ip), hash(userAgent), time.Now().UTC())
	if err != nil {
		if s.Logger != nil && s.Logger.Error != nil {
			s.Logger.Error.Printf("API login fingerprint recording failed: %v", err)
		}
		return
	}
	s.notifyNewUserLogin(ctx, userID, isNew, ip, userAgent)
}

func sanitizeLoginNotificationDevice(userAgent string) string {
	value := strings.Map(func(character rune) rune {
		if character < 0x20 || character == 0x7f {
			return -1
		}
		return character
	}, strings.TrimSpace(userAgent))
	if len(value) > 256 {
		for len(value) > 256 {
			_, size := utf8.DecodeLastRuneInString(value)
			value = value[:len(value)-size]
		}
	}
	return value
}

func nonEmptyLoginLocation(parts ...string) []string {
	values := make([]string, 0, len(parts))
	for _, part := range parts {
		if value := strings.TrimSpace(part); value != "" {
			values = append(values, value)
		}
	}
	return values
}
