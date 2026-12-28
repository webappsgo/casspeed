package server

import (
	"strings"
	"time"

	"github.com/casapps/casspeed/src/config"
)

func (s *Server) tokenExpiryDurations() (time.Duration, time.Duration) {
	defaultExpiry := time.Duration(0)
	maxExpiry := 365 * 24 * time.Hour
	if s == nil || s.Config == nil {
		return defaultExpiry, maxExpiry
	}
	s.configMu.RLock()
	policy := s.Config.Server.Security.Tokens
	s.configMu.RUnlock()
	if policy.DefaultExpiry != "" && policy.DefaultExpiry != "0" {
		if parsed, err := config.ParseDuration(policy.DefaultExpiry); err == nil && parsed > 0 {
			defaultExpiry = parsed
		}
	}
	if policy.MaxExpiry != "" {
		if parsed, err := config.ParseDuration(policy.MaxExpiry); err == nil && parsed > 0 {
			maxExpiry = parsed
		}
	}
	return defaultExpiry, maxExpiry
}

func (s *Server) defaultTokenExpiry(now time.Time) *time.Time {
	defaultExpiry, _ := s.tokenExpiryDurations()
	if defaultExpiry <= 0 {
		return nil
	}
	expires := now.UTC().Add(defaultExpiry)
	return &expires
}

func (s *Server) rotatedTokenExpiry(name string, current *time.Time, now time.Time) *time.Time {
	if current == nil {
		return nil
	}
	if strings.HasPrefix(name, "login-") {
		copy := current.UTC()
		return &copy
	}
	_, maxExpiry := s.tokenExpiryDurations()
	maximum := now.UTC().Add(maxExpiry)
	if current.After(maximum) {
		return &maximum
	}
	copy := current.UTC()
	return &copy
}
