package server

import (
	"time"

	"github.com/casapps/casspeed/src/auth"
)

func (s *Server) validateUserPassword(password string) error {
	if s == nil || s.Config == nil {
		return auth.ValidatePassword(password)
	}
	policy := s.Config.Server.Security.Password
	return auth.ValidatePasswordPolicyFull(password, policy.MinLength, policy.RequireUppercase, policy.RequireLowercase, policy.RequireNumber, policy.RequireSpecial)
}

func passwordExpired(changedAt *time.Time, maxAgeDays int, now time.Time) bool {
	if maxAgeDays <= 0 {
		return false
	}
	if changedAt == nil || changedAt.IsZero() {
		return true
	}
	return !now.Before(changedAt.Add(time.Duration(maxAgeDays) * 24 * time.Hour))
}

func (s *Server) passwordHistoryCount() int {
	if s == nil || s.Config == nil {
		return 0
	}
	return s.Config.Server.Security.Password.HistoryCount
}
