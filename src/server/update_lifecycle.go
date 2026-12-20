package server

import (
	"context"
	"fmt"

	"github.com/casapps/casspeed/src/update"
)

// RecordUpdateStartupResult writes an update lifecycle audit entry and sends
// the matching administrator notification without exposing local paths.
func (s *Server) RecordUpdateStartupResult(ctx context.Context, result update.StartupResult) error {
	if s.Logger != nil {
		if result.Event == "update.rolled_back" {
			s.Logger.AuditLog("update.rollback_started", map[string]interface{}{
				"previous_version":  result.PreviousVersion,
				"attempted_version": result.AttemptedVersion,
				"failure_stage":     result.FailureStage,
				"reason":            result.Reason,
			})
		}
		s.Logger.AuditLog(result.Event, map[string]interface{}{
			"previous_version":  result.PreviousVersion,
			"attempted_version": result.AttemptedVersion,
			"failure_stage":     result.FailureStage,
			"reason":            result.Reason,
		})
	}
	if result.Event == "update.attempted" || result.Event == "" {
		return nil
	}
	key, kind, title := "update_available", "info", "Update status"
	message := fmt.Sprintf("Update status: %s.", result.Event)
	switch result.Event {
	case "update.failed", "update.rolled_back":
		key, kind, title = "update_failed", "error", "Update failed"
		message = fmt.Sprintf("Update to version %s failed during %s: %s. Version %s remains available.", result.AttemptedVersion, result.FailureStage, result.Reason, result.PreviousVersion)
	case "update.installed":
		key, kind, title = "update_installed", "success", "Update installed"
		message = fmt.Sprintf("Update from version %s to version %s was installed successfully.", result.PreviousVersion, result.AttemptedVersion)
	}
	return s.NotifyAdminEvent(ctx, key, kind, title, message, "/server/"+configuredAdminPath(s.Config)+"/updates")
}
