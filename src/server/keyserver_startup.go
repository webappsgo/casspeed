package server

import (
	"context"
	"time"
)

func (s *Server) reconcileKeyserverPublications(parent context.Context) error {
	if s.SecurityKeypair == nil || len(s.configuredKeyservers()) == 0 {
		return nil
	}
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, 45*time.Second)
	defer cancel()
	return s.SecurityKeypair.PublishKey(ctx, s.configuredKeyservers(), time.Now().UTC())
}

func (s *Server) logStartupKeyserverReconciliation(parent context.Context) {
	if err := s.reconcileKeyserverPublications(parent); err != nil && s.Logger != nil && s.Logger.Scheduler != nil {
		s.Logger.Scheduler.Printf("WARN: keyserver startup reconciliation failed: %v", err)
	}
}
