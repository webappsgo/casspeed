package server

import (
	"context"
	"time"

	"github.com/casapps/casspeed/src/server/store"
)

func (s *Server) reconcileKeyserverPublications(parent context.Context) error {
	if s.SecurityKeypair == nil {
		return nil
	}
	if shared, ok := s.Store.(store.SharedClusterNodeStore); ok && shared.IsSharedClusterStore() {
		if stateStore, ok := s.Store.(store.ClusterStateStore); ok {
			s.SecurityKeypair.SetClusterStateStore(stateStore)
		}
	}
	if len(s.configuredKeyservers()) == 0 {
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
