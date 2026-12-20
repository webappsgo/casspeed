package server

import (
	"encoding/json"
	"fmt"
	"time"
)

func (s *Server) ReopenLogFiles() error {
	if s == nil || s.Logger == nil {
		return nil
	}
	return s.Logger.Reopen()
}

func (s *Server) DumpStatus() {
	if s == nil {
		return
	}
	status := map[string]any{
		"version":         s.version,
		"commit":          s.commitID,
		"uptime_seconds":  int64(time.Since(s.startTime).Seconds()),
		"active_requests": s.activeRequests.Load(),
		"cluster_removed": s.clusterRemoved.Load(),
		"maintenance":     s.maintenanceOnly,
	}
	encoded, err := json.Marshal(status)
	if err != nil {
		fmt.Printf("status dump unavailable: %v\n", err)
		return
	}
	if s.Logger != nil && s.Logger.Server != nil {
		s.Logger.Server.Printf("status dump: %s", encoded)
		return
	}
	fmt.Printf("status dump: %s\n", encoded)
}
