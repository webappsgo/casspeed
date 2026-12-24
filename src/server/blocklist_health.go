package server

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/securitydata"
)

func (s *Server) blocklistHealthChecks() (map[string]string, []string) {
	if s.Config == nil {
		return nil, nil
	}
	s.configMu.RLock()
	enabled := s.Config.Server.Security.Blocklists.Enabled
	s.configMu.RUnlock()
	checks := make(map[string]string)
	order := make([]string, 0)
	geoIPDirectory := filepath.Join(s.DataDir, "security", "geoip")
	for _, id := range securitydata.GeoIPDatabaseIDs() {
		name := "geoip_" + id
		checks[name] = securitydata.GeoIPDatabaseHealth(geoIPDirectory, id, time.Now().UTC())
		order = append(order, name)
	}
	if enabled {
		for _, source := range s.allBlocklistSources() {
			if !source.Enabled && source.ID != "firehol_level1" {
				continue
			}
			stats := blocklistSourceStats(s.blocklistDirectory(), source)
			status, ok := stats["status"].(string)
			if !ok {
				status = "error"
			}
			name := "blocklist_" + source.ID
			checks[name] = status
			order = append(order, name)
		}
	}
	cveDirectory := filepath.Join(s.DataDir, "security", "cve")
	checks["cve_nvd"] = securityDatasetHealth(filepath.Join(cveDirectory, "nvd.json"), filepath.Join(cveDirectory, ".last_updated"), filepath.Join(cveDirectory, ".last_error"))
	order = append(order, "cve_nvd")
	s.configMu.RLock()
	trivyEnabled := s.Config.Data.Trivy.Enabled
	s.configMu.RUnlock()
	if trivyEnabled {
		trivyDirectory := filepath.Join(s.DataDir, "security", "cve", "trivy")
		if err := securitydata.ValidateTrivyDatabase(trivyDirectory); err != nil {
			checks["trivy_db"] = "error"
		} else {
			checks["trivy_db"] = securityDatasetHealth(filepath.Join(trivyDirectory, "trivy.db"), filepath.Join(trivyDirectory, ".last_updated"), filepath.Join(trivyDirectory, ".last_error"))
		}
		order = append(order, "trivy_db")
	}
	return checks, order
}

func securityDatasetHealth(dataPath, markerPath string, errorPaths ...string) string {
	data, err := os.ReadFile(dataPath)
	if err != nil || len(data) == 0 {
		return "error"
	}
	if len(errorPaths) > 0 {
		if failure, readErr := os.ReadFile(errorPaths[0]); readErr == nil {
			switch strings.TrimSpace(string(failure)) {
			case "gone", "configuration":
				return "error"
			case "transient":
				return "degraded"
			}
		}
	}
	if strings.HasSuffix(dataPath, ".json") {
		var records []json.RawMessage
		if json.Unmarshal(data, &records) != nil || len(records) == 0 {
			return "error"
		}
		for _, record := range records {
			var cve struct {
				ID string `json:"id"`
			}
			if json.Unmarshal(record, &cve) != nil || strings.TrimSpace(cve.ID) == "" {
				return "error"
			}
		}
	}
	marker, err := os.ReadFile(markerPath)
	if err != nil {
		return "degraded"
	}
	updated, err := time.Parse(time.RFC3339, strings.TrimSpace(string(marker)))
	if err != nil || time.Since(updated) > 72*time.Hour || updated.After(time.Now().Add(time.Minute)) {
		return "degraded"
	}
	return "ok"
}
