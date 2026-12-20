package server

import (
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/admin"
	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/metrics"
)

var hasRestartSupervisor = detectRestartSupervisor

type adminRestartRequest struct {
	Confirm string `json:"confirm"`
}

type adminRestartResponse struct {
	Restarting bool `json:"restarting"`
}

// handleAdminServerStatus returns health and settings that need a restart.
func (s *Server) handleAdminServerStatus(w http.ResponseWriter, r *http.Request) {
	s.configMu.RLock()
	pending, reasons := s.pendingRestartLocked()
	s.configMu.RUnlock()
	respondJSON(w, http.StatusOK, map[string]any{
		"running":         s.HTTP != nil,
		"pending_restart": pending,
		"restart_reason":  reasons,
		"status":          s.cachedHealthResponse(),
	})
}

// handleAdminServerStats returns public-safe aggregate server and application
// statistics. It deliberately excludes account details.
func (s *Server) handleAdminServerStats(w http.ResponseWriter, r *http.Request) {
	stats := map[string]any{
		"requests_total":     metrics.GetMetrics().TotalRequests(),
		"requests_24h":       metrics.GetMetrics().Requests24h(),
		"active_connections": metrics.GetMetrics().ActiveConnections(),
		"uptime":             formatUptime(time.Since(s.startTime)),
	}
	if s.Store != nil {
		count, err := s.Store.CountSpeedTests(r.Context())
		if err != nil {
			respondError(w, http.StatusInternalServerError, "Could not retrieve server statistics")
			return
		}
		stats["speed_tests_total"] = count
		count, err = s.Store.CountUsers(r.Context())
		if err != nil {
			respondError(w, http.StatusInternalServerError, "Could not retrieve server statistics")
			return
		}
		stats["users_total"] = count
	}
	respondJSON(w, http.StatusOK, stats)
}

// handleAdminServerRestart requests a supervisor restart after a typed
// confirmation and records who requested it before the process exits.
func (s *Server) handleAdminServerRestart(w http.ResponseWriter, r *http.Request) {
	var input adminRestartRequest
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 65536))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil || decoder.Decode(&struct{}{}) != io.EOF || input.Confirm != "RESTART" {
		writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": "VALIDATION_FAILED"})
		return
	}
	if failure := s.requestAdminRestart(r); failure != "" {
		status := http.StatusConflict
		if failure == "AUDIT_UNAVAILABLE" {
			status = http.StatusServiceUnavailable
		}
		writeUserJSON(w, status, map[string]any{"ok": false, "error": failure})
		return
	}
	writeUserJSON(w, http.StatusAccepted, map[string]any{"ok": true, "data": adminRestartResponse{Restarting: true}})
}

func (s *Server) requestAdminRestart(r *http.Request) string {
	if !hasRestartSupervisor() {
		return "NO_SUPERVISOR"
	}
	if s.Logger == nil || s.Logger.Audit == nil {
		return "AUDIT_UNAVAILABLE"
	}
	adminID, _ := admin.AdminIDFromContext(r.Context())
	if adminID == 0 {
		if identity, ok := r.Context().Value(apiTokenContextKey{}).(apiTokenIdentity); ok && identity.Admin {
			adminID, _ = strconv.Atoi(strings.TrimPrefix(identity.ID, "admin-"))
		}
	}
	ip := ""
	if s.Config != nil {
		ip = resolveClientIP(r, s.Config.Server.TrustedProxies)
	} else {
		ip = peerIP(r.RemoteAddr)
	}
	if err := s.Logger.AuditLogError("server.restart_requested", map[string]any{"admin_id": adminID, "ip": ip}); err != nil {
		return "AUDIT_UNAVAILABLE"
	}
	if !s.RequestAdminRestart() {
		return "RESTART_IN_PROGRESS"
	}
	return ""
}

func restartRequiredSettings(cfg *config.Config) map[string]string {
	if cfg == nil {
		return map[string]string{}
	}
	return map[string]string{
		"server.port":      jsonSetting(cfg.Server.Port),
		"server.address":   cfg.Server.Address,
		"server.daemonize": jsonSetting(cfg.Server.Daemonize),
		"server.pidfile":   jsonSetting(cfg.Server.PIDFile),
		"server.ssl.*": jsonSetting(struct {
			Enabled               bool
			Cert, Key, MinVersion string
		}{cfg.Server.SSL.Enabled, cfg.Server.SSL.Cert, cfg.Server.SSL.Key, cfg.Server.SSL.MinVersion}),
		"server.database.*": jsonSetting(cfg.Server.Database),
	}
}

func (s *Server) pendingRestartLocked() (bool, []string) {
	current := restartRequiredSettings(s.Config)
	var reasons []string
	for _, key := range []string{"server.port", "server.address", "server.daemonize", "server.pidfile", "server.ssl.*", "server.database.*"} {
		if _, pending := s.restartBaseline["pending:"+key]; pending || s.restartBaseline[key] != "" && !reflect.DeepEqual(s.restartBaseline[key], current[key]) {
			reasons = append(reasons, key)
		}
	}
	sort.Strings(reasons)
	return len(reasons) > 0, reasons
}

func jsonSetting(value any) string {
	data, _ := json.Marshal(value)
	return string(data)
}

// handleAdminCount returns only the number of administrators. It does not
// expose usernames, identities, or other per-account information.
func (s *Server) handleAdminCount(w http.ResponseWriter, r *http.Request) {
	if s.Store == nil {
		respondError(w, http.StatusServiceUnavailable, "Administrator store is unavailable")
		return
	}
	count, err := s.Store.CountAdmins(r.Context())
	if err != nil {
		respondError(w, http.StatusInternalServerError, "Could not retrieve administrator count")
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"count": count})
}
