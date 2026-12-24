package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/securitydata"
	"github.com/casapps/casspeed/src/server/store"
	"github.com/go-chi/chi/v5"
)

func (s *Server) handleAdminNetworkAPI(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.configMu.RLock()
		cfg := s.Config
		data := map[string]any{"address": cfg.Server.Address, "port": cfg.Server.Port, "protocol": "http", "tls": cfg.Server.SSL.Enabled, "trusted_proxies": cfg.Server.TrustedProxies.Additional, "tor": s.currentTorState(), "i2p": s.currentI2PState()}
		if cfg.Server.SSL.Enabled {
			data["protocol"] = "https"
		}
		s.configMu.RUnlock()
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": data})
	case http.MethodPatch:
		var input struct {
			Address        *string          `json:"address"`
			Port           *json.RawMessage `json:"port"`
			TrustedProxies *[]string        `json:"trusted_proxies"`
		}
		if err := decodeAdminPatch(w, r, &input); err != nil || input.Address == nil && input.Port == nil && input.TrustedProxies == nil {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "VALIDATION_FAILED", "message": localizedHTTPMessage(r, http.StatusBadRequest),})
			return
		}
		s.configMu.Lock()
		previous := *s.Config
		if input.Address != nil {
			s.Config.Server.Address = strings.TrimSpace(*input.Address)
		}
		if input.Port != nil {
			var port any
			if json.Unmarshal(*input.Port, &port) != nil {
				s.configMu.Unlock()
				writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "VALIDATION_FAILED", "message": localizedHTTPMessage(r, http.StatusBadRequest),})
				return
			}
			s.Config.Server.Port = port
		}
		if input.TrustedProxies != nil {
			s.Config.Server.TrustedProxies.Additional = append([]string(nil), (*input.TrustedProxies)...)
		}
		err := s.Config.Validate()
		if err == nil {
			err = config.Save(s.Config, s.ConfigPath)
		}
		if err != nil {
			*s.Config = previous
			s.configMu.Unlock()
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "VALIDATION_FAILED", "message": localizedHTTPMessage(r, http.StatusBadRequest),})
			return
		}
		restart, _ := s.pendingRestartLocked()
		data := map[string]any{"address": s.Config.Server.Address, "port": s.Config.Server.Port, "trusted_proxies": s.Config.Server.TrustedProxies.Additional, "restart_required": restart}
		s.configMu.Unlock()
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": data, "restart_required": restart})
	default:
		methodNotAllowed(w, r, "GET, PATCH")
	}
}

func (s *Server) handleAdminGeoIPAPI(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.configMu.RLock()
		geo := s.Config.Server.GeoIP
		s.configMu.RUnlock()
		databases := make([]map[string]any, 0, len(securitydata.GeoIPDatabaseIDs()))
		for _, id := range securitydata.GeoIPDatabaseIDs() {
			metadata, _ := securitydata.GeoIPDatabaseMetadata(filepath.Join(s.DataDir, "security", "geoip"), id)
			databases = append(databases, map[string]any{
				"file": metadata.File, "database_type": metadata.DatabaseType,
				"build_epoch": metadata.BuildEpoch, "size": metadata.Size,
			})
		}
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"deny_countries": geo.DenyCountries, "allow_countries": geo.AllowCountries, "unknown_behavior": geo.UnknownBehavior, "tor_behavior": geo.TorBehavior, "content_restrictions": geo.ContentRestrictions, "presets": geo.Presets, "databases": databases}})
	case http.MethodPatch:
		var input map[string]json.RawMessage
		if decodeAdminPatch(w, r, &input) != nil {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "VALIDATION_FAILED", "message": localizedHTTPMessage(r, http.StatusBadRequest),})
			return
		}
		s.configMu.Lock()
		previous := s.Config.Server.GeoIP
		candidate := previous
		for key, value := range input {
			var decodeErr error
			switch key {
			case "deny_countries":
				decodeErr = json.Unmarshal(value, &candidate.DenyCountries)
				if decodeErr == nil && candidate.DenyCountries == nil {
					decodeErr = errors.New("deny_countries must be an array")
				}
			case "allow_countries":
				decodeErr = json.Unmarshal(value, &candidate.AllowCountries)
				if decodeErr == nil && candidate.AllowCountries == nil {
					decodeErr = errors.New("allow_countries must be an array")
				}
			case "unknown_behavior":
				if string(value) == "null" {
					decodeErr = errors.New("unknown_behavior must be a string")
				} else {
					decodeErr = json.Unmarshal(value, &candidate.UnknownBehavior)
					candidate.UnknownBehavior = strings.ToLower(strings.TrimSpace(candidate.UnknownBehavior))
					if decodeErr == nil && candidate.UnknownBehavior != "allow" && candidate.UnknownBehavior != "block" {
						decodeErr = errors.New("unknown_behavior must be allow or block")
					}
				}
			case "tor_behavior":
				if string(value) == "null" {
					decodeErr = errors.New("tor_behavior must be a string")
				} else {
					decodeErr = json.Unmarshal(value, &candidate.TorBehavior)
					candidate.TorBehavior = strings.ToLower(strings.TrimSpace(candidate.TorBehavior))
					if decodeErr == nil && candidate.TorBehavior != "allow" && candidate.TorBehavior != "block" {
						decodeErr = errors.New("tor_behavior must be allow or block")
					}
				}
			case "content_restrictions":
				decodeErr = json.Unmarshal(value, &candidate.ContentRestrictions)
				if decodeErr == nil && candidate.ContentRestrictions == nil {
					decodeErr = errors.New("content_restrictions must be an object")
				}
			case "presets":
				decodeErr = json.Unmarshal(value, &candidate.Presets)
				if decodeErr == nil && candidate.Presets == nil {
					decodeErr = errors.New("presets must be an object")
				}
			default:
				s.configMu.Unlock()
				writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "VALIDATION_FAILED", "message": localizedHTTPMessage(r, http.StatusBadRequest),})
				return
			}
			if decodeErr != nil {
				s.configMu.Unlock()
				writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": "VALIDATION_FAILED", "message": localizedHTTPMessage(r, http.StatusUnprocessableEntity),})
				return
			}
		}
		s.Config.Server.GeoIP = candidate
		err := s.Config.Validate()
		if err == nil {
			err = config.Save(s.Config, s.ConfigPath)
		}
		if err != nil {
			s.Config.Server.GeoIP = previous
			s.configMu.Unlock()
			writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": "VALIDATION_FAILED", "message": localizedHTTPMessage(r, http.StatusUnprocessableEntity),})
			return
		}
		s.configMu.Unlock()
		s.auditPrivacyEvent("geoip.policy_updated", map[string]any{"source": "admin_api"})
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": candidate})
	default:
		methodNotAllowed(w, r, "GET, PATCH")
	}
}

func (s *Server) handleAdminGeoIPUpdateAPI(w http.ResponseWriter, r *http.Request) {
	if s.Scheduler == nil {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "SCHEDULER_UNAVAILABLE", "message": localizedHTTPMessage(r, http.StatusServiceUnavailable),})
		return
	}
	if err := s.Scheduler.RunTaskNow("geoip_update"); err != nil {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "SCHEDULER_UNAVAILABLE", "message": localizedHTTPMessage(r, http.StatusServiceUnavailable),})
		return
	}
	writeUserJSON(w, http.StatusAccepted, map[string]any{"ok": true, "data": map[string]string{"task_id": "geoip_update", "status": "queued"}})
}

func (s *Server) refreshGeoIPMetadataCache(ctx context.Context) error {
	if s == nil || s.Cache == nil {
		return nil
	}
	directory := filepath.Join(s.DataDir, "security", "geoip")
	metadata := make([]securitydata.GeoIPDatabaseInfo, 0, len(securitydata.GeoIPDatabaseIDs()))
	for _, id := range securitydata.GeoIPDatabaseIDs() {
		entry, ok := securitydata.GeoIPDatabaseMetadata(directory, id)
		if ok {
			metadata = append(metadata, entry)
		}
	}
	encoded, err := json.Marshal(map[string]any{"databases": metadata})
	if err != nil {
		return err
	}
	return s.Cache.Set(ctx, "geoip:info", string(encoded), time.Hour)
}

func decodeAdminPatch(w http.ResponseWriter, r *http.Request, target any) error {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 65536))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); err != nil && err.Error() == "EOF" {
		return nil
	}
	return http.ErrBodyNotAllowed
}

func (s *Server) handleAdminSecurityReportAPI(w http.ResponseWriter, r *http.Request) {
	trackingID := chi.URLParam(r, "tracking_id")
	if trackingID == "" {
		http.NotFound(w, r)
		return
	}
	switch r.Method {
	case http.MethodGet:
		view, err := s.SecurityReports.DecryptedAdminReport(r.Context(), trackingID)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		if s.SecurityReports.securityLog != nil {
			s.SecurityReports.securityLog("security.report_viewed", map[string]any{"tracking_id": trackingID, "admin": "operator"})
		}
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": view})
	case http.MethodPatch:
		var input struct {
			Status            string     `json:"status"`
			Severity          string     `json:"severity"`
			ResearcherComment string     `json:"researcher_comment"`
			DisclosureDate    *time.Time `json:"disclosure_date"`
		}
		if decodeAdminPatch(w, r, &input) != nil {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "VALIDATION_FAILED", "message": localizedHTTPMessage(r, http.StatusBadRequest),})
			return
		}
		reports, ok := s.SecurityReports.store.(interface {
			GetSecurityReport(context.Context, string) (*store.SecurityReportRecord, error)
		})
		if !ok {
			writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "REPORT_STORE_UNAVAILABLE", "message": localizedHTTPMessage(r, http.StatusServiceUnavailable),})
			return
		}
		old, err := reports.GetSecurityReport(r.Context(), trackingID)
		if err != nil || old == nil {
			http.NotFound(w, r)
			return
		}
		if err = s.SecurityReports.UpdateStatus(r.Context(), trackingID, input.Status, input.Severity, input.ResearcherComment, input.DisclosureDate, time.Now()); err != nil {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "VALIDATION_FAILED", "message": localizedHTTPMessage(r, http.StatusBadRequest),})
			return
		}
		if s.SecurityReports.securityLog != nil {
			s.SecurityReports.securityLog("security.report_updated", map[string]any{"tracking_id": trackingID, "old_status": old.Status, "new_status": input.Status, "admin": "operator"})
		}
		updated, err := reports.GetSecurityReport(r.Context(), trackingID)
		if err != nil || updated == nil {
			writeLocalizedHTTPError(w, r, http.StatusInternalServerError)
			return
		}
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"tracking_id": trackingID, "status": updated.Status, "severity": updated.Severity, "researcher_comment": updated.ResearcherComment, "disclosure_date": updated.DisclosureDate}})
	default:
		methodNotAllowed(w, r, "GET, PATCH")
	}
}

func (s *Server) handleAdminSecurityReportListAPI(w http.ResponseWriter, r *http.Request) {
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	limit := 50
	if raw := r.URL.Query().Get("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > 100 {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "VALIDATION_FAILED", "message": localizedHTTPMessage(r, http.StatusBadRequest),})
			return
		}
		limit = parsed
	}
	records, err := s.SecurityReports.store.ListSecurityReports(r.Context(), status, limit, 0)
	if err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "INTERNAL_ERROR", "message": localizedHTTPMessage(r, http.StatusInternalServerError),})
		return
	}
	items := make([]map[string]any, 0, len(records))
	for _, record := range records {
		items = append(items, map[string]any{"tracking_id": record.TrackingID, "component": record.Component, "severity": record.Severity, "status": record.Status, "created_at": record.CreatedAt})
	}
	writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"items": items, "limit": limit}})
}
