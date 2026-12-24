package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/config"
)

func (s *Server) handleAdminURLDetectionAPI(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.configMu.RLock()
		cfg := *s.Config
		s.configMu.RUnlock()
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": s.urlDetectionResponse(&cfg)})
	case http.MethodPatch:
		var input map[string]json.RawMessage
		if err := decodeAdminPatch(w, r, &input); err != nil || len(input) == 0 {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "VALIDATION_FAILED", "message": localizedHTTPMessage(r, http.StatusBadRequest),})
			return
		}
		s.configMu.Lock()
		previous := *s.Config
		candidate := previous
		for key, raw := range input {
			var decodeErr error
			switch key {
			case "public_origin":
				var value string
				decodeErr = json.Unmarshal(raw, &value)
				if decodeErr == nil {
					value, decodeErr = config.NormalizePublicOrigin(value)
					candidate.Server.PublicOrigin = value
				}
			case "learning":
				decodeErr = json.Unmarshal(raw, &candidate.Server.URLDetection.Learning)
			case "min_samples":
				decodeErr = json.Unmarshal(raw, &candidate.Server.URLDetection.MinSamples)
			case "sample_window":
				decodeErr = json.Unmarshal(raw, &candidate.Server.URLDetection.SampleWindow)
			case "log_changes":
				decodeErr = json.Unmarshal(raw, &candidate.Server.URLDetection.LogChanges)
			case "live_reload":
				decodeErr = json.Unmarshal(raw, &candidate.Server.URLDetection.LiveReload)
			default:
				decodeErr = errors.New("unknown URL detection setting")
			}
			if decodeErr != nil {
				s.configMu.Unlock()
				setting := "server.url_detection." + key
				if key == "public_origin" {
					setting = "server.public_origin"
				}
				writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": "VALIDATION_FAILED", "message": localizedHTTPMessage(r, http.StatusUnprocessableEntity), "key": setting})
				return
			}
		}
		if err := validateURLDetection(candidate.Server.URLDetection); err != nil {
			s.configMu.Unlock()
			writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": "VALIDATION_FAILED", "message": localizedHTTPMessage(r, http.StatusUnprocessableEntity), "key": err.Error()})
			return
		}
		if err := candidate.Validate(); err != nil {
			s.configMu.Unlock()
			writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": "VALIDATION_FAILED", "message": localizedHTTPMessage(r, http.StatusUnprocessableEntity),})
			return
		}
		*s.Config = candidate
		if err := config.Save(s.Config, s.ConfigPath); err != nil {
			*s.Config = previous
			s.configMu.Unlock()
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "CONFIG_SAVE_FAILED", "message": localizedHTTPMessage(r, http.StatusInternalServerError),})
			return
		}
		updated := *s.Config
		s.configMu.Unlock()
		if err := s.Logger.AuditLogError("config.updated", map[string]any{"section": "server.url_detection", "variables": urlDetectionUpdatedKeys(input), "updated_by": s.adminNetworkActor(r)}); err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "AUDIT_WRITE_FAILED", "message": localizedHTTPMessage(r, http.StatusInternalServerError),})
			return
		}
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": s.urlDetectionResponse(&updated)})
	default:
		methodNotAllowed(w, r, "GET, PATCH")
	}
}

func urlDetectionUpdatedKeys(input map[string]json.RawMessage) []string {
	keys := make([]string, 0, len(input))
	for key := range input {
		if key == "public_origin" {
			keys = append(keys, "server.public_origin")
		} else {
			keys = append(keys, "server.url_detection."+key)
		}
	}
	sort.Strings(keys)
	return keys
}

func validateURLDetection(value config.URLDetectionConfig) error {
	if value.MinSamples < 1 || value.MinSamples > 1000 {
		return errors.New("server.url_detection.min_samples")
	}
	window, err := time.ParseDuration(strings.TrimSpace(value.SampleWindow))
	if err != nil || window < time.Second || window > 24*time.Hour {
		return errors.New("server.url_detection.sample_window")
	}
	return nil
}

func (s *Server) urlDetectionResponse(cfg *config.Config) map[string]any {
	domains := make([]string, 0)
	seen := make(map[string]struct{})
	add := func(value string) {
		if value == "" {
			return
		}
		if _, ok := seen[value]; ok {
			return
		}
		seen[value] = struct{}{}
		domains = append(domains, value)
	}
	for _, domain := range requestDomains() {
		add(domain)
	}
	for _, domain := range s.learnedDomainPatterns() {
		add(domain)
	}
	for _, origin := range s.learnedOriginList() {
		parsed, err := url.Parse(origin)
		if err == nil {
			add(parsed.Host)
		}
	}
	sort.Strings(domains)
	origin, _ := config.NormalizePublicOrigin(cfg.Server.PublicOrigin)
	scheme := s.schemeWithoutRequest()
	return map[string]any{"public_origin": origin, "url_detection": cfg.Server.URLDetection, "detected_domains": domains, "inferred_wildcard": inferredDomainWildcard(domains), "link_scheme": scheme, "http_notice": origin == "" && scheme == "http"}
}

func inferredDomainWildcard(domains []string) string {
	for _, domain := range domains {
		if strings.HasPrefix(domain, "*.") {
			return domain
		}
	}
	return ""
}

func (s *Server) savePublicURLSettings(r *http.Request) (int, error) {
	if !sameOriginPageRequest(r) || r.ParseForm() != nil || !validPreferenceCSRF(r) {
		return http.StatusForbidden, errors.New("admin.url_detection.security_error")
	}
	publicOrigin, err := config.NormalizePublicOrigin(r.FormValue("public_origin"))
	if err != nil {
		return http.StatusUnprocessableEntity, errors.New("server.public_origin")
	}
	value := config.URLDetectionConfig{
		Learning:     r.FormValue("learning") == "true",
		LogChanges:   r.FormValue("log_changes") == "true",
		LiveReload:   r.FormValue("live_reload") == "true",
		MinSamples:   3,
		SampleWindow: "5m",
	}
	if minSamples := strings.TrimSpace(r.FormValue("min_samples")); minSamples != "" {
		if value.MinSamples, err = strconv.Atoi(minSamples); err != nil {
			return http.StatusUnprocessableEntity, errors.New("server.url_detection.min_samples")
		}
	}
	if sampleWindow := strings.TrimSpace(r.FormValue("sample_window")); sampleWindow != "" {
		value.SampleWindow = sampleWindow
	}
	if err := validateURLDetection(value); err != nil {
		return http.StatusUnprocessableEntity, err
	}
	s.configMu.Lock()
	previous := *s.Config
	candidate := previous
	candidate.Server.PublicOrigin = publicOrigin
	candidate.Server.URLDetection = value
	if err := candidate.Validate(); err != nil {
		s.configMu.Unlock()
		return http.StatusUnprocessableEntity, errors.New("server.url_detection")
	}
	*s.Config = candidate
	if err := config.Save(s.Config, s.ConfigPath); err != nil {
		*s.Config = previous
		s.configMu.Unlock()
		return http.StatusInternalServerError, errors.New("admin.url_detection.save_error")
	}
	s.configMu.Unlock()
	if err := s.Logger.AuditLogError("config.updated", map[string]any{"section": "server.url_detection", "variables": []string{"server.public_origin", "server.url_detection"}, "updated_by": s.adminNetworkActor(r)}); err != nil {
		return http.StatusInternalServerError, errors.New("admin.url_detection.save_error")
	}
	return 0, nil
}
