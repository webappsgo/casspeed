package server

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/casapps/casspeed/src/config"
)

const securityDisclosurePolicyLimit = 65536

type securityDisclosurePolicyResponse struct {
	Policy    string `json:"policy"`
	IsDefault bool   `json:"is_default"`
}

func (s *Server) handleAdminSecurityPolicyAPI(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": s.securityDisclosurePolicy(r)})
	case http.MethodPut:
		var input struct {
			Policy *string `json:"policy"`
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, securityDisclosurePolicyLimit+128))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&input) != nil || decoder.Decode(&struct{}{}) != io.EOF || input.Policy == nil {
			writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": "INVALID_POLICY", "message": localizedHTTPMessage(r, http.StatusUnprocessableEntity),})
			return
		}
		if !utf8.ValidString(*input.Policy) || len(*input.Policy) > securityDisclosurePolicyLimit {
			writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": "INVALID_POLICY", "message": localizedHTTPMessage(r, http.StatusUnprocessableEntity),})
			return
		}
		if !s.saveSecurityDisclosurePolicy(r, *input.Policy) {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "POLICY_SAVE_FAILED", "message": localizedHTTPMessage(r, http.StatusInternalServerError),})
			return
		}
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": s.securityDisclosurePolicy(r)})
	case http.MethodDelete:
		if !s.saveSecurityDisclosurePolicy(r, "") {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "POLICY_SAVE_FAILED", "message": localizedHTTPMessage(r, http.StatusInternalServerError),})
			return
		}
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": s.securityDisclosurePolicy(r)})
	default:
		w.Header().Set("Allow", "GET, PUT, DELETE")
		writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "METHOD_NOT_ALLOWED", "message": localizedHTTPMessage(r, http.StatusMethodNotAllowed),})
	}
}

func (s *Server) securityDisclosurePolicy(r *http.Request) securityDisclosurePolicyResponse {
	s.configMu.RLock()
	configured := strings.TrimSpace(s.Config.Server.Pages.SecurityPolicy)
	s.configMu.RUnlock()
	return securityDisclosurePolicyResponse{Policy: s.publicPageContent(r, "security/policy", ""), IsDefault: configured == ""}
}

func (s *Server) saveSecurityDisclosurePolicy(r *http.Request, value string) bool {
	s.configMu.Lock()
	previous := *s.Config
	s.Config.Server.Pages.SecurityPolicy = value
	err := s.Config.Validate()
	if err == nil {
		err = config.Save(s.Config, s.ConfigPath)
	}
	if err != nil {
		*s.Config = previous
		s.configMu.Unlock()
		return false
	}
	s.configMu.Unlock()
	if err := s.Logger.AuditLogError("config.updated", map[string]any{
		"section":    "web.security.policy",
		"variables":  []string{"web.security.policy"},
		"bytes":      len(value),
		"updated_by": s.adminNetworkActor(r),
	}); err != nil {
		return false
	}
	return true
}

func requestHostName(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		host = r.Host
	}
	return strings.TrimSpace(host)
}
