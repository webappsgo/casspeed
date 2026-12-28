package server

import (
	"crypto/subtle"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/server/store"
	"github.com/go-chi/chi/v5"
)

func (s *Server) handleAdminRecoveryKeysAck(w http.ResponseWriter, r *http.Request) {
	if key, ok := s.setupAPIKey(r); ok {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusMethodNotAllowed)})
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" && !sameOriginPageRequest(r) {
			writeUserJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusForbidden)})
			return
		}
		var request struct {
			AcknowledgementID string `json:"acknowledgement_id"`
			Acknowledged      bool   `json:"acknowledged"`
		}
		if err := decodeMFARequest(w, r, &request); err != nil || !request.Acknowledged || request.AcknowledgementID == "" {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
			return
		}
		draft, err := s.loadSetupAPIDraft(r, key)
		if err != nil {
			writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
			return
		}
		if draft == nil || draft.CurrentStep != 3 || draft.Data.AdminUsername != chi.URLParam(r, "username") || draft.TOTPEncryptedSecret == "" || len(draft.RecoveryCodeHashes) == 0 || subtle.ConstantTimeCompare([]byte(draft.TOTPAcknowledgementIDHash), []byte(hashAcknowledgementID(request.AcknowledgementID))) != 1 {
			writeUserJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusConflict)})
			return
		}
		draft.RecoveryKeysAcknowledged = true
		draft.TOTPAcknowledgementIDHash = ""
		if err := s.saveSetupAPIDraft(r, key, draft); err != nil {
			writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
			return
		}
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}
	account, ok := s.passkeyAdminIdentity(r)
	if !ok {
		writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnauthorized)})
		return
	}
	validMutation := false
	if token, ok := r.Context().Value(apiTokenContextKey{}).(apiTokenIdentity); ok {
		validMutation = token.Admin && token.ID == strconv.Itoa(account.ID) && (token.Scope == "global" || token.Scope == "read-write")
	} else if sameOriginPageRequest(r) {
		cookie, err := r.Cookie("admin_session")
		provided := r.Header.Get("X-CSRF-Token")
		if provided == "" {
			provided = r.FormValue("csrf_token")
		}
		validMutation = err == nil && len(cookie.Value) == len(provided) && len(provided) > 0 && subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(provided)) == 1
	}
	if !validMutation {
		writeUserJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusForbidden)})
		return
	}
	acknowledgementID := r.FormValue("acknowledgement_id")
	if strings.HasPrefix(r.URL.Path, "/api/") {
		var input struct {
			AcknowledgementID string `json:"acknowledgement_id"`
			Acknowledged      bool   `json:"acknowledged"`
		}
		if decodeMFARequest(w, r, &input) != nil || !input.Acknowledged || input.AcknowledgementID == "" {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
			return
		}
		acknowledgementID = input.AcknowledgementID
	}
	if acknowledgementID == "" {
		writeUserJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusConflict)})
		return
	}
	ackStore, ok := s.Store.(store.RecoveryAcknowledgementStore)
	if !ok {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	kind, err := ackStore.AcknowledgeRecoveryKeys(r.Context(), "admin", strconv.Itoa(account.ID), hashAcknowledgementID(acknowledgementID), time.Now().UTC())
	if err != nil {
		writeUserJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusConflict)})
		return
	}
	writeUserJSON(w, http.StatusOK, map[string]any{"ok": true})
	if kind == "totp" {
		if err := s.notifyAdminAccountSecurityEvent(r.Context(), account.ID, "2fa_enabled", "Administrator two-factor authentication enabled", "Two-factor authentication was enabled for your administrator account.", "/server/"+configuredAdminPath(s.Config)+"/security/reports", nil); err != nil && s.Logger != nil && s.Logger.Error != nil {
			s.Logger.Error.Printf("administrator two-factor notification failed: %v", err)
		}
	}
}
