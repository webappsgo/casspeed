package server

import (
	"encoding/json"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
)

func (s *Server) handleUserRecoveryKeysAck(w http.ResponseWriter, r *http.Request) {
	if s.Store == nil {
		writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnauthorized)})
		return
	}
	identity, identityErr := s.dataRightsIdentity(r)
	if identityErr != nil || identity == nil || identity.User == nil {
		writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnauthorized)})
		return
	}
	userID := model.UserIDString(identity.User.ID)
	if !s.passkeyMutationAllowed(r, userID) {
		writeUserJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusForbidden)})
		return
	}
	var acknowledgement struct {
		ID           string `json:"acknowledgement_id"`
		Acknowledged bool   `json:"acknowledged"`
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&acknowledgement) != nil {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
			return
		}
	} else {
		acknowledgement.ID = r.FormValue("acknowledgement_id")
		acknowledgement.Acknowledged = r.FormValue("acknowledged") == "true" || r.FormValue("recovery_keys_saved") == "true"
	}
	if !acknowledgement.Acknowledged || acknowledgement.ID == "" {
		writeUserJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusConflict)})
		return
	}
	ackStore, ok := s.Store.(store.RecoveryAcknowledgementStore)
	if !ok {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	kind, err := ackStore.AcknowledgeRecoveryKeys(r.Context(), "user", userID, hashAcknowledgementID(acknowledgement.ID), time.Now().UTC())
	if err != nil {
		writeUserJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusConflict)})
		return
	}
	writeUserJSON(w, http.StatusOK, map[string]any{"ok": true})
	if kind == "totp" {
		if err := s.createUserNotification(r.Context(), userID, "security", "notifications.mfa_enabled", "notifications.mfa_enabled_message", "/users/security/2fa"); err != nil {
			log.Printf("two-factor notification failed: %v", err)
		}
	}
}
