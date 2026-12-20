package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
)

func (s *Server) handleUserConsentImport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method not allowed"})
		return
	}
	identity, err := s.dataRightsIdentity(r)
	if err != nil || identity == nil || identity.User == nil {
		writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "authentication required"})
		return
	}
	var input struct {
		CookieConsent string `json:"cookie_consent"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil || decoder.Decode(&struct{}{}) != io.EOF || input.CookieConsent == "" {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid consent snapshot"})
		return
	}
	if len(input.CookieConsent) > 4096 {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid consent snapshot"})
		return
	}
	decoded, err := url.PathUnescape(input.CookieConsent)
	if err != nil || url.PathEscape(decoded) != input.CookieConsent {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid consent snapshot"})
		return
	}
	var snapshot struct {
		Essential   *bool  `json:"essential"`
		Preferences *bool  `json:"preferences"`
		Analytics   *bool  `json:"analytics"`
		Timestamp   *int64 `json:"timestamp"`
	}
	snapshotDecoder := json.NewDecoder(strings.NewReader(decoded))
	snapshotDecoder.DisallowUnknownFields()
	if err := snapshotDecoder.Decode(&snapshot); err != nil || snapshotDecoder.Decode(&struct{}{}) != io.EOF || snapshot.Essential == nil || !*snapshot.Essential || snapshot.Preferences == nil || snapshot.Analytics == nil || snapshot.Timestamp == nil || *snapshot.Timestamp < 1 || *snapshot.Timestamp > time.Now().UTC().Unix() {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid consent snapshot"})
		return
	}
	canonical, err := json.Marshal(map[string]any{"analytics": *snapshot.Analytics, "essential": *snapshot.Essential, "preferences": *snapshot.Preferences, "timestamp": *snapshot.Timestamp})
	if err != nil || string(canonical) != decoded {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid consent snapshot"})
		return
	}
	records, err := s.userConsentRecords(map[string]json.RawMessage{
		"preferences": json.RawMessage(fmt.Sprint(*snapshot.Preferences)),
		"analytics":   json.RawMessage(fmt.Sprint(*snapshot.Analytics)),
	}, "user_import")
	if err != nil {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid consent snapshot"})
		return
	}
	consentStore, ok := s.Store.(store.UserConsentStore)
	if !ok {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "consent history unavailable"})
		return
	}
	if err := consentStore.AppendUserConsents(r.Context(), model.UserIDString(identity.User.ID), records); err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "consent history unavailable"})
		return
	}
	s.auditUserConsentChange(identity.User.ID, records)
	consents, history, err := s.loadUserConsentHistory(r.Context(), model.UserIDString(identity.User.ID))
	if err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "consent history unavailable"})
		return
	}
	writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"consents": consents, "history": history}})
}

func (s *Server) auditUserConsentChange(userID int64, records []store.UserConsentRecord) {
	values := make(map[string]bool, len(records))
	for _, record := range records {
		values[record.Category] = record.Granted
	}
	s.auditPrivacyEvent("compliance.consent_updated", map[string]any{"actor": map[string]any{"type": "user", "id": model.UserIDString(userID)}, "consents": values})
}

func (s *Server) userConsentRecords(values map[string]json.RawMessage, source string) ([]store.UserConsentRecord, error) {
	if len(values) == 0 || len(values) > 2 || source != "account_update" && source != "user_import" {
		return nil, fmt.Errorf("invalid consent values")
	}
	version := "1"
	if s.Config != nil && s.Config.Server.Privacy.Consent.Policy.Version != "" {
		version = s.Config.Server.Privacy.Consent.Policy.Version
	}
	records := make([]store.UserConsentRecord, 0, len(values))
	for category, raw := range values {
		if category != "preferences" && category != "analytics" {
			return nil, fmt.Errorf("unknown consent category")
		}
		var granted bool
		if value := strings.TrimSpace(string(raw)); value != "true" && value != "false" {
			return nil, fmt.Errorf("consent value must be boolean")
		}
		if err := json.Unmarshal(raw, &granted); err != nil {
			return nil, fmt.Errorf("consent value must be boolean")
		}
		records = append(records, store.UserConsentRecord{Category: category, Granted: granted, PolicyVersion: version, Source: source, OccurredAt: time.Now().UTC()})
	}
	return records, nil
}

func (s *Server) loadUserConsentHistory(ctx context.Context, userID string) (map[string]any, []map[string]any, error) {
	consentStore, ok := s.Store.(store.UserConsentStore)
	if !ok {
		return nil, nil, fmt.Errorf("consent history unavailable")
	}
	records, err := consentStore.ListUserConsents(ctx, userID)
	if err != nil {
		return nil, nil, err
	}
	latest := map[string]any{"essential": true, "preferences": false, "analytics": false}
	seen := make(map[string]bool, 2)
	history := make([]map[string]any, 0, len(records))
	for _, record := range records {
		if !seen[record.Category] {
			latest[record.Category] = record.Granted
			seen[record.Category] = true
		}
		history = append(history, map[string]any{"category": record.Category, "granted": record.Granted, "policy_version": record.PolicyVersion, "source": record.Source, "occurred_at": record.OccurredAt.UTC().Format(time.RFC3339Nano)})
	}
	return latest, history, nil
}
