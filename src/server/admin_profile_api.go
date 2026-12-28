package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/casapps/casspeed/src/admin"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
)

func (s *Server) handleAdminProfileTokenAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	identity, ok := r.Context().Value(apiTokenContextKey{}).(apiTokenIdentity)
	if !ok || !identity.Admin || s.Store == nil {
		writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnauthorized)})
		return
	}
	username := chi.URLParam(r, "username")
	account, err := s.Store.GetAdminByUsername(r.Context(), username)
	if err != nil || account == nil || identity.Owner != "admin:"+strconv.Itoa(account.ID) {
		http.NotFound(w, r)
		return
	}
	switch r.Method {
	case http.MethodGet:
		tokens, tokenStore, err := s.adminProfileTokens(r.Context(), account.ID)
		if err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		if tokenStore == nil {
			writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
			return
		}
		for _, token := range tokens {
			if token != nil && token.Name == "profile" {
				writeUserJSON(w, http.StatusOK, model.AdminProfileTokenEnvelope{OK: true, Data: model.AdminTokenInfoFromToken(token)})
				return
			}
		}
		http.NotFound(w, r)
	case http.MethodPost:
		body, bodyErr := io.ReadAll(http.MaxBytesReader(w, r.Body, 1))
		if bodyErr != nil || len(body) != 0 {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
			return
		}
		secret, token, created, err := s.createOrRotateAdminProfileToken(r.Context(), account.ID)
		if err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		event := "security.token_rotated"
		if created {
			event = "security.token_created"
		}
		s.auditNetworkSecurity(r, event, map[string]any{"token_id": maskedAPITokenID(token.ID), "owner_type": "admin", "owner_id": strconv.Itoa(account.ID), "name": "profile", "rotated_by": identity.ID})
		if !created {
			s.notifyAdminTokenRotation(r, "admin")
		}
		status := http.StatusOK
		if created {
			status = http.StatusCreated
		}
		writeUserJSON(w, status, model.AdminProfileTokenOneTimeEnvelope{OK: true, Data: model.AdminProfileTokenOneTimeData{
			ID: token.ID, Name: token.Name, TokenPrefix: token.TokenPrefix, Scope: token.Scope,
			TokenLast4: token.TokenLast4,
			ExpiresAt:  token.ExpiresAt, Token: secret, CreatedAt: token.CreatedAt,
		}})
	default:
		w.Header().Set("Allow", "GET, POST")
		writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusMethodNotAllowed)})
	}
}

func (s *Server) adminProfileTokens(ctx context.Context, adminID int) ([]*model.APIToken, store.UnifiedAPITokenStore, error) {
	tokenStore, ok := s.Store.(store.UnifiedAPITokenStore)
	if !ok {
		return nil, nil, nil
	}
	tokens, err := tokenStore.GetOwnedAPITokens(ctx, "admin", strconv.Itoa(adminID))
	return tokens, tokenStore, err
}

func (s *Server) createOrRotateAdminProfileToken(ctx context.Context, adminID int) (string, *model.APIToken, bool, error) {
	tokens, tokenStore, err := s.adminProfileTokens(ctx, adminID)
	if err != nil {
		return "", nil, false, err
	}
	if tokenStore == nil {
		return "", nil, false, errors.New("administrator token storage is unavailable")
	}
	var profile *model.APIToken
	for _, token := range tokens {
		if token != nil && token.Name == "profile" {
			profile = token
			break
		}
	}
	secret, err := rotateTokenSecret("adm_")
	if err != nil {
		return "", nil, false, err
	}
	digest := sha256.Sum256([]byte(secret))
	now := time.Now().UTC()
	if profile != nil {
		expiresAt := s.rotatedTokenExpiry(profile.Name, profile.ExpiresAt, now)
		updated, err := tokenStore.RotateOwnedAPIToken(ctx, "admin", strconv.Itoa(adminID), profile.ID, hex.EncodeToString(digest[:]), secret[:8], secret[len(secret)-4:], expiresAt, now)
		if err != nil {
			return "", nil, false, err
		}
		if !updated {
			return "", nil, false, errors.New("administrator profile token no longer exists")
		}
		profile.Token = hex.EncodeToString(digest[:])
		profile.TokenPrefix = secret[:8]
		profile.TokenLast4 = secret[len(secret)-4:]
		profile.CreatedAt = now
		profile.LastUsed = time.Time{}
		return secret, profile, false, nil
	}
	token := &model.APIToken{
		ID: uuid.NewString(), OwnerType: "admin", OwnerID: strconv.Itoa(adminID),
		Name: "profile", Token: hex.EncodeToString(digest[:]), TokenPrefix: secret[:8],
		TokenLast4: secret[len(secret)-4:], Scope: "global", ExpiresAt: s.defaultTokenExpiry(now), CreatedAt: now,
	}
	if err := tokenStore.CreateOwnedAPIToken(ctx, token); err != nil {
		return "", nil, false, err
	}
	return secret, token, true, nil
}

func (s *Server) handleAdminProfilePasswordAPI(w http.ResponseWriter, r *http.Request) {
	identity, ok := r.Context().Value(apiTokenContextKey{}).(apiTokenIdentity)
	if !ok || !identity.Admin || s.Store == nil {
		writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnauthorized)})
		return
	}
	account, err := s.Store.GetAdminByUsername(r.Context(), chi.URLParam(r, "username"))
	if err != nil || account == nil || identity.ID != "admin-"+strconv.Itoa(account.ID) {
		http.NotFound(w, r)
		return
	}
	var input struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&input) != nil || decoder.Decode(&struct{}{}) != io.EOF || !admin.VerifyPassword(input.CurrentPassword, account.Password) {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
		return
	}
	if err := s.validateUserPassword(input.NewPassword); err != nil {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
		return
	}
	lifecycle, ok := s.Store.(store.PasswordLifecycleStore)
	if !ok {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	history, err := lifecycle.PasswordHistory(r.Context(), "admin", strconv.Itoa(account.ID))
	if err != nil {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	if admin.VerifyPassword(input.NewPassword, account.Password) || passwordMatchesHistory(input.NewPassword, history, true) {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
		return
	}
	adminLifecycle, ok := s.Store.(store.AdminPasswordLifecycleStore)
	if !ok {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	if err := adminLifecycle.ChangeAdminPassword(r.Context(), account.ID, admin.HashPassword(input.NewPassword), time.Now().UTC(), s.passwordHistoryCount()); err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	if s.Logger != nil && s.Logger.Audit != nil {
		s.Logger.AuditLog("admin.password_changed", map[string]interface{}{"admin_id": account.ID, "username": account.Username})
	}
	if err := s.notifyAdminAccountSecurityEvent(r.Context(), account.ID, "password_changed", "Administrator password changed", "Your administrator password was changed.", "/server/"+configuredAdminPath(s.Config)+"/"+url.PathEscape(account.Username)+"/profile/security", nil); err != nil && s.Logger != nil && s.Logger.Error != nil {
		s.Logger.Error.Printf("administrator password notification failed: %v", err)
	}
	writeUserJSON(w, http.StatusOK, map[string]any{"ok": true})
}
