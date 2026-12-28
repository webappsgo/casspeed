package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/server/handler"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
	"github.com/go-chi/chi/v5"
)

func (s *Server) handleUserTokenAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.UserHandler == nil || s.Store == nil {
		writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnauthorized)})
		return
	}
	userID := s.UserHandler.CurrentUserID(r)
	if userID == "" {
		writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnauthorized)})
		return
	}
	token, err := s.Store.GetAPIToken(r.Context(), chi.URLParam(r, "token_id"))
	if err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	if token == nil || token.UserID != userID {
		http.NotFound(w, r)
		return
	}
	writeUserJSON(w, http.StatusOK, model.UserTokenEnvelope{OK: true, Data: model.UserTokenInfoFromToken(token)})
}

func (s *Server) handleCreateUserTokenAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.UserHandler == nil {
		writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnauthorized)})
		return
	}
	s.configureUserTokenExpiryPolicy()
	userID := s.UserHandler.CurrentUserID(r)
	if userID == "" {
		s.UserHandler.CreateToken(w, r)
		return
	}
	response := httptest.NewRecorder()
	s.UserHandler.CreateToken(response, r)
	if response.Code == http.StatusCreated {
		var envelope struct {
			Data struct {
				ID        string `json:"id"`
				Scope     string `json:"scope"`
				ExpiresAt any    `json:"expires_at"`
			} `json:"data"`
		}
		if json.Unmarshal(response.Body.Bytes(), &envelope) == nil && envelope.Data.ID != "" {
			s.auditNetworkSecurity(r, "security.token_created", map[string]any{"token_id": maskedAPITokenID(envelope.Data.ID), "owner_type": "user", "owner_id": userID, "scope": envelope.Data.Scope, "expires_at": envelope.Data.ExpiresAt})
		}
	}
	copyUserAPIResponse(w, response)
}

func (s *Server) configureUserTokenExpiryPolicy() {
	if s.UserHandler == nil || s.Config == nil {
		return
	}
	defaultExpiry, maxExpiry := s.tokenExpiryDurations()
	s.UserHandler.SetTokenExpiryPolicy(defaultExpiry, maxExpiry)
}

func (s *Server) handleRevokeUserTokenAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.UserHandler == nil {
		writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnauthorized)})
		return
	}
	userID := s.UserHandler.CurrentUserID(r)
	if userID == "" {
		s.UserHandler.RevokeToken(w, r)
		return
	}
	tokenID := chi.URLParam(r, "token_id")
	response := httptest.NewRecorder()
	s.UserHandler.RevokeToken(response, r)
	if response.Code == http.StatusOK {
		s.auditNetworkSecurity(r, "security.token_revoked", map[string]any{"token_id": maskedAPITokenID(tokenID), "owner_type": "user", "owner_id": userID, "revoked_by": "user:" + userID})
	}
	copyUserAPIResponse(w, response)
}

func copyUserAPIResponse(w http.ResponseWriter, response *httptest.ResponseRecorder) {
	for name, values := range response.Header() {
		for _, value := range values {
			w.Header().Add(name, value)
		}
	}
	w.WriteHeader(response.Code)
	_, _ = w.Write(response.Body.Bytes())
}

func (s *Server) rotateUserToken(w http.ResponseWriter, r *http.Request, userID, tokenID string) (string, int) {
	w.Header().Set("Cache-Control", "no-store")
	if userID == "" || s.Store == nil {
		writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnauthorized)})
		return "", http.StatusUnauthorized
	}
	token, err := s.Store.GetAPIToken(r.Context(), tokenID)
	if err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return "", http.StatusInternalServerError
	}
	if token == nil || token.UserID != userID {
		http.NotFound(w, r)
		return "", http.StatusNotFound
	}
	tokenStore, ok := s.Store.(store.UnifiedAPITokenStore)
	if !ok {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return "", http.StatusInternalServerError
	}
	suffix, err := handler.GenerateTokenSuffix(32)
	if err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return "", http.StatusInternalServerError
	}
	secret := "usr_" + suffix
	digest := sha256.Sum256([]byte(secret))
	rotatedAt := time.Now().UTC()
	expiresAt := s.rotatedTokenExpiry(token.Name, token.ExpiresAt, rotatedAt)
	updated, err := tokenStore.RotateOwnedAPIToken(r.Context(), "user", userID, token.ID, hex.EncodeToString(digest[:]), secret[:8], secret[len(secret)-4:], expiresAt, rotatedAt)
	if err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return "", http.StatusInternalServerError
	}
	if !updated {
		http.NotFound(w, r)
		return "", http.StatusNotFound
	}
	s.auditNetworkSecurity(r, "security.token_rotated", map[string]any{"token_id": maskedAPITokenID(token.ID), "rotated_by": "user:" + userID})
	writeUserJSON(w, http.StatusOK, model.RotatedUserTokenEnvelope{OK: true, Data: model.RotatedUserTokenData{ID: token.ID, Token: secret}})
	return secret, http.StatusOK
}

func maskedAPITokenID(id string) string {
	if len(id) <= 4 {
		return "…"
	}
	return id[:2] + "…" + id[len(id)-2:]
}

func (s *Server) handleRotateUserTokenAPI(w http.ResponseWriter, r *http.Request) {
	if s.UserHandler == nil {
		writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnauthorized)})
		return
	}
	s.rotateUserToken(w, r, s.UserHandler.CurrentUserID(r), chi.URLParam(r, "token_id"))
}

func (s *Server) handleAuthCheckAPI(w http.ResponseWriter, r *http.Request) {
	header := r.Header.Get("Authorization")
	if !strings.HasPrefix(header, "Bearer ") || strings.TrimSpace(strings.TrimPrefix(header, "Bearer ")) == "" {
		s.writeBearerError(w, r, http.StatusUnauthorized, "invalid_token")
		return
	}
	token, identity, valid := s.validateBearerToken(r.Context(), strings.TrimPrefix(header, "Bearer "))
	if !valid {
		s.writeBearerError(w, r, http.StatusUnauthorized, "invalid_token")
		return
	}
	kind := "user"
	if identity.Admin {
		kind = "owner"
		if token.ID == "operator" {
			kind = "operator"
		}
	}
	result := map[string]any{"kind": kind}
	if token.Scope == "agent" {
		result["scope"] = "agent"
	}
	writeUserJSON(w, http.StatusOK, result)
}
