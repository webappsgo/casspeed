package server

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/server/handler"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
	"github.com/go-chi/chi/v5"
)

func (s *Server) handleAdminAPITokensAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.Store == nil {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "SERVICE_UNAVAILABLE", "message": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	adminID, authenticated := adminIDFromRequest(r)
	if !authenticated {
		writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "UNAUTHENTICATED", "message": localizedHTTPMessage(r, http.StatusUnauthorized)})
		return
	}
	ownerID := strconv.Itoa(adminID)
	switch r.Method {
	case http.MethodGet:
		tokenStore, ok := s.Store.(store.UnifiedAPITokenStore)
		if !ok {
			writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "SERVICE_UNAVAILABLE", "message": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
			return
		}
		tokens, err := tokenStore.ListOwnedAPITokens(r.Context())
		if err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "SERVER_ERROR", "message": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		items := make([]model.AdminTokenInfo, 0, len(tokens))
		for _, token := range tokens {
			if token == nil || token.OwnerType != "admin" || token.OwnerID != ownerID {
				continue
			}
			items = append(items, model.AdminTokenInfoFromToken(token))
		}
		writeUserJSON(w, http.StatusOK, model.AdminTokenListEnvelope{OK: true, Data: model.AdminTokenListData{Items: items, Count: len(items)}})
	case http.MethodDelete:
		if !s.consumeAdminTokenStrictLimit(w, r) {
			return
		}
		tokenStore, ok := s.Store.(store.UnifiedAPITokenStore)
		if !ok {
			writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "SERVICE_UNAVAILABLE", "message": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
			return
		}
		id := chi.URLParam(r, "id")
		deleted, err := tokenStore.DeleteOwnedAPIToken(r.Context(), "admin", ownerID, id)
		if err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "SERVER_ERROR", "message": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		if !deleted {
			http.NotFound(w, r)
			return
		}
		s.auditNetworkSecurity(r, "security.token_revoked", map[string]any{"token_id": maskedAPITokenID(id), "owner_type": "admin", "owner_id": ownerID, "revoked_by": s.adminNetworkActor(r)})
		w.WriteHeader(http.StatusNoContent)
	case http.MethodPost:
		if !s.consumeAdminTokenStrictLimit(w, r) {
			return
		}
		tokenStore, ok := s.Store.(store.UnifiedAPITokenStore)
		if !ok {
			writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "SERVICE_UNAVAILABLE", "message": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
			return
		}
		id := chi.URLParam(r, "id")
		token, err := tokenStore.GetOwnedAPIToken(r.Context(), id)
		if err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "SERVER_ERROR", "message": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		if token == nil || token.OwnerType != "admin" || token.OwnerID != ownerID {
			http.NotFound(w, r)
			return
		}
		suffix, err := handler.GenerateTokenSuffix(32)
		if err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "SERVER_ERROR", "message": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		prefix := map[string]string{"admin": "adm_", "user": "usr_", "org": "org_"}[token.OwnerType]
		if prefix == "" {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "SERVER_ERROR", "message": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		secret := prefix + suffix
		hash := sha256.Sum256([]byte(secret))
		rotatedAt := time.Now().UTC()
		expiresAt := s.rotatedTokenExpiry(token.Name, token.ExpiresAt, rotatedAt)
		updated, err := tokenStore.RotateOwnedAPIToken(r.Context(), token.OwnerType, token.OwnerID, id, hex.EncodeToString(hash[:]), secret[:8], secret[len(secret)-4:], expiresAt, rotatedAt)
		if err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "SERVER_ERROR", "message": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		if !updated {
			http.NotFound(w, r)
			return
		}
		s.auditNetworkSecurity(r, "security.token_rotated", map[string]any{"token_id": maskedAPITokenID(id), "owner_type": token.OwnerType, "owner_id": token.OwnerID, "rotated_by": s.adminNetworkActor(r)})
		s.notifyAdminTokenRotation(r, token.OwnerType)
		writeUserJSON(w, http.StatusOK, model.AdminTokenRotationEnvelope{OK: true, Data: model.AdminTokenRotationData{
			ID: id, Name: token.Name, TokenPrefix: secret[:8], TokenLast4: secret[len(secret)-4:], Scope: token.Scope,
			ExpiresAt: expiresAt, Token: secret, CreatedAt: rotatedAt,
		}})
	default:
		writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "METHOD_NOT_ALLOWED", "message": localizedHTTPMessage(r, http.StatusMethodNotAllowed)})
	}
}

func (s *Server) notifyAdminTokenRotation(r *http.Request, ownerType string) {
	if ownerType != "admin" {
		return
	}
	actorID, _ := adminIDFromRequest(r)
	if actorID == 0 {
		if identity, ok := r.Context().Value(apiTokenContextKey{}).(apiTokenIdentity); ok && identity.Admin && strings.HasPrefix(identity.Owner, "admin:") {
			actorID, _ = strconv.Atoi(strings.TrimPrefix(identity.Owner, "admin:"))
		}
	}
	adminPath := configuredAdminPath(s.Config)
	if err := s.notifyOtherAdmins(r.Context(), actorID, adminNotificationEvent{
		Key: "token_regenerated", Type: "success", Title: "Administrator API token regenerated",
		Message: "An administrator API token was regenerated. The previous token is no longer valid.",
		Link:    "/server/" + adminPath + "/security/tokens",
	}); err != nil && s.Logger != nil && s.Logger.Error != nil {
		s.Logger.Error.Printf("could not store administrator token rotation notification: %v", err)
	}
}

func (s *Server) consumeAdminTokenStrictLimit(w http.ResponseWriter, r *http.Request) bool {
	s.configMu.RLock()
	limit := s.Config.Server.RateLimit.Strict
	s.configMu.RUnlock()
	allowed, retry := s.allowRateClass(r, "strict", limit)
	if !allowed {
		s.writeRateLimited(w, r, retry)
		return false
	}
	return true
}
