package server

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/admin"
	"github.com/casapps/casspeed/src/server/handler"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
)

func newLoginTokenName() (string, error) {
	value := make([]byte, 4)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return "login-" + hex.EncodeToString(value), nil
}

func (s *Server) handleAPILogin(authHandler *handler.AuthHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16*1024))
		if err != nil {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
			return
		}
		var request struct {
			Identifier string `json:"identifier"`
			Username   string `json:"username"`
			Password   string `json:"password"`
		}
		if err := json.Unmarshal(body, &request); err != nil {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
			return
		}
		identifier := strings.TrimSpace(request.Identifier)
		if identifier == "" {
			identifier = strings.TrimSpace(request.Username)
		}
		if identifier != "" && !strings.Contains(identifier, "@") && !allASCIIDigits(identifier) {
			account, lookupErr := s.Store.GetAdminByUsername(r.Context(), identifier)
			if lookupErr == nil && account != nil {
				s.loginAdminAPI(w, r, account, request.Password)
				return
			}
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.ContentLength = int64(len(body))
		authHandler.Login(w, r)
	}
}

func allASCIIDigits(value string) bool {
	if value == "" {
		return false
	}
	for _, char := range value {
		if char < '0' || char > '9' {
			return false
		}
	}
	return true
}

func (s *Server) loginAdminAPI(w http.ResponseWriter, r *http.Request, account *model.Admin, password string) {
	now := time.Now().UTC()
	if account.Role == "primary" && admin.SetupRecoveryPending() {
		s.recordFailedAuthentication(r)
		writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnauthorized)})
		return
	}
	if !account.Enabled || !account.LockedUntil.IsZero() && now.Before(account.LockedUntil) || !admin.VerifyPassword(password, account.Password) {
		if account.Enabled && (account.LockedUntil.IsZero() || !now.Before(account.LockedUntil)) {
			attempts := account.FailedAttempts + 1
			_ = s.Store.UpdateAdminFailedAttempts(r.Context(), account.ID, attempts)
			if attempts >= 5 {
				_ = s.Store.LockAdmin(r.Context(), account.ID, now.Add(15*time.Minute))
			}
		}
		s.recordFailedAuthentication(r)
		writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnauthorized)})
		return
	}
	totpEnabled := false
	if totpStore, ok := s.Store.(store.AdminTOTPStore); ok {
		totp, err := totpStore.GetAdminTOTP(r.Context(), account.ID)
		if err != nil {
			writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
			return
		}
		totpEnabled = totp != nil && totp.Enabled
	}
	if totpEnabled || s.hasActivePasskey(r.Context(), "admin", strconv.Itoa(account.ID)) {
		partialToken, err := s.createPartialAuthentication(r.Context(), strconv.Itoa(account.ID), "admin", false)
		if err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"requires_2fa": true, "partial_token": partialToken}})
		return
	}
	s.issueAdminLoginToken(w, r, account.ID, nil)
}

func (s *Server) issueAdminAPIToken(w http.ResponseWriter, r *http.Request, adminID int, remaining *int) {
	tokenStore, ok := s.Store.(store.UnifiedAPITokenStore)
	if !ok {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	suffix, err := handler.GenerateTokenSuffix(32)
	if err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	secret := "adm_" + suffix
	digest := sha256.Sum256([]byte(secret))
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	expires := time.Now().UTC().Add(24 * time.Hour)
	tokenID := hex.EncodeToString(id)
	loginName, err := newLoginTokenName()
	if err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	token := &model.APIToken{ID: tokenID, OwnerType: "admin", OwnerID: strconv.Itoa(adminID), UserID: strconv.Itoa(adminID), Token: hex.EncodeToString(digest[:]), TokenPrefix: secret[:8], TokenLast4: secret[len(secret)-4:], Name: loginName, Scope: "global", ExpiresAt: &expires, CreatedAt: time.Now().UTC()}
	if err := tokenStore.CreateLoginAPIToken(r.Context(), token); err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	data := map[string]any{"token": secret}
	if remaining != nil {
		data["remaining_keys"] = *remaining
	}
	writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": data})
}

func (s *Server) handleAPILogout(w http.ResponseWriter, r *http.Request) {
	header := r.Header.Get("Authorization")
	if !strings.HasPrefix(header, "Bearer ") {
		writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnauthorized)})
		return
	}
	token, identity, valid := s.validateBearerToken(r.Context(), strings.TrimSpace(strings.TrimPrefix(header, "Bearer ")))
	if !valid || token == nil {
		writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnauthorized)})
		return
	}
	if identity.Admin {
		adminTokens, ok := s.Store.(store.AdminAPITokenStore)
		if !ok || token.ID == "operator" || strings.HasPrefix(token.ID, "admin-") {
			writeUserJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusForbidden)})
			return
		}
		if err := adminTokens.DeleteAdminAPIToken(r.Context(), token.ID); err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
	} else if err := s.Store.DeleteAPIToken(r.Context(), token.ID); err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	ownerID := identity.UserID
	if identity.Admin {
		ownerID = identity.ID
	}
	s.auditNetworkSecurity(r, "security.token_revoked", map[string]any{"token_id": token.ID, "owner_id": ownerID, "revoked_by": ownerID})
	writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": nil})
}
