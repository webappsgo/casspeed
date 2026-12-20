package server

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/admin"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
)

const adminProfileTokenViewCookie = "admin_profile_token_view"

func (s *Server) redirectAdminProfileTokenFormError(w http.ResponseWriter, r *http.Request, account *model.Admin, status string) {
	profilePath := "/server/" + configuredAdminPath(s.Config) + "/" + url.PathEscape(account.Username) + "/profile"
	location := BuildURL(r, profilePath)
	if location == "" {
		location = profilePath
	}
	parsed, err := url.Parse(location)
	if err != nil {
		http.Error(w, "unable to prepare profile redirect", http.StatusInternalServerError)
		return
	}
	query := parsed.Query()
	query.Set("status", status)
	parsed.RawQuery = query.Encode()
	http.Redirect(w, r, parsed.String(), http.StatusSeeOther)
}

func (s *Server) handleAdminProfileTokenPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	account, ok := s.adminMFAIdentity(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	if r.ParseForm() != nil || !sameOriginPageRequest(r) || !validPreferenceCSRF(r) {
		http.Error(w, adminProfileEmailError(r, "security_validation_failed"), http.StatusForbidden)
		return
	}
	if !admin.VerifyPassword(r.FormValue("current_password"), account.Password) {
		s.recordAdminProfileTokenFailure(r, account)
		s.redirectAdminProfileTokenFormError(w, r, account, "profile_token_password_error")
		return
	}
	totpStore, ok := s.Store.(store.AdminTOTPStore)
	if !ok {
		http.Error(w, serverAdminCatalog(r).T("admin.security_tokens.store_error", nil), http.StatusServiceUnavailable)
		return
	}
	totp, err := totpStore.GetAdminTOTP(r.Context(), account.ID)
	if err != nil {
		http.Error(w, serverAdminCatalog(r).T("admin.security_tokens.store_error", nil), http.StatusServiceUnavailable)
		return
	}
	if totp != nil && totp.Enabled {
		valid, err := s.verifyAdminTOTP(r.Context(), account.ID, strings.TrimSpace(r.FormValue("totp_code")))
		if err != nil || !valid {
			s.recordAdminProfileTokenFailure(r, account)
			s.redirectAdminProfileTokenFormError(w, r, account, "profile_token_totp_error")
			return
		}
	}
	secret, token, created, err := s.createOrRotateAdminProfileToken(r.Context(), account.ID)
	if err != nil {
		http.Error(w, serverAdminCatalog(r).T("admin.security_tokens.store_error", nil), http.StatusServiceUnavailable)
		return
	}
	adminID := strconv.Itoa(account.ID)
	storeUserTokenView(token.ID, "admin:"+adminID, secret, time.Now())
	path := "/server/" + configuredAdminPath(s.Config) + "/" + account.Username + "/profile"
	http.SetCookie(w, &http.Cookie{Name: adminProfileTokenViewCookie, Value: token.ID, Path: path, MaxAge: 60, HttpOnly: true, Secure: requestIsHTTPS(r), SameSite: http.SameSiteStrictMode})
	event := "security.token_rotated"
	if created {
		event = "security.token_created"
	}
	s.auditNetworkSecurity(r, event, map[string]any{"token_id": maskedAPITokenID(token.ID), "owner_type": "admin", "owner_id": adminID, "name": "profile", "rotated_by": "admin:" + adminID})
	if !created {
		s.notifyAdminTokenRotation(r, "admin")
	}
	http.Redirect(w, r, path, http.StatusSeeOther)
}

func (s *Server) handleAdminProfileTokenAdoptPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	account, ok := s.adminMFAIdentity(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	if r.ParseForm() != nil || !sameOriginPageRequest(r) || !validPreferenceCSRF(r) {
		http.Error(w, serverAdminCatalog(r).T("admin.security_tokens.invalid", nil), http.StatusForbidden)
		return
	}
	failed := func() {
		s.recordAdminProfileTokenFailure(r, account)
		s.redirectAdminProfileTokenFormError(w, r, account, "profile_token_adopt_error")
	}
	if !admin.VerifyPassword(r.FormValue("current_password"), account.Password) {
		failed()
		return
	}
	if totpStore, ok := s.Store.(store.AdminTOTPStore); !ok {
		http.Error(w, serverAdminCatalog(r).T("admin.security_tokens.store_error", nil), http.StatusServiceUnavailable)
		return
	} else if state, err := totpStore.GetAdminTOTP(r.Context(), account.ID); err != nil {
		http.Error(w, serverAdminCatalog(r).T("admin.security_tokens.store_error", nil), http.StatusServiceUnavailable)
		return
	} else if state != nil && state.Enabled {
		valid, err := s.verifyAdminTOTP(r.Context(), account.ID, strings.TrimSpace(r.FormValue("totp_code")))
		if err != nil || !valid {
			failed()
			return
		}
	}
	raw := strings.TrimSpace(r.FormValue("existing_token"))
	path := "/server/" + configuredAdminPath(s.Config) + "/" + account.Username + "/profile"
	if !validAdminAPITokenFormat(raw) {
		failed()
		return
	}
	tokenStore, ok := s.Store.(store.AdminAPITokenStore)
	if !ok {
		http.Error(w, serverAdminCatalog(r).T("admin.security_tokens.store_error", nil), http.StatusServiceUnavailable)
		return
	}
	token, owner, err := tokenStore.GetAdminAPITokenByToken(r.Context(), raw)
	if err != nil {
		http.Error(w, serverAdminCatalog(r).T("admin.security_tokens.store_error", nil), http.StatusServiceUnavailable)
		return
	}
	if token == nil || owner == nil || owner.ID != account.ID || token.OwnerType != "admin" || token.OwnerID != strconv.Itoa(account.ID) || token.Scope == "agent" || token.ExpiresAt != nil && !token.ExpiresAt.After(time.Now()) {
		failed()
		return
	}
	if token.Name != "profile" {
		adopter, ok := s.Store.(store.AdminProfileTokenStore)
		if !ok {
			http.Error(w, serverAdminCatalog(r).T("admin.security_tokens.store_error", nil), http.StatusServiceUnavailable)
			return
		}
		digest := sha256.Sum256([]byte(raw))
		adopted, err := adopter.AdoptAdminProfileToken(r.Context(), strconv.Itoa(account.ID), token.ID, hex.EncodeToString(digest[:]), time.Now().UTC())
		if err != nil {
			http.Error(w, serverAdminCatalog(r).T("admin.security_tokens.store_error", nil), http.StatusServiceUnavailable)
			return
		}
		if !adopted {
			failed()
			return
		}
		s.auditNetworkSecurity(r, "security.token_profile_adopted", map[string]any{"token_id": maskedAPITokenID(token.ID), "owner_type": "admin", "owner_id": strconv.Itoa(account.ID), "name": "profile"})
	}
	http.Redirect(w, r, path+"?status=profile_token_adopted", http.StatusSeeOther)
}

func (s *Server) recordAdminProfileTokenFailure(r *http.Request, account *model.Admin) {
	if account == nil {
		return
	}
	attempts := account.FailedAttempts + 1
	if s.Store.UpdateAdminFailedAttempts(r.Context(), account.ID, attempts) == nil && attempts >= 5 {
		_ = s.Store.LockAdmin(r.Context(), account.ID, time.Now().Add(15*time.Minute))
	}
}

func adminProfileTokenMask(token *model.APIToken) string {
	if token == nil {
		return ""
	}
	prefix := token.TokenPrefix
	if len(prefix) > 4 {
		prefix = prefix[:4]
	}
	return prefix + strings.Repeat("•", 28) + token.TokenLast4
}
