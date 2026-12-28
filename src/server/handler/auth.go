package handler

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/auth"
	"github.com/casapps/casspeed/src/common/i18n"
	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/metrics"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
	"github.com/go-chi/chi/v5"
)

type AuthHandler struct {
	store                  store.Store
	passwordResetSend      func(recipient, resetURL string) error
	usernameReminderSend   func(recipient, username string) error
	buildURL               func(*http.Request, string) string
	passwordValidator      func(string) error
	passwordChangeRequired func(*model.User) bool
	passwordHistoryCount   func() int
	passwordResetTTL       time.Duration
	allowlistCheck         func(*http.Request) bool
	lockoutPolicy          *config.AccountLockoutConfig
	failedLoginCallback    func(*http.Request, string)
}

func handlerCatalog(r *http.Request) *i18n.Catalog {
	candidates := []string{r.URL.Query().Get("lang")}
	if cookie, err := r.Cookie("lang"); err == nil {
		candidates = append(candidates, cookie.Value)
	}
	for _, item := range strings.Split(r.Header.Get("Accept-Language"), ",") {
		candidates = append(candidates, strings.TrimSpace(strings.SplitN(item, ";", 2)[0]))
	}
	for _, candidate := range candidates {
		if i18n.IsSupportedTag(candidate) {
			if catalog, err := i18n.Resolve(candidate); err == nil {
				return catalog
			}
		}
	}
	catalog, _ := i18n.Resolve("en")
	return catalog
}

func handlerPathPrefix(r *http.Request, buildURL func(*http.Request, string) string) string {
	if buildURL == nil {
		return ""
	}
	resolved, err := url.Parse(buildURL(r, "/"))
	if err != nil {
		return ""
	}
	prefix := strings.TrimSuffix(resolved.EscapedPath(), "/")
	if prefix == "/" {
		return ""
	}
	return prefix
}

func handlerPrefixPath(prefix, path string) string {
	if prefix == "" || !strings.HasPrefix(path, "/") || path == prefix || strings.HasPrefix(path, prefix+"/") {
		return path
	}
	return prefix + path
}

func handlerRequestHTTPS(r *http.Request, buildURL func(*http.Request, string) string) bool {
	if r.TLS != nil {
		return true
	}
	if buildURL == nil {
		return false
	}
	resolved, err := url.Parse(buildURL(r, "/"))
	return err == nil && strings.EqualFold(resolved.Scheme, "https")
}

func localizedHTTPError(w http.ResponseWriter, r *http.Request, status int, key string) {
	http.Error(w, handlerCatalog(r).T(key, nil), status)
}

type standaloneAuthPage struct {
	Lang, Dir, BasePath                                                    string
	Title, Lead, Message, Skip, Loading                                    string
	FormAction, Token, CSRFToken, FieldLabel, FieldName, FieldType, Submit string
	Link, LinkText                                                         string
}

var standaloneAuthPageTemplate = template.Must(template.New("standalone-auth-page").Parse(`<!doctype html><html lang="{{.Lang}}" dir="{{.Dir}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>{{.Title}} — CasSpeed</title><link rel="stylesheet" href="{{.BasePath}}/static/css/common.css"><link rel="stylesheet" href="{{.BasePath}}/static/css/runtime.css"><link rel="stylesheet" href="{{.BasePath}}/static/css/components.css"><link rel="stylesheet" href="{{.BasePath}}/static/css/public.css"><script src="{{.BasePath}}/static/js/app.js" defer></script></head><body><a class="skip-link" href="#main-content">{{.Skip}}</a><main id="main-content" class="container container-sm"><header class="page-header"><h1 class="page-title">{{.Title}}</h1>{{if .Lead}}<p class="page-lead">{{.Lead}}</p>{{end}}</header><section class="section-card" aria-labelledby="auth-content-heading"><h2 id="auth-content-heading" class="visually-hidden">{{.Title}}</h2>{{if .Message}}<p>{{.Message}}</p>{{end}}{{if .FormAction}}<form class="stack" method="post" action="{{.FormAction}}"><input type="hidden" name="csrf_token" value="{{.CSRFToken}}">{{if .Token}}<input type="hidden" name="token" value="{{.Token}}">{{end}}{{if .FieldName}}<label for="field">{{.FieldLabel}}</label><input id="field" name="{{.FieldName}}" type="{{.FieldType}}" {{if eq .FieldType "password"}}minlength="8" autocomplete="new-password"{{else}}autocomplete="email"{{end}} required>{{end}}<button class="btn" type="submit" data-loading-text="{{.Loading}}">{{.Submit}}</button></form>{{end}}{{if .Link}}<p><a href="{{.Link}}">{{.LinkText}}</a></p>{{end}}</section></main></body></html>`))

func (h *AuthHandler) renderStandaloneAuthPage(w http.ResponseWriter, r *http.Request, status int, data standaloneAuthPage) {
	catalog := handlerCatalog(r)
	data.Lang, data.Dir = catalog.Meta.Language, catalog.Meta.Direction
	data.BasePath = handlerPathPrefix(r, h.buildURL)
	data.Skip = catalog.T("nav.skip_to_content", nil)
	data.Loading = catalog.T("common.loading", nil)
	if data.FormAction != "" {
		raw := make([]byte, 32)
		if _, err := rand.Read(raw); err == nil {
			data.CSRFToken = base64.RawURLEncoding.EncodeToString(raw)
			http.SetCookie(w, &http.Cookie{Name: "casspeed_preferences_csrf", Value: data.CSRFToken, Path: handlerPrefixPath(data.BasePath, "/"), MaxAge: 600, HttpOnly: true, Secure: handlerRequestHTTPS(r, h.buildURL), SameSite: http.SameSiteStrictMode})
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	w.WriteHeader(status)
	_ = standaloneAuthPageTemplate.Execute(w, data)
}

func NewAuthHandler(st store.Store) *AuthHandler {
	return &AuthHandler{store: st}
}

func (h *AuthHandler) SetPasswordResetSender(send func(recipient, resetURL string) error) {
	h.passwordResetSend = send
}

// SetPasswordResetTTL applies the configured lifetime to newly issued links.
func (h *AuthHandler) SetPasswordResetTTL(ttl time.Duration) {
	h.passwordResetTTL = ttl
}

func (h *AuthHandler) SetUsernameReminderSender(send func(recipient, username string) error) {
	h.usernameReminderSend = send
}

func (h *AuthHandler) SetURLBuilder(build func(*http.Request, string) string) {
	h.buildURL = build
}

// SetPasswordValidator applies the configured account password policy to resets.
func (h *AuthHandler) SetPasswordValidator(validate func(string) error) {
	h.passwordValidator = validate
}

// SetAllowlistCheck excludes trusted network sources from user account lockout.
func (h *AuthHandler) SetAllowlistCheck(check func(*http.Request) bool) {
	h.allowlistCheck = check
}

func (h *AuthHandler) SetAccountLockoutPolicy(policy config.AccountLockoutConfig) {
	h.lockoutPolicy = &policy
}

// SetPasswordChangeRequired installs the server's account-expiry decision.
func (h *AuthHandler) SetPasswordChangeRequired(check func(*model.User) bool) {
	h.passwordChangeRequired = check
}

// SetPasswordHistoryCount installs the active account history limit.
func (h *AuthHandler) SetPasswordHistoryCount(count func() int) {
	h.passwordHistoryCount = count
}

// SetFailedLoginCallback records unsuccessful credentials without retaining the submitted identifier.
func (h *AuthHandler) SetFailedLoginCallback(callback func(*http.Request, string)) {
	h.failedLoginCallback = callback
}

func (h *AuthHandler) recordFailedLogin(r *http.Request, identifier string) {
	if h.failedLoginCallback != nil {
		h.failedLoginCallback(r, identifier)
	}
}

// Login handles user login
func (h *AuthHandler) Login(w http.ResponseWriter, r *http.Request) {
	status := "failure"
	defer func() { metrics.RecordAuthentication("password", status) }()
	var req struct {
		Identifier string `json:"identifier"`
		UserID     string `json:"user_id"`
		Username   string `json:"username"`
		Password   string `json:"password"`
		Remember   bool   `json:"remember"`
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		localizedHTTPError(w, r, http.StatusBadRequest, "auth.pages.invalid_request")
		return
	}

	identifier := strings.TrimSpace(req.Identifier)
	if identifier == "" {
		identifier = strings.TrimSpace(req.UserID)
	}
	if identifier == "" {
		identifier = strings.TrimSpace(req.Username)
	}
	var user *model.User
	var err error
	if identifier != "" && strings.Contains(identifier, "@") {
		user, err = h.store.GetUserByEmail(r.Context(), identifier)
	} else if identifier != "" && allASCIIDigits(identifier) {
		user, err = h.store.GetUser(r.Context(), identifier)
	} else if identifier != "" {
		user, err = h.store.GetUserByUsername(r.Context(), identifier)
	}
	if err != nil || user == nil {
		h.recordFailedLogin(r, identifier)
		localizedHTTPError(w, r, http.StatusUnauthorized, "auth.pages.invalid_credentials")
		return
	}
	if user.Disabled || !user.Approved || !user.EmailVerified {
		h.recordFailedLogin(r, identifier)
		if activity, ok := h.store.(store.UserActivityStore); ok {
			_ = activity.RecordUserLoginActivity(r.Context(), model.UserIDString(user.ID), "failure", time.Now().UTC())
		}
		localizedHTTPError(w, r, http.StatusUnauthorized, "auth.pages.invalid_credentials")
		return
	}
	userID := model.UserIDString(user.ID)
	lockouts, lockoutSupported := h.store.(store.UserAccountLockoutStore)
	allowlisted := h.allowlistCheck != nil && h.allowlistCheck(r)
	if lockoutSupported && !allowlisted {
		lockout, err := lockouts.GetUserAccountLockout(r.Context(), userID, time.Now().UTC())
		if err != nil {
			localizedHTTPError(w, r, http.StatusServiceUnavailable, "errors.http_503_message")
			return
		}
		if lockout != nil {
			h.writeUserLockoutError(w, r, lockout)
			return
		}
	}

	// Verify password
	if !auth.VerifyPassword(req.Password, user.PasswordHash) {
		h.recordFailedLogin(r, identifier)
		if activity, ok := h.store.(store.UserActivityStore); ok {
			_ = activity.RecordUserLoginActivity(r.Context(), userID, "failure", time.Now().UTC())
		}
		if lockoutSupported && !allowlisted {
			var lockout *model.UserAccountLockout
			var err error
			if h.lockoutPolicy != nil {
				policyStore, supportsPolicy := h.store.(store.UserAccountLockoutPolicyStore)
				if supportsPolicy {
					policy := h.lockoutPolicy
					softWindow, _ := time.ParseDuration(policy.SoftLockWindow)
					softDuration, _ := time.ParseDuration(policy.SoftLockDuration)
					hardWindow, _ := time.ParseDuration(policy.HardLockWindow)
					hardDuration, _ := time.ParseDuration(policy.HardLockDuration)
					permanentWindow, _ := time.ParseDuration(policy.PermanentLockWindow)
					lockout, err = policyStore.RecordUserLoginFailureWithPolicy(r.Context(), userID, time.Now().UTC(), policy.SoftLockAttempts, softWindow, softDuration, policy.HardLockAttempts, hardWindow, hardDuration, policy.PermanentLockAttempts, permanentWindow)
				} else {
					lockout, err = lockouts.RecordUserLoginFailure(r.Context(), userID, time.Now().UTC())
				}
			} else {
				lockout, err = lockouts.RecordUserLoginFailure(r.Context(), userID, time.Now().UTC())
			}
			if err != nil {
				localizedHTTPError(w, r, http.StatusServiceUnavailable, "errors.http_503_message")
				return
			}
			if lockout != nil {
				h.writeUserLockoutError(w, r, lockout)
				return
			}
		}
		localizedHTTPError(w, r, http.StatusUnauthorized, "auth.pages.invalid_credentials")
		return
	}
	if lockoutSupported {
		if err := lockouts.ClearUserLoginFailures(r.Context(), userID); err != nil {
			localizedHTTPError(w, r, http.StatusServiceUnavailable, "errors.http_503_message")
			return
		}
	}
	if totpStore, ok := h.store.(store.UserTOTPStore); ok {
		userID := model.UserIDString(user.ID)
		totp, loadErr := totpStore.GetUserTOTP(r.Context(), userID)
		if loadErr != nil {
			localizedHTTPError(w, r, http.StatusInternalServerError, "auth.pages.security_verify_failed")
			return
		}
		if totp != nil && totp.Enabled {
			partialStore, available := h.store.(store.PartialSessionStore)
			if !available {
				localizedHTTPError(w, r, http.StatusServiceUnavailable, "auth.pages.two_factor_unavailable")
				return
			}
			plain := make([]byte, 32)
			if _, err := rand.Read(plain); err != nil {
				localizedHTTPError(w, r, http.StatusInternalServerError, "auth.pages.challenge_failed")
				return
			}
			partialToken := base64.RawURLEncoding.EncodeToString(plain)
			digest := sha256.Sum256([]byte(partialToken))
			if err := partialStore.CreatePartialSession(r.Context(), &model.PartialSession{TokenHash: hex.EncodeToString(digest[:]), UserID: userID, UserType: "user", Remember: req.Remember, ExpiresAt: time.Now().UTC().Add(5 * time.Minute)}); err != nil {
				localizedHTTPError(w, r, http.StatusInternalServerError, "auth.pages.challenge_failed")
				return
			}
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "data": map[string]any{"requires_2fa": true, "partial_token": partialToken}})
			status = "challenge"
			return
		}
	}
	if passkeys, ok := h.store.(store.PasskeyStore); ok {
		rows, loadErr := passkeys.GetPasskeys(r.Context(), "user", model.UserIDString(user.ID))
		if loadErr != nil {
			localizedHTTPError(w, r, http.StatusInternalServerError, "auth.pages.security_verify_failed")
			return
		}
		for _, row := range rows {
			if row.Active {
				partialStore, available := h.store.(store.PartialSessionStore)
				if !available {
					localizedHTTPError(w, r, http.StatusServiceUnavailable, "auth.pages.two_factor_unavailable")
					return
				}
				plain := make([]byte, 32)
				if _, err := rand.Read(plain); err != nil {
					localizedHTTPError(w, r, http.StatusInternalServerError, "auth.pages.challenge_failed")
					return
				}
				partialToken := base64.RawURLEncoding.EncodeToString(plain)
				digest := sha256.Sum256([]byte(partialToken))
				if err := partialStore.CreatePartialSession(r.Context(), &model.PartialSession{TokenHash: hex.EncodeToString(digest[:]), UserID: model.UserIDString(user.ID), UserType: "user", Remember: req.Remember, ExpiresAt: time.Now().UTC().Add(5 * time.Minute)}); err != nil {
					localizedHTTPError(w, r, http.StatusInternalServerError, "auth.pages.challenge_failed")
					return
				}
				w.Header().Set("Content-Type", "application/json; charset=utf-8")
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "data": map[string]any{"requires_2fa": true, "partial_token": partialToken}})
				status = "challenge"
				return
			}
		}
	}
	changeRequired := h.passwordChangeRequired != nil && h.passwordChangeRequired(user)
	if strings.HasPrefix(r.URL.Path, "/api/") && changeRequired {
		session := auth.NewSession(userID, r.RemoteAddr, r.UserAgent())
		session.ExpiresAt = time.Now().UTC().Add(24 * time.Hour)
		dbSession := &model.Session{ID: session.ID, UserID: userID, MustChangePassword: true, ExpiresAt: session.ExpiresAt, CreatedAt: session.CreatedAt}
		if err := h.store.CreateSession(r.Context(), dbSession); err != nil {
			localizedHTTPError(w, r, http.StatusInternalServerError, "auth.pages.session_create_failed")
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "user_session", Value: session.ID, Path: handlerPrefixPath(handlerPathPrefix(r, h.buildURL), "/"), Expires: session.ExpiresAt, HttpOnly: true, Secure: handlerRequestHTTPS(r, h.buildURL), SameSite: http.SameSiteStrictMode})
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "data": map[string]any{"must_change_password": true}})
		status = "success"
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		if h.issueUserAPILoginToken(w, r, user) {
			status = "success"
		}
		return
	}

	// Create session
	session := auth.NewSession(userID, r.RemoteAddr, r.UserAgent())

	// Store session in database
	dbSession := &model.Session{
		ID:                 session.ID,
		UserID:             session.UserID,
		MustChangePassword: changeRequired,
		ExpiresAt:          session.ExpiresAt,
		CreatedAt:          session.CreatedAt,
	}

	if err := h.store.CreateSession(r.Context(), dbSession); err != nil {
		localizedHTTPError(w, r, http.StatusInternalServerError, "auth.pages.session_create_failed")
		return
	}
	if err := h.store.UpdateUserLastLogin(r.Context(), userID, time.Now().UTC()); err != nil {
		_ = h.store.DeleteSession(r.Context(), dbSession.ID)
		localizedHTTPError(w, r, http.StatusInternalServerError, "auth.pages.login_complete_failed")
		return
	}
	if activity, ok := h.store.(store.UserActivityStore); ok {
		if err := activity.RecordUserLoginActivity(r.Context(), userID, "success", time.Now().UTC()); err != nil {
			_ = h.store.DeleteSession(r.Context(), dbSession.ID)
			localizedHTTPError(w, r, http.StatusInternalServerError, "auth.pages.login_complete_failed")
			return
		}
	}

	// Set session cookie — SameSite=Strict per PART 11 CSRF requirement
	http.SetCookie(w, &http.Cookie{
		Name:     "user_session",
		Value:    session.ID,
		Path:     handlerPrefixPath(handlerPathPrefix(r, h.buildURL), "/"),
		Expires:  session.ExpiresAt,
		HttpOnly: true,
		Secure:   handlerRequestHTTPS(r, h.buildURL),
		SameSite: http.SameSiteStrictMode,
	})

	// Return canonical {"ok": true, "data": {...}} format (PART 9)
	w.Header().Set("Content-Type", "application/json")
	if changeRequired {
		http.Redirect(w, r, handlerPrefixPath(handlerPathPrefix(r, h.buildURL), "/server/auth/password/change-required"), http.StatusSeeOther)
		status = "success"
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"ok": true,
		"data": map[string]any{
			"id":       user.ID,
			"username": user.Username,
			"email":    user.Email,
		},
	})
	status = "success"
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

func (h *AuthHandler) issueUserAPILoginToken(w http.ResponseWriter, r *http.Request, user *model.User) bool {
	suffix, err := GenerateTokenSuffix(32)
	if err != nil {
		localizedHTTPError(w, r, http.StatusInternalServerError, "auth.pages.session_create_failed")
		return false
	}
	secret := "usr_" + suffix
	digest := sha256.Sum256([]byte(secret))
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		localizedHTTPError(w, r, http.StatusInternalServerError, "auth.pages.session_create_failed")
		return false
	}
	expiresAt := time.Now().UTC().Add(24 * time.Hour)
	loginSuffix, err := randomHex(4)
	if err != nil {
		localizedHTTPError(w, r, http.StatusInternalServerError, "auth.pages.session_create_failed")
		return false
	}
	token := &model.APIToken{
		ID: hex.EncodeToString(id), UserID: model.UserIDString(user.ID),
		Token: hex.EncodeToString(digest[:]), TokenPrefix: secret[:8], TokenLast4: secret[len(secret)-4:],
		Name: "login-" + loginSuffix, Scope: "read-write", ExpiresAt: &expiresAt, CreatedAt: time.Now().UTC(),
	}
	if err := h.store.CreateAPIToken(r.Context(), token); err != nil {
		localizedHTTPError(w, r, http.StatusInternalServerError, "auth.pages.session_create_failed")
		return false
	}
	if err := h.store.UpdateUserLastLogin(r.Context(), token.UserID, time.Now().UTC()); err != nil {
		_ = h.store.DeleteAPIToken(r.Context(), token.ID)
		localizedHTTPError(w, r, http.StatusInternalServerError, "auth.pages.login_complete_failed")
		return false
	}
	if activity, ok := h.store.(store.UserActivityStore); ok {
		if err := activity.RecordUserLoginActivity(r.Context(), token.UserID, "success", time.Now().UTC()); err != nil {
			_ = h.store.DeleteAPIToken(r.Context(), token.ID)
			localizedHTTPError(w, r, http.StatusInternalServerError, "auth.pages.login_complete_failed")
			return false
		}
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "data": map[string]any{"token": secret}})
	return true
}

func (h *AuthHandler) writeUserLockoutError(w http.ResponseWriter, r *http.Request, lockout *model.UserAccountLockout) {
	if lockout.LockedUntil != nil {
		retry := int(time.Until(*lockout.LockedUntil).Seconds())
		if retry < 1 {
			retry = 1
		}
		w.Header().Set("Retry-After", strconv.Itoa(retry))
	}
	localizedHTTPError(w, r, http.StatusTooManyRequests, "errors.http_429_message")
}

// Logout handles user logout
func (h *AuthHandler) Logout(w http.ResponseWriter, r *http.Request) {
	// Get session cookie
	cookie, err := r.Cookie("user_session")
	if err == nil && cookie.Value != "" {
		// Delete session from database
		if err := h.store.DeleteSession(r.Context(), cookie.Value); err != nil {
			localizedHTTPError(w, r, http.StatusInternalServerError, "errors.http_500_message")
			return
		}
	}

	// Clear session cookie
	http.SetCookie(w, &http.Cookie{
		Name:     "user_session",
		Value:    "",
		Path:     handlerPrefixPath(handlerPathPrefix(r, h.buildURL), "/"),
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   handlerRequestHTTPS(r, h.buildURL),
		SameSite: http.SameSiteStrictMode,
	})

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{"ok": true, "data": nil})
}

// PasswordResetRequest handles password reset request
func (h *AuthHandler) PasswordResetRequest(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	var req struct {
		Email    string `json:"email"`
		Username string `json:"username"`
	}
	isForm := !strings.Contains(r.Header.Get("Content-Type"), "application/json")
	if isForm {
		if r.Method != http.MethodPost || !sameOriginFormRequest(r) {
			localizedHTTPError(w, r, http.StatusForbidden, "auth.pages.invalid_request")
			return
		}
		if err := r.ParseForm(); err != nil {
			localizedHTTPError(w, r, http.StatusBadRequest, "auth.pages.invalid_request")
			return
		}
		if !validAuthFormCSRF(r) {
			localizedHTTPError(w, r, http.StatusForbidden, "auth.pages.invalid_request")
			return
		}
		req.Email = r.FormValue("email")
	} else {
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&req); err != nil {
			localizedHTTPError(w, r, http.StatusBadRequest, "auth.pages.invalid_request")
			return
		}
		var trailing any
		if err := decoder.Decode(&trailing); err != io.EOF {
			localizedHTTPError(w, r, http.StatusBadRequest, "auth.pages.invalid_request")
			return
		}
		if (strings.TrimSpace(req.Email) == "") == (strings.TrimSpace(req.Username) == "") {
			localizedHTTPError(w, r, http.StatusBadRequest, "auth.pages.invalid_request")
			return
		}
	}

	if h.passwordResetSend != nil && h.buildURL != nil {
		backgroundRequest := r.Clone(context.Background())
		email := strings.TrimSpace(req.Email)
		username := strings.TrimSpace(req.Username)
		go func() {
			var user *model.User
			var err error
			if email != "" {
				user, err = h.store.GetUserByEmail(backgroundRequest.Context(), email)
			} else {
				user, err = h.store.GetUserByUsername(backgroundRequest.Context(), username)
			}
			if err != nil || user == nil || !user.EmailVerified || !user.Approved || user.Disabled {
				return
			}
			secret := make([]byte, 32)
			if _, err := rand.Read(secret); err != nil {
				return
			}
			token := hex.EncodeToString(secret)
			hash := sha256.Sum256([]byte(token))
			ttl := h.passwordResetTTL
			if ttl <= 0 {
				ttl = time.Hour
			}
			expires := time.Now().UTC().Add(ttl)
			if err := h.store.CreatePasswordResetToken(backgroundRequest.Context(), model.UserIDString(user.ID), hex.EncodeToString(hash[:]), expires); err != nil {
				return
			}
			resetURL := h.buildURL(backgroundRequest, "/server/auth/password/reset/"+url.PathEscape(token))
			_ = h.passwordResetSend(user.Email, resetURL)
		}()
	}

	// The response is identical for unknown accounts and delivery failures.
	catalog := handlerCatalog(r)
	if isForm {
		prefix := handlerPathPrefix(r, h.buildURL)
		http.Redirect(w, r, handlerPrefixPath(prefix, "/server/auth/password/forgot?submitted=1"), http.StatusSeeOther)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"ok": true,
		"data": map[string]string{
			"message": catalog.T("auth.pages.password_recovery_message", nil),
		},
	})
}

func sameOriginFormRequest(r *http.Request) bool {
	wantScheme := "http"
	if r.TLS != nil {
		wantScheme = "https"
	}
	want := strings.ToLower(wantScheme + "://" + r.Host)
	for _, candidate := range []string{r.Header.Get("Origin"), r.Header.Get("Referer")} {
		if candidate == "" {
			continue
		}
		parsed, err := url.Parse(candidate)
		if err == nil && strings.ToLower(parsed.Scheme+"://"+parsed.Host) == want {
			return true
		}
		return false
	}
	return false
}

func validAuthFormCSRF(r *http.Request) bool {
	cookie, err := r.Cookie("casspeed_preferences_csrf")
	if err != nil || cookie.Value == "" {
		return false
	}
	provided := r.FormValue("csrf_token")
	return len(cookie.Value) == len(provided) && subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(provided)) == 1
}

// PasswordForgotPage renders the password recovery request form.
func (h *AuthHandler) PasswordForgotPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "auth.pages.method_not_allowed")
		return
	}
	catalog := handlerCatalog(r)
	prefix := handlerPathPrefix(r, h.buildURL)
	if r.URL.Query().Get("submitted") == "1" {
		h.renderStandaloneAuthPage(w, r, http.StatusOK, standaloneAuthPage{
			Title: catalog.T("auth.pages.password_recovery_title", nil), Message: catalog.T("auth.pages.password_recovery_message", nil),
			Link: handlerPrefixPath(prefix, "/server/auth/login"), LinkText: catalog.T("auth.pages.return_login", nil),
		})
		return
	}
	h.renderStandaloneAuthPage(w, r, http.StatusOK, standaloneAuthPage{
		Title:      catalog.T("auth.pages.password_forgot_title", nil),
		Lead:       catalog.T("auth.pages.password_recovery_message", nil),
		FormAction: handlerPrefixPath(prefix, "/server/auth/password/forgot"), FieldName: "email", FieldType: "email",
		FieldLabel: catalog.T("auth.pages.email_label", nil), Submit: catalog.T("auth.pages.send_recovery", nil),
		Link: handlerPrefixPath(prefix, "/server/auth/login"), LinkText: catalog.T("auth.pages.return_login", nil),
	})
}

func (h *AuthHandler) UsernameForgotPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "auth.pages.method_not_allowed")
		return
	}
	catalog := handlerCatalog(r)
	prefix := handlerPathPrefix(r, h.buildURL)
	if r.URL.Query().Get("submitted") == "1" {
		h.renderStandaloneAuthPage(w, r, http.StatusOK, standaloneAuthPage{
			Title: catalog.T("auth.pages.username_forgot_title", nil), Message: catalog.T("auth.pages.username_reminder_message", nil),
			Link: handlerPrefixPath(prefix, "/server/auth/login"), LinkText: catalog.T("auth.pages.return_login", nil),
		})
		return
	}
	h.renderStandaloneAuthPage(w, r, http.StatusOK, standaloneAuthPage{
		Title:      catalog.T("auth.pages.username_forgot_title", nil),
		Lead:       catalog.T("auth.pages.username_forgot_lead", nil),
		FormAction: handlerPrefixPath(prefix, "/server/auth/username/forgot"), FieldName: "email", FieldType: "email",
		FieldLabel: catalog.T("auth.pages.email_label", nil), Submit: catalog.T("auth.pages.send_username_reminder", nil),
		Link: handlerPrefixPath(prefix, "/server/auth/login"), LinkText: catalog.T("auth.pages.return_login", nil),
	})
}

func (h *AuthHandler) UsernameReminderRequest(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	var request struct {
		Email string `json:"email"`
	}
	isForm := !strings.Contains(r.Header.Get("Content-Type"), "application/json")
	if isForm {
		if r.Method != http.MethodPost || !sameOriginFormRequest(r) || r.ParseForm() != nil || !validAuthFormCSRF(r) {
			localizedHTTPError(w, r, http.StatusForbidden, "auth.pages.invalid_request")
			return
		}
		request.Email = r.FormValue("email")
	} else {
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		if r.Method != http.MethodPost || decoder.Decode(&request) != nil {
			localizedHTTPError(w, r, http.StatusBadRequest, "auth.pages.invalid_request")
			return
		}
		var trailing any
		if err := decoder.Decode(&trailing); err != io.EOF {
			localizedHTTPError(w, r, http.StatusBadRequest, "auth.pages.invalid_request")
			return
		}
	}
	if h.usernameReminderSend != nil {
		backgroundContext := context.Background()
		email := strings.TrimSpace(request.Email)
		go func() {
			var usernames []string
			if user, err := h.store.GetUserByEmail(backgroundContext, email); err == nil && user != nil {
				usernames = append(usernames, user.Username)
			}
			if admins, ok := h.store.(interface {
				GetAdminByEmail(context.Context, string) (*model.Admin, error)
			}); ok {
				if administrator, err := admins.GetAdminByEmail(backgroundContext, email); err == nil && administrator != nil && administrator.Enabled {
					usernames = append(usernames, administrator.Username)
				}
			}
			if len(usernames) > 0 {
				_ = h.usernameReminderSend(email, strings.Join(usernames, ", "))
			}
		}()
	}
	catalog := handlerCatalog(r)
	message := catalog.T("auth.pages.username_reminder_message", nil)
	if isForm {
		prefix := handlerPathPrefix(r, h.buildURL)
		http.Redirect(w, r, handlerPrefixPath(prefix, "/server/auth/username/forgot?submitted=1"), http.StatusSeeOther)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "data": map[string]string{"message": message}})
}

func (h *AuthHandler) PasswordResetPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "auth.pages.method_not_allowed")
		return
	}
	w.Header().Set("Referrer-Policy", "no-referrer")
	catalog := handlerCatalog(r)
	token := chi.URLParam(r, "token")
	decoded, err := hex.DecodeString(token)
	if err != nil || len(decoded) != 32 {
		localizedHTTPError(w, r, http.StatusBadRequest, "auth.pages.reset_invalid")
		return
	}
	hash := sha256.Sum256([]byte(token))
	valid, err := h.store.PasswordResetTokenValid(r.Context(), hex.EncodeToString(hash[:]), time.Now().UTC())
	if err != nil {
		localizedHTTPError(w, r, http.StatusInternalServerError, "auth.pages.password_update_failed")
		return
	}
	if !valid {
		localizedHTTPError(w, r, http.StatusBadRequest, "auth.pages.reset_expired")
		return
	}
	prefix := handlerPathPrefix(r, h.buildURL)
	h.renderStandaloneAuthPage(w, r, http.StatusOK, standaloneAuthPage{
		Title: catalog.T("auth.pages.password_reset_title", nil), Lead: catalog.T("auth.pages.password_reset_lead", nil),
		FormAction: handlerPrefixPath(prefix, "/server/auth/password/reset/"+url.PathEscape(token)), Token: token,
		FieldName: "password", FieldType: "password", FieldLabel: catalog.T("auth.pages.new_password", nil),
		Submit: catalog.T("auth.pages.update_password", nil),
	})
}

func (h *AuthHandler) PasswordResetComplete(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token    string `json:"token"`
		Password string `json:"password"`
	}
	if strings.Contains(r.Header.Get("Content-Type"), "application/json") {
		r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			localizedHTTPError(w, r, http.StatusBadRequest, "auth.pages.invalid_request")
			return
		}
	} else {
		if err := r.ParseForm(); err != nil || !sameOriginFormRequest(r) || !validAuthFormCSRF(r) {
			localizedHTTPError(w, r, http.StatusBadRequest, "auth.pages.invalid_request")
			return
		}
		req.Token = chi.URLParam(r, "token")
		req.Password = r.FormValue("password")
	}
	decoded, err := hex.DecodeString(req.Token)
	validPassword := auth.ValidatePassword(req.Password) == nil
	if h.passwordValidator != nil {
		validPassword = h.passwordValidator(req.Password) == nil
	}
	if err != nil || len(decoded) != 32 || !validPassword {
		localizedHTTPError(w, r, http.StatusBadRequest, "auth.pages.reset_invalid")
		return
	}
	passwordHash, err := auth.HashPassword(req.Password)
	if err != nil {
		localizedHTTPError(w, r, http.StatusInternalServerError, "auth.pages.password_update_failed")
		return
	}
	hash := sha256.Sum256([]byte(req.Token))
	historyCount := 0
	if h.passwordHistoryCount != nil {
		historyCount = h.passwordHistoryCount()
	}
	var updated bool
	if lifecycle, ok := h.store.(store.PasswordResetLifecycleStore); ok {
		updated, err = lifecycle.CompletePasswordResetWithHistory(r.Context(), hex.EncodeToString(hash[:]), time.Now().UTC(), passwordHash, historyCount)
	} else if historyCount == 0 {
		updated, err = h.store.CompletePasswordReset(r.Context(), hex.EncodeToString(hash[:]), time.Now().UTC(), passwordHash)
	} else {
		localizedHTTPError(w, r, http.StatusServiceUnavailable, "errors.http_503_message")
		return
	}
	if err != nil {
		localizedHTTPError(w, r, http.StatusInternalServerError, "auth.pages.password_update_failed")
		return
	}
	if !updated {
		localizedHTTPError(w, r, http.StatusBadRequest, "auth.pages.reset_expired")
		return
	}
	if strings.Contains(r.Header.Get("Content-Type"), "application/json") {
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"message": handlerCatalog(r).T("auth.pages.password_updated_title", nil)}})
		return
	}
	w.Header().Set("Referrer-Policy", "no-referrer")
	prefix := handlerPathPrefix(r, h.buildURL)
	http.Redirect(w, r, handlerPrefixPath(prefix, "/server/auth/login?password_reset=complete"), http.StatusSeeOther)
}
