package server

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/admin"
	"github.com/casapps/casspeed/src/auth"
	"github.com/casapps/casspeed/src/server/handler"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
)

func TestUserTOTPEnableRecoveryAndDisableFlow(t *testing.T) {
	st, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	passwordHash, err := auth.HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	user := &model.User{Username: "totp-user", Email: "totp@example.test", PasswordHash: passwordHash, Approved: true, EmailVerified: true}
	if err := st.CreateUser(t.Context(), user); err != nil {
		t.Fatal(err)
	}
	user, err = st.GetUserByUsername(t.Context(), user.Username)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.CreateSession(t.Context(), &model.Session{ID: "totp-session", UserID: userIDString(user.ID), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	s := minimalServer()
	s.Store = st
	s.UserHandler = handler.NewUserHandler(st)
	s.encryptionKey = []byte(strings.Repeat("K", 32))
	apiToken := addTestUserBearer(t, st, model.UserIDString(user.ID))
	call := func(path, body string) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Authorization", "Bearer "+apiToken)
		request.AddCookie(&http.Cookie{Name: "user_session", Value: "totp-session"})
		response := httptest.NewRecorder()
		s.handleUserTOTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("POST %s returned %d: %s", path, response.Code, response.Body.String())
		}
		return response
	}
	var setup struct {
		Data struct {
			Secret string `json:"secret"`
		} `json:"data"`
	}
	if err := json.Unmarshal(call("/api/v1/users/security/2fa/start", `{"current_password":"correct horse battery staple"}`).Body.Bytes(), &setup); err != nil {
		t.Fatal(err)
	}
	if setup.Data.Secret == "" {
		t.Fatal("TOTP setup did not return an authenticator secret")
	}
	code := testTOTPCode(t, setup.Data.Secret, time.Now().UTC())
	var recovery struct {
		Data struct {
			RecoveryKeys      []string `json:"recovery_keys"`
			AcknowledgementID string   `json:"acknowledgement_id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(call("/api/v1/users/security/2fa/verify", fmt.Sprintf(`{"current_password":"correct horse battery staple","code":%q}`, code)).Body.Bytes(), &recovery); err != nil {
		t.Fatal(err)
	}
	if len(recovery.Data.RecoveryKeys) != 10 {
		t.Fatalf("generated recovery-key count = %d, want 10", len(recovery.Data.RecoveryKeys))
	}
	ackBody := "acknowledged=true&acknowledgement_id=" + url.QueryEscape(recovery.Data.AcknowledgementID) + "&csrf_token=csrf-token"
	ack := httptest.NewRequest(http.MethodPost, "https://casspeed.test/users/security/recovery-keys/ack", strings.NewReader(ackBody))
	ack.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	ack.AddCookie(&http.Cookie{Name: "user_session", Value: "totp-session"})
	ack.AddCookie(&http.Cookie{Name: preferenceCSRFCookie, Value: "csrf-token"})
	ack.Header.Set("Origin", "https://casspeed.test")
	ackResponse := httptest.NewRecorder()
	s.handleUserSecurityPage(ackResponse, ack)
	if ackResponse.Code != http.StatusSeeOther || ackResponse.Header().Get("Location") != "/users/security" {
		t.Fatalf("user recovery-key acknowledgment returned %d to %q: %s", ackResponse.Code, ackResponse.Header().Get("Location"), ackResponse.Body.String())
	}
	status := httptest.NewRecorder()
	get := httptest.NewRequest(http.MethodGet, "/api/v1/users/security/2fa", nil)
	get.AddCookie(&http.Cookie{Name: "user_session", Value: "totp-session"})
	get.Header.Set("Authorization", "Bearer "+apiToken)
	s.handleUserTOTP(status, get)
	if status.Code != http.StatusOK || !strings.Contains(status.Body.String(), `"enabled":true`) {
		t.Fatalf("enabled status = %d %s", status.Code, status.Body.String())
	}
	code = testTOTPCode(t, setup.Data.Secret, time.Now().UTC())
	call("/api/v1/users/security/recovery/regenerate", fmt.Sprintf(`{"current_password":"correct horse battery staple","code":%q}`, code))
	code = testTOTPCode(t, setup.Data.Secret, time.Now().UTC())
	call("/api/v1/users/security/2fa/disable", fmt.Sprintf(`{"current_password":"correct horse battery staple","code":%q}`, code))
	status = httptest.NewRecorder()
	get = httptest.NewRequest(http.MethodGet, "/api/v1/users/security/2fa", nil)
	get.AddCookie(&http.Cookie{Name: "user_session", Value: "totp-session"})
	get.Header.Set("Authorization", "Bearer "+apiToken)
	s.handleUserTOTP(status, get)
	if status.Code != http.StatusOK || !strings.Contains(status.Body.String(), `"enabled":false`) {
		t.Fatalf("disabled status = %d %s", status.Code, status.Body.String())
	}
}

func TestMFAChallengePageErrorsUseLocalizedSharedShell(t *testing.T) {
	s := minimalServer()
	r := httptest.NewRequest(http.MethodDelete, "/server/auth/2fa", nil)
	r = r.WithContext(contextWithLanguage(r, "fr"))
	w := httptest.NewRecorder()
	s.handleMFAChallenge(w, r)
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("unsupported method returned %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), `lang="fr"`) || !strings.Contains(w.Body.String(), `role="alert"`) {
		t.Fatal("MFA page error did not use the localized shared HTML shell")
	}
}

func TestUserMFAChallengeConsumesPartialSessionAndIssuesToken(t *testing.T) {
	st, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	user := &model.User{Username: "challenge-user", Email: "challenge@example.test", PasswordHash: "unused", Approved: true, EmailVerified: true}
	if err := st.CreateUser(t.Context(), user); err != nil {
		t.Fatal(err)
	}
	user, err = st.GetUserByUsername(t.Context(), user.Username)
	if err != nil {
		t.Fatal(err)
	}
	s := minimalServer()
	s.Store = st
	s.encryptionKey = []byte(strings.Repeat("M", 32))
	secret, err := auth.NewTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	encrypted, err := s.encryptTOTPSecret([]byte(secret))
	if err != nil {
		t.Fatal(err)
	}
	userID := model.UserIDString(user.ID)
	if err := st.SaveUserTOTP(t.Context(), &model.TOTPSecret{UserID: userID, EncryptedSecret: encrypted, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	partialToken, err := s.createPartialAuthentication(t.Context(), userID, "user", true)
	if err != nil {
		t.Fatal(err)
	}
	call := func(token, code string) *httptest.ResponseRecorder {
		t.Helper()
		body := fmt.Sprintf(`{"partial_token":%q,"code":%q}`, token, code)
		req := httptest.NewRequest(http.MethodPost, "/server/auth/2fa", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		s.handleMFAChallenge(rec, req)
		return rec
	}
	if response := call(partialToken, "000000"); response.Code != http.StatusUnauthorized {
		t.Fatalf("invalid authenticator code returned %d: %s", response.Code, response.Body.String())
	}
	response := call(partialToken, testTOTPCode(t, secret, time.Now().UTC()))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"token":"usr_`) {
		t.Fatalf("valid authenticator code did not complete login: %d %s", response.Code, response.Body.String())
	}
	if _, ok := s.loadPartialUser(httptest.NewRequest(http.MethodPost, "/", nil), partialToken); ok {
		t.Fatal("successful authentication did not consume the partial session")
	}
	if response := call(partialToken, testTOTPCode(t, secret, time.Now().UTC())); response.Code != http.StatusUnauthorized {
		t.Fatalf("replayed partial session returned %d", response.Code)
	}
}

func TestAPILoginCompletesUserTOTPChallengeWithoutCookie(t *testing.T) {
	st, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	passwordHash, err := auth.HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	user := &model.User{Username: "api-mfa-user", Email: "api-mfa@example.test", PasswordHash: passwordHash, Approved: true, EmailVerified: true}
	if err := st.CreateUser(t.Context(), user); err != nil {
		t.Fatal(err)
	}
	user, err = st.GetUserByUsername(t.Context(), user.Username)
	if err != nil {
		t.Fatal(err)
	}
	s := minimalServer()
	s.Store = st
	s.encryptionKey = []byte(strings.Repeat("Q", 32))
	secret, err := auth.NewTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	encrypted, err := s.encryptTOTPSecret([]byte(secret))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SaveUserTOTP(t.Context(), &model.TOTPSecret{UserID: model.UserIDString(user.ID), EncryptedSecret: encrypted, Enabled: true}); err != nil {
		t.Fatal(err)
	}

	loginRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/login", strings.NewReader(`{"identifier":"api-mfa-user","password":"correct horse battery staple"}`))
	loginRequest.Header.Set("Content-Type", "application/json")
	loginResponse := httptest.NewRecorder()
	s.handleAPILogin(handler.NewAuthHandler(st))(loginResponse, loginRequest)
	if loginResponse.Code != http.StatusOK {
		t.Fatalf("API login status = %d: %s", loginResponse.Code, loginResponse.Body.String())
	}
	if cookies := loginResponse.Result().Cookies(); len(cookies) != 0 {
		t.Fatalf("API login challenge set cookies: %#v", cookies)
	}
	var challenge struct {
		Data struct {
			Requires2FA bool   `json:"requires_2fa"`
			Partial     string `json:"partial_token"`
		} `json:"data"`
	}
	if err := json.NewDecoder(loginResponse.Body).Decode(&challenge); err != nil {
		t.Fatal(err)
	}
	if !challenge.Data.Requires2FA || challenge.Data.Partial == "" {
		t.Fatalf("API login did not return a 2FA challenge: %s", loginResponse.Body.String())
	}

	challengeBody, err := json.Marshal(map[string]string{
		"partial_token": challenge.Data.Partial,
		"code":          testTOTPCode(t, secret, time.Now().UTC()),
	})
	if err != nil {
		t.Fatal(err)
	}
	challengeRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/2fa", bytes.NewReader(challengeBody))
	challengeRequest.Header.Set("Content-Type", "application/json")
	challengeResponse := httptest.NewRecorder()
	s.handleMFAChallenge(challengeResponse, challengeRequest)
	if challengeResponse.Code != http.StatusOK {
		t.Fatalf("API 2FA completion status = %d: %s", challengeResponse.Code, challengeResponse.Body.String())
	}
	if cookies := challengeResponse.Result().Cookies(); len(cookies) != 0 {
		t.Fatalf("API 2FA completion set cookies: %#v", cookies)
	}
	var tokenResponse struct {
		Data struct {
			Token string `json:"token"`
		} `json:"data"`
	}
	if err := json.NewDecoder(challengeResponse.Body).Decode(&tokenResponse); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(tokenResponse.Data.Token, "usr_") {
		t.Fatalf("API 2FA token = %q, want usr_ prefix", tokenResponse.Data.Token)
	}
	token, identity, valid := s.validateBearerToken(t.Context(), tokenResponse.Data.Token)
	if !valid || token == nil || !strings.HasPrefix(token.Name, "login-") || len(token.Name) != len("login-")+8 || token.Scope != "read-write" || identity.Admin || identity.UserID != model.UserIDString(user.ID) {
		t.Fatalf("API user token validation = (%#v, %#v, %t)", token, identity, valid)
	}

	logoutRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/logout", nil)
	logoutRequest.Header.Set("Authorization", "Bearer "+tokenResponse.Data.Token)
	logoutResponse := httptest.NewRecorder()
	s.handleAPILogout(logoutResponse, logoutRequest)
	if logoutResponse.Code != http.StatusOK {
		t.Fatalf("API logout status = %d: %s", logoutResponse.Code, logoutResponse.Body.String())
	}
	if _, _, valid := s.validateBearerToken(t.Context(), tokenResponse.Data.Token); valid {
		t.Fatal("revoked API user token remained valid")
	}
}

func TestAdminTOTPSetupChallengeAndDisableFlow(t *testing.T) {
	st, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	account := &model.Admin{Username: "mfa-admin", Password: admin.HashPassword("correct horse battery staple"), Role: "admin", Enabled: true}
	if err := st.CreateAdmin(t.Context(), account); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateAdminSession(t.Context(), &model.AdminSession{ID: "mfa-admin-session", AdminID: account.ID, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	s := minimalServer()
	s.Store = st
	s.encryptionKey = []byte(strings.Repeat("A", 32))
	call := func(method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(method, "https://casspeed.test"+path, strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		request.AddCookie(&http.Cookie{Name: "admin_session", Value: "mfa-admin-session"})
		request.SetPathValue("username", account.Username)
		response := httptest.NewRecorder()
		s.handleAdminTOTP(response, request)
		return response
	}
	path := "/api/v1/server/administration/mfa-admin/profile/security/totp/setup"
	if response := call(http.MethodPost, path, `{"current_password":"wrong"}`); response.Code != http.StatusUnauthorized {
		t.Fatalf("invalid admin password returned %d", response.Code)
	}
	response := call(http.MethodPost, path, `{"current_password":"correct horse battery staple"}`)
	if response.Code != http.StatusOK {
		t.Fatalf("admin TOTP setup returned %d: %s", response.Code, response.Body.String())
	}
	var setup struct {
		Data struct {
			Secret string `json:"secret"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &setup); err != nil || setup.Data.Secret == "" {
		t.Fatalf("admin TOTP setup secret = %q, %v", setup.Data.Secret, err)
	}
	enablePath := "/api/v1/server/administration/mfa-admin/profile/security/totp/verify"
	code := testTOTPCode(t, setup.Data.Secret, time.Now().UTC())
	recovery := call(http.MethodPost, enablePath, fmt.Sprintf(`{"current_password":%q,"code":%q}`, "correct horse battery staple", code))
	if recovery.Code != http.StatusOK || !strings.Contains(recovery.Body.String(), "recovery_keys") {
		t.Fatalf("recovery key generation returned %d: %s", recovery.Code, recovery.Body.String())
	}
	var recovered struct {
		Data struct {
			AcknowledgementID string `json:"acknowledgement_id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(recovery.Body.Bytes(), &recovered); err != nil || recovered.Data.AcknowledgementID == "" {
		t.Fatalf("recovery acknowledgment ID missing: %v", err)
	}
	ackPath := "/api/v1/server/administration/mfa-admin/profile/security/recovery-keys/ack"
	ackBody := fmt.Sprintf(`{"acknowledgement_id":%q,"acknowledged":true}`, recovered.Data.AcknowledgementID)
	ackRequest := httptest.NewRequest(http.MethodPost, "https://casspeed.test"+ackPath, strings.NewReader(ackBody))
	ackRequest.Header.Set("Content-Type", "application/json")
	ackRequest.AddCookie(&http.Cookie{Name: "admin_session", Value: "mfa-admin-session"})
	ackRequest.Header.Set("Origin", "https://casspeed.test")
	ackRequest.Header.Set("X-CSRF-Token", "mfa-admin-session")
	ackRequest.SetPathValue("username", account.Username)
	ackResponse := httptest.NewRecorder()
	s.handleAdminRecoveryKeysAck(ackResponse, ackRequest)
	if ackResponse.Code != http.StatusOK {
		t.Fatalf("admin recovery-key acknowledgment returned %d: %s", ackResponse.Code, ackResponse.Body.String())
	}
	if response := call(http.MethodGet, "/api/v1/server/administration/mfa-admin/profile/security", ""); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"totp_enabled":true`) {
		t.Fatalf("admin security status returned %d: %s", response.Code, response.Body.String())
	}
	partial, err := s.createPartialAuthentication(t.Context(), fmt.Sprint(account.ID), "admin", false)
	if err != nil {
		t.Fatal(err)
	}
	challengeBody := fmt.Sprintf(`{"partial_token":%q,"code":%q}`, partial, testTOTPCode(t, setup.Data.Secret, time.Now().UTC()))
	challengeRequest := httptest.NewRequest(http.MethodPost, "/server/auth/2fa", strings.NewReader(challengeBody))
	challengeRequest.Header.Set("Content-Type", "application/json")
	challengeResponse := httptest.NewRecorder()
	s.handleMFAChallenge(challengeResponse, challengeRequest)
	if challengeResponse.Code != http.StatusOK || !strings.Contains(challengeResponse.Body.String(), `"token":"adm_`) {
		t.Fatalf("admin MFA login returned %d: %s", challengeResponse.Code, challengeResponse.Body.String())
	}
	disablePath := "/api/v1/server/administration/mfa-admin/profile/security/totp/disable"
	if response := call(http.MethodPost, disablePath, fmt.Sprintf(`{"current_password":%q,"code":%q}`, "correct horse battery staple", testTOTPCode(t, setup.Data.Secret, time.Now().UTC()))); response.Code != http.StatusOK {
		t.Fatalf("admin TOTP disable returned %d: %s", response.Code, response.Body.String())
	}
}

func testTOTPCode(t *testing.T, secret string, now time.Time) string {
	t.Helper()
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		t.Fatal(err)
	}
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(now.Unix()/30))
	hash := hmac.New(sha1.New, key)
	_, _ = hash.Write(counter[:])
	digest := hash.Sum(nil)
	index := digest[len(digest)-1] & 0x0f
	value := (binary.BigEndian.Uint32(digest[index:index+4]) & 0x7fffffff) % 1_000_000
	return fmt.Sprintf("%06d", value)
}
