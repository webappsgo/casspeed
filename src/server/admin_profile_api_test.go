package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/admin"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
)

func TestAdminProfileTokenAPIIsOwnerScopedMaskedAndOneTime(t *testing.T) {
	s := newRouteDriftServer(t)
	ctx := context.Background()
	token := "adm_0123456789abcdefghijklmnopqrstxy"
	digest := sha256.Sum256([]byte(token))
	account := &model.Admin{Username: "profile-admin", Password: admin.HashPassword("Old password 123!"), Role: "admin", Enabled: true, CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}
	if err := s.Store.CreateAdmin(ctx, account); err != nil {
		t.Fatal(err)
	}
	tokenStore, ok := s.Store.(store.UnifiedAPITokenStore)
	if !ok {
		t.Fatal("unified administrator token store is unavailable")
	}
	authToken := &model.APIToken{ID: "profile-auth-token", OwnerType: "admin", OwnerID: strconv.Itoa(account.ID), Name: "automation", Token: hex.EncodeToString(digest[:]), TokenPrefix: token[:8], TokenLast4: token[len(token)-4:], Scope: "global", CreatedAt: time.Now().UTC()}
	if err := tokenStore.CreateOwnedAPIToken(ctx, authToken); err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/server/administration/profile-admin/profile/token"
	get := httptest.NewRecorder()
	getRequest := httptest.NewRequest(http.MethodGet, path, nil)
	getRequest.RemoteAddr = "127.0.0.1:1234"
	getRequest.Header.Set("Authorization", "Bearer "+token)
	getRequest.Header.Set("Accept", "application/json")
	s.Router.ServeHTTP(get, getRequest)
	if get.Code != http.StatusNotFound || get.Header().Get("Cache-Control") != "no-store" || strings.Contains(get.Body.String(), token) {
		t.Fatalf("masked token GET = %d %s", get.Code, get.Body.String())
	}
	invalidBody := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"current_password":"not accepted"}`))
	invalidBody.RemoteAddr = "127.0.0.1:1234"
	invalidBody.Header.Set("Authorization", "Bearer "+token)
	invalidBody.Header.Set("Accept", "application/json")
	invalidBodyResponse := httptest.NewRecorder()
	s.Router.ServeHTTP(invalidBodyResponse, invalidBody)
	if invalidBodyResponse.Code != http.StatusBadRequest || invalidBodyResponse.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("profile token API body rejection = %d %s", invalidBodyResponse.Code, invalidBodyResponse.Body.String())
	}
	create := httptest.NewRecorder()
	createRequest := httptest.NewRequest(http.MethodPost, path, nil)
	createRequest.RemoteAddr = "127.0.0.1:1234"
	createRequest.Header.Set("Authorization", "Bearer "+token)
	createRequest.Header.Set("Accept", "application/json")
	s.Router.ServeHTTP(create, createRequest)
	if create.Code != http.StatusCreated || create.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("profile token creation = %d %s", create.Code, create.Body.String())
	}
	var response struct {
		Data struct {
			ID         string `json:"id"`
			Name       string `json:"name"`
			TokenLast4 string `json:"token_last4"`
			Token      string `json:"token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(create.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode token response %q: %v", create.Body.String(), err)
	}
	profileSecret := response.Data.Token
	if len(profileSecret) != 36 || !strings.HasPrefix(profileSecret, "adm_") || profileSecret == token || response.Data.Name != "profile" || response.Data.TokenLast4 != profileSecret[len(profileSecret)-4:] {
		t.Fatalf("created profile token metadata = %#v", response.Data)
	}
	get = httptest.NewRecorder()
	getRequest = httptest.NewRequest(http.MethodGet, path, nil)
	getRequest.RemoteAddr = "127.0.0.1:1234"
	getRequest.Header.Set("Authorization", "Bearer "+token)
	getRequest.Header.Set("Accept", "application/json")
	s.Router.ServeHTTP(get, getRequest)
	if get.Code != http.StatusOK || get.Header().Get("Cache-Control") != "no-store" || strings.Contains(get.Body.String(), profileSecret) || !strings.Contains(get.Body.String(), response.Data.TokenLast4) {
		t.Fatalf("masked profile token GET = %d %s", get.Code, get.Body.String())
	}
	// The in-flight guard intentionally replays an identical POST for five seconds.
	time.Sleep(submitGuardLifetime)
	rotate := httptest.NewRecorder()
	rotateRequest := httptest.NewRequest(http.MethodPost, path, nil)
	rotateRequest.RemoteAddr = "127.0.0.1:1234"
	rotateRequest.Header.Set("Authorization", "Bearer "+token)
	rotateRequest.Header.Set("Accept", "application/json")
	s.Router.ServeHTTP(rotate, rotateRequest)
	if rotate.Code != http.StatusOK || rotate.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("profile token rotation = %d %s", rotate.Code, rotate.Body.String())
	}
	if previous, _, err := s.Store.(store.AdminAPITokenStore).GetAdminAPITokenByToken(ctx, profileSecret); err != nil || previous != nil {
		t.Fatal("previous profile token remained valid after rotation")
	}
	foreign := &model.Admin{Username: "foreign-profile-admin", Password: admin.HashPassword("Other password 123!"), Role: "admin", Enabled: true, CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}
	if err := s.Store.CreateAdmin(ctx, foreign); err != nil {
		t.Fatal(err)
	}
	foreignSecret := "adm_abcdef0123456789abcdefghijklmnop"
	foreignDigest := sha256.Sum256([]byte(foreignSecret))
	if err := tokenStore.CreateOwnedAPIToken(ctx, &model.APIToken{ID: "foreign-token", OwnerType: "admin", OwnerID: strconv.Itoa(foreign.ID), Name: "automation", Token: hex.EncodeToString(foreignDigest[:]), TokenPrefix: foreignSecret[:8], TokenLast4: foreignSecret[len(foreignSecret)-4:], Scope: "global", CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	foreignRequest := httptest.NewRequest(http.MethodGet, path, nil)
	foreignRequest.RemoteAddr = "127.0.0.1:1234"
	foreignRequest.Header.Set("Authorization", "Bearer "+foreignSecret)
	foreignRequest.Header.Set("Accept", "application/json")
	foreignResponse := httptest.NewRecorder()
	s.Router.ServeHTTP(foreignResponse, foreignRequest)
	if foreignResponse.Code != http.StatusNotFound {
		t.Fatalf("foreign administrator profile token read = %d %s", foreignResponse.Code, foreignResponse.Body.String())
	}
}

func TestAdminProfilePasswordRequiresCurrentPasswordAndPersists(t *testing.T) {
	s := newRouteDriftServer(t)
	ctx := context.Background()
	token := "adm_0123456789abcdefghijklmnopqrstxy"
	digest := sha256.Sum256([]byte(token))
	account := &model.Admin{Username: "password-admin", Password: admin.HashPassword("Old password 123!"), Role: "admin", Enabled: true, APITokenHash: hex.EncodeToString(digest[:]), CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}
	if err := s.Store.CreateAdmin(ctx, account); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/password-admin/profile/password", strings.NewReader(`{"current_password":"Old password 123!","new_password":"New password 456!"}`))
	request.RemoteAddr = "127.0.0.1:1234"
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()
	s.Router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("password update = %d %s", response.Code, response.Body.String())
	}
	updated, err := s.Store.GetAdminByUsername(ctx, "password-admin")
	if err != nil || updated == nil || !admin.VerifyPassword("New password 456!", updated.Password) {
		t.Fatalf("updated password was not persisted: admin=%v err=%v", updated, err)
	}
	notifications, ok := s.Store.(store.AdminNotificationStore)
	if !ok {
		t.Fatal("administrator notification storage is unavailable")
	}
	items, err := notifications.GetAdminNotifications(ctx, updated.ID, 10, false)
	if err != nil || len(items) != 1 || items[0].Title != "Administrator password changed" {
		t.Fatalf("password-change notification = %#v, %v", items, err)
	}
}

func TestAdminProfileEmailAPIRequiresPasswordAndPersistsVerifiedAddresses(t *testing.T) {
	s := newRouteDriftServer(t)
	s.Config.Server.Users.Registration.RequireEmailVerification = false
	token := "adm_0123456789abcdefghijklmnopqrstxy"
	digest := sha256.Sum256([]byte(token))
	account := &model.Admin{Username: "email-profile-admin", Password: admin.HashPassword("Current password 123!"), Email: "admin@example.test", EmailVerified: true, Role: "admin", Enabled: true, APITokenHash: hex.EncodeToString(digest[:]), CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}
	if err := s.Store.CreateAdmin(context.Background(), account); err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/server/administration/email-profile-admin/profile"
	bad := httptest.NewRequest(http.MethodPatch, path, strings.NewReader(`{"email":"next@example.test","notification_email":"alerts@example.test"}`))
	bad.RemoteAddr = "127.0.0.1:1234"
	bad.Header.Set("Authorization", "Bearer "+token)
	bad.Header.Set("Content-Type", "application/json")
	badResponse := httptest.NewRecorder()
	s.Router.ServeHTTP(badResponse, bad)
	if badResponse.Code != http.StatusUnauthorized {
		t.Fatalf("email update without current password = %d %s", badResponse.Code, badResponse.Body.String())
	}
	request := httptest.NewRequest(http.MethodPatch, path, strings.NewReader(`{"email":"next@example.test","notification_email":"alerts@example.test","current_password":"Current password 123!"}`))
	request.RemoteAddr = "127.0.0.1:1234"
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	s.Router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("email profile update = %d %s", response.Code, response.Body.String())
	}
	updated, err := s.Store.GetAdminByUsername(context.Background(), account.Username)
	if err != nil || updated == nil || updated.Email != "next@example.test" || !updated.EmailVerified || updated.NotificationEmail != "alerts@example.test" || !updated.NotificationEmailVerified {
		t.Fatalf("updated admin email fields = %#v, %v", updated, err)
	}
}

func TestAdminProfileAPIUpdatesUsernameWithoutEmailVerification(t *testing.T) {
	s := newRouteDriftServer(t)
	token := "adm_0123456789abcdefghijklmnopqrstxy"
	digest := sha256.Sum256([]byte(token))
	account := &model.Admin{Username: "profile-before", Password: admin.HashPassword("Current password 123!"), Email: "admin@example.test", EmailVerified: true, Role: "admin", Enabled: true, APITokenHash: hex.EncodeToString(digest[:]), CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}
	if err := s.Store.CreateAdmin(context.Background(), account); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/profile-before/profile", strings.NewReader(`{"username":"profile-after"}`))
	request.RemoteAddr = "127.0.0.1:1234"
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	s.Router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("username update = %d %s", response.Code, response.Body.String())
	}
	updated, err := s.Store.GetAdminByUsername(context.Background(), "profile-after")
	if err != nil || updated == nil || updated.Email != account.Email {
		t.Fatalf("updated admin profile = %#v, %v", updated, err)
	}
}

func TestAdminProfileEmailPageWorksWithoutJavaScript(t *testing.T) {
	s := newRouteDriftServer(t)
	s.Config.Server.Users.Registration.RequireEmailVerification = false
	account := &model.Admin{Username: "profile-page-admin", Password: admin.HashPassword("Current password 123!"), Email: "old@example.test", EmailVerified: true, Role: "admin", Enabled: true, CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}
	if err := s.Store.CreateAdmin(t.Context(), account); err != nil {
		t.Fatal(err)
	}
	if err := s.Store.CreateAdminSession(t.Context(), &model.AdminSession{ID: "profile-page-session", AdminID: account.ID, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	path := "/server/administration/profile-page-admin/profile"
	get := httptest.NewRequest(http.MethodGet, "http://casspeed.test"+path, nil)
	get.AddCookie(&http.Cookie{Name: "admin_session", Value: "profile-page-session"})
	page := httptest.NewRecorder()
	s.Router.ServeHTTP(page, get)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `name="notification_email"`) || !strings.Contains(page.Body.String(), `name="csrf_token"`) {
		t.Fatalf("profile page = %d %s", page.Code, page.Body.String())
	}
	var csrf string
	for _, cookie := range page.Result().Cookies() {
		if cookie.Name == preferenceCSRFCookie {
			csrf = cookie.Value
		}
	}
	if csrf == "" {
		t.Fatal("profile page did not set CSRF cookie")
	}
	form := url.Values{"csrf_token": {csrf}, "username": {"profile-page-admin"}, "email": {"new@example.test"}, "notification_email": {"alerts@example.test"}, "current_password": {"Current password 123!"}}
	post := httptest.NewRequest(http.MethodPost, "http://casspeed.test"+path, strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.Header.Set("Accept", "text/html")
	post.Header.Set("Origin", "http://casspeed.test")
	post.AddCookie(&http.Cookie{Name: "admin_session", Value: "profile-page-session"})
	post.AddCookie(&http.Cookie{Name: preferenceCSRFCookie, Value: csrf})
	updated := httptest.NewRecorder()
	s.Router.ServeHTTP(updated, post)
	if updated.Code != http.StatusSeeOther || updated.Header().Get("Location") == "" {
		t.Fatalf("profile form update = %d location=%q body=%s", updated.Code, updated.Header().Get("Location"), updated.Body.String())
	}
	follow := httptest.NewRequest(http.MethodGet, updated.Header().Get("Location"), nil)
	follow.AddCookie(&http.Cookie{Name: "admin_session", Value: "profile-page-session"})
	refreshed := httptest.NewRecorder()
	s.Router.ServeHTTP(refreshed, follow)
	if refreshed.Code != http.StatusOK || !strings.Contains(refreshed.Body.String(), "Email settings updated") {
		t.Fatalf("profile form redirect result = %d %s", refreshed.Code, refreshed.Body.String())
	}
	loaded, err := s.Store.GetAdminByUsername(t.Context(), account.Username)
	if err != nil || loaded == nil || loaded.Email != "new@example.test" || loaded.NotificationEmail != "alerts@example.test" {
		t.Fatalf("updated profile = %#v, %v", loaded, err)
	}
}

func TestAdminProfileTokenFormsCreateOnceAndAdoptWithoutEcho(t *testing.T) {
	s := newRouteDriftServer(t)
	password := "Current password 123!"
	account := &model.Admin{Username: "profile-token-page", Password: admin.HashPassword(password), Role: "admin", Enabled: true, CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}
	if err := s.Store.CreateAdmin(t.Context(), account); err != nil {
		t.Fatal(err)
	}
	if err := s.Store.CreateAdminSession(t.Context(), &model.AdminSession{ID: "profile-token-page-session", AdminID: account.ID, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	path := "/server/administration/profile-token-page/profile"
	get := httptest.NewRequest(http.MethodGet, "http://casspeed.test"+path, nil)
	get.AddCookie(&http.Cookie{Name: "admin_session", Value: "profile-token-page-session"})
	page := httptest.NewRecorder()
	s.Router.ServeHTTP(page, get)
	if page.Code != http.StatusOK || page.Header().Get("Cache-Control") != "no-store" || !strings.Contains(page.Body.String(), `action="`+path+`/token"`) || !strings.Contains(page.Body.String(), `action="`+path+`/token/existing"`) {
		t.Fatalf("profile token page = %d %s", page.Code, page.Body.String())
	}
	csrf := ""
	for _, cookie := range page.Result().Cookies() {
		if cookie.Name == preferenceCSRFCookie {
			csrf = cookie.Value
		}
	}
	if csrf == "" {
		t.Fatal("profile token form did not receive CSRF state")
	}
	form := url.Values{"csrf_token": {csrf}, "current_password": {password}}
	post := httptest.NewRequest(http.MethodPost, "http://casspeed.test"+path+"/token", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.Header.Set("Accept", "text/html")
	post.Header.Set("Origin", "http://casspeed.test")
	post.AddCookie(&http.Cookie{Name: "admin_session", Value: "profile-token-page-session"})
	post.AddCookie(&http.Cookie{Name: preferenceCSRFCookie, Value: csrf})
	created := httptest.NewRecorder()
	s.Router.ServeHTTP(created, post)
	if created.Code != http.StatusSeeOther {
		t.Fatalf("profile token browser action = %d %s", created.Code, created.Body.String())
	}
	var viewCookie *http.Cookie
	for _, cookie := range created.Result().Cookies() {
		if cookie.Name == adminProfileTokenViewCookie {
			viewCookie = cookie
		}
	}
	if viewCookie == nil || strings.HasPrefix(viewCookie.Value, "adm_") || strings.Contains(created.Body.String(), "adm_") {
		t.Fatal("profile action did not defer token disclosure to its one-time view")
	}
	show := httptest.NewRequest(http.MethodGet, "http://casspeed.test"+path, nil)
	show.AddCookie(&http.Cookie{Name: "admin_session", Value: "profile-token-page-session"})
	show.AddCookie(viewCookie)
	disclosure := httptest.NewRecorder()
	s.Router.ServeHTTP(disclosure, show)
	if disclosure.Code != http.StatusOK || disclosure.Header().Get("Cache-Control") != "no-store" || !strings.Contains(disclosure.Body.String(), `id="profile-one-time-token"`) || !strings.Contains(disclosure.Body.String(), "adm_") {
		t.Fatalf("one-time profile token view = %d %s", disclosure.Code, disclosure.Body.String())
	}
	tokenStore := s.Store.(store.UnifiedAPITokenStore)
	tokens, err := tokenStore.GetOwnedAPITokens(t.Context(), "admin", strconv.Itoa(account.ID))
	if err != nil {
		t.Fatal(err)
	}
	if len(tokens) != 1 || tokens[0].Name != "profile" {
		t.Fatalf("profile token rows = %#v", tokens)
	}
	if len(tokens[0].Token) != sha256.Size*2 {
		t.Fatal("profile token secret was not stored as a SHA-256 hash")
	}
	replay := httptest.NewRequest(http.MethodGet, "http://casspeed.test"+path, nil)
	replay.AddCookie(&http.Cookie{Name: "admin_session", Value: "profile-token-page-session"})
	replay.AddCookie(viewCookie)
	replayed := httptest.NewRecorder()
	s.Router.ServeHTTP(replayed, replay)
	if strings.Contains(replayed.Body.String(), `id="profile-one-time-token"`) {
		t.Fatal("profile token view disclosed the secret more than once")
	}

	existing := "adm_abcdef0123456789abcdefghijklmnop"
	existingHash := sha256.Sum256([]byte(existing))
	existingToken := &model.APIToken{ID: "existing-profile-token", OwnerType: "admin", OwnerID: strconv.Itoa(account.ID), Name: "automation", Token: hex.EncodeToString(existingHash[:]), TokenPrefix: existing[:8], TokenLast4: existing[len(existing)-4:], Scope: "read", CreatedAt: time.Now().UTC()}
	if err := tokenStore.CreateOwnedAPIToken(t.Context(), existingToken); err != nil {
		t.Fatal(err)
	}
	invalidExisting := "adm_99999999999999999999999999999999"
	form = url.Values{"csrf_token": {csrf}, "current_password": {password}, "existing_token": {invalidExisting}}
	post = httptest.NewRequest(http.MethodPost, "http://casspeed.test"+path+"/token/existing", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.Header.Set("Accept", "text/html")
	post.Header.Set("Origin", "http://casspeed.test")
	post.AddCookie(&http.Cookie{Name: "admin_session", Value: "profile-token-page-session"})
	post.AddCookie(&http.Cookie{Name: preferenceCSRFCookie, Value: csrf})
	invalidResponse := httptest.NewRecorder()
	s.Router.ServeHTTP(invalidResponse, post)
	if invalidResponse.Code != http.StatusSeeOther || strings.Contains(invalidResponse.Body.String(), invalidExisting) {
		t.Fatalf("invalid existing-token response disclosed input or returned wrong status: %d %s", invalidResponse.Code, invalidResponse.Body.String())
	}
	showError := httptest.NewRequest(http.MethodGet, invalidResponse.Header().Get("Location"), nil)
	showError.AddCookie(&http.Cookie{Name: "admin_session", Value: "profile-token-page-session"})
	errorPage := httptest.NewRecorder()
	s.Router.ServeHTTP(errorPage, showError)
	if errorPage.Code != http.StatusOK || strings.Contains(errorPage.Body.String(), invalidExisting) || !strings.Contains(errorPage.Body.String(), `role="alert"`) {
		t.Fatalf("invalid existing-token form result = %d %s", errorPage.Code, errorPage.Body.String())
	}
	form = url.Values{"csrf_token": {csrf}, "current_password": {password}, "existing_token": {existing}}
	post = httptest.NewRequest(http.MethodPost, "http://casspeed.test"+path+"/token/existing", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.Header.Set("Accept", "text/html")
	post.Header.Set("Origin", "http://casspeed.test")
	post.AddCookie(&http.Cookie{Name: "admin_session", Value: "profile-token-page-session"})
	post.AddCookie(&http.Cookie{Name: preferenceCSRFCookie, Value: csrf})
	adopted := httptest.NewRecorder()
	s.Router.ServeHTTP(adopted, post)
	if adopted.Code != http.StatusSeeOther || strings.Contains(adopted.Body.String(), existing) {
		t.Fatalf("existing token adoption = %d %s", adopted.Code, adopted.Body.String())
	}
	tokens, err = tokenStore.GetOwnedAPITokens(t.Context(), "admin", strconv.Itoa(account.ID))
	if err != nil || len(tokens) != 1 || tokens[0].ID != existingToken.ID || tokens[0].Name != "profile" || tokens[0].TokenLast4 != existing[len(existing)-4:] {
		t.Fatalf("adopted profile token rows = %#v, %v", tokens, err)
	}
}
