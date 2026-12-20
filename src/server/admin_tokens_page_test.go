package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/admin"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
)

func TestAdminSecurityTokensPageListsAndMutatesOnlyOwnTokens(t *testing.T) {
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	ctx := context.Background()
	const sessionID = "security-token-page-session"
	if err := database.CreateAdminSession(ctx, &model.AdminSession{ID: sessionID, AdminID: 7, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	makeToken := func(id, ownerType, ownerID, name, secret string) *model.APIToken {
		digest := sha256.Sum256([]byte(secret))
		return &model.APIToken{ID: id, OwnerType: ownerType, OwnerID: ownerID, Token: hex.EncodeToString(digest[:]), TokenPrefix: secret[:8], TokenLast4: secret[len(secret)-4:], Name: name, Scope: "read", CreatedAt: time.Now().UTC()}
	}
	ownToken := makeToken("own-admin-token", "admin", "7", "own key", "adm_ownsecret")
	otherAdminToken := makeToken("other-admin-token", "admin", "8", "other key", "adm_othersecret")
	userToken := makeToken("user-token", "user", "2", "user key", "usr_usersecret")
	for _, token := range []*model.APIToken{ownToken, otherAdminToken, userToken} {
		if err := database.CreateOwnedAPIToken(ctx, token); err != nil {
			t.Fatal(err)
		}
	}
	s := minimalServer()
	s.Store = database
	s.AdminHandler = admin.NewHandler(database)
	s.AdminHandler.ConfigureSettings(s.Config, "")
	protected := s.AdminHandler.RequireAuth(s.handleAdminSecurityTokensPage)

	get := httptest.NewRequest(http.MethodGet, "https://casspeed.test/server/administration/security/tokens", nil)
	get.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionID})
	getResponse := httptest.NewRecorder()
	protected(getResponse, get)
	body := getResponse.Body.String()
	if getResponse.Code != http.StatusOK || getResponse.Header().Get("Cache-Control") != "no-store" || !strings.Contains(body, "API tokens") {
		t.Fatalf("token page GET status=%d body=%s", getResponse.Code, body)
	}
	masked := ownToken.TokenPrefix[:4] + strings.Repeat("•", 28) + ownToken.TokenLast4
	if !strings.Contains(body, masked) || strings.Contains(body, "Create token") || strings.Contains(body, "other key") || strings.Contains(body, "user key") || strings.Contains(body, "Owner") {
		t.Fatalf("token page exposes creation or tokens outside the signed-in admin: %s", body)
	}
	if !strings.Contains(body, "/security/tokens/"+ownToken.ID+"/rotate") || !strings.Contains(body, "/security/tokens/"+ownToken.ID+"/revoke") {
		t.Fatalf("token actions do not use their exact registered paths: %s", body)
	}
	var csrf string
	for _, cookie := range getResponse.Result().Cookies() {
		if cookie.Name == preferenceCSRFCookie {
			csrf = cookie.Value
		}
	}
	if csrf == "" {
		t.Fatal("token page did not issue a CSRF token")
	}
	mutate := func(path string) *httptest.ResponseRecorder {
		values := "csrf_token=" + csrf
		request := httptest.NewRequest(http.MethodPost, "https://casspeed.test"+path, strings.NewReader(values))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Header.Set("Origin", "https://casspeed.test")
		request.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionID})
		request.AddCookie(&http.Cookie{Name: preferenceCSRFCookie, Value: csrf})
		response := httptest.NewRecorder()
		protected(response, request)
		return response
	}

	foreignMutation := mutate("/server/administration/security/tokens/" + otherAdminToken.ID + "/revoke")
	if foreignMutation.Code != http.StatusOK || !strings.Contains(foreignMutation.Body.String(), "not found") {
		t.Fatalf("foreign token mutation status=%d body=%s", foreignMutation.Code, foreignMutation.Body.String())
	}
	foreign, err := database.GetOwnedAPIToken(ctx, otherAdminToken.ID)
	if err != nil || foreign == nil {
		t.Fatalf("foreign token was changed: token=%#v err=%v", foreign, err)
	}

	rotated := mutate("/server/administration/security/tokens/" + ownToken.ID + "/rotate")
	if rotated.Code != http.StatusSeeOther || rotated.Header().Get("Location") != "/server/administration/security/tokens" {
		t.Fatalf("token rotate status=%d body=%s", rotated.Code, rotated.Body.String())
	}
	var deliveryCookie *http.Cookie
	for _, cookie := range rotated.Result().Cookies() {
		if cookie.Name == adminTokenDeliveryCookie {
			deliveryCookie = cookie
		}
	}
	if deliveryCookie == nil || !deliveryCookie.HttpOnly || deliveryCookie.Path != "/server/administration/security/tokens" || deliveryCookie.Value != ownToken.ID || strings.HasPrefix(deliveryCookie.Value, "adm_") {
		t.Fatalf("one-time token delivery cookie is missing or mis-scoped: %#v", deliveryCookie)
	}
	updated, err := database.GetOwnedAPIToken(ctx, ownToken.ID)
	if err != nil || updated == nil || updated.Token == ownToken.Token {
		t.Fatalf("rotated token = %#v, err=%v", updated, err)
	}
	getRotated := httptest.NewRequest(http.MethodGet, "https://casspeed.test/server/administration/security/tokens", nil)
	getRotated.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionID})
	getRotated.AddCookie(deliveryCookie)
	rotatedPage := httptest.NewRecorder()
	protected(rotatedPage, getRotated)
	secret := regexp.MustCompile(`adm_[A-Za-z0-9]+`).FindString(rotatedPage.Body.String())
	if rotatedPage.Code != http.StatusOK || rotatedPage.Header().Get("Cache-Control") != "no-store" || secret == "" || !strings.Contains(rotatedPage.Body.String(), `data-copy="one-time-token"`) || !strings.Contains(rotatedPage.Body.String(), "Your token") {
		t.Fatalf("one-time token was not displayed after redirect: status=%d body=%s", rotatedPage.Code, rotatedPage.Body.String())
	}
	secretDigest := sha256.Sum256([]byte(secret))
	if hex.EncodeToString(secretDigest[:]) != updated.Token {
		t.Fatal("displayed one-time secret does not match the stored token digest")
	}

	revoked := mutate("/server/administration/security/tokens/" + ownToken.ID + "/revoke")
	if revoked.Code != http.StatusSeeOther || revoked.Header().Get("Location") != "/server/administration/security/tokens" {
		t.Fatalf("token revoke status=%d body=%s", revoked.Code, revoked.Body.String())
	}
	remaining, err := database.GetOwnedAPIToken(ctx, ownToken.ID)
	if err != nil || remaining != nil {
		t.Fatalf("revoked token = %#v, err=%v", remaining, err)
	}
}
