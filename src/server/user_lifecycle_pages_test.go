package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
	"github.com/go-chi/chi/v5"
)

func TestUserNotificationActionsAndTokenRevocation(t *testing.T) {
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	user := &model.User{Username: "page-owner", Email: "page-owner@example.test", CreatedAt: time.Now().UTC()}
	other := &model.User{Username: "page-other", Email: "page-other@example.test", CreatedAt: time.Now().UTC()}
	for _, account := range []*model.User{user, other} {
		if err := database.CreateUser(context.Background(), account); err != nil {
			t.Fatal(err)
		}
	}
	ownerID, otherID := model.UserIDString(user.ID), model.UserIDString(other.ID)
	for _, notification := range []*model.Notification{
		{ID: "notice-1", UserID: ownerID, Type: "info", Title: "One", Message: "First", CreatedAt: time.Now().UTC()},
		{ID: "notice-2", UserID: ownerID, Type: "info", Title: "Two", Message: "Second", CreatedAt: time.Now().UTC()},
	} {
		if err := database.CreateUserNotification(context.Background(), notification); err != nil {
			t.Fatal(err)
		}
	}
	ownerSecret := "usr_" + strings.Repeat("a", 32)
	ownerHash := sha256.Sum256([]byte(ownerSecret))
	ownerToken := &model.APIToken{ID: "owner-token", UserID: ownerID, Token: hex.EncodeToString(ownerHash[:]), TokenPrefix: ownerSecret[:8], Name: "Owner token", Scope: "read", CreatedAt: time.Now().UTC()}
	if err := database.CreateAPIToken(context.Background(), ownerToken); err != nil {
		t.Fatal(err)
	}
	otherSecret := "usr_" + strings.Repeat("b", 32)
	otherHash := sha256.Sum256([]byte(otherSecret))
	otherToken := &model.APIToken{ID: "other-token", UserID: otherID, Token: hex.EncodeToString(otherHash[:]), TokenPrefix: otherSecret[:8], Name: "Other token", Scope: "read", CreatedAt: time.Now().UTC()}
	if err := database.CreateAPIToken(context.Background(), otherToken); err != nil {
		t.Fatal(err)
	}
	s := minimalServer()
	s.Store = database
	call := func(handler http.HandlerFunc, path string, identity *pageIdentity, id string) *httptest.ResponseRecorder {
		form := "csrf_token=csrf&next=%2Fusers%2Fnotifications"
		if strings.HasPrefix(path, "/users/tokens/") {
			form = "csrf_token=csrf"
		}
		r := httptest.NewRequest(http.MethodPost, "http://example.test"+path, strings.NewReader(form))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", "http://example.test")
		r.AddCookie(&http.Cookie{Name: preferenceCSRFCookie, Value: "csrf"})
		r = r.WithContext(context.WithValue(r.Context(), pageIdentityContextKey{}, identity))
		if id != "" {
			route := chi.NewRouteContext()
			route.URLParams.Add("notificationID", id)
			route.URLParams.Add("tokenID", id)
			r = r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, route))
		}
		w := httptest.NewRecorder()
		handler(w, r)
		return w
	}
	identity := &pageIdentity{User: user}
	if got := call(s.handleMarkUserNotificationRead, "/users/notifications/notice-1/read", identity, "notice-1"); got.Code != http.StatusSeeOther {
		t.Fatalf("mark notification read status = %d", got.Code)
	}
	if got := call(s.handleMarkAllUserNotificationsRead, "/users/notifications/read-all", identity, ""); got.Code != http.StatusSeeOther {
		t.Fatalf("mark all notifications status = %d", got.Code)
	}
	if unread, err := database.CountUnreadUserNotifications(context.Background(), ownerID); err != nil || unread != 0 {
		t.Fatalf("unread notification count = %d, %v", unread, err)
	}
	if got := call(s.handleClearUserNotifications, "/users/notifications/clear", identity, ""); got.Code != http.StatusSeeOther {
		t.Fatalf("clear notifications status = %d", got.Code)
	}
	if notifications, err := database.GetUserNotifications(context.Background(), ownerID, 10); err != nil || len(notifications) != 0 {
		t.Fatalf("notifications after clear = %d, %v", len(notifications), err)
	}
	rotated := call(s.handleRotateUserTokenPage, "/users/tokens/owner-token/rotate", identity, ownerToken.ID)
	if rotated.Code != http.StatusSeeOther || rotated.Header().Get("Location") != "/users/tokens" {
		t.Fatalf("own token rotation status=%d body=%s", rotated.Code, rotated.Body.String())
	}
	var deliveryCookie *http.Cookie
	for _, cookie := range rotated.Result().Cookies() {
		if cookie.Name == userTokenViewCookie {
			deliveryCookie = cookie
		}
	}
	if deliveryCookie == nil || deliveryCookie.Value != ownerToken.ID {
		t.Fatalf("rotated page cookie does not name the token: %#v", deliveryCookie)
	}
	viewRequest := httptest.NewRequest(http.MethodGet, "http://example.test/users/tokens", nil)
	viewRequest.AddCookie(deliveryCookie)
	viewRequest = viewRequest.WithContext(context.WithValue(viewRequest.Context(), pageIdentityContextKey{}, identity))
	viewResponse := httptest.NewRecorder()
	s.handleUserTokensPage(viewResponse, viewRequest)
	if viewResponse.Code != http.StatusOK || viewResponse.Header().Get("Cache-Control") != "no-store" || !strings.Contains(viewResponse.Body.String(), `class="copy-value"`) {
		t.Fatalf("rotated token result page status/cache/body = %d/%q/%s", viewResponse.Code, viewResponse.Header().Get("Cache-Control"), viewResponse.Body.String())
	}
	newSecret := strings.TrimSpace(strings.Split(strings.Split(viewResponse.Body.String(), `class="copy-value">`)[1], "<")[0])
	if newSecret == "" || !strings.HasPrefix(newSecret, "usr_") {
		t.Fatalf("rotated page did not display the one-time token: %s", viewResponse.Body.String())
	}
	if updated, err := database.GetAPITokenByToken(context.Background(), newSecret); err != nil || updated == nil {
		t.Fatalf("new token lookup = %+v, %v", updated, err)
	}
	if old, err := database.GetAPITokenByToken(context.Background(), ownerSecret); err != nil || old != nil {
		t.Fatalf("old token after page rotation = %+v, %v", old, err)
	}
	if got := call(s.handleRevokeUserTokenPage, "/users/tokens/owner-token/delete", identity, ownerToken.ID); got.Code != http.StatusSeeOther {
		t.Fatalf("own token revoke status = %d", got.Code)
	}
	if got := call(s.handleRevokeUserTokenPage, "/users/tokens/other-token/delete", identity, otherToken.ID); got.Code != http.StatusNotFound {
		t.Fatalf("foreign token revoke status = %d", got.Code)
	}
	if got := call(s.handleMarkAllUserNotificationsRead, "/users/notifications/read-all", nil, ""); got.Code != http.StatusSeeOther {
		t.Fatalf("anonymous notification response = %d", got.Code)
	}
}

func TestEmailVerificationPageHidesInvalidTokensAndDisablesCaching(t *testing.T) {
	s := minimalServer()
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	s.Store = database
	user := &model.User{Username: "verify-page", Email: "verify-page@example.test", CreatedAt: time.Now().UTC()}
	if err := database.CreateUser(context.Background(), user); err != nil {
		t.Fatal(err)
	}
	invalid := httptest.NewRecorder()
	badRequest := httptest.NewRequest(http.MethodGet, "/server/auth/verify/short", nil)
	badRoute := chi.NewRouteContext()
	badRoute.URLParams.Add("token", "short")
	s.handleEmailVerificationPage(invalid, badRequest.WithContext(context.WithValue(badRequest.Context(), chi.RouteCtxKey, badRoute)))
	if invalid.Code != http.StatusNotFound {
		t.Fatalf("invalid token page status = %d", invalid.Code)
	}
	unknownToken := strings.Repeat("a", 64)
	unknownRequest := httptest.NewRequest(http.MethodGet, "http://example.test/server/auth/verify/"+unknownToken, nil)
	unknownRoute := chi.NewRouteContext()
	unknownRoute.URLParams.Add("token", unknownToken)
	unknownResponse := httptest.NewRecorder()
	s.handleEmailVerificationPage(unknownResponse, unknownRequest.WithContext(context.WithValue(unknownRequest.Context(), chi.RouteCtxKey, unknownRoute)))
	if unknownResponse.Code != http.StatusNotFound || unknownResponse.Header().Get("Cache-Control") != "no-store" || unknownResponse.Header().Get("Referrer-Policy") != "no-referrer" || strings.Contains(unknownResponse.Body.String(), unknownToken) {
		t.Fatalf("unknown token response = %d headers=%v body contains token=%t", unknownResponse.Code, unknownResponse.Header(), strings.Contains(unknownResponse.Body.String(), unknownToken))
	}
	token := "verify_" + strings.Repeat("b", 64)
	tokenDigest := sha256.Sum256([]byte(token))
	if err := database.CreateEmailVerification(context.Background(), model.UserIDString(user.ID), hex.EncodeToString(tokenDigest[:]), time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "http://example.test/server/auth/verify/"+token, nil)
	route := chi.NewRouteContext()
	route.URLParams.Add("token", token)
	response := httptest.NewRecorder()
	s.handleEmailVerificationPage(response, request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, route)))
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Referrer-Policy") != "no-referrer" || !strings.Contains(response.Body.String(), token) {
		t.Fatalf("verification page response = %d headers=%v", response.Code, response.Header())
	}
	if verified, err := database.VerifyEmailAddress(context.Background(), hex.EncodeToString(tokenDigest[:]), time.Now()); err != nil || !verified {
		t.Fatalf("verification token after GET = %t, %v; want still consumable", verified, err)
	}
	expiredToken := "expired_" + strings.Repeat("c", 64)
	expiredDigest := sha256.Sum256([]byte(expiredToken))
	expiredUser := &model.User{Username: "expired-verify-page", Email: "expired-verify-page@example.test", CreatedAt: time.Now().UTC()}
	if err := database.CreateUser(context.Background(), expiredUser); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateEmailVerification(context.Background(), model.UserIDString(expiredUser.ID), hex.EncodeToString(expiredDigest[:]), time.Now().Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	expiredRoute := chi.NewRouteContext()
	expiredRoute.URLParams.Add("token", expiredToken)
	expiredRequest := httptest.NewRequest(http.MethodGet, "http://example.test/server/auth/verify/"+expiredToken, nil)
	expiredResponse := httptest.NewRecorder()
	s.handleEmailVerificationPage(expiredResponse, expiredRequest.WithContext(context.WithValue(expiredRequest.Context(), chi.RouteCtxKey, expiredRoute)))
	if expiredResponse.Code != http.StatusNotFound || expiredResponse.Header().Get("Cache-Control") != "no-store" || expiredResponse.Header().Get("Referrer-Policy") != "no-referrer" || strings.Contains(expiredResponse.Body.String(), expiredToken) {
		t.Fatalf("expired token response = %d headers=%v body contains token=%t", expiredResponse.Code, expiredResponse.Header(), strings.Contains(expiredResponse.Body.String(), expiredToken))
	}
}
