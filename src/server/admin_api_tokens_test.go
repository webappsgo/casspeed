package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
	"github.com/go-chi/chi/v5"
)

func TestAdminAPITokensAreOwnerScopedAndNoStore(t *testing.T) {
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = database.Close() }()
	ctx := context.Background()
	ownAdmin := &model.Admin{Username: "token-admin", Password: "hash", Role: "admin", Enabled: true, CreatedAt: time.Now().UTC()}
	otherAdmin := &model.Admin{Username: "other-token-admin", Password: "hash", Role: "admin", Enabled: true, CreatedAt: time.Now().UTC()}
	if err := database.CreateAdmin(ctx, ownAdmin); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateAdmin(ctx, otherAdmin); err != nil {
		t.Fatal(err)
	}
	user := &model.User{Username: "token-inventory", Email: "token-inventory@example.test", Approved: true, EmailVerified: true, CreatedAt: time.Now().UTC()}
	if err := database.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	makeToken := func(id, ownerType, ownerID, name, secret string) *model.APIToken {
		digest := sha256.Sum256([]byte(secret))
		return &model.APIToken{OwnerType: ownerType, OwnerID: ownerID, ID: id, Token: hex.EncodeToString(digest[:]), TokenPrefix: secret[:8], TokenLast4: secret[len(secret)-4:], Name: name, Scope: "read", CreatedAt: time.Now().UTC()}
	}
	ownSecret := "adm_" + strings.Repeat("o", 32)
	otherSecret := "adm_" + strings.Repeat("x", 32)
	userSecret := "usr_" + strings.Repeat("u", 32)
	ownToken := makeToken("own-admin-token", "admin", adminIDString(ownAdmin.ID), "own key", ownSecret)
	otherToken := makeToken("other-admin-token", "admin", adminIDString(otherAdmin.ID), "other key", otherSecret)
	userToken := makeToken("user-token", "user", model.UserIDString(user.ID), "user key", userSecret)
	for _, token := range []*model.APIToken{ownToken, otherToken, userToken} {
		if err := database.CreateOwnedAPIToken(ctx, token); err != nil {
			t.Fatal(err)
		}
	}
	s := minimalServer()
	s.Store = database
	identity := apiTokenIdentity{ID: "admin-" + adminIDString(ownAdmin.ID), Owner: "admin:" + adminIDString(ownAdmin.ID), Scope: "global", Admin: true}
	call := func(method, id string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "/api/v1/server/administration/security/tokens", nil)
		if id != "" {
			route := chi.NewRouteContext()
			route.URLParams.Add("id", id)
			r = r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, route))
		}
		r = r.WithContext(context.WithValue(r.Context(), apiTokenContextKey{}, identity))
		response := httptest.NewRecorder()
		s.handleAdminAPITokensAPI(response, r)
		return response
	}
	response := call(http.MethodGet, "")
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || !strings.Contains(response.Body.String(), `"count":1`) {
		t.Fatalf("token inventory = %d %s", response.Code, response.Body.String())
	}
	var inventory model.AdminTokenListEnvelope
	if err := json.Unmarshal(response.Body.Bytes(), &inventory); err != nil {
		t.Fatalf("decode token inventory: %v", err)
	}
	if len(inventory.Data.Items) != 1 || inventory.Data.Items[0].ID != ownToken.ID {
		t.Fatalf("token inventory items = %#v, want only own token %q", inventory.Data.Items, ownToken.ID)
	}
	for _, hidden := range []string{"other key", "user key", `"owner_id"`, `"owner_type"`} {
		if strings.Contains(response.Body.String(), hidden) {
			t.Fatalf("token inventory leaked another owner or an unlisted field %q: %s", hidden, response.Body.String())
		}
	}
	response = call(http.MethodPost, ownToken.ID)
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("rotate token = %d %s", response.Code, response.Body.String())
	}
	var rotated model.AdminTokenRotationEnvelope
	if err := json.Unmarshal(response.Body.Bytes(), &rotated); err != nil || !rotated.OK || rotated.Data.ID != ownToken.ID || !strings.HasPrefix(rotated.Data.Token, "adm_") {
		t.Fatalf("rotated response = %#v, err=%v", rotated, err)
	}
	if current, owner, err := database.GetAdminAPITokenByToken(ctx, rotated.Data.Token); err != nil || current == nil || owner == nil || owner.ID != ownAdmin.ID {
		t.Fatalf("rotated token lookup = %+v, err=%v", current, err)
	}
	if old, _, err := database.GetAdminAPITokenByToken(ctx, ownSecret); err != nil || old != nil {
		t.Fatalf("old token remained active: %+v, err=%v", old, err)
	}
	response = call(http.MethodPost, otherToken.ID)
	if response.Code != http.StatusNotFound {
		t.Fatalf("foreign token rotation status = %d body=%s", response.Code, response.Body.String())
	}
	if unchanged, owner, err := database.GetAdminAPITokenByToken(ctx, otherSecret); err != nil || unchanged == nil || owner == nil || owner.ID != otherAdmin.ID {
		t.Fatalf("foreign token was changed: %+v, err=%v", unchanged, err)
	}
	response = call(http.MethodDelete, ownToken.ID)
	if response.Code != http.StatusNoContent || response.Body.Len() != 0 {
		t.Fatalf("revoke token = %d %s", response.Code, response.Body.String())
	}
	if remaining, err := database.GetOwnedAPIToken(ctx, ownToken.ID); err != nil || remaining != nil {
		t.Fatalf("revoked token lookup = %+v, err=%v", remaining, err)
	}
}

func adminIDString(id int) string {
	return strconv.Itoa(id)
}
