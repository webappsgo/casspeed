package server

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
)

func TestExternalUsernameCreatesAndCompletesOIDCUser(t *testing.T) {
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	server := &Server{Store: database, Config: &config.Config{}, encryptionKey: make([]byte, 32)}
	server.Config.Server.Users.Enabled = true
	server.Config.Server.Users.Roles.Default = "user"
	requestID, err := randomOIDCSecret()
	if err != nil {
		t.Fatal(err)
	}
	nonceCipher, err := server.encryptExternalOIDCValue("test-nonce")
	if err != nil {
		t.Fatal(err)
	}
	pkceCipher, err := server.encryptExternalOIDCValue(externalOIDCFlowState{Verifier: "test-verifier"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	transaction := &model.ExternalAuthTransaction{RequestID: requestID, ProviderKind: "oidc", ProviderName: "example", State: requestID, NonceCiphertext: nonceCipher, PKCEVerifierCiphertext: pkceCipher, Status: model.ExternalAuthTransactionPending, CreatedAt: now, ExpiresAt: now.Add(externalOIDCTransactionTTL)}
	if err := database.CreateExternalAuthTransaction(context.Background(), transaction); err != nil {
		t.Fatal(err)
	}
	preauth := &externalOIDCPreAuth{Kind: "oidc", RequestID: requestID, State: requestID, Provider: "example", Source: "oidc:example", ExternalID: "subject-1", Username: "Alice", Email: "alice@example.test", EmailValid: true, Name: "Alice Example", Groups: []string{"members"}, Role: "user"}
	preAuthCipher, err := server.encryptExternalOIDCValue(preauth)
	if err != nil {
		t.Fatal(err)
	}
	if stored, err := database.SetExternalAuthTransactionPreAuth(context.Background(), requestID, requestID, preAuthCipher, time.Now().UTC()); err != nil || !stored {
		t.Fatalf("SetExternalAuthTransactionPreAuth: stored=%t err=%v", stored, err)
	}
	response := httptest.NewRecorder()
	cookieRequest := httptest.NewRequest("GET", "https://casspeed.test/server/auth/external/username", nil)
	server.setExternalOIDCPreAuthCookie(response, cookieRequest, preauth)
	request := httptest.NewRequest("POST", "https://casspeed.test/server/auth/external/username", nil)
	for _, cookie := range response.Result().Cookies() {
		request.AddCookie(cookie)
	}
	result, err := server.completeExternalUsername(request, "@Alice-New")
	if err != nil {
		t.Fatalf("completeExternalUsername: %v", err)
	}
	if result.Status != "authenticated" || result.IsAdmin || result.UserID == "" {
		t.Fatalf("unexpected result: %+v", result)
	}
	user, err := database.GetUserByExternalIdentity(context.Background(), "oidc:example", "subject-1")
	if err != nil || user == nil {
		t.Fatalf("linked external user lookup: user=%+v err=%v", user, err)
	}
	if user.Username != "alice-new" || user.Email != preauth.Email || user.DisplayName != preauth.Name || user.Role != "user" || !user.Approved || user.PasswordHash == "" {
		t.Fatalf("external user fields were not persisted: %+v", user)
	}
	completed, consumed, err := database.ConsumeExternalAuthTransaction(context.Background(), requestID, "", time.Now().UTC())
	if err != nil || !consumed || completed == nil || completed.Status != model.ExternalAuthTransactionCompleted {
		t.Fatalf("external transaction completion: transaction=%+v consumed=%t err=%v", completed, consumed, err)
	}
}

func TestExternalUsernameRejectsReservedAndInvalidNames(t *testing.T) {
	for _, username := range []string{"admin1", "settings", "-alice", "Alice_Name", "a", "alice.json", "＠root"} {
		if got, err := normalizeAndValidateExternalUsername(username); err == nil {
			t.Errorf("normalizeAndValidateExternalUsername(%q) = %q, want rejection", username, got)
		}
	}
	if got, err := normalizeAndValidateExternalUsername("  @Alice-New  "); err != nil || got != "alice-new" {
		t.Errorf("normalization = %q, %v; want alice-new", got, err)
	}
}
