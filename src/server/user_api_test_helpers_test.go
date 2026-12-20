package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
)

func addTestUserBearer(t *testing.T, database store.Store, userID string) string {
	t.Helper()
	secret := "usr_" + strings.Repeat("a", 32)
	digest := sha256.Sum256([]byte(secret))
	if err := database.CreateAPIToken(context.Background(), &model.APIToken{
		ID: "test-bearer-" + userID, UserID: userID, Token: hex.EncodeToString(digest[:]),
		TokenPrefix: secret[:8], Scope: "global", CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("create API test token: %v", err)
	}
	return secret
}
