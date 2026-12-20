package store

import (
	"context"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/server/model"
)

func TestUserReauthenticationProofReplacementAndConsumption(t *testing.T) {
	database, err := NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	first := &model.UserReauthenticationProof{
		ID: "proof-first", UserID: "1", Fingerprint: "session-fingerprint", ExpiresAt: now.Add(time.Minute),
	}
	if err := database.SaveUserReauthenticationProof(ctx, first); err != nil {
		t.Fatal(err)
	}
	second := &model.UserReauthenticationProof{
		ID: "proof-second", UserID: "1", Fingerprint: "session-fingerprint", ExpiresAt: now.Add(2 * time.Minute),
	}
	if err := database.SaveUserReauthenticationProof(ctx, second); err != nil {
		t.Fatal(err)
	}
	consumed, err := database.ConsumeUserReauthenticationProof(ctx, "1", "session-fingerprint", first.ID, now)
	if err != nil || consumed {
		t.Fatalf("consuming replaced proof = %t, %v; want false, nil", consumed, err)
	}
	consumed, err = database.ConsumeUserReauthenticationProof(ctx, "1", "session-fingerprint", "", now)
	if err != nil || !consumed {
		t.Fatalf("consuming latest proof = %t, %v; want true, nil", consumed, err)
	}
	consumed, err = database.ConsumeUserReauthenticationProof(ctx, "1", "session-fingerprint", second.ID, now)
	if err != nil || consumed {
		t.Fatalf("replaying proof = %t, %v; want false, nil", consumed, err)
	}
}
