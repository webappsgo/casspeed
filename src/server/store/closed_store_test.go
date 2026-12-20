package store

import (
	"context"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/server/model"
)

func TestSQLiteStoreOperationsReportClosedDatabaseErrors(t *testing.T) {
	database, err := NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	now := time.Now().UTC()
	request := &model.UserDataRequest{ID: "request", UserID: "user", SubjectID: "subject", Kind: "export", Status: "queued", CreatedAt: now, UpdatedAt: now}
	tests := []struct {
		name string
		call func() error
	}{
		{name: "count open user data requests", call: func() error { _, err := database.CountOpenUserDataRequests(ctx); return err }},
		{name: "create user data subject", call: func() error { _, err := database.GetOrCreateUserDataSubjectID(ctx, "user"); return err }},
		{name: "create user data request", call: func() error { return database.CreateUserDataRequest(ctx, request) }},
		{name: "get user data request", call: func() error { _, err := database.GetUserDataRequest(ctx, "user", "request"); return err }},
		{name: "get active user data request", call: func() error { _, err := database.GetActiveUserDataRequest(ctx, "user", "export"); return err }},
		{name: "recover stale exports", call: func() error { _, err := database.RecoverStaleUserDataExports(ctx, now); return err }},
		{name: "claim exports", call: func() error { _, err := database.ClaimQueuedUserDataExports(ctx, now, "worker"); return err }},
		{name: "ready export", call: func() error {
			return database.SetUserDataExportReady(ctx, "request", "user", 1, now, now.Add(time.Hour))
		}},
		{name: "failed export", call: func() error { return database.SetUserDataExportFailed(ctx, "request", "failed") }},
		{name: "expire exports", call: func() error { _, err := database.ExpireUserDataExports(ctx, now); return err }},
		{name: "delete terminal requests", call: func() error { return database.DeleteTerminalUserDataRequests(ctx, now) }},
		{name: "claim deletions", call: func() error { _, err := database.ClaimDueUserDataDeletions(ctx, now, "worker"); return err }},
		{name: "expire exports for user", call: func() error { return database.ExpireUserDataExportsForUser(ctx, "user") }},
		{name: "list export IDs", call: func() error { _, err := database.ListUserDataExportIDs(ctx, "user"); return err }},
		{name: "cancel deletion", call: func() error { _, err := database.CancelUserDataDeletion(ctx, "user", "request"); return err }},
		{name: "complete deletion", call: func() error { _, _, err := database.CompleteUserDataDeletion(ctx, "request", "user"); return err }},
		{name: "fail deletion", call: func() error { return database.FailUserDataDeletion(ctx, "request", "failed") }},
		{name: "list cluster nodes", call: func() error { _, err := database.ListClusterNodes(ctx, now); return err }},
		{name: "get cluster node", call: func() error { _, err := database.GetClusterNode(ctx, "node", now); return err }},
		{name: "upsert cluster node", call: func() error { return database.UpsertClusterNode(ctx, ClusterNode{ID: "node"}) }},
		{name: "delete cluster node", call: func() error { _, err := database.DeleteClusterNode(ctx, "node"); return err }},
		{name: "create join token", call: func() error {
			return database.CreateClusterJoinToken(ctx, ClusterJoinToken{ID: "id", TokenHash: "hash", ExpiresAt: now})
		}},
		{name: "consume join token", call: func() error {
			_, err := database.ConsumeClusterJoinToken(ctx, "hash", "node", "host", "version", "version", now)
			return err
		}},
		{name: "load rate counters", call: func() error { _, err := database.LoadRateCounters(ctx); return err }},
		{name: "app secrets", call: func() error { _, err := database.GetOrCreateAppSecret(ctx, "installation_secret"); return err }},
		{name: "admin notification preferences", call: func() error { _, err := database.GetAdminNotificationPreferences(ctx, 1); return err }},
		{name: "user settings", call: func() error { _, err := database.GetUserSettings(ctx, "user"); return err }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := test.call(); err == nil {
				t.Fatal("operation unexpectedly succeeded after database close")
			}
		})
	}
}
