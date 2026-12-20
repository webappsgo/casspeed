package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestDeleteClusterNodeRecordsSecretRevocationsAtomically(t *testing.T) {
	database, err := NewSQLiteStore(filepath.Join(t.TempDir(), "users.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = database.Close() }()
	ctx := context.Background()
	if _, err := database.GetOrCreateAppSecret(ctx, "installation_secret"); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := database.UpsertClusterNode(ctx, ClusterNode{ID: "node-1", Hostname: "node-1.example.test", JoinedAt: now}); err != nil {
		t.Fatal(err)
	}
	removed, err := database.DeleteClusterNodeWithRevocations(ctx, "node-1", now)
	if err != nil {
		t.Fatal(err)
	}
	if !removed {
		t.Fatal("expected the node row to be removed")
	}
	var revocations, nodes int
	if err := database.server().QueryRowContext(ctx, `SELECT COUNT(*) FROM app_secret_revocations WHERE node_id=? AND name=?`, "node-1", "installation_secret").Scan(&revocations); err != nil {
		t.Fatal(err)
	}
	if err := database.server().QueryRowContext(ctx, `SELECT COUNT(*) FROM cluster_nodes WHERE id=?`, "node-1").Scan(&nodes); err != nil {
		t.Fatal(err)
	}
	if revocations != 1 || nodes != 0 {
		t.Fatalf("revocations=%d nodes=%d, want revocations=1 nodes=0", revocations, nodes)
	}
}

func TestPruneClusterNodeRechecksHeartbeatDuringAtomicDelete(t *testing.T) {
	database, err := NewSQLiteStore(filepath.Join(t.TempDir(), "users.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = database.Close() }()
	ctx := context.Background()
	now := time.Now().UTC()
	if err := database.UpsertClusterNode(ctx, ClusterNode{ID: "active", Hostname: "active.example.test", JoinedAt: now.Add(-2 * time.Hour), LastHeartbeat: now}); err != nil {
		t.Fatal(err)
	}
	removed, err := database.PruneClusterNodeWithRevocations(ctx, "active", now.Add(-time.Hour), now)
	if err != nil {
		t.Fatal(err)
	}
	if removed {
		t.Fatal("pruned node whose heartbeat became active after the candidate scan")
	}
	if node, err := database.GetClusterNode(ctx, "active", now); err != nil || node == nil {
		t.Fatalf("active node missing: %#v, %v", node, err)
	}
}
