package store

import (
	"path/filepath"
	"testing"
	"time"
)

func TestUpdateClusterNodeHeartbeatUpdatesOnlyExistingMembership(t *testing.T) {
	database, err := NewSQLiteStore(filepath.Join(t.TempDir(), "cluster.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = database.Close() }()

	now := time.Now().UTC()
	node := ClusterNode{ID: "node-1", Hostname: "node-1.example.test", Status: "healthy", JoinedAt: now, LastHeartbeat: now, SystemInfo: "{}"}
	if err := database.UpsertClusterNode(t.Context(), node); err != nil {
		t.Fatal(err)
	}
	node.LastHeartbeat = now.Add(time.Minute)
	node.Version = "updated"
	updated, err := database.UpdateClusterNodeHeartbeat(t.Context(), node)
	if err != nil || !updated {
		t.Fatalf("update existing membership = (%t, %v), want (true, nil)", updated, err)
	}
	stored, err := database.GetClusterNode(t.Context(), node.ID, now)
	if err != nil || stored == nil || stored.Version != node.Version || !stored.LastHeartbeat.Equal(node.LastHeartbeat) {
		t.Fatalf("updated membership = %#v, %v", stored, err)
	}
	if _, err := database.DeleteClusterNode(t.Context(), node.ID); err != nil {
		t.Fatal(err)
	}
	updated, err = database.UpdateClusterNodeHeartbeat(t.Context(), node)
	if err != nil || updated {
		t.Fatalf("update deleted membership = (%t, %v), want (false, nil)", updated, err)
	}
	if stored, err := database.GetClusterNode(t.Context(), node.ID, now); err != nil || stored != nil {
		t.Fatalf("deleted membership was recreated: %#v, %v", stored, err)
	}
}
