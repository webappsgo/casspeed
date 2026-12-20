package server

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/casapps/casspeed/src/server/store"
)

type heartbeatUpdateResult struct {
	updated bool
	calls   int
}

func (s *heartbeatUpdateResult) UpdateClusterNodeHeartbeat(context.Context, store.ClusterNode) (bool, error) {
	s.calls++
	return s.updated, nil
}

func TestPersistClusterHeartbeatCleansUpWhenMembershipWasRemoved(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  cluster:\n    node_id: removed-node\n"), 0600); err != nil {
		t.Fatal(err)
	}
	updater := &heartbeatUpdateResult{}
	server := &Server{ConfigPath: configPath}

	if err := server.persistClusterHeartbeat(t.Context(), updater, store.ClusterNode{ID: "removed-node"}, "removed-node"); err != nil {
		t.Fatal(err)
	}
	if updater.calls != 1 {
		t.Fatalf("heartbeat updates = %d, want exactly one update", updater.calls)
	}
	if !server.clusterRemoved.Load() {
		t.Fatal("removed node was not marked locally as removed")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(configPath), ".cluster-removed")); err != nil {
		t.Fatalf("removed-node marker was not written: %v", err)
	}
}
