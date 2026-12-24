package server

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/server/store"
)

func TestPruneClusterNodesRemovesOnlyExpiredNonPrimaryNodes(t *testing.T) {
	database := newSharedSQLiteTestStore(t, filepath.Join(t.TempDir(), "cluster.db"))
	now := time.Now().UTC()
	for _, node := range []store.ClusterNode{
		{ID: "primary", Hostname: "primary", JoinedAt: now.Add(-48 * time.Hour), LastHeartbeat: now},
		{ID: "stale", Hostname: "stale", JoinedAt: now.Add(-48 * time.Hour), LastHeartbeat: now.Add(-2 * time.Hour)},
		{ID: "active", Hostname: "active", JoinedAt: now, LastHeartbeat: now},
	} {
		if err := database.UpsertClusterNode(t.Context(), node); err != nil {
			t.Fatal(err)
		}
	}
	if err := database.SetClusterState(t.Context(), "cluster.id", `"cluster-test"`, nil); err != nil {
		t.Fatal(err)
	}
	if err := database.SetClusterState(t.Context(), "cluster.primary", `{"node_id":"primary","epoch":1}`, nil); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Server.Cluster.NodeID = "primary"
	cfg.Server.Cluster.PruneAfter = "1h"
	s := &Server{Config: cfg, Store: sharedClusterIdentityStore{SQLiteStore: database}}
	if err := s.pruneClusterNodes(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"primary", "active"} {
		node, err := database.GetClusterNode(t.Context(), id, time.Now().UTC())
		if err != nil || node == nil {
			t.Errorf("preserved node %q missing: %v", id, err)
		}
	}
	if node, err := database.GetClusterNode(t.Context(), "stale", time.Now().UTC()); err != nil || node != nil {
		t.Errorf("stale node remains: %#v, %v", node, err)
	}
}

func TestCurrentClusterPrimaryElectsLowestHealthyAndDoesNotPreempt(t *testing.T) {
	database := newSharedSQLiteTestStore(t, filepath.Join(t.TempDir(), "cluster.db"))
	now := time.Now().UTC()
	for _, node := range []store.ClusterNode{
		{ID: "node-z", Hostname: "node-z", JoinedAt: now.Add(-time.Hour), LastHeartbeat: now.Add(-10 * time.Minute)},
		{ID: "node-b", Hostname: "node-b", JoinedAt: now.Add(-2 * time.Hour), LastHeartbeat: now},
		{ID: "node-a", Hostname: "node-a", JoinedAt: now.Add(-3 * time.Hour), LastHeartbeat: now},
	} {
		if err := database.UpsertClusterNode(t.Context(), node); err != nil {
			t.Fatal(err)
		}
	}
	if err := database.SetClusterState(t.Context(), "cluster.primary", `{"node_id":"node-z","epoch":7}`, nil); err != nil {
		t.Fatal(err)
	}
	shared := sharedClusterIdentityStore{SQLiteStore: database}
	server := &Server{}
	primaryID, err := server.currentClusterPrimaryID(t.Context(), database, shared)
	if err != nil || primaryID != "node-a" {
		t.Fatalf("elected primary = %q, %v; want lowest healthy node-a", primaryID, err)
	}
	if recorded, err := database.GetClusterState(t.Context(), "cluster.primary"); err != nil {
		t.Fatalf("read persisted primary = %v", err)
	} else {
		var primary clusterPrimaryRecord
		if err := json.Unmarshal([]byte(recorded), &primary); err != nil || primary.NodeID != "node-a" || primary.Epoch != 8 {
			t.Fatalf("persisted primary = %q, decoded %#v, %v; want node-a at epoch 8", recorded, primary, err)
		}
	}
	if err := database.UpsertClusterNode(t.Context(), store.ClusterNode{ID: "node-z", Hostname: "node-z", JoinedAt: now.Add(-time.Hour), LastHeartbeat: now}); err != nil {
		t.Fatal(err)
	}
	primaryID, err = server.currentClusterPrimaryID(t.Context(), database, shared)
	if err != nil || primaryID != "node-a" {
		t.Fatalf("primary after previous primary recovered = %q, %v; want node-a without preemption", primaryID, err)
	}
}

func TestCurrentClusterPrimaryResumesHealthyRecordedNode(t *testing.T) {
	database := newSharedSQLiteTestStore(t, filepath.Join(t.TempDir(), "cluster.db"))
	now := time.Now().UTC()
	for _, node := range []store.ClusterNode{
		{ID: "node-z", Hostname: "node-z", JoinedAt: now.Add(-time.Hour), LastHeartbeat: now},
		{ID: "node-a", Hostname: "node-a", JoinedAt: now.Add(-2 * time.Hour), LastHeartbeat: now},
	} {
		if err := database.UpsertClusterNode(t.Context(), node); err != nil {
			t.Fatal(err)
		}
	}
	if err := database.SetClusterState(t.Context(), "cluster.primary", `{"node_id":"node-z","epoch":4}`, nil); err != nil {
		t.Fatal(err)
	}
	primaryID, err := (&Server{}).currentClusterPrimaryID(t.Context(), database, sharedClusterIdentityStore{SQLiteStore: database})
	if err != nil || primaryID != "node-z" {
		t.Fatalf("recorded healthy primary = %q, %v; want node-z", primaryID, err)
	}
}

func TestClusterWideSchedulerTasksRunOnlyOnElectedPrimary(t *testing.T) {
	database := newSharedSQLiteTestStore(t, filepath.Join(t.TempDir(), "cluster.db"))
	now := time.Now().UTC()
	for _, node := range []store.ClusterNode{
		{ID: "node-primary", Hostname: "node-primary", JoinedAt: now, LastHeartbeat: now},
		{ID: "node-secondary", Hostname: "node-secondary", JoinedAt: now, LastHeartbeat: now},
	} {
		if err := database.UpsertClusterNode(t.Context(), node); err != nil {
			t.Fatal(err)
		}
	}
	if err := database.SetClusterState(t.Context(), "cluster.primary", `{"node_id":"node-primary","epoch":1}`, nil); err != nil {
		t.Fatal(err)
	}
	primaryConfig := config.Default()
	primaryConfig.Server.Cluster.NodeID = "node-primary"
	secondaryConfig := config.Default()
	secondaryConfig.Server.Cluster.NodeID = "node-secondary"
	primary := &Server{Config: primaryConfig, Store: sharedClusterIdentityStore{SQLiteStore: database}}
	secondary := &Server{Config: secondaryConfig, Store: sharedClusterIdentityStore{SQLiteStore: database}}
	if allowed, _, err := primary.shouldRunClusterWideSchedulerTask(context.Background()); err != nil || !allowed {
		t.Fatalf("elected primary guard = %t, %v; want allowed", allowed, err)
	}
	if allowed, reason, err := secondary.shouldRunClusterWideSchedulerTask(context.Background()); err != nil || allowed || reason == "" {
		t.Fatalf("secondary guard = %t, %q, %v; want a reasoned skip", allowed, reason, err)
	}
	if allowed, _, err := (&Server{}).shouldRunClusterWideSchedulerTask(context.Background()); err != nil || !allowed {
		t.Fatalf("single-instance guard = %t, %v; want allowed", allowed, err)
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := secondary.shouldRunClusterWideSchedulerTask(canceled); err == nil {
		t.Fatal("cluster election accepted a canceled context")
	}
}
