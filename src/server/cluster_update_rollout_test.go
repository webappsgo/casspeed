package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/admin"
	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/server/store"
	"github.com/casapps/casspeed/src/update"
)

type clusterUpdateTestStore struct {
	store.Store
	store.SharedClusterNodeStore
	store.ClusterStateStore
	nodes []store.ClusterNode
	state string
}

func (*clusterUpdateTestStore) IsSharedClusterStore() bool { return true }

func (s *clusterUpdateTestStore) ListClusterNodes(context.Context, time.Time) ([]store.ClusterNode, error) {
	return append([]store.ClusterNode(nil), s.nodes...), nil
}

func (s *clusterUpdateTestStore) GetClusterNode(_ context.Context, id string, _ time.Time) (*store.ClusterNode, error) {
	for index := range s.nodes {
		if s.nodes[index].ID == id || s.nodes[index].Hostname == id {
			node := s.nodes[index]
			return &node, nil
		}
	}
	return nil, nil
}

func (s *clusterUpdateTestStore) GetClusterState(context.Context, string) (string, error) {
	return s.state, nil
}

func (s *clusterUpdateTestStore) SetClusterState(_ context.Context, _, value string, _ *string) error {
	s.state = value
	return nil
}

func (s *clusterUpdateTestStore) CompareAndSwapClusterState(_ context.Context, _, expected, value string, _ *string) (bool, error) {
	if s.state != expected {
		return false, nil
	}
	s.state = value
	return true, nil
}

func TestClusterUpdateRolloutHandsOffOneHealthyNodeAtATime(t *testing.T) {
	ctx := context.Background()
	shared := &clusterUpdateTestStore{nodes: []store.ClusterNode{
		{ID: "node-a", Hostname: "node-a", Version: "1.2.3", Status: "healthy"},
		{ID: "node-b", Hostname: "node-b", Version: "1.2.3", Status: "healthy"},
		{ID: "node-c", Hostname: "node-c", Version: "1.2.4", Status: "healthy"},
	}}
	cfg := config.Default()
	cfg.Server.Cluster.NodeID = "node-c"
	server := &Server{Config: cfg, Store: shared}
	if err := server.startClusterUpdateRollout(ctx, "1.2.4", "stable"); err != nil {
		t.Fatal(err)
	}
	if err := server.processClusterUpdateRollout(ctx); err != nil {
		t.Fatal(err)
	}
	rollout, err := server.getClusterUpdateRollout(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if rollout.TargetNodeID != "node-a" || rollout.Status != "installing" {
		t.Fatalf("first rollout target = %#v, want node-a installing", rollout)
	}
	shared.nodes[0].Version = rollout.Version
	if err := server.processClusterUpdateRollout(ctx); err != nil {
		t.Fatal(err)
	}
	rollout, err = server.getClusterUpdateRollout(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if rollout.TargetNodeID != "node-b" || len(rollout.Completed) != 1 || rollout.Completed[0] != "node-a" {
		t.Fatalf("rollout did not hand off after node-a readiness: %#v", rollout)
	}
	shared.nodes[1].Version = rollout.Version
	if err := server.processClusterUpdateRollout(ctx); err != nil {
		t.Fatal(err)
	}
	rollout, err = server.getClusterUpdateRollout(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if rollout.Status != "complete" || rollout.TargetNodeID != "" || len(rollout.Completed) != 2 {
		t.Fatalf("completed rollout = %#v", rollout)
	}
}

func TestClusterUpdateRolloutWaitsForOfflineNodesInsteadOfCompleting(t *testing.T) {
	ctx := context.Background()
	shared := &clusterUpdateTestStore{nodes: []store.ClusterNode{
		{ID: "node-a", Hostname: "node-a", Version: "1.2.3", Status: "offline"},
		{ID: "node-b", Hostname: "node-b", Version: "1.2.4", Status: "healthy"},
	}}
	config := config.Default()
	server := &Server{Store: shared, Config: config}
	if err := server.startClusterUpdateRollout(ctx, "1.2.4", "stable"); err != nil {
		t.Fatal(err)
	}
	if err := server.processClusterUpdateRollout(ctx); err != nil {
		t.Fatal(err)
	}
	rollout, err := server.getClusterUpdateRollout(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if rollout.Status != "pending" || rollout.TargetNodeID != "" || rollout.WaitingReason == "" {
		t.Fatalf("offline node incorrectly completed rollout: %#v", rollout)
	}
	shared.nodes[0].Status = "healthy"
	if err := server.processClusterUpdateRollout(ctx); err != nil {
		t.Fatal(err)
	}
	rollout, err = server.getClusterUpdateRollout(ctx)
	if err != nil || rollout.Status != "installing" || rollout.TargetNodeID != "node-a" || rollout.WaitingReason != "" {
		t.Fatalf("healthy node was not assigned after recovery: %#v err=%v", rollout, err)
	}
}

func TestClusterUpdateRolloutFailurePersistsAndCanBeReplaced(t *testing.T) {
	ctx := context.Background()
	shared := &clusterUpdateTestStore{nodes: []store.ClusterNode{{ID: "node-a", Hostname: "node-a", Version: "1.2.3", Status: "healthy"}}}
	cfg := config.Default()
	cfg.Server.Cluster.NodeID = "node-a"
	server := &Server{Config: cfg, Store: shared}
	if err := server.startClusterUpdateRollout(ctx, "1.2.4", "stable"); err != nil {
		t.Fatal(err)
	}
	rollout, err := server.getClusterUpdateRollout(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rollout.TargetNodeID = "removed-node"
	encoded, err := json.Marshal(rollout)
	if err != nil {
		t.Fatal(err)
	}
	shared.state = string(encoded)
	if err := server.processClusterUpdateRollout(ctx); err == nil {
		t.Fatal("missing target did not report its failed rollout notification path")
	}
	rollout, err = server.getClusterUpdateRollout(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if rollout.Status != "failed" || rollout.FailureReason == "" {
		t.Fatalf("failed rollout state = %#v", rollout)
	}
	if err := server.startClusterUpdateRollout(ctx, "1.2.5", "stable"); err != nil {
		t.Fatal(err)
	}
	rollout, err = server.getClusterUpdateRollout(ctx)
	if err != nil || rollout.Version != "1.2.5" || rollout.Status != "pending" {
		t.Fatalf("replacement rollout = %#v err=%v", rollout, err)
	}
}

func TestClusterUpdateRolloutRollbackStopsBeforeNextNode(t *testing.T) {
	ctx := context.Background()
	shared := &clusterUpdateTestStore{nodes: []store.ClusterNode{{ID: "node-a", Hostname: "node-a", Version: "1.2.3", Status: "healthy"}}}
	cfg := config.Default()
	cfg.Server.Cluster.NodeID = "node-a"
	server := &Server{Config: cfg, Store: shared, DataDir: t.TempDir()}
	if err := server.startClusterUpdateRollout(ctx, "1.2.4", "stable"); err != nil {
		t.Fatal(err)
	}
	rollout, err := server.getClusterUpdateRollout(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rollout.TargetNodeID = "node-a"
	rollout.Status = "restarting"
	encoded, err := json.Marshal(rollout)
	if err != nil {
		t.Fatal(err)
	}
	shared.state = string(encoded)
	if err := update.MarkVersionFailed(server.DataDir, rollout.Version); err != nil {
		t.Fatal(err)
	}
	_ = server.processClusterUpdateRollout(ctx)
	rollout, err = server.getClusterUpdateRollout(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if rollout.Status != "failed" || rollout.FailureReason != "the target node rolled back this release" {
		t.Fatalf("rollback rollout state = %#v", rollout)
	}
}

func TestClusterUpdateRolloutRejectsCompetingVersion(t *testing.T) {
	ctx := context.Background()
	shared := &clusterUpdateTestStore{}
	server := &Server{Store: shared}
	if err := server.startClusterUpdateRollout(ctx, "1.2.4", "stable"); err != nil {
		t.Fatal(err)
	}
	if err := server.startClusterUpdateRollout(ctx, "1.2.5", "stable"); err == nil {
		t.Fatal("a second release replaced an active cluster rollout")
	}
	if won, err := shared.CompareAndSwapClusterState(ctx, clusterUpdateRolloutStateKey, "stale", "next", nil); err != nil || won {
		t.Fatal(err)
	}
}

func TestUpdatesAPIExposesDurableClusterRolloutState(t *testing.T) {
	shared := &clusterUpdateTestStore{}
	server := &Server{Config: config.Default(), Store: shared, DataDir: t.TempDir(), version: "1.2.3"}
	if err := server.startClusterUpdateRollout(context.Background(), "1.2.4", "stable"); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/updates", nil)
	response := httptest.NewRecorder()
	server.handleAdminUpdatesAPI(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("updates API status = %d, body=%s", response.Code, response.Body.String())
	}
	var payload struct {
		Data struct {
			ClusterRollout *clusterUpdateRollout `json:"cluster_rollout"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Data.ClusterRollout == nil || payload.Data.ClusterRollout.Version != "1.2.4" || payload.Data.ClusterRollout.Status != "pending" {
		t.Fatalf("updates API rollout = %#v", payload.Data.ClusterRollout)
	}
}

func TestAdminUpdatesPageShowsClusterRolloutStatus(t *testing.T) {
	shared := &clusterUpdateTestStore{}
	server := minimalServer()
	server.Store = shared
	server.AdminHandler = admin.NewHandler(nil)
	server.AdminHandler.ConfigureChrome(nil, nil)
	if err := server.startClusterUpdateRollout(context.Background(), "1.2.4", "stable"); err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	server.handleAdminUpdatesPage(response, httptest.NewRequest(http.MethodGet, "/server/administration/updates", nil))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Cluster update rollout") || !strings.Contains(response.Body.String(), "1.2.4") {
		t.Fatalf("cluster rollout page status=%d body=%s", response.Code, response.Body.String())
	}
}
