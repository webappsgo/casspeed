package server

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/server/store"
)

type healthClusterStoreStub struct {
	store.Store
	store.ClusterNodeStore
	nodes  []store.ClusterNode
	shared bool
}

func (s healthClusterStoreStub) IsSharedClusterStore() bool { return s.shared }

func (s healthClusterStoreStub) ListClusterNodes(context.Context, time.Time) ([]store.ClusterNode, error) {
	return s.nodes, nil
}

func TestHealthClusterPublishesOnlyHealthyPublicNodesAndElectsLowestID(t *testing.T) {
	server := newRouteDriftServer(t)
	nodeStore := server.Store.(store.ClusterNodeStore)
	serverHostname, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	server.Store = healthClusterStoreStub{
		Store:            server.Store,
		ClusterNodeStore: nodeStore,
		shared:           true,
		nodes: []store.ClusterNode{
			{ID: "node-b", Hostname: serverHostname, PublicURL: "https://node-b.example.com", Status: "healthy"},
			{ID: "node-a", Hostname: "node-a-host", PublicURL: "https://node-a.example.com", Status: "healthy"},
			{ID: "node-offline", PublicURL: "https://offline.example.com", Status: "offline"},
			{ID: "node-private", PublicURL: "https://10.0.0.4", Status: "healthy"},
			{ID: "node-no-url", Status: "healthy"},
		},
	}
	server.Config.Server.Cache.Type = "valkey"
	health := server.buildHealthResponse()
	if !health.Cluster.Enabled || health.Cluster.Status != "connected" {
		t.Fatalf("cluster status = %#v; want enabled and connected", health.Cluster)
	}
	if health.Cluster.Primary != "https://node-a.example.com" || health.Cluster.Role != "member" {
		t.Fatalf("cluster primary=%q role=%q; want node-a primary and this node member", health.Cluster.Primary, health.Cluster.Role)
	}
	if len(health.Cluster.Nodes) != 2 || health.Cluster.Nodes[0] != "https://node-a.example.com" || health.Cluster.Nodes[1] != "https://node-b.example.com" {
		t.Fatalf("advertised nodes = %#v; want only healthy public nodes in ID order", health.Cluster.Nodes)
	}
	if health.ClusterSize != 2 || health.IsPrimary || !health.IsSecondary {
		t.Fatalf("root cluster metadata size=%d primary=%t secondary=%t", health.ClusterSize, health.IsPrimary, health.IsSecondary)
	}
}
