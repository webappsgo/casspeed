package server

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/server/store"
)

type heartbeatUpdateResult struct {
	updated bool
	calls   int
}

type heartbeatPingFailure struct{ store.Store }

func (heartbeatPingFailure) Ping(context.Context) error { return context.DeadlineExceeded }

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

func TestClusterHeartbeatSystemInfoUsesNestedStatsAndMapsNodeDetail(t *testing.T) {
	info := clusterHeartbeatSystemInfo(map[string]float64{
		"cpu_percent": 12.5, "memory_used_bytes": 100, "memory_total_bytes": 200,
		"disk_used_bytes": 300, "disk_total_bytes": 400,
	})
	for _, key := range []string{"cpu", "memory", "disk"} {
		if _, ok := info[key].(map[string]any); !ok {
			t.Fatalf("heartbeat %s stats = %#v, want nested object", key, info[key])
		}
	}
	info["database"] = map[string]any{"status": "healthy", "latency_ms": int64(2)}
	info["tor"] = map[string]any{"status": "enabled", "onion_address": "exampleonion.onion"}

	node := store.ClusterNode{SystemInfo: mustJSON(t, info), LastHeartbeat: time.Now().UTC()}
	response := clusterNodeDetailResponse(node)
	system, ok := response["system"].(map[string]any)
	if !ok || system["cpu_percent"] != 12.5 || system["memory_used_bytes"] != 100.0 || system["memory_total_bytes"] != 200.0 || system["disk_used_bytes"] != 300.0 || system["disk_total_bytes"] != 400.0 || system["status"] != "healthy" {
		t.Fatalf("node detail system = %#v", response["system"])
	}
}

func TestClusterHeartbeatSystemInfoOmitsUnavailableStats(t *testing.T) {
	info := clusterHeartbeatSystemInfo(map[string]float64{"cpu_percent": 0})
	if _, ok := info["cpu"]; !ok {
		t.Fatalf("zero CPU metric was dropped: %#v", info)
	}
	if _, ok := info["memory"]; ok {
		t.Fatalf("missing memory metrics were synthesized: %#v", info)
	}
	response := clusterNodeDetailResponse(store.ClusterNode{SystemInfo: mustJSON(t, info), LastHeartbeat: time.Now().UTC()})
	system := response["system"].(map[string]any)
	if system["status"] != "degraded" || system["memory_used_bytes"] != nil {
		t.Fatalf("missing stats response = %#v", system)
	}
}

func TestClusterHeartbeatDatabaseFailureUsesNullLatency(t *testing.T) {
	server := &Server{Store: heartbeatPingFailure{}}
	info := server.clusterHeartbeatInfo(t.Context())
	database := info["database"].(map[string]any)
	if database["status"] != "unavailable" || database["latency_ms"] != nil {
		t.Fatalf("unavailable database heartbeat = %#v; want null latency", database)
	}
}

func TestClusterNodeDetailMarksMissingDatabaseLatencyDegraded(t *testing.T) {
	info := map[string]any{
		"cpu":      map[string]any{"usage_percent": 1},
		"memory":   map[string]any{"used_bytes": 1, "total_bytes": 2},
		"disk":     map[string]any{"used_bytes": 1, "total_bytes": 2},
		"database": map[string]any{"status": "healthy", "latency_ms": nil},
		"tor":      map[string]any{"status": "disabled", "onion_address": nil},
	}
	response := clusterNodeDetailResponse(store.ClusterNode{SystemInfo: mustJSON(t, info), LastHeartbeat: time.Now().UTC()})
	database := response["database"].(map[string]any)
	if database["status"] != "degraded" || database["latency_ms"] != nil {
		t.Fatalf("database detail with missing latency = %#v; want degraded/null", database)
	}
}

func TestClusterSecretDriftDurationSurvivesHeartbeatAndMarksHealth(t *testing.T) {
	since := time.Now().UTC().Add(-8 * 24 * time.Hour).Truncate(time.Second)
	existing := &store.ClusterNode{SystemInfo: mustJSON(t, map[string]any{
		"secret_version_drift_since": map[string]string{"installation_secret": since.Format(time.RFC3339Nano)},
	})}
	server := &Server{}
	drift := server.clusterSecretDriftStart(existing, map[string]int{"installation_secret": 2}, map[string]int{"installation_secret": 3}, time.Now().UTC())
	if !drift["installation_secret"].Equal(since) {
		t.Fatalf("drift start = %v, want %v", drift["installation_secret"], since)
	}
	node := store.ClusterNode{Status: "healthy", SystemInfo: mustJSON(t, map[string]any{"health_reason": "secret_version_drift"})}
	response := clusterNodeResponse(node)
	if response["status"] != "degraded" || response["health_reason"] != "secret_version_drift" {
		t.Fatalf("drift response = %#v; want degraded with reason", response)
	}
}

func mustJSON(t *testing.T, value any) string {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}
