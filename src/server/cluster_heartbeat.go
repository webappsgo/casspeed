package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/casapps/casspeed/src/metrics"
	"github.com/casapps/casspeed/src/server/store"
	"github.com/casapps/casspeed/src/update"
	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"
)

type clusterNodeHeartbeatUpdater interface {
	UpdateClusterNodeHeartbeat(context.Context, store.ClusterNode) (bool, error)
}

func (s *Server) sendClusterHeartbeat(ctx context.Context) error {
	shared, ok := s.Store.(store.SharedClusterNodeStore)
	if !ok || !shared.IsSharedClusterStore() {
		return nil
	}
	if s.Config == nil || s.Config.Server.Cache.Type != "valkey" && s.Config.Server.Cache.Type != "redis" {
		return fmt.Errorf("cluster heartbeat requires the configured shared cache")
	}
	hostname, err := os.Hostname()
	if err != nil {
		return fmt.Errorf("resolve cluster node hostname: %w", err)
	}
	if hostname == "" {
		return fmt.Errorf("resolve cluster node hostname: hostname is empty")
	}
	metadata, ok := s.Store.(store.ClusterMetadataStore)
	if !ok {
		return fmt.Errorf("cluster secret version metadata is unavailable")
	}
	secretVersions := make(map[string]int, 3)
	for _, name := range []string{"installation_secret", "cookie_signing_key", "csrf_token_secret"} {
		version, err := metadata.AppSecretVersion(ctx, name)
		if err != nil {
			return fmt.Errorf("read %s version: %w", name, err)
		}
		secretVersions[name] = version
	}
	encryptionVersion := 0
	secretsPath := s.SecretsPath
	if secretsPath == "" && s.ConfigPath != "" {
		secretsPath = filepath.Join(filepath.Dir(s.ConfigPath), "secrets.yml")
	}
	if secretsPath != "" {
		if key, readErr := readEncryptionKeyFile(secretsPath); readErr == nil {
			encryptionVersion = key.version
		}
	}
	if encryptionVersion == 0 {
		return fmt.Errorf("local encryption-key version is unavailable")
	}
	origins, ok := s.Store.(store.LearnedOriginStore)
	if !ok {
		return fmt.Errorf("learned-origin version metadata is unavailable")
	}
	originsVersion, err := origins.LatestLearnedOriginsVersion(ctx)
	if err != nil {
		return fmt.Errorf("read learned-origin version: %w", err)
	}
	publicURL := ""
	if s.Config.Server.FQDN != "" {
		publicURL = "https://" + s.Config.Server.FQDN
		if !validClusterPublicURL(publicURL) {
			publicURL = ""
		}
	}
	joinedAt := time.Now().UTC()
	nodeID := hostname
	existing, err := shared.GetClusterNode(ctx, hostname, joinedAt)
	if err != nil {
		return fmt.Errorf("read existing cluster node: %w", err)
	}
	if existing != nil {
		nodeID = existing.ID
		joinedAt = existing.JoinedAt
		if publicURL == "" {
			publicURL = existing.PublicURL
		}
	}
	if validClusterNodeID(s.Config.Server.Cluster.NodeID) {
		nodeID = s.Config.Server.Cluster.NodeID
	}
	info := s.clusterHeartbeatInfo(ctx)
	encodedInfo, err := json.Marshal(info)
	if err != nil {
		return fmt.Errorf("encode cluster system information: %w", err)
	}
	status := "healthy"
	if secretVersions["installation_secret"] == 0 || secretVersions["cookie_signing_key"] == 0 || secretVersions["csrf_token_secret"] == 0 {
		status = "degraded"
	}
	if health := s.cachedHealthResponse(); health.Status != "healthy" {
		status = "degraded"
	}
	if attempt := update.AttemptedVersion("casspeed"); attempt != "" && !update.IsReady(s.DataDir, attempt) {
		status = "degraded"
	}
	node := store.ClusterNode{
		ID: nodeID, Hostname: hostname, PublicURL: publicURL, DisplayName: hostname,
		Version: s.version, CommitHash: s.commitID, Status: status,
		LastHeartbeat: joinedAt, JoinedAt: joinedAt, SystemInfo: string(encodedInfo),
		InstallationSecretVersion: secretVersions["installation_secret"],
		EncryptionKeyVersion:      encryptionVersion,
		CookieSigningKeyVersion:   secretVersions["cookie_signing_key"],
		CSRFTokenSecretVersion:    secretVersions["csrf_token_secret"],
		LearnedOriginsVersion:     originsVersion,
	}
	node.LastHeartbeat = time.Now().UTC()
	updater, ok := s.Store.(clusterNodeHeartbeatUpdater)
	if !ok {
		return fmt.Errorf("cluster heartbeat update is unavailable")
	}
	return s.persistClusterHeartbeat(ctx, updater, node, nodeID)
}

func (s *Server) persistClusterHeartbeat(ctx context.Context, updater clusterNodeHeartbeatUpdater, node store.ClusterNode, nodeID string) error {
	updated, err := updater.UpdateClusterNodeHeartbeat(ctx, node)
	if err != nil {
		return fmt.Errorf("write cluster heartbeat: %w", err)
	}
	if !updated {
		if s.Scheduler != nil {
			s.Scheduler.Stop()
		}
		return s.handlePrunedLocalClusterNode(nodeID)
	}
	return nil
}

func (s *Server) clusterHeartbeatInfo(ctx context.Context) map[string]any {
	info := make(map[string]any)
	metrics.CollectSystemMetrics(s.DataDir)
	if body, err := metrics.ExportPrometheus(); err == nil {
		parser := expfmt.NewTextParser(model.UTF8Validation)
		families, parseErr := parser.TextToMetricFamilies(bytes.NewBufferString(body))
		if parseErr == nil {
			for source, destination := range map[string]string{
				"casspeed_system_cpu_usage_percent":  "cpu_percent",
				"casspeed_system_memory_used_bytes":  "memory_used_bytes",
				"casspeed_system_memory_total_bytes": "memory_total_bytes",
				"casspeed_system_disk_used_bytes":    "disk_used_bytes",
				"casspeed_system_disk_total_bytes":   "disk_total_bytes",
			} {
				family := families[source]
				if family == nil || len(family.Metric) == 0 || family.Metric[0].Gauge == nil {
					continue
				}
				info[destination] = family.Metric[0].Gauge.GetValue()
			}
		}
	}
	if pinger, ok := s.Store.(interface{ Ping(context.Context) error }); ok {
		started := time.Now()
		databaseStatus := "healthy"
		if err := pinger.Ping(ctx); err != nil {
			databaseStatus = "unavailable"
		}
		info["database"] = map[string]any{"status": databaseStatus, "latency_ms": time.Since(started).Milliseconds()}
	} else {
		info["database"] = map[string]any{"status": "unavailable", "latency_ms": nil}
	}
	torState := s.currentTorState()
	torStatus := "disabled"
	var onionAddress any
	if torState.Enabled {
		torStatus = "unavailable"
		if torState.Running {
			torStatus = "enabled"
			if torState.Hostname != "" {
				onionAddress = torState.Hostname
			}
		}
	}
	info["tor"] = map[string]any{"status": torStatus, "onion_address": onionAddress}
	return info
}

func (s *Server) cleanupLearnedOrigins(ctx context.Context) error {
	if s == nil || s.Store == nil {
		return nil
	}
	origins, ok := s.Store.(store.LearnedOriginStore)
	if !ok {
		return fmt.Errorf("learned-origin storage is unavailable")
	}
	return origins.DeleteExpiredLearnedOrigins(ctx, time.Now().UTC())
}
