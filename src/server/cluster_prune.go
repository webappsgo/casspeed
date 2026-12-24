package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/server/store"
)

type clusterPrimaryRecord struct {
	NodeID string `json:"node_id"`
	Epoch  int64  `json:"epoch"`
}

func readClusterPrimary(ctx context.Context, state store.ClusterStateStore) (string, clusterPrimaryRecord, error) {
	encoded, err := state.GetClusterState(ctx, "cluster.primary")
	if err != nil {
		return "", clusterPrimaryRecord{}, err
	}
	if encoded != "" {
		var record clusterPrimaryRecord
		if err := json.Unmarshal([]byte(encoded), &record); err != nil || !validClusterNodeID(record.NodeID) || record.Epoch < 1 {
			return "", clusterPrimaryRecord{}, errors.New("stored cluster primary record is invalid")
		}
		return encoded, record, nil
	}
	return "", clusterPrimaryRecord{}, nil
}

func encodeClusterPrimary(record clusterPrimaryRecord) (string, error) {
	encoded, err := json.Marshal(record)
	return string(encoded), err
}

func (s *Server) pruneClusterNodes(ctx context.Context) error {
	shared, ok := s.Store.(store.SharedClusterNodeStore)
	if !ok || !shared.IsSharedClusterStore() {
		return nil
	}
	state, ok := s.Store.(store.ClusterStateStore)
	if !ok {
		return errors.New("cluster state storage is unavailable")
	}
	pruner, ok := s.Store.(store.ClusterNodeRevocationStore)
	if !ok {
		return errors.New("cluster node cleanup storage is unavailable")
	}
	primaryID, err := s.currentClusterPrimaryID(ctx, state, shared)
	if err != nil {
		return err
	}
	if primaryID == "" || primaryID != s.localClusterNodeID() {
		return nil
	}
	threshold := time.Hour
	if s.Config != nil && strings.TrimSpace(s.Config.Server.Cluster.PruneAfter) != "" {
		threshold, err = time.ParseDuration(strings.TrimSpace(s.Config.Server.Cluster.PruneAfter))
		if err != nil {
			return fmt.Errorf("invalid server.cluster.prune_after: %w", err)
		}
	}
	if threshold == 0 {
		return nil
	}
	if threshold < time.Minute {
		return errors.New("server.cluster.prune_after must be 0 or at least 1m")
	}
	now := time.Now().UTC()
	nodes, err := shared.ListClusterNodes(ctx, now)
	if err != nil {
		return fmt.Errorf("list cluster nodes for pruning: %w", err)
	}
	cutoff := now.Add(-threshold)
	for _, node := range nodes {
		if node.ID == primaryID || !node.LastHeartbeat.Before(cutoff) {
			continue
		}
		removed, err := pruner.PruneClusterNodeWithRevocations(ctx, node.ID, cutoff, now)
		if err != nil {
			return fmt.Errorf("prune cluster node %s: %w", node.ID, err)
		}
		if !removed {
			continue
		}
		if s.Logger != nil {
			if err := s.Logger.AuditLogError("cluster.node_pruned", map[string]interface{}{"node_id": node.ID, "last_heartbeat": node.LastHeartbeat.UTC().Format(time.RFC3339Nano), "threshold": threshold.String()}); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Server) localClusterNodeID() string {
	if s.Config != nil && validClusterNodeID(strings.TrimSpace(s.Config.Server.Cluster.NodeID)) {
		return strings.TrimSpace(s.Config.Server.Cluster.NodeID)
	}
	hostname, err := os.Hostname()
	if err != nil || strings.TrimSpace(hostname) == "" {
		return ""
	}
	id, _ := defaultClusterNodeID(strings.ToLower(strings.TrimSpace(hostname)))
	return id
}

func (s *Server) currentClusterPrimaryID(ctx context.Context, state store.ClusterStateStore, shared store.SharedClusterNodeStore) (string, error) {
	for attempt := 0; attempt < 5; attempt++ {
		encodedRecord, record, err := readClusterPrimary(ctx, state)
		if err != nil {
			return "", err
		}
		recordedPrimaryID := record.NodeID
		nodes, err := shared.ListClusterNodes(ctx, time.Now().UTC())
		if err != nil {
			return "", err
		}
		healthy := make([]string, 0, len(nodes))
		recordedHealthy := false
		for _, node := range nodes {
			if node.Status != "healthy" {
				continue
			}
			healthy = append(healthy, node.ID)
			if node.ID == recordedPrimaryID {
				recordedHealthy = true
			}
		}
		if recordedHealthy {
			return recordedPrimaryID, nil
		}
		if len(healthy) == 0 {
			return "", nil
		}
		sort.Strings(healthy)
		electedPrimaryID := healthy[0]
		nextEncoded, err := encodeClusterPrimary(clusterPrimaryRecord{NodeID: electedPrimaryID, Epoch: record.Epoch + 1})
		if err != nil {
			return "", fmt.Errorf("encode cluster primary election: %w", err)
		}
		updated, err := state.CompareAndSwapClusterState(ctx, "cluster.primary", encodedRecord, nextEncoded, nil)
		if err != nil {
			return "", fmt.Errorf("persist cluster primary election: %w", err)
		}
		if updated {
			return electedPrimaryID, nil
		}
	}
	return "", errors.New("cluster primary election changed repeatedly")
}

func (s *Server) handlePrunedLocalClusterNode(nodeID string) error {
	s.clusterRemoved.Store(true)
	if s.SecurityReports != nil {
		s.SecurityReports.ClearClusterSecrets()
	}
	if s.SecurityKeypair != nil {
		s.SecurityKeypair.ClearClusterSecrets()
	}
	s.encryptionKeyMu.Lock()
	for i := range s.encryptionKey {
		s.encryptionKey[i] = 0
	}
	for i := range s.previousEncryptionKey {
		s.previousEncryptionKey[i] = 0
	}
	s.encryptionKey, s.previousEncryptionKey = nil, nil
	s.previousEncryptionKeyUntil = time.Time{}
	s.encryptionKeyMu.Unlock()
	if err := config.RemoveClusterConnectionSecrets(s.SecretsPath, s.ConfigPath); err != nil {
		return fmt.Errorf("clear pruned node secrets: %w", err)
	}
	privateKey := filepath.Join(filepath.Dir(s.ConfigPath), "security", "pgp.priv.asc.enc")
	if err := os.Remove(privateKey); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove pruned node key material: %w", err)
	}
	if s.Logger != nil {
		if err := s.Logger.AuditLogError("cluster.removed_self_cleanup", map[string]interface{}{"node_id": nodeID, "reason": "automatic_prune"}); err != nil {
			return err
		}
	}
	key := strings.TrimSpace(os.Getenv("CLUSTER_API_KEY"))
	if strings.TrimSpace(os.Getenv("CLUSTER_API_SERVER")) != "" && validClusterAPIKeyFormat(key) && s.clusterJoinPending.CompareAndSwap(false, true) {
		go s.runClusterAutomation(context.Background())
	}
	return nil
}
