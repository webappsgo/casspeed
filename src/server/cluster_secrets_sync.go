package server

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/server/store"
)

type clusterSecretsSnapshot struct {
	values   map[string]string
	versions map[string]int64
	version  int64
}

func initializeClusterSecrets(ctx context.Context, runtimeStore store.Store, secretsPath, nodeID string, key []byte) (*clusterSecretsSnapshot, bool, error) {
	cluster, ok := runtimeStore.(store.SharedClusterNodeStore)
	if !ok || !cluster.IsSharedClusterStore() {
		return nil, false, nil
	}
	secretStore, ok := runtimeStore.(store.ClusterSecretsStore)
	if !ok {
		return nil, false, errors.New("shared database does not support cluster secrets")
	}
	if len(key) != 32 {
		return nil, false, errors.New("cluster secrets encryption key is unavailable")
	}
	local, err := config.ReadClusterSecretValues(secretsPath)
	if err != nil {
		return nil, false, fmt.Errorf("read local cluster secrets: %w", err)
	}
	encrypted := make(map[string]string, len(local))
	for name, value := range local {
		encoded, err := config.EncryptClusterSecret(key, value)
		if err != nil {
			return nil, false, fmt.Errorf("encrypt cluster secret %s: %w", name, err)
		}
		encrypted[name] = encoded
	}
	seeded, err := secretStore.SeedClusterSecrets(ctx, encrypted, nodeID)
	if err != nil {
		return nil, false, fmt.Errorf("seed shared cluster secrets: %w", err)
	}
	entries, version, err := secretStore.ListClusterSecrets(ctx)
	if err != nil {
		return nil, false, fmt.Errorf("load shared cluster secrets: %w", err)
	}
	snapshot, err := decryptClusterSecretEntries(entries, version, key)
	if err != nil {
		return nil, false, err
	}
	changed := !clusterSecretMapsEqual(local, snapshot.values)
	if changed {
		if err := config.WriteClusterSecretValues(secretsPath, snapshot.values); err != nil {
			return nil, false, fmt.Errorf("write shared cluster secrets locally: %w", err)
		}
	}
	return snapshot, changed && !seeded, nil
}

func (s *Server) ReconcileSharedSecrets(ctx context.Context) error {
	if s == nil || s.Store == nil || s.Config == nil {
		return nil
	}
	s.configMu.RLock()
	secretsUnreadable := s.Config.Runtime.SecretsUnreadable
	s.configMu.RUnlock()
	if secretsUnreadable {
		return nil
	}
	changed, err := s.reconcileClusterSecrets(ctx)
	if err != nil {
		s.clusterSecretsDegraded.Store(true)
		return err
	}
	s.clusterSecretsDegraded.Store(false)
	if !changed {
		return nil
	}
	next, err := config.Load(s.ConfigPath)
	if err != nil {
		return fmt.Errorf("reload configuration after cluster secret synchronization: %w", err)
	}
	if err := next.Validate(); err != nil {
		return fmt.Errorf("validate configuration after cluster secret synchronization: %w", err)
	}
	return s.applyClusterSecretsConfig(next)
}

func (s *Server) runScheduledClusterSecretSync(ctx context.Context) error {
	return s.ReconcileSharedSecrets(ctx)
}

func (s *Server) reconcileClusterSecrets(ctx context.Context) (bool, error) {
	cluster, ok := s.Store.(store.SharedClusterNodeStore)
	if !ok || !cluster.IsSharedClusterStore() {
		return false, nil
	}
	secretStore, ok := s.Store.(store.ClusterSecretsStore)
	if !ok {
		return false, errors.New("shared database does not support cluster secrets")
	}
	key := s.currentEncryptionKey()
	if len(key) != 32 {
		return false, errors.New("cluster secrets encryption key is unavailable")
	}
	nodeID := clusterSecretsNodeID(s.Config.Server.Cluster.NodeID)
	s.clusterSecretsMu.Lock()
	defer s.clusterSecretsMu.Unlock()
	if !s.clusterSecretsInitialized {
		snapshot, changed, err := initializeClusterSecrets(ctx, s.Store, s.SecretsPath, nodeID, key)
		if err != nil {
			return false, err
		}
		if snapshot == nil {
			return false, nil
		}
		s.clusterSecretValues = snapshot.values
		s.clusterSecretVersions = snapshot.versions
		s.clusterSecretsVersion = snapshot.version
		s.clusterSecretsInitialized = true
		return changed, nil
	}
	local, err := config.ReadClusterSecretValues(s.SecretsPath)
	if err != nil {
		return false, fmt.Errorf("read local cluster secrets: %w", err)
	}
	changedKeys := make([]string, 0)
	for name, value := range local {
		if previous, exists := s.clusterSecretValues[name]; !exists || previous != value {
			changedKeys = append(changedKeys, name)
		}
	}
	for name := range s.clusterSecretValues {
		if _, exists := local[name]; !exists {
			changedKeys = append(changedKeys, name)
		}
	}
	conflicts := false
	for _, name := range changedKeys {
		previousVersion := s.clusterSecretVersions[name]
		value, exists := local[name]
		if !exists {
			_, err = secretStore.DeleteClusterSecret(ctx, name, previousVersion)
		} else {
			var encrypted string
			encrypted, err = config.EncryptClusterSecret(key, value)
			if err == nil {
				_, err = secretStore.CompareAndSwapClusterSecret(ctx, name, encrypted, previousVersion, nodeID)
			}
		}
		if errors.Is(err, store.ErrClusterSecretConflict) {
			conflicts = true
			if s.Logger != nil && s.Logger.Server != nil {
				s.Logger.Server.Printf("WARN: cluster secret update conflict for %s; the higher-version value will be applied", name)
			}
			continue
		}
		if err != nil {
			return false, fmt.Errorf("write shared cluster secret %s: %w", name, err)
		}
		if s.Logger != nil {
			s.Logger.AuditLog("config.secret_changed", map[string]interface{}{"key": name, "node_id": nodeID})
		}
	}
	entries, version, err := secretStore.ListClusterSecrets(ctx)
	if err != nil {
		return false, fmt.Errorf("poll shared cluster secrets: %w", err)
	}
	snapshot, err := decryptClusterSecretEntries(entries, version, key)
	if err != nil {
		return false, err
	}
	for name, currentVersion := range snapshot.versions {
		localVersion := s.clusterSecretVersions[name]
		if currentVersion > localVersion && s.Logger != nil {
			s.Logger.AuditLog("cluster.secret_version_drift", map[string]interface{}{"node_id": nodeID, "secret": name, "node_version": localVersion, "current_version": currentVersion, "version_delta": currentVersion - localVersion})
		}
	}
	if conflicts && s.Logger != nil && s.Logger.Audit != nil {
		s.Logger.AuditLog("config.secret_conflict_resolved", map[string]interface{}{"node_id": nodeID})
	}
	changed := !clusterSecretMapsEqual(local, snapshot.values)
	if changed {
		if err := config.WriteClusterSecretValues(s.SecretsPath, snapshot.values); err != nil {
			return false, fmt.Errorf("apply shared cluster secrets locally: %w", err)
		}
	}
	s.clusterSecretValues = snapshot.values
	s.clusterSecretVersions = snapshot.versions
	s.clusterSecretsVersion = snapshot.version
	return changed, nil
}

func (s *Server) applyClusterSecretsConfig(next *config.Config) error {
	if next == nil {
		return errors.New("configuration is unavailable")
	}
	s.configMu.RLock()
	runtime := s.Config.Runtime
	s.configMu.RUnlock()
	next.Runtime = runtime
	if _, err := s.ApplyConfigReload(next); err != nil {
		return err
	}
	return nil
}

func decryptClusterSecretEntries(entries []store.ClusterSecretEntry, version int64, key []byte) (*clusterSecretsSnapshot, error) {
	snapshot := &clusterSecretsSnapshot{values: make(map[string]string, len(entries)), versions: make(map[string]int64, len(entries)), version: version}
	for _, entry := range entries {
		if entry.Key == "server.security.encryption_key" {
			return nil, errors.New("cluster database contains a prohibited encryption-key row")
		}
		value, err := config.DecryptClusterSecret(key, entry.ValueEnc)
		if err != nil {
			return nil, fmt.Errorf("decrypt shared cluster secret %s: %w", entry.Key, err)
		}
		snapshot.values[entry.Key] = value
		snapshot.versions[entry.Key] = entry.Version
	}
	return snapshot, nil
}

func clusterSecretMapsEqual(left, right map[string]string) bool {
	if len(left) != len(right) {
		return false
	}
	for key, value := range left {
		if right[key] != value {
			return false
		}
	}
	return true
}

func clusterSecretsNodeID(value string) string {
	value = strings.TrimSpace(value)
	if validClusterNodeID(value) {
		return value
	}
	hostname, err := os.Hostname()
	if err != nil || strings.TrimSpace(hostname) == "" {
		hostname = "localhost"
	}
	if nodeID, err := defaultClusterNodeID(strings.ToLower(hostname)); err == nil {
		return nodeID
	}
	return "node:localhost"
}
