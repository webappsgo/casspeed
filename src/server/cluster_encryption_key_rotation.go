package server

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/casapps/casspeed/src/server/store"
)

const clusterEncryptionKeyPollInterval = 30 * time.Second

func convergeSharedEncryptionKeyRotation(ctx context.Context, st store.Store, secretsPath, dataDir string) ([]byte, time.Time, error) {
	shared, ok := st.(store.SharedClusterNodeStore)
	if !ok || !shared.IsSharedClusterStore() {
		return nil, time.Time{}, nil
	}
	clusterStore, ok := st.(store.ClusterEncryptionKeyRotationStore)
	if !ok {
		return nil, time.Time{}, errors.New("shared database does not support cluster encryption-key propagation")
	}
	publication, err := clusterStore.GetClusterEncryptionKeyRotation(ctx)
	if err != nil || publication == nil {
		return nil, time.Time{}, err
	}
	active, err := readEncryptionKeyFile(secretsPath)
	if err != nil {
		return nil, time.Time{}, err
	}
	if active.version > publication.CurrentVersion {
		return nil, time.Time{}, errors.New("local encryption-key version is ahead of the shared cluster version")
	}
	if active.version == publication.CurrentVersion && (publication.WrappedPreviousKey == "" || !publication.PreviousUntil.After(time.Now())) {
		return nil, time.Time{}, nil
	}
	if publication.WrappedPreviousKey == "" || !publication.PreviousUntil.After(time.Now()) {
		return nil, time.Time{}, errors.New("local encryption-key version is stale beyond the shared grace window")
	}
	secretStore, ok := st.(interface {
		GetOrCreateAppSecret(context.Context, string) ([]byte, error)
	})
	if !ok {
		return nil, time.Time{}, errors.New("shared database does not provide the cluster installation secret")
	}
	installationSecret, err := secretStore.GetOrCreateAppSecret(ctx, "installation_secret")
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("load cluster installation secret: %w", err)
	}
	newKey, err := unwrapPreviousEncryptionKey(publication.WrappedCurrentKey, installationSecret)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("decrypt shared encryption key version %d: %w", publication.CurrentVersion, err)
	}
	previous, err := unwrapPreviousEncryptionKey(publication.WrappedPreviousKey, newKey)
	if err != nil {
		return nil, time.Time{}, errors.New("shared previous encryption key is invalid")
	}
	if active.version < publication.CurrentVersion {
		if publication.CurrentVersion != active.version+1 || !equalBytes(previous, active.key) {
			return nil, time.Time{}, errors.New("shared previous encryption key does not match the local key")
		}
		if err := stageEncryptionKey(secretsPath, active.key, newKey, publication.CurrentVersion); err != nil {
			return nil, time.Time{}, err
		}
		if err := commitStagedEncryptionKey(secretsPath); err != nil {
			return nil, time.Time{}, err
		}
	} else if !equalBytes(active.key, newKey) {
		return nil, time.Time{}, errors.New("local and shared encryption-key versions have different keys")
	}
	rotationStore, ok := st.(store.EncryptionKeyRotationStore)
	if !ok {
		return nil, time.Time{}, errors.New("shared database does not support encryption-key data migration")
	}
	if err := reencryptEncryptionKeyData(ctx, rotationStore, secretsPath, dataDir, active.key, newKey); err != nil {
		return nil, time.Time{}, fmt.Errorf("migrate data after shared encryption-key rotation: %w", err)
	}
	return previous, publication.PreviousUntil, nil
}

func (s *Server) syncSharedEncryptionKeyRotation(ctx context.Context) error {
	if s == nil || s.Store == nil {
		return nil
	}
	secretsPath := s.SecretsPath
	if secretsPath == "" {
		secretsPath = filepath.Join(filepath.Dir(s.ConfigPath), "secrets.yml")
	}
	s.keyRotationMu.Lock()
	defer s.keyRotationMu.Unlock()
	previous, until, err := convergeSharedEncryptionKeyRotation(ctx, s.Store, secretsPath, s.DataDir)
	if err != nil {
		return err
	}
	if len(previous) == 32 {
		active, err := readEncryptionKeyFile(secretsPath)
		if err != nil {
			return err
		}
		s.setEncryptionKeys(active.key, previous, until)
		if s.SecurityReports != nil {
			s.SecurityReports.SetEncryptionKeys(active.key, previous, until)
		}
		if s.Config != nil {
			s.configMu.Lock()
			s.Config.Server.SSL.LetsEncrypt.DNSCredentials = nil
			if err := prepareACMEDNSCredentials(s.Config, filepath.Join(filepath.Dir(secretsPath), "server.yml"), active.key, previous); err != nil {
				s.configMu.Unlock()
				return err
			}
			s.configMu.Unlock()
		}
	}
	return nil
}

func (s *Server) startSharedEncryptionKeyRotationSync() {
	if s == nil {
		return
	}
	shared, ok := s.Store.(store.SharedClusterNodeStore)
	if !ok || !shared.IsSharedClusterStore() {
		return
	}
	if s.clusterEncryptionKeySyncCancel != nil {
		s.clusterEncryptionKeySyncCancel()
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.clusterEncryptionKeySyncCancel = cancel
	go func() {
		if err := s.syncSharedEncryptionKeyRotationOnce(ctx); err != nil {
			s.logClusterEncryptionKeySyncError(err)
		}
		ticker := time.NewTicker(clusterEncryptionKeyPollInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if err := s.syncSharedEncryptionKeyRotationOnce(ctx); err != nil {
					s.logClusterEncryptionKeySyncError(err)
				}
			}
		}
	}()
}

func (s *Server) syncSharedEncryptionKeyRotationOnce(parent context.Context) error {
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	return s.syncSharedEncryptionKeyRotation(ctx)
}

func (s *Server) logClusterEncryptionKeySyncError(err error) {
	if s.Logger != nil && s.Logger.Error != nil {
		s.Logger.Error.Printf("cluster encryption-key synchronization will retry: %v", err)
	}
}
