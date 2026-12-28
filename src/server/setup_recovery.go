package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/admin"
	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/server/store"
)

const (
	setupRecoveryMarkerKey = "recovery.marker"
	setupRecoveryClaimKey  = "recovery.claim"
)

type clusterSetupRecoveryMarker struct {
	Scope           string `json:"scope"`
	Hash            string `json:"hash"`
	ReplacesRestore bool   `json:"replaces_restore"`
}

type clusterSetupRecoveryClaim struct {
	RequestID string `json:"request_id"`
	ClaimedAt int64  `json:"claimed_at"`
}

func (s *Server) clusterSetupRecoveryEnabled() bool {
	if s == nil || s.Config == nil {
		return false
	}
	return strings.TrimSpace(s.Config.Server.Cluster.NodeID) != "" || s.Config.Server.Cache.Cluster
}

func (s *Server) markRestoreRecoveryPending(ctx context.Context) error {
	if !s.clusterSetupRecoveryEnabled() {
		_, err := admin.CreateSetupRecoveryToken(filepath.Join(filepath.Dir(s.ConfigPath), "setup_token.txt"), "restore")
		return err
	}
	database := s.Store
	var closeDatabase func() error
	if s.Config != nil {
		databaseConfig := s.Config.Server.Database
		switch config.NormalizeDatabaseDriver(databaseConfig.Driver) {
		case "postgres":
			databaseConfig.Driver = "postgres"
			opened, err := store.NewPostgresStoreFromConfig(databaseConfig)
			if err != nil {
				return err
			}
			database, closeDatabase = opened, opened.Close
		case "mysql":
			databaseConfig.Driver = "mysql"
			opened, err := store.NewMySQLStoreFromConfig(databaseConfig)
			if err != nil {
				return err
			}
			database, closeDatabase = opened, opened.Close
		case "mssql":
			databaseConfig.Driver = "mssql"
			opened, err := store.NewMSSQLStoreFromConfig(databaseConfig)
			if err != nil {
				return err
			}
			database, closeDatabase = opened, opened.Close
		case "libsql":
			databaseConfig.Driver = "libsql"
			opened, err := store.NewLibSQLStoreFromConfig(databaseConfig)
			if err != nil {
				return err
			}
			database, closeDatabase = opened, opened.Close
		}
	}
	if closeDatabase != nil {
		defer func() { _ = closeDatabase() }()
	}
	stateStore, ok := database.(store.ClusterStateStore)
	if !ok {
		return errors.New("shared setup recovery state is unavailable")
	}
	token, err := admin.GenerateSetupToken()
	if err != nil {
		return err
	}
	hash := sha256.Sum256([]byte(token))
	encoded, err := json.Marshal(clusterSetupRecoveryMarker{Scope: "restore", Hash: hex.EncodeToString(hash[:])})
	if err != nil {
		return err
	}
	previous, err := stateStore.GetClusterState(ctx, setupRecoveryMarkerKey)
	if err != nil {
		return err
	}
	won, err := stateStore.CompareAndSwapClusterState(ctx, setupRecoveryMarkerKey, previous, string(encoded), nil)
	if err != nil {
		return err
	}
	if !won {
		return errors.New("shared setup recovery marker changed during restore")
	}
	admin.SetExternalSetupRecoveryState(admin.SetupRecoveryState{Scope: "restore", Hash: hash[:]}, true)
	return nil
}

func (s *Server) validateFirstRunSetupToken(ctx context.Context, token string) bool {
	if _, recoveryPending := admin.CurrentSetupRecoveryState(); recoveryPending {
		return admin.ValidateSetupToken(token)
	}
	if s == nil || s.Config == nil {
		return admin.ValidateSetupToken(token)
	}
	switch config.NormalizeDatabaseDriver(s.Config.Server.Database.Driver) {
	case "postgres", "mysql", "mssql", "libsql":
		stateStore, ok := s.Store.(admin.SharedSetupTokenStore)
		if !ok {
			return false
		}
		encoded, err := stateStore.GetClusterState(ctx, admin.SharedSetupTokenKey)
		if err != nil || encoded == "" {
			admin.SetExternalSetupTokenHash(nil, false)
			return false
		}
		hash, err := hex.DecodeString(encoded)
		if err != nil || len(hash) != 32 || strings.ToLower(encoded) != encoded {
			admin.SetExternalSetupTokenHash(nil, false)
			return false
		}
		admin.SetExternalSetupTokenHash(hash, true)
	}
	return admin.ValidateSetupToken(token)
}

func (s *Server) refreshSetupRecoveryState(ctx context.Context) error {
	if !s.clusterSetupRecoveryEnabled() {
		return nil
	}
	stateStore, ok := s.Store.(store.ClusterStateStore)
	if !ok {
		return errors.New("shared setup recovery state is unavailable")
	}
	encoded, err := stateStore.GetClusterState(ctx, setupRecoveryMarkerKey)
	if err != nil {
		return err
	}
	if encoded == "" {
		admin.SetExternalSetupRecoveryState(admin.SetupRecoveryState{}, false)
		return nil
	}
	var marker clusterSetupRecoveryMarker
	if err := json.Unmarshal([]byte(encoded), &marker); err != nil || (marker.Scope != "restore" && marker.Scope != "credentials") {
		return errors.New("shared setup recovery marker is invalid")
	}
	hash, err := hex.DecodeString(marker.Hash)
	if err != nil || len(hash) != 32 {
		return errors.New("shared setup recovery marker is invalid")
	}
	admin.SetExternalSetupRecoveryState(admin.SetupRecoveryState{Scope: marker.Scope, Hash: hash, ReplacesRestore: marker.ReplacesRestore}, true)
	return nil
}

func (s *Server) deleteSharedFirstRunSetupToken(ctx context.Context, stateStore admin.SharedSetupTokenDeleteStore) error {
	for attempt := 0; attempt < 4; attempt++ {
		current, err := stateStore.GetClusterState(ctx, admin.SharedSetupTokenKey)
		if err != nil {
			return err
		}
		if current == "" {
			admin.SetExternalSetupTokenHash(nil, false)
			return nil
		}
		deleted, err := stateStore.DeleteClusterState(ctx, admin.SharedSetupTokenKey, current, nil)
		if err != nil {
			return err
		}
		if deleted {
			admin.SetExternalSetupTokenHash(nil, false)
			return nil
		}
	}
	return errors.New("shared setup token changed during completion")
}

func (s *Server) claimSetupRecovery(ctx context.Context) (func() error, error) {
	if !s.clusterSetupRecoveryEnabled() {
		return func() error { return nil }, nil
	}
	stateStore, ok := s.Store.(store.ClusterStateStore)
	if !ok {
		return nil, errors.New("shared setup recovery state is unavailable")
	}
	deleter, ok := s.Store.(store.ClusterStateDeleter)
	if !ok {
		return nil, errors.New("shared setup recovery claim deletion is unavailable")
	}
	var requestID [16]byte
	if _, err := rand.Read(requestID[:]); err != nil {
		return nil, err
	}
	claim := clusterSetupRecoveryClaim{RequestID: hex.EncodeToString(requestID[:]), ClaimedAt: time.Now().UTC().Unix()}
	encodedClaim, err := json.Marshal(claim)
	if err != nil {
		return nil, err
	}
	claimValue := string(encodedClaim)
	current, err := stateStore.GetClusterState(ctx, setupRecoveryClaimKey)
	if err != nil {
		return nil, err
	}
	expected := ""
	if current != "" {
		var old clusterSetupRecoveryClaim
		if json.Unmarshal([]byte(current), &old) != nil || old.ClaimedAt <= 0 {
			return nil, errors.New("shared setup recovery claim is invalid")
		}
		if time.Since(time.Unix(old.ClaimedAt, 0)) <= 60*time.Second {
			return nil, errors.New("setup recovery is already in progress")
		}
		expected = current
	}
	won, err := stateStore.CompareAndSwapClusterState(ctx, setupRecoveryClaimKey, expected, claimValue, nil)
	if err != nil {
		return nil, err
	}
	if !won {
		return nil, errors.New("setup recovery is already in progress")
	}
	return func() error {
		deleted, err := deleter.DeleteClusterState(context.Background(), setupRecoveryClaimKey, claimValue, nil)
		if err != nil {
			return err
		}
		if !deleted {
			return errors.New("shared setup recovery claim changed before release")
		}
		return nil
	}, nil
}

func (s *Server) clearSetupRecoveryMarker(ctx context.Context, expected admin.SetupRecoveryState) error {
	if !s.clusterSetupRecoveryEnabled() {
		return admin.ClearSetupRecoveryMarker(expected)
	}
	stateStore, ok := s.Store.(store.ClusterStateStore)
	deleter, canDelete := s.Store.(store.ClusterStateDeleter)
	if !ok || !canDelete {
		return errors.New("shared setup recovery state deletion is unavailable")
	}
	encoded, err := stateStore.GetClusterState(ctx, setupRecoveryMarkerKey)
	if err != nil {
		return err
	}
	var marker clusterSetupRecoveryMarker
	if json.Unmarshal([]byte(encoded), &marker) != nil || marker.Scope != expected.Scope || marker.Hash != hex.EncodeToString(expected.Hash) || marker.ReplacesRestore != expected.ReplacesRestore {
		return fmt.Errorf("shared setup recovery marker changed during recovery")
	}
	deleted, err := deleter.DeleteClusterState(ctx, setupRecoveryMarkerKey, encoded, nil)
	if err != nil {
		return err
	}
	if !deleted {
		return fmt.Errorf("shared setup recovery marker changed during recovery")
	}
	admin.ClearExternalSetupRecoveryState()
	return nil
}
