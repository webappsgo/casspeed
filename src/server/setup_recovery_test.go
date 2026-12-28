package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/admin"
	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/server/store"
)

type setupRecoveryStateStub struct {
	store.Store
	marker     string
	claim      string
	setupToken string
}

func TestMarkRestoreRecoveryPendingWritesLocalMarker(t *testing.T) {
	admin.SetSetupComplete(false)
	t.Cleanup(func() { admin.SetSetupComplete(false) })
	configPath := filepath.Join(t.TempDir(), "config", "server.yml")
	server := &Server{Config: config.Default(), ConfigPath: configPath}
	if err := server.markRestoreRecoveryPending(t.Context()); err != nil {
		t.Fatal(err)
	}
	state, err := admin.ReadSetupRecoveryState(filepath.Join(filepath.Dir(configPath), "setup_token.txt"))
	if err != nil || state.Scope != "restore" || len(state.Hash) != 32 {
		t.Fatalf("local restore recovery state = %#v, err=%v", state, err)
	}
}

func TestMarkRestoreRecoveryPendingWritesSharedMarker(t *testing.T) {
	admin.SetSetupComplete(false)
	t.Cleanup(func() { admin.SetSetupComplete(false); admin.ClearExternalSetupRecoveryState() })
	stub := &setupRecoveryStateStub{}
	server := &Server{Config: config.Default(), ConfigPath: filepath.Join(t.TempDir(), "server.yml"), Store: stub}
	server.Config.Server.Cluster.NodeID = "node-a"
	if err := server.markRestoreRecoveryPending(t.Context()); err != nil {
		t.Fatal(err)
	}
	var marker clusterSetupRecoveryMarker
	if err := json.Unmarshal([]byte(stub.marker), &marker); err != nil || marker.Scope != "restore" || marker.Hash == "" {
		t.Fatalf("shared restore recovery marker = %#v, err=%v", marker, err)
	}
	if state, pending := admin.CurrentSetupRecoveryState(); !pending || state.Scope != "restore" {
		t.Fatalf("loaded restore recovery state = %#v pending=%t", state, pending)
	}
}

func (stub *setupRecoveryStateStub) GetClusterState(_ context.Context, key string) (string, error) {
	switch key {
	case setupRecoveryMarkerKey:
		return stub.marker, nil
	case setupRecoveryClaimKey:
		return stub.claim, nil
	case admin.SharedSetupTokenKey:
		return stub.setupToken, nil
	default:
		return "", nil
	}
}

func (stub *setupRecoveryStateStub) SetClusterState(_ context.Context, key, value string, _ *string) error {
	switch key {
	case setupRecoveryMarkerKey:
		stub.marker = value
	case setupRecoveryClaimKey:
		stub.claim = value
	case admin.SharedSetupTokenKey:
		stub.setupToken = value
	}
	return nil
}

func (stub *setupRecoveryStateStub) CompareAndSwapClusterState(_ context.Context, key, expected, value string, _ *string) (bool, error) {
	current := stub.marker
	switch key {
	case setupRecoveryClaimKey:
		current = stub.claim
	case admin.SharedSetupTokenKey:
		current = stub.setupToken
	}
	if current != expected {
		return false, nil
	}
	switch key {
	case setupRecoveryMarkerKey:
		stub.marker = value
	case setupRecoveryClaimKey:
		stub.claim = value
	case admin.SharedSetupTokenKey:
		stub.setupToken = value
	default:
		return false, nil
	}
	return true, nil
}

func (stub *setupRecoveryStateStub) EnsureClusterID(context.Context) (string, error) {
	return "cluster-test", nil
}

func (stub *setupRecoveryStateStub) DeleteClusterState(_ context.Context, key, expected string, _ *string) (bool, error) {
	if key == setupRecoveryClaimKey && stub.claim == expected {
		stub.claim = ""
		return true, nil
	}
	if key == admin.SharedSetupTokenKey && stub.setupToken == expected {
		stub.setupToken = ""
		return true, nil
	}
	if key != setupRecoveryMarkerKey || stub.marker != expected {
		return false, nil
	}
	return false, errors.New("simulated marker delete failure")
}

func TestSharedSetupTokenRotationRefreshesSiblingServerState(t *testing.T) {
	admin.SetSetupComplete(false)
	admin.SetExternalSetupTokenHash(nil, false)
	t.Cleanup(func() {
		admin.SetSetupComplete(false)
		admin.SetExternalSetupTokenHash(nil, false)
	})
	state := &setupRecoveryStateStub{}
	first, created, err := admin.InitializeSharedSetupToken(context.Background(), state, false)
	if err != nil || !created {
		t.Fatalf("initialize first-run token = created %t, err=%v", created, err)
	}
	cfg := config.Default()
	cfg.Server.Database.Driver = "postgres"
	sibling := &Server{Config: cfg, Store: state}
	if !sibling.validateFirstRunSetupToken(context.Background(), first) {
		t.Fatal("sibling node rejected the active shared setup token")
	}
	rotated, err := admin.RotateSharedSetupToken(context.Background(), state)
	if err != nil || rotated == first {
		t.Fatalf("rotate shared first-run token = %v", err)
	}
	staleHash := sha256.Sum256([]byte(first))
	admin.SetExternalSetupTokenHash(staleHash[:], true)
	if sibling.validateFirstRunSetupToken(context.Background(), first) {
		t.Fatal("sibling node accepted the rotated-away setup token")
	}
	if !sibling.validateFirstRunSetupToken(context.Background(), rotated) {
		t.Fatal("sibling node rejected the replacement shared setup token")
	}
}

func TestSharedFirstRunSetupTokenIsRemovedOnCompletion(t *testing.T) {
	admin.SetSetupComplete(false)
	admin.SetExternalSetupTokenHash(nil, false)
	t.Cleanup(func() {
		admin.SetSetupComplete(false)
		admin.SetExternalSetupTokenHash(nil, false)
	})
	stub := &setupRecoveryStateStub{}
	token, created, err := admin.InitializeSharedSetupToken(context.Background(), stub, false)
	if err != nil || !created || !admin.ValidateSetupToken(token) {
		t.Fatalf("initialize shared setup token = (%t, %v), token_valid=%t", created, err, admin.ValidateSetupToken(token))
	}
	server := &Server{Store: stub}
	if err := server.deleteSharedFirstRunSetupToken(context.Background(), stub); err != nil {
		t.Fatal(err)
	}
	if stub.setupToken != "" || admin.ValidateSetupToken(token) {
		t.Fatal("completed shared setup retained a valid first-run token")
	}
}

func TestClusterSetupRecoveryClaimSerializesAndCanReplaceStaleClaim(t *testing.T) {
	stub := &setupRecoveryStateStub{}
	server := &Server{Config: config.Default(), Store: stub}
	server.Config.Server.Cluster.NodeID = "node-a"
	release, err := server.claimSetupRecovery(context.Background())
	if err != nil || stub.claim == "" {
		t.Fatalf("first recovery claim = %q, err=%v", stub.claim, err)
	}
	if _, err := server.claimSetupRecovery(context.Background()); err == nil {
		t.Fatal("concurrent setup recovery claim succeeded")
	}
	if err := release(); err != nil || stub.claim != "" {
		t.Fatalf("recovery claim release = %q, err=%v", stub.claim, err)
	}
	stale, err := json.Marshal(clusterSetupRecoveryClaim{RequestID: "stale", ClaimedAt: time.Now().Add(-61 * time.Second).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	stub.claim = string(stale)
	newRelease, err := server.claimSetupRecovery(context.Background())
	if err != nil || stub.claim == string(stale) {
		t.Fatalf("stale claim takeover = %q, err=%v", stub.claim, err)
	}
	if err := newRelease(); err != nil {
		t.Fatal(err)
	}
}

func TestClusterSetupRecoveryMarkerClearFailurePreservesMarker(t *testing.T) {
	hash := make([]byte, 32)
	for index := range hash {
		hash[index] = byte(index + 1)
	}
	marker, err := json.Marshal(clusterSetupRecoveryMarker{Scope: "credentials", Hash: hex.EncodeToString(hash), ReplacesRestore: true})
	if err != nil {
		t.Fatal(err)
	}
	stub := &setupRecoveryStateStub{marker: string(marker)}
	admin.SetExternalSetupRecoveryState(admin.SetupRecoveryState{Scope: "credentials", Hash: hash, ReplacesRestore: true}, true)
	t.Cleanup(func() { admin.ClearExternalSetupRecoveryState() })
	server := &Server{Config: config.Default(), Store: stub}
	server.Config.Server.Cluster.NodeID = "node-a"
	if err := server.clearSetupRecoveryMarker(context.Background(), admin.SetupRecoveryState{Scope: "credentials", Hash: hash, ReplacesRestore: true}); err == nil {
		t.Fatal("marker clear succeeded after simulated shared-state failure")
	}
	if current, pending := admin.CurrentSetupRecoveryState(); !pending || current.Scope != "credentials" || !current.ReplacesRestore {
		t.Fatalf("in-memory recovery marker changed after failed clear: %#v pending=%t", current, pending)
	}
	if stub.marker != string(marker) {
		t.Fatal("shared recovery marker changed after failed clear")
	}
}
