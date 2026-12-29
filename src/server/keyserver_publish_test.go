package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/backup"
	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/server/store"
)

func TestBackupRestorePreservesKeyserverPublishState(t *testing.T) {
	ctx := context.Background()
	db, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	configDir := t.TempDir()
	manager, err := NewSecurityKeypairManager(configDir, bytes.Repeat([]byte{6}, 32), "Project", "security@example.test", db)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	if _, err := manager.Generate(ctx, now); err != nil {
		t.Fatal(err)
	}
	calls := make(map[string]int)
	manager.keyserverPublisher = func(_ context.Context, host string, _ []byte) (int, error) {
		calls[host]++
		return http.StatusOK, nil
	}
	if err := manager.PublishKey(ctx, []string{"published.example"}, now); err != nil {
		t.Fatal(err)
	}
	backupDir := filepath.Join(t.TempDir(), "backups")
	service := backup.NewService(&backup.Config{BackupDir: backupDir, ProjectName: "casspeed", OptionalEncryption: true, DiskThreshold: 100})
	archive, err := service.CreateSnapshot([]backup.SnapshotSource{{ArchivePath: "config", SourcePath: configDir}}, now)
	if err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(configDir, "security", "keyservers.state")
	if err := writeKeyserverState(statePath, keyserverState{}); err != nil {
		t.Fatal(err)
	}
	if err := service.RestoreBackupToPaths(archive, "", map[string]string{"config": configDir}); err != nil {
		t.Fatal(err)
	}
	server := &Server{Config: config.Default(), SecurityKeypair: manager}
	server.Config.Web.Security.Keyservers = []string{"published.example", "new.example"}
	if err := server.reconcileKeyserverPublications(ctx); err != nil {
		t.Fatal(err)
	}
	if calls["published.example"] != 1 || calls["new.example"] != 1 {
		t.Fatalf("restore publication counts = %#v; existing hosts should be skipped and new hosts submitted", calls)
	}
}

func TestPublishKeyPersistsBackoffAndPublishedState(t *testing.T) {
	ctx := context.Background()
	db, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	configDir := t.TempDir()
	manager, err := NewSecurityKeypairManager(configDir, bytes.Repeat([]byte{7}, 32), "Project", "security@example.test", db)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	if _, err := manager.Generate(ctx, now); err != nil {
		t.Fatal(err)
	}
	calls := 0
	manager.keyserverPublisher = func(_ context.Context, host string, publicKey []byte) (int, error) {
		calls++
		if host != "keyserver.example" || len(publicKey) == 0 {
			t.Fatalf("publisher got host %q and %d public-key bytes", host, len(publicKey))
		}
		if calls == 1 {
			return http.StatusServiceUnavailable, nil
		}
		return http.StatusOK, nil
	}
	if err := manager.PublishKey(ctx, []string{"keyserver.example"}, now); err == nil {
		t.Fatal("transient failure was reported as success")
	}
	statePath := filepath.Join(configDir, "security", "keyservers.state")
	state, err := readKeyserverState(statePath)
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := manager.Metadata(ctx)
	if err != nil {
		t.Fatal(err)
	}
	record := state[metadata.Fingerprint]["keyserver.example"]
	if record.Attempts != 1 || record.NextAttempt == nil || !record.NextAttempt.Equal(now.Add(time.Minute)) {
		t.Fatalf("first retry state = %#v", record)
	}
	if err := manager.PublishKey(ctx, []string{"keyserver.example"}, now.Add(30*time.Second)); err != nil {
		t.Fatalf("not-yet-due publication failed: %v", err)
	}
	if calls != 1 {
		t.Fatalf("not-yet-due publication called sender %d times", calls)
	}
	if err := manager.PublishKey(ctx, []string{"keyserver.example"}, now.Add(time.Minute)); err != nil {
		t.Fatalf("due publication failed: %v", err)
	}
	if calls != 2 {
		t.Fatalf("due publication called sender %d times", calls)
	}
	state, err = readKeyserverState(statePath)
	if err != nil {
		t.Fatal(err)
	}
	record = state[metadata.Fingerprint]["keyserver.example"]
	if record.PublishedAt == nil || record.NextAttempt != nil || record.Attempts != 2 {
		t.Fatalf("published state = %#v", record)
	}
	updatedMetadata, err := manager.Metadata(ctx)
	if err != nil || !strings.Contains(updatedMetadata.KeyserversPublished, "keyserver.example") {
		t.Fatalf("published keyserver metadata = %#v, %v", updatedMetadata, err)
	}
	stateInfo, err := os.Stat(statePath)
	if err != nil || stateInfo.Mode().Perm() != 0600 {
		t.Fatalf("state file mode = %v, %v", stateInfo, err)
	}
	if err := manager.PublishKey(ctx, []string{"keyserver.example"}, now.Add(24*time.Hour)); err != nil {
		t.Fatalf("already-published key submission failed: %v", err)
	}
	if calls != 2 {
		t.Fatalf("already-published key was submitted again %d times", calls-2)
	}
}

func TestClusterKeyserverStateUsesSharedCASAndResetsForNewFingerprint(t *testing.T) {
	ctx := context.Background()
	db, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	configDir := t.TempDir()
	manager, err := NewSecurityKeypairManager(configDir, bytes.Repeat([]byte{5}, 32), "Project", "security@example.test", db)
	if err != nil {
		t.Fatal(err)
	}
	clusterState := &keyserverStateStub{}
	manager.SetClusterStateStore(clusterState)
	now := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	metadata, err := manager.Generate(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	manager.keyserverPublisher = func(context.Context, string, []byte) (int, error) {
		calls++
		return http.StatusOK, nil
	}
	if err := manager.PublishKey(ctx, []string{"first.example", "second.example"}, now); err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(configDir, "security", "keyservers.state")
	if _, err := os.Stat(statePath); !os.IsNotExist(err) {
		t.Fatalf("cluster node created keyserver state file: %v", err)
	}
	raw := clusterState.value
	state := keyserverState{}
	if err := json.Unmarshal([]byte(raw), &state); err != nil {
		t.Fatalf("decode shared keyserver state: %v", err)
	}
	if len(state) != 1 || state[metadata.Fingerprint]["first.example"].PublishedAt == nil || state[metadata.Fingerprint]["second.example"].PublishedAt == nil {
		t.Fatalf("shared keyserver state = %#v", state)
	}
	if _, err := manager.Rotate(ctx, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := manager.PublishKey(ctx, []string{"first.example"}, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	raw = clusterState.value
	state = keyserverState{}
	if err := json.Unmarshal([]byte(raw), &state); err != nil {
		t.Fatalf("decode rotated shared keyserver state: %v", err)
	}
	rotated, err := manager.Metadata(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(state) != 1 || state[rotated.Fingerprint]["first.example"].PublishedAt == nil || calls != 3 {
		t.Fatalf("rotated shared state = %#v; calls = %d", state, calls)
	}
}

type keyserverStateStub struct {
	value string
}

func (s *keyserverStateStub) GetClusterState(context.Context, string) (string, error) {
	return s.value, nil
}

func (s *keyserverStateStub) SetClusterState(_ context.Context, _, value string, _ *string) error {
	s.value = value
	return nil
}

func (s *keyserverStateStub) CompareAndSwapClusterState(_ context.Context, _, expected, value string, _ *string) (bool, error) {
	if s.value != expected {
		return false, nil
	}
	s.value = value
	return true, nil
}

func (*keyserverStateStub) EnsureClusterID(context.Context) (string, error) {
	return "cluster-test", nil
}

func TestPublishKeyMakesClientErrorsPermanent(t *testing.T) {
	ctx := context.Background()
	db, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	configDir := t.TempDir()
	manager, err := NewSecurityKeypairManager(configDir, bytes.Repeat([]byte{8}, 32), "Project", "security@example.test", db)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if _, err := manager.Generate(ctx, now); err != nil {
		t.Fatal(err)
	}
	calls := 0
	manager.keyserverPublisher = func(context.Context, string, []byte) (int, error) {
		calls++
		return http.StatusBadRequest, nil
	}
	if err := manager.PublishKey(ctx, []string{"keyserver.example"}, now); err == nil {
		t.Fatal("permanent client error was reported as success")
	}
	if err := manager.PublishKey(ctx, []string{"keyserver.example"}, now.Add(24*time.Hour)); err != nil {
		t.Fatalf("permanent failure retry should be skipped: %v", err)
	}
	if calls != 1 {
		t.Fatalf("permanent failure was submitted %d times", calls)
	}
	state, err := readKeyserverState(filepath.Join(configDir, "security", "keyservers.state"))
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := manager.Metadata(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if record := state[metadata.Fingerprint]["keyserver.example"]; !record.Permanent || record.NextAttempt != nil {
		t.Fatalf("permanent error state = %#v", record)
	}
}

func TestPublishKeyStopsAfterEightAttempts(t *testing.T) {
	ctx := context.Background()
	db, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	configDir := t.TempDir()
	manager, err := NewSecurityKeypairManager(configDir, bytes.Repeat([]byte{9}, 32), "Project", "security@example.test", db)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if _, err := manager.Generate(ctx, now); err != nil {
		t.Fatal(err)
	}
	calls := 0
	manager.keyserverPublisher = func(context.Context, string, []byte) (int, error) {
		calls++
		return http.StatusServiceUnavailable, nil
	}
	current := now
	for attempt := 1; attempt <= keyserverMaxAttempts; attempt++ {
		if err := manager.PublishKey(ctx, []string{"keyserver.example"}, current); err == nil {
			t.Fatalf("attempt %d succeeded unexpectedly", attempt)
		}
		state, err := readKeyserverState(filepath.Join(configDir, "security", "keyservers.state"))
		if err != nil {
			t.Fatal(err)
		}
		metadata, err := manager.Metadata(ctx)
		if err != nil {
			t.Fatal(err)
		}
		record := state[metadata.Fingerprint]["keyserver.example"]
		if record.Attempts != attempt {
			t.Fatalf("attempt count = %d, want %d", record.Attempts, attempt)
		}
		if attempt == keyserverMaxAttempts {
			if record.NextAttempt != nil {
				t.Fatalf("final attempt has next retry %v", record.NextAttempt)
			}
			continue
		}
		if record.NextAttempt == nil {
			t.Fatalf("attempt %d did not persist a next retry", attempt)
		}
		current = *record.NextAttempt
	}
	if err := manager.PublishKey(ctx, []string{"keyserver.example"}, current.Add(24*time.Hour)); err != nil {
		t.Fatalf("exhausted publication should be skipped: %v", err)
	}
	if calls != keyserverMaxAttempts {
		t.Fatalf("publisher called %d times, want %d", calls, keyserverMaxAttempts)
	}
	if got := keyserverRetryDelay(10); got != keyserverMaxBackoff {
		t.Fatalf("maximum retry delay = %s, want %s", got, keyserverMaxBackoff)
	}
}

func TestReadKeyserverStateRejectsMalformedContent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keyservers.state")
	if err := writeKeyserverState(path, keyserverState{"fingerprint": {"host": {Attempts: 2}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := readKeyserverState(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readKeyserverState(path); err == nil {
		t.Fatal("malformed keyserver state was accepted")
	}
}

func TestKeyserverDestinationMustBePublic(t *testing.T) {
	for _, raw := range []string{"127.0.0.1", "10.0.0.1", "169.254.169.254", "100.64.0.1", "192.0.2.1", "::1", "fd00::1", "fe80::1", "2001:db8::1"} {
		address := netip.MustParseAddr(raw)
		if isPublicUnicastAddress(address) {
			t.Errorf("non-public destination %s was accepted", raw)
		}
	}
	for _, raw := range []string{"8.8.8.8", "2606:4700:4700::1111"} {
		address := netip.MustParseAddr(raw)
		if !isPublicUnicastAddress(address) {
			t.Errorf("public destination %s was rejected", raw)
		}
	}
}
