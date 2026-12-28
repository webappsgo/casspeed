package store

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestGetOrCreateAppSecretsAreStableAndRejectCorruption(t *testing.T) {
	database := newTestStore(t)
	ctx := context.Background()
	for _, name := range []string{"installation_secret", "cookie_signing_key", "csrf_token_secret"} {
		first, err := database.GetOrCreateAppSecret(ctx, name)
		if err != nil || len(first) != 32 {
			t.Fatalf("create %s: length=%d error=%v", name, len(first), err)
		}
		second, err := database.GetOrCreateAppSecret(ctx, name)
		if err != nil || string(first) != string(second) {
			t.Fatalf("%s changed across reads: first=%x second=%x error=%v", name, first, second, err)
		}
		var version int
		if err := database.db.QueryRowContext(ctx, `SELECT version FROM app_secrets WHERE name=?`, name).Scan(&version); err != nil || version != 1 {
			t.Fatalf("%s initial version=%d error=%v", name, version, err)
		}
	}
	if _, err := database.GetOrCreateAppSecret(ctx, "server.token"); err == nil {
		t.Fatal("unsupported secret name was accepted")
	}
	if _, err := database.db.ExecContext(ctx, `UPDATE app_secrets SET value='not-base64' WHERE name='cookie_signing_key'`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.GetOrCreateAppSecret(ctx, "cookie_signing_key"); err == nil {
		t.Fatal("corrupt stored secret was silently replaced")
	}
}

func TestInitializeAppSecretsCreatesAllMissingRowsAndPreservesExistingValues(t *testing.T) {
	database := newTestStore(t)
	ctx := context.Background()
	existing := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("e", 32)))
	if _, err := database.db.ExecContext(ctx, `INSERT INTO app_secrets(name,value,version,updated_at) VALUES(?,?,1,?)`, "installation_secret", existing, time.Now().UTC().Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	first, err := database.InitializeAppSecrets(ctx)
	if err != nil {
		t.Fatalf("InitializeAppSecrets: %v", err)
	}
	second, err := database.InitializeAppSecrets(ctx)
	if err != nil {
		t.Fatalf("InitializeAppSecrets again: %v", err)
	}
	for _, name := range generatedAppSecretNames {
		if len(first[name]) != 32 || string(first[name]) != string(second[name]) {
			t.Fatalf("%s was missing or changed across startup initialization", name)
		}
	}
	if encoded := base64.StdEncoding.EncodeToString(first["installation_secret"]); encoded != existing {
		t.Fatal("startup initialization replaced an existing installation secret")
	}
	var count int
	if err := database.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM app_secrets WHERE name IN ('installation_secret','cookie_signing_key','csrf_token_secret')`).Scan(&count); err != nil || count != len(generatedAppSecretNames) {
		t.Fatalf("initialized secret rows = %d, err=%v", count, err)
	}
}

func TestImportLegacyAppSecretsOnlyFillsMissingRows(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	existing := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("e", 32)))
	if _, err := store.db.ExecContext(ctx, `INSERT INTO app_secrets(name,value,version,updated_at) VALUES(?,?,1,?)`, "installation_secret", existing, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	replacement := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("r", 32)))
	values := map[string]string{
		"installation_secret":                replacement,
		"installation_secret_previous":       replacement,
		"installation_secret_previous_until": "2026-12-02T00:00:00Z",
	}
	if err := store.ImportLegacyAppSecrets(ctx, values); err != nil {
		t.Fatal(err)
	}
	var persisted string
	if err := store.db.QueryRowContext(ctx, `SELECT value FROM app_secrets WHERE name=?`, "installation_secret").Scan(&persisted); err != nil || persisted != existing {
		t.Fatalf("existing installation secret = %q, err=%v", persisted, err)
	}
	for name, want := range values {
		if name == "installation_secret" {
			continue
		}
		if err := store.db.QueryRowContext(ctx, `SELECT value FROM app_secrets WHERE name=?`, name).Scan(&persisted); err != nil || persisted != want {
			t.Fatalf("imported %s = %q, err=%v, want %q", name, persisted, err, want)
		}
	}
	if err := store.ImportLegacyAppSecrets(ctx, map[string]string{"unsupported": "value"}); err == nil {
		t.Fatal("unsupported legacy app secret was accepted")
	}
}

func TestBackupAppSecretInventoryAndRestorePolicies(t *testing.T) {
	database := newTestStore(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	want := []AppSecret{
		{Name: "encryption_key_previous", Value: "enc:v1:rotation", Version: 4, UpdatedAt: now},
		{Name: "installation_secret_previous_until", Value: "2026-12-31T00:00:00Z", Version: 1, UpdatedAt: now},
	}
	if _, err := database.RestoreAppSecrets(ctx, want, true); err != nil {
		t.Fatalf("restore SQLite inventory: %v", err)
	}
	got, err := database.ListAppSecrets(ctx)
	if err != nil || len(got) != len(want) || got[0].Name != want[0].Name || got[0].Value != want[0].Value || got[0].Version != want[0].Version {
		t.Fatalf("listed inventory = %#v, error=%v", got, err)
	}
	replacement := []AppSecret{{Name: "cookie_signing_key", Value: "replacement", Version: 2, UpdatedAt: now}}
	installed, err := database.RestoreAppSecrets(ctx, replacement, false)
	if err != nil || installed {
		t.Fatalf("remote-style restore installed=%t, error=%v; want preserve existing rows", installed, err)
	}
	got, err = database.ListAppSecrets(ctx)
	if err != nil || len(got) != len(want) {
		t.Fatalf("preserved inventory = %#v, error=%v", got, err)
	}
	if _, err := database.RestoreAppSecrets(ctx, replacement, true); err != nil {
		t.Fatalf("replace SQLite inventory: %v", err)
	}
	got, err = database.ListAppSecrets(ctx)
	if err != nil || len(got) != 1 || got[0].Name != replacement[0].Name {
		t.Fatalf("replaced inventory = %#v, error=%v", got, err)
	}
}

func TestConcurrentAppSecretInitializationReturnsOnePersistedValue(t *testing.T) {
	databasePath := filepath.Join(t.TempDir(), "users.db")
	firstStore, err := NewSQLiteStore(databasePath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = firstStore.Close() })
	secondStore, err := NewSQLiteStore(databasePath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = secondStore.Close() })
	const workers = 12
	results := make(chan []byte, workers)
	errorsFound := make(chan error, workers)
	var group sync.WaitGroup
	for worker := range workers {
		group.Add(1)
		go func(index int) {
			defer group.Done()
			store := firstStore
			if index%2 == 1 {
				store = secondStore
			}
			secret, err := store.GetOrCreateInstallationSecret(context.Background())
			if err != nil {
				errorsFound <- err
				return
			}
			results <- secret
		}(worker)
	}
	group.Wait()
	close(results)
	close(errorsFound)
	for err := range errorsFound {
		t.Fatal(err)
	}
	var first []byte
	for secret := range results {
		if len(secret) != 32 {
			t.Fatalf("concurrent secret length=%d", len(secret))
		}
		if first == nil {
			first = secret
		} else if string(first) != string(secret) {
			t.Fatal("concurrent initialization returned different secret values")
		}
	}
	var count int
	if err := firstStore.server().QueryRow(`SELECT COUNT(*) FROM app_secrets WHERE name='installation_secret'`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("persisted installation secret rows=%d error=%v", count, err)
	}
}

func TestClusterNodePersistenceUpdatesIdentityAndComputesHealth(t *testing.T) {
	database := newTestStore(t)
	ctx := context.Background()
	now := time.Date(2026, time.November, 27, 18, 0, 0, 0, time.UTC)
	healthy := ClusterNode{
		ID: "node-a", Hostname: "a.example.test", IPAddress: "10.0.0.2", PublicURL: "https://a.example.test",
		DisplayName: "A", Version: "1.2.3", CommitHash: "abc", LastHeartbeat: now.Add(-30 * time.Second),
		JoinedAt: now.Add(-2 * time.Hour), SystemInfo: `{"cpus":2}`, InstallationSecretVersion: 3,
		EncryptionKeyVersion: 4, CookieSigningKeyVersion: 5, CSRFTokenSecretVersion: 6,
		LearnedOriginsVersion: now.Add(-time.Minute),
	}
	if err := database.UpsertClusterNode(ctx, healthy); err != nil {
		t.Fatal(err)
	}
	loaded, err := database.GetClusterNode(ctx, healthy.ID, now)
	if err != nil || loaded == nil || loaded.Status != "healthy" || loaded.EncryptionKeyVersion != 4 || !loaded.LearnedOriginsVersion.Equal(healthy.LearnedOriginsVersion) {
		t.Fatalf("healthy node lookup=%#v error=%v", loaded, err)
	}
	byHostname, err := database.GetClusterNode(ctx, healthy.Hostname, now)
	if err != nil || byHostname == nil || byHostname.ID != healthy.ID {
		t.Fatalf("hostname lookup=%#v error=%v", byHostname, err)
	}

	updated := healthy
	updated.ID = "node-a-rejoined"
	updated.DisplayName = "A rejoined"
	updated.LastHeartbeat = now.Add(-2 * time.Minute)
	updated.EncryptionKeyVersion = 7
	updated.LearnedOriginsVersion = time.Time{}
	if err := database.UpsertClusterNode(ctx, updated); err != nil {
		t.Fatal(err)
	}
	loaded, err = database.GetClusterNode(ctx, updated.ID, now)
	if err != nil || loaded == nil || loaded.Status != "degraded" || loaded.DisplayName != "A rejoined" || loaded.EncryptionKeyVersion != 7 || !loaded.LearnedOriginsVersion.IsZero() {
		t.Fatalf("updated node lookup=%#v error=%v", loaded, err)
	}
	if old, err := database.GetClusterNode(ctx, healthy.ID, now); err != nil || old != nil {
		t.Fatalf("old node ID remained addressable: %#v error=%v", old, err)
	}
	if err := database.UpsertClusterNode(ctx, ClusterNode{ID: "node-offline", Hostname: "offline.example.test", LastHeartbeat: now.Add(-6 * time.Minute), JoinedAt: now}); err != nil {
		t.Fatal(err)
	}
	listed, err := database.ListClusterNodes(ctx, now)
	if err != nil || len(listed) != 2 || listed[0].ID != "node-a-rejoined" || listed[0].Status != "degraded" || listed[1].Status != "offline" || listed[1].SystemInfo != "{}" {
		t.Fatalf("cluster node inventory=%#v error=%v", listed, err)
	}
	missing, err := database.GetClusterNode(ctx, "missing", now)
	if err != nil || missing != nil {
		t.Fatalf("missing cluster node=%#v error=%v", missing, err)
	}
	if err := database.UpsertClusterNode(ctx, ClusterNode{Hostname: "missing-id"}); err == nil {
		t.Fatal("node without an ID was accepted")
	}
	deleted, err := database.DeleteClusterNode(ctx, updated.ID)
	if err != nil || !deleted {
		t.Fatalf("delete cluster node: deleted=%t error=%v", deleted, err)
	}
	deleted, err = database.DeleteClusterNode(ctx, updated.ID)
	if err != nil || deleted {
		t.Fatalf("delete absent cluster node: deleted=%t error=%v", deleted, err)
	}
}

func TestClusterJoinTokenConsumptionIsVersionBoundOneTimeAndLocked(t *testing.T) {
	database := newTestStore(t)
	ctx := context.Background()
	now := time.Date(2026, time.November, 27, 18, 0, 0, 0, time.UTC)
	if err := database.CreateClusterJoinToken(ctx, ClusterJoinToken{ID: "join-1", TokenHash: "hash-1", CreatedBy: "admin", Hostname: "one.example.test", Label: "worker one", CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateClusterJoinToken(ctx, ClusterJoinToken{ID: "join-duplicate", TokenHash: "hash-duplicate", CreatedBy: "admin", Hostname: "ONE.example.test", CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); !errors.Is(err, ErrClusterJoinTokenPending) {
		t.Fatalf("duplicate pending hostname error = %v, want ErrClusterJoinTokenPending", err)
	}
	if status, err := database.ConsumeClusterJoinToken(ctx, "unknown", "node-1", "one.example.test", "1.2.4", "1.2.3", now); err != nil || status != "invalid" {
		t.Fatalf("unknown join token status=%q error=%v", status, err)
	}
	if status, err := database.ConsumeClusterJoinToken(ctx, "hash-1", "node-1", "one.example.test", "1.2.4", "1.2.3", now); err != nil || status != "version_mismatch" {
		t.Fatalf("version mismatch status=%q error=%v", status, err)
	}
	if status, err := database.ConsumeClusterJoinToken(ctx, "hash-1", "node-1", "two.example.test", "1.2.3", "1.2.3", now); err != nil || status != "invalid" {
		t.Fatalf("hostname mismatch status=%q error=%v", status, err)
	}
	if status, err := database.ValidateClusterJoinToken(ctx, "hash-1", "one.example.test", "1.2.3", "1.2.3", now); err != nil || status != "ok" {
		t.Fatalf("valid join token validation status=%q error=%v", status, err)
	}
	if status, err := database.ConsumeClusterJoinToken(ctx, "hash-1", "", "one.example.test", "1.2.3", "1.2.3", now); err != nil || status != "ok" {
		t.Fatalf("valid join token status=%q error=%v", status, err)
	}
	if status, err := database.ConsumeClusterJoinToken(ctx, "hash-1", "node-2", "one.example.test", "1.2.3", "1.2.3", now.Add(time.Minute)); err != nil || status != "locked" {
		t.Fatalf("reused join token status=%q error=%v", status, err)
	}
	var usedBy sql.NullString
	var lockout time.Time
	if err := database.db.QueryRowContext(ctx, `SELECT used_by,lockout_until FROM cluster_join_tokens WHERE id='join-1'`).Scan(&usedBy, &lockout); err != nil {
		t.Fatal(err)
	}
	if usedBy.Valid || !lockout.Equal(now.Add(90*24*time.Hour)) {
		t.Fatalf("join token should be consumed before node registration: used_by=%v lockout=%s", usedBy, lockout)
	}
	if err := database.CompleteClusterJoin(ctx, "join-1", ClusterNode{ID: "node-1", Hostname: "one.example.test", DisplayName: "One", PublicURL: "https://one.example.test", Version: "1.2.3", Status: "healthy", JoinedAt: now, LastHeartbeat: now}); err != nil {
		t.Fatalf("complete cluster join: %v", err)
	}
	if err := database.db.QueryRowContext(ctx, `SELECT used_by FROM cluster_join_tokens WHERE id='join-1'`).Scan(&usedBy); err != nil {
		t.Fatal(err)
	}
	if !usedBy.Valid || usedBy.String != "node-1" {
		t.Fatalf("finalized join token used_by=%v, want node-1", usedBy)
	}
}

func TestClusterJoinTokenRejectsExpiredAndExistingHostname(t *testing.T) {
	database := newTestStore(t)
	ctx := context.Background()
	now := time.Date(2026, time.November, 27, 18, 0, 0, 0, time.UTC)
	if err := database.CreateClusterJoinToken(ctx, ClusterJoinToken{ID: "expired", TokenHash: "expired-hash", Hostname: "one.example.test", CreatedAt: now.Add(-time.Hour), ExpiresAt: now.Add(-time.Second)}); err != nil {
		t.Fatal(err)
	}
	if status, err := database.ConsumeClusterJoinToken(ctx, "expired-hash", "node-1", "one.example.test", "", "1.2.3", now); err != nil || status != "expired" {
		t.Fatalf("expired join token status=%q error=%v", status, err)
	}
	if err := database.UpsertClusterNode(ctx, ClusterNode{ID: "node-existing", Hostname: "existing.example.test", JoinedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateClusterJoinToken(ctx, ClusterJoinToken{ID: "duplicate-host", TokenHash: "duplicate-host-hash", Hostname: "existing.example.test", CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if status, err := database.ConsumeClusterJoinToken(ctx, "duplicate-host-hash", "node-new", "existing.example.test", "", "1.2.3", now); err != nil || status != "hostname_exists" {
		t.Fatalf("duplicate hostname join status=%q error=%v", status, err)
	}
	var usedAt sql.NullTime
	if err := database.db.QueryRowContext(ctx, `SELECT used_at FROM cluster_join_tokens WHERE id='duplicate-host'`).Scan(&usedAt); err != nil {
		t.Fatal(err)
	}
	if usedAt.Valid {
		t.Fatal("join token was consumed despite hostname conflict")
	}
}

func TestClusterStateCompareAndSwapSerializesConcurrentWriters(t *testing.T) {
	database := newTestStore(t)
	ctx := context.Background()
	won, err := database.CompareAndSwapClusterState(ctx, "update.rollout", "", `{"version":"1.2.4"}`, nil)
	if err != nil || !won {
		t.Fatalf("initial cluster state CAS won=%t err=%v", won, err)
	}
	won, err = database.CompareAndSwapClusterState(ctx, "update.rollout", "", `{"version":"1.2.5"}`, nil)
	if err != nil || won {
		t.Fatalf("second create CAS won=%t err=%v, want lost CAS", won, err)
	}
	won, err = database.CompareAndSwapClusterState(ctx, "update.rollout", `{"version":"1.2.4"}`, `{"version":"1.2.5"}`, nil)
	if err != nil || !won {
		t.Fatalf("matching update CAS won=%t err=%v", won, err)
	}
	value, err := database.GetClusterState(ctx, "update.rollout")
	if err != nil || value != `{"version":"1.2.5"}` {
		t.Fatalf("cluster state value=%q err=%v", value, err)
	}
}

func TestRotateSecurityKeypairReencryptsPGPReportsAtomically(t *testing.T) {
	database := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	for _, report := range []SecurityReportRecord{
		{TrackingID: "pgp-report", Severity: "high", Component: "api", Status: "received", BodyEnc: []byte("old-pgp"), BodyAlg: "pgp", ContactEnc: []byte("encrypted-contact"), CreatedAt: now, UpdatedAt: now},
		{TrackingID: "aes-report", Severity: "low", Component: "web", Status: "received", BodyEnc: []byte("aes-body"), BodyAlg: "aes-256-gcm", ContactEnc: []byte("encrypted-contact"), CreatedAt: now, UpdatedAt: now},
	} {
		if err := database.CreateSecurityReport(ctx, report); err != nil {
			t.Fatal(err)
		}
	}
	if err := database.RotateSecurityKeypair(ctx, SecurityKeypairMetadata{Fingerprint: "new-key"}, nil); err == nil {
		t.Fatal("rotation without a re-encryption callback succeeded")
	}
	reencryptFailure := errors.New("decrypt failed")
	if err := database.RotateSecurityKeypair(ctx, SecurityKeypairMetadata{Fingerprint: "new-key"}, func([]byte) ([]byte, error) {
		return nil, reencryptFailure
	}); !errors.Is(err, reencryptFailure) {
		t.Fatalf("re-encryption failure = %v", err)
	}
	if metadata, err := database.GetSecurityKeypairMetadata(ctx); err != nil || metadata != nil {
		t.Fatalf("failed rotation stored metadata=%#v error=%v", metadata, err)
	}
	if err := database.RotateSecurityKeypair(ctx, SecurityKeypairMetadata{Fingerprint: "new-key", CreatedAt: now, ExpiresAt: now.Add(365 * 24 * time.Hour)}, func(ciphertext []byte) ([]byte, error) {
		return append([]byte("rotated:"), ciphertext...), nil
	}); err != nil {
		t.Fatal(err)
	}
	pgpReport, err := database.GetSecurityReport(ctx, "pgp-report")
	if err != nil || pgpReport == nil || string(pgpReport.BodyEnc) != "rotated:old-pgp" || pgpReport.BodyAlg != "pgp" || string(pgpReport.ContactEnc) != "encrypted-contact" {
		t.Fatalf("rotated PGP report=%#v error=%v", pgpReport, err)
	}
	aesReport, err := database.GetSecurityReport(ctx, "aes-report")
	if err != nil || aesReport == nil || string(aesReport.BodyEnc) != "aes-body" {
		t.Fatalf("AES fallback report changed during PGP rotation: %#v error=%v", aesReport, err)
	}
	metadata, err := database.GetSecurityKeypairMetadata(ctx)
	if err != nil || metadata == nil || metadata.Fingerprint != "new-key" || !metadata.ExpiresAt.Equal(now.Add(365*24*time.Hour)) {
		t.Fatalf("active key metadata=%#v error=%v", metadata, err)
	}
}
