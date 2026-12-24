package server

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/server/store"
)

type sharedSAMLRotationTestStore struct {
	store.Store
	store.SharedClusterNodeStore
	store.ClusterStateStore
	mu    sync.Mutex
	state string
}

func (*sharedSAMLRotationTestStore) IsSharedClusterStore() bool { return true }

func (s *sharedSAMLRotationTestStore) GetClusterState(_ context.Context, key string) (string, error) {
	if key != samlCertificateRotationLeaseKey {
		return "", nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state, nil
}

func (s *sharedSAMLRotationTestStore) SetClusterState(_ context.Context, key, value string, _ *string) error {
	if key != samlCertificateRotationLeaseKey {
		return nil
	}
	s.mu.Lock()
	s.state = value
	s.mu.Unlock()
	return nil
}

func (s *sharedSAMLRotationTestStore) CompareAndSwapClusterState(_ context.Context, key, expected, value string, _ *string) (bool, error) {
	if key != samlCertificateRotationLeaseKey {
		return false, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state != expected {
		return false, nil
	}
	s.state = value
	return true, nil
}

func TestSAMLRotationLeaseSerializesConcurrentClusterRecovery(t *testing.T) {
	shared := &sharedSAMLRotationTestStore{}
	nodeOne := &Server{Store: shared, Config: &config.Config{Server: config.ServerConfig{Cluster: config.ClusterIdentityConfig{NodeID: "node-one"}}}}
	nodeTwo := &Server{Store: shared, Config: &config.Config{Server: config.ServerConfig{Cluster: config.ClusterIdentityConfig{NodeID: "node-two"}}}}
	started := make(chan struct{})
	release := make(chan struct{})
	finished := make(chan error, 1)
	var operations atomic.Int32
	go func() {
		_, err := nodeOne.withSAMLRotationLease(context.Background(), func() error {
			operations.Add(1)
			close(started)
			<-release
			return nil
		})
		finished <- err
	}()
	<-started
	acquired, err := nodeTwo.withSAMLRotationLease(context.Background(), func() error {
		operations.Add(1)
		return nil
	})
	if err != nil || acquired || operations.Load() != 1 {
		t.Fatalf("second node lease = acquired %t, operations %d, error %v; want no acquisition while first node is recovering", acquired, operations.Load(), err)
	}
	close(release)
	if err := <-finished; err != nil {
		t.Fatalf("first node recovery lease: %v", err)
	}
	acquired, err = nodeTwo.withSAMLRotationLease(context.Background(), func() error {
		operations.Add(1)
		return nil
	})
	if err != nil || !acquired || operations.Load() != 2 {
		t.Fatalf("second node lease after release = acquired %t, operations %d, error %v; want successful recovery", acquired, operations.Load(), err)
	}
}

func TestSAMLRotationThresholdBoundary(t *testing.T) {
	now := time.Date(2026, time.December, 6, 12, 0, 0, 0, time.UTC)
	threshold := 30 * 24 * time.Hour
	tests := []struct {
		name     string
		notAfter time.Time
		want     bool
	}{
		{name: "one nanosecond beyond threshold", notAfter: now.Add(threshold + time.Nanosecond), want: false},
		{name: "exactly at threshold", notAfter: now.Add(threshold), want: true},
		{name: "inside threshold", notAfter: now.Add(threshold - time.Nanosecond), want: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := samlCertificateNeedsRotation(test.notAfter, now, threshold); got != test.want {
				t.Errorf("samlCertificateNeedsRotation(%s) = %t, want %t", test.notAfter.Sub(now), got, test.want)
			}
		})
	}
}

func TestSchedulerRegistersSAMLRotationOnlyForEnabledProviders(t *testing.T) {
	for _, test := range []struct {
		name     string
		saml     config.SAMLAuthConfig
		wantTask bool
	}{
		{name: "SAML disabled", saml: config.SAMLAuthConfig{}},
		{name: "no providers", saml: config.SAMLAuthConfig{Enabled: true}},
		{name: "provider disabled", saml: config.SAMLAuthConfig{Enabled: true, Providers: []config.SAMLProviderConfig{{Name: "idp"}}}},
		{name: "provider enabled", saml: config.SAMLAuthConfig{Enabled: true, Providers: []config.SAMLProviderConfig{{Name: "idp", Enabled: true}}}, wantTask: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := config.Default()
			cfg.Server.Auth.SAML = test.saml
			server := &Server{Config: cfg}
			if err := server.initializeScheduler("UTC"); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(server.Scheduler.Stop)
			_, err := server.Scheduler.GetTask("saml_cert_rotation")
			if got := err == nil; got != test.wantTask {
				t.Fatalf("SAML rotation task registered = %t, want %t (error=%v)", got, test.wantTask, err)
			}
		})
	}
}

func TestSAML_certificateRotationThreshold(t *testing.T) {
	tests := []struct {
		name string
		days int
		want time.Duration
	}{
		{name: "default lifetime capped at thirty days", days: 365, want: 30 * 24 * time.Hour},
		{name: "short lifetime uses ten percent", days: 20, want: 48 * time.Hour},
		{name: "zero lifetime uses default", days: 0, want: 30 * 24 * time.Hour},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := samlCertificateRotationThreshold(test.days); got != test.want {
				t.Errorf("samlCertificateRotationThreshold(%d) = %s, want %s", test.days, got, test.want)
			}
		})
	}
}

func TestRotateExpiringSAMLProviderCertificates(t *testing.T) {
	directory := t.TempDir()
	provider := config.SAMLProviderConfig{Name: "example", AutoGenerateCert: true, CertExpiryDays: 365}
	server := &Server{
		Config:        &config.Config{Server: config.ServerConfig{Auth: config.ExternalAuthConfig{SAML: config.SAMLAuthConfig{Providers: []config.SAMLProviderConfig{provider}}}}},
		ConfigPath:    filepath.Join(directory, "server.yml"),
		encryptionKey: []byte("0123456789abcdef0123456789abcdef"),
	}
	oldCertificate, oldKey, err := generateExternalSAMLKeypair(time.Now().UTC(), time.Hour)
	if err != nil {
		t.Fatalf("generate expiring test keypair: %v", err)
	}
	if _, err := server.persistSAMLProviderKeypair(context.Background(), provider.Name, oldCertificate, oldKey, true); err != nil {
		t.Fatalf("persist expiring test keypair: %v", err)
	}
	if err := server.rotateExpiringSAMLProviderCertificates(context.Background()); err != nil {
		t.Fatalf("rotate expiring certificate: %v", err)
	}
	staged := server.Config.Server.Auth.SAML.Providers[0]
	if staged.SPCertificatePEM != string(oldCertificate) || staged.SPCertificatePEMNext == "" || staged.SPPromoteAt == "" {
		t.Fatal("rotation did not preserve the current certificate and stage a next certificate")
	}
	nextKey, err := config.ReadExternalAuthSecrets(config.ExternalAuthSecretsPath(server.ConfigPath), server.encryptionKey, "saml", provider.Name, "sp_private_key_pem_next")
	if err != nil || nextKey == "" {
		t.Fatalf("staged private key was not persisted: err=%v", err)
	}
	staged.SPPrivateKeyPEM = nextKey
	staged.SPCertificatePEM = staged.SPCertificatePEMNext
	certificate, _, err := loadExternalSAMLKeypair(staged, nil)
	if err != nil {
		t.Fatalf("validate staged keypair: %v", err)
	}
	if time.Until(certificate.NotAfter) < 364*24*time.Hour {
		t.Fatalf("staged certificate expiry = %s; want about one year", certificate.NotAfter)
	}
	currentKey, err := config.ReadExternalAuthSecrets(config.ExternalAuthSecretsPath(server.ConfigPath), server.encryptionKey, "saml", provider.Name, providerSecretField("saml"))
	if err != nil || currentKey != string(oldKey) {
		t.Fatalf("current key changed during overlap: err=%v", err)
	}
}

func TestSAMLRotationPromotesAfterOverlapAndRecoversPartialStage(t *testing.T) {
	directory := t.TempDir()
	provider := config.SAMLProviderConfig{Name: "example", AutoGenerateCert: true, CertExpiryDays: 365}
	server := &Server{Config: &config.Config{Server: config.ServerConfig{Auth: config.ExternalAuthConfig{SAML: config.SAMLAuthConfig{Providers: []config.SAMLProviderConfig{provider}}}}}, ConfigPath: filepath.Join(directory, "server.yml"), encryptionKey: []byte("0123456789abcdef0123456789abcdef")}
	currentCertificate, currentKey, err := generateExternalSAMLKeypair(time.Now().UTC(), 365*24*time.Hour)
	if err != nil {
		t.Fatalf("generate current keypair: %v", err)
	}
	if _, err := server.persistSAMLProviderKeypair(context.Background(), provider.Name, currentCertificate, currentKey, true); err != nil {
		t.Fatalf("persist current keypair: %v", err)
	}
	nextCertificate, nextKey, err := generateExternalSAMLKeypair(time.Now().UTC(), 365*24*time.Hour)
	if err != nil {
		t.Fatalf("generate staged keypair: %v", err)
	}
	if err := config.UpdateExternalAuthSecrets(config.ExternalAuthSecretsPath(server.ConfigPath), server.encryptionKey, "saml", provider.Name, "sp_private_key_pem_next", string(nextKey)); err != nil {
		t.Fatalf("persist staged private key: %v", err)
	}
	if err := server.saveSAMLRotationConfig(context.Background(), provider.Name, func(current *config.SAMLProviderConfig) {
		current.SPCertificatePEMNext = string(nextCertificate)
		current.SPPromoteAt = time.Now().UTC().Add(-time.Minute).Format(time.RFC3339)
	}); err != nil {
		t.Fatalf("persist staged config: %v", err)
	}
	staged := server.Config.Server.Auth.SAML.Providers[0]
	if err := server.hydrateExternalProviderSecret("saml", &staged); err != nil {
		t.Fatalf("hydrate staged private key: %v", err)
	}
	if err := server.reconcileSAMLProviderRotation(context.Background(), staged, time.Now().UTC()); err != nil {
		t.Fatalf("promote staged keypair: %v", err)
	}
	promotedKey, err := config.ReadExternalAuthSecrets(config.ExternalAuthSecretsPath(server.ConfigPath), server.encryptionKey, "saml", provider.Name, "sp_private_key_pem")
	if err != nil || promotedKey != string(nextKey) {
		t.Fatalf("current key was not promoted: err=%v", err)
	}
	current := server.Config.Server.Auth.SAML.Providers[0]
	if current.SPCertificatePEM != string(nextCertificate) || current.SPCertificatePEMNext != "" || current.SPPromoteAt != "" {
		t.Fatal("promotion did not atomically converge the current and staged certificate fields")
	}
	stagedKey, err := config.ReadExternalAuthSecrets(config.ExternalAuthSecretsPath(server.ConfigPath), server.encryptionKey, "saml", provider.Name, "sp_private_key_pem_next")
	if err != nil || stagedKey != "" {
		t.Fatalf("staged private key was not cleared: err=%v", err)
	}
}

func TestSAMLRotationRecoversAfterConfigPersistenceFailures(t *testing.T) {
	directory := t.TempDir()
	provider := config.SAMLProviderConfig{Name: "example", AutoGenerateCert: true, CertExpiryDays: 365}
	server := &Server{
		Config:        &config.Config{Server: config.ServerConfig{Auth: config.ExternalAuthConfig{SAML: config.SAMLAuthConfig{Providers: []config.SAMLProviderConfig{provider}}}}},
		ConfigPath:    filepath.Join(directory, "server.yml"),
		encryptionKey: []byte("0123456789abcdef0123456789abcdef"),
	}
	currentCertificate, currentKey, err := generateExternalSAMLKeypair(time.Now().UTC(), time.Hour)
	if err != nil {
		t.Fatalf("generate expiring current keypair: %v", err)
	}
	if _, err := server.persistSAMLProviderKeypair(context.Background(), provider.Name, currentCertificate, currentKey, true); err != nil {
		t.Fatalf("persist current keypair: %v", err)
	}

	originalConfig := blockSAMLConfigSave(t, server.ConfigPath)
	if err := server.reconcileSAMLProviderRotation(context.Background(), server.Config.Server.Auth.SAML.Providers[0], time.Now().UTC()); err == nil {
		t.Fatal("rotation succeeded after staging config persistence was blocked")
	}
	if err := restoreSAMLConfigSave(t, server.ConfigPath, originalConfig); err != nil {
		t.Fatalf("restore config after staging failure: %v", err)
	}
	staged := server.Config.Server.Auth.SAML.Providers[0]
	if err := server.hydrateExternalProviderSecret("saml", &staged); err != nil {
		t.Fatalf("hydrate staged private key after config failure: %v", err)
	}
	if err := server.reconcileSAMLProviderRotation(context.Background(), staged, time.Now().UTC()); err != nil {
		t.Fatalf("recover staged certificate after config failure: %v", err)
	}
	staged = server.Config.Server.Auth.SAML.Providers[0]
	stagedKey, err := config.ReadExternalAuthSecrets(config.ExternalAuthSecretsPath(server.ConfigPath), server.encryptionKey, "saml", provider.Name, "sp_private_key_pem_next")
	if err != nil || staged.SPCertificatePEMNext == "" || staged.SPPromoteAt == "" || stagedKey == "" {
		t.Fatal("staging recovery did not converge the certificate, promotion time, and encrypted key")
	}
	if err := server.saveSAMLRotationConfig(context.Background(), provider.Name, func(current *config.SAMLProviderConfig) {
		current.SPPromoteAt = time.Now().UTC().Add(-time.Minute).Format(time.RFC3339)
	}); err != nil {
		t.Fatalf("make staged keypair eligible for promotion: %v", err)
	}
	promotionConfig := blockSAMLConfigSave(t, server.ConfigPath)
	staged = server.Config.Server.Auth.SAML.Providers[0]
	if err := server.hydrateExternalProviderSecret("saml", &staged); err != nil {
		t.Fatalf("hydrate staged keypair before promotion: %v", err)
	}
	if err := server.reconcileSAMLProviderRotation(context.Background(), staged, time.Now().UTC()); err == nil {
		t.Fatal("promotion succeeded after config persistence was blocked")
	}
	if err := restoreSAMLConfigSave(t, server.ConfigPath, promotionConfig); err != nil {
		t.Fatalf("restore config after promotion failure: %v", err)
	}
	staged = server.Config.Server.Auth.SAML.Providers[0]
	if err := server.hydrateExternalProviderSecret("saml", &staged); err != nil {
		t.Fatalf("hydrate partially promoted keypair: %v", err)
	}
	if err := server.reconcileSAMLProviderRotation(context.Background(), staged, time.Now().UTC()); err != nil {
		t.Fatalf("recover partially promoted keypair: %v", err)
	}
	promoted := server.Config.Server.Auth.SAML.Providers[0]
	if promoted.SPCertificatePEM != staged.SPCertificatePEMNext || promoted.SPCertificatePEMNext != "" || promoted.SPPromoteAt != "" {
		t.Fatal("promotion recovery did not converge the current and staged certificate fields")
	}
}

func TestSAMLRotationRecoversAfterSecretPersistenceFailures(t *testing.T) {
	t.Run("staging", func(t *testing.T) {
		server, provider := newSAMLRotationTestServer(t)
		secretPath := config.ExternalAuthSecretsPath(server.ConfigPath)
		original := blockSAMLConfigSave(t, secretPath)
		if err := server.reconcileSAMLProviderRotation(context.Background(), provider, time.Now().UTC()); err == nil {
			t.Fatal("staging succeeded after encrypted secret persistence was blocked")
		}
		if err := restoreSAMLConfigSave(t, secretPath, original); err != nil {
			t.Fatalf("restore encrypted secrets after staging failure: %v", err)
		}
		if err := server.reconcileSAMLProviderRotation(context.Background(), server.Config.Server.Auth.SAML.Providers[0], time.Now().UTC()); err != nil {
			t.Fatalf("retry staging after secret store recovery: %v", err)
		}
		if server.Config.Server.Auth.SAML.Providers[0].SPCertificatePEMNext == "" {
			t.Fatal("staging retry did not publish the next certificate")
		}
	})

	t.Run("promotion", func(t *testing.T) {
		server, provider := newSAMLRotationTestServer(t)
		if err := server.reconcileSAMLProviderRotation(context.Background(), provider, time.Now().UTC()); err != nil {
			t.Fatalf("stage certificate: %v", err)
		}
		if err := server.saveSAMLRotationConfig(context.Background(), provider.Name, func(current *config.SAMLProviderConfig) {
			current.SPPromoteAt = time.Now().UTC().Add(-time.Minute).Format(time.RFC3339)
		}); err != nil {
			t.Fatalf("make staged pair eligible for promotion: %v", err)
		}
		staged := server.Config.Server.Auth.SAML.Providers[0]
		if err := server.hydrateExternalProviderSecret("saml", &staged); err != nil {
			t.Fatalf("hydrate staged private key: %v", err)
		}
		secretPath := config.ExternalAuthSecretsPath(server.ConfigPath)
		original := blockSAMLConfigSave(t, secretPath)
		if err := server.reconcileSAMLProviderRotation(context.Background(), staged, time.Now().UTC()); err == nil {
			t.Fatal("promotion succeeded after encrypted secret persistence was blocked")
		}
		if err := restoreSAMLConfigSave(t, secretPath, original); err != nil {
			t.Fatalf("restore encrypted secrets after promotion failure: %v", err)
		}
		staged = server.Config.Server.Auth.SAML.Providers[0]
		if err := server.hydrateExternalProviderSecret("saml", &staged); err != nil {
			t.Fatalf("hydrate staged pair after secret store recovery: %v", err)
		}
		if err := server.reconcileSAMLProviderRotation(context.Background(), staged, time.Now().UTC()); err != nil {
			t.Fatalf("retry promotion after secret store recovery: %v", err)
		}
		if server.Config.Server.Auth.SAML.Providers[0].SPCertificatePEM != staged.SPCertificatePEMNext {
			t.Fatal("promotion retry did not install the staged certificate")
		}
	})

	t.Run("stage cleanup", func(t *testing.T) {
		server, provider := newSAMLRotationTestServer(t)
		if err := server.reconcileSAMLProviderRotation(context.Background(), provider, time.Now().UTC()); err != nil {
			t.Fatalf("stage certificate: %v", err)
		}
		secretPath := config.ExternalAuthSecretsPath(server.ConfigPath)
		original := blockSAMLConfigSave(t, secretPath)
		if err := server.clearSAMLRotationStage(context.Background(), provider.Name); err == nil {
			t.Fatal("stage cleanup succeeded after encrypted secret persistence was blocked")
		}
		if err := restoreSAMLConfigSave(t, secretPath, original); err != nil {
			t.Fatalf("restore encrypted secrets after cleanup failure: %v", err)
		}
		staged := server.Config.Server.Auth.SAML.Providers[0]
		if staged.SPCertificatePEMNext == "" || staged.SPPromoteAt == "" {
			t.Fatal("stage metadata was cleared before encrypted key removal succeeded")
		}
		if err := server.clearSAMLRotationStage(context.Background(), provider.Name); err != nil {
			t.Fatalf("retry stage cleanup after secret store recovery: %v", err)
		}
		cleared := server.Config.Server.Auth.SAML.Providers[0]
		stagedKey, err := config.ReadExternalAuthSecrets(secretPath, server.encryptionKey, "saml", provider.Name, "sp_private_key_pem_next")
		if err != nil || cleared.SPCertificatePEMNext != "" || cleared.SPPromoteAt != "" || stagedKey != "" {
			t.Fatalf("stage cleanup did not converge: err=%v, staged_key_present=%t", err, stagedKey != "")
		}
	})
}

func newSAMLRotationTestServer(t *testing.T) (*Server, config.SAMLProviderConfig) {
	t.Helper()
	directory := t.TempDir()
	provider := config.SAMLProviderConfig{Name: "example", AutoGenerateCert: true, CertExpiryDays: 365}
	server := &Server{
		Config:        &config.Config{Server: config.ServerConfig{Auth: config.ExternalAuthConfig{SAML: config.SAMLAuthConfig{Providers: []config.SAMLProviderConfig{provider}}}}},
		ConfigPath:    filepath.Join(directory, "server.yml"),
		encryptionKey: []byte("0123456789abcdef0123456789abcdef"),
	}
	certificate, privateKey, err := generateExternalSAMLKeypair(time.Now().UTC(), time.Hour)
	if err != nil {
		t.Fatalf("generate expiring current keypair: %v", err)
	}
	if _, err := server.persistSAMLProviderKeypair(context.Background(), provider.Name, certificate, privateKey, true); err != nil {
		t.Fatalf("persist current keypair: %v", err)
	}
	return server, server.Config.Server.Auth.SAML.Providers[0]
}

func blockSAMLConfigSave(t *testing.T, path string) []byte {
	t.Helper()
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read config before blocking save: %v", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatalf("remove config before blocking save: %v", err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatalf("block config save: %v", err)
	}
	t.Cleanup(func() {
		if err := os.Remove(path); err != nil {
			t.Errorf("remove blocked config path: %v", err)
			return
		}
		if err := os.WriteFile(path, contents, 0600); err != nil {
			t.Errorf("restore config after blocked save: %v", err)
		}
	})
	return contents
}

func restoreSAMLConfigSave(t *testing.T, path string, contents []byte) error {
	t.Helper()
	if err := os.Remove(path); err != nil {
		return err
	}
	return os.WriteFile(path, contents, 0600)
}

func TestSAMLRotationRecoversKeyWithoutCertificate(t *testing.T) {
	directory := t.TempDir()
	provider := config.SAMLProviderConfig{Name: "example", AutoGenerateCert: true, CertExpiryDays: 365}
	server := &Server{Config: &config.Config{Server: config.ServerConfig{Auth: config.ExternalAuthConfig{SAML: config.SAMLAuthConfig{Providers: []config.SAMLProviderConfig{provider}}}}}, ConfigPath: filepath.Join(directory, "server.yml"), encryptionKey: []byte("0123456789abcdef0123456789abcdef")}
	currentCertificate, currentKey, err := generateExternalSAMLKeypair(time.Now().UTC(), 365*24*time.Hour)
	if err != nil {
		t.Fatalf("generate current keypair: %v", err)
	}
	if _, err := server.persistSAMLProviderKeypair(context.Background(), provider.Name, currentCertificate, currentKey, true); err != nil {
		t.Fatalf("persist current keypair: %v", err)
	}
	_, nextKey, err := generateExternalSAMLKeypair(time.Now().UTC(), 365*24*time.Hour)
	if err != nil {
		t.Fatalf("generate staged key: %v", err)
	}
	if err := config.UpdateExternalAuthSecrets(config.ExternalAuthSecretsPath(server.ConfigPath), server.encryptionKey, "saml", provider.Name, "sp_private_key_pem_next", string(nextKey)); err != nil {
		t.Fatalf("persist staged key: %v", err)
	}
	staged := server.Config.Server.Auth.SAML.Providers[0]
	if err := server.hydrateExternalProviderSecret("saml", &staged); err != nil {
		t.Fatalf("hydrate staged key: %v", err)
	}
	if err := server.reconcileSAMLProviderRotation(context.Background(), staged, time.Now().UTC()); err != nil {
		t.Fatalf("recover staged certificate: %v", err)
	}
	updated := server.Config.Server.Auth.SAML.Providers[0]
	if updated.SPCertificatePEMNext == "" || updated.SPPromoteAt == "" {
		t.Fatal("recovery did not finish staging the certificate and promotion time")
	}
	staged.SPPrivateKeyPEM = staged.SPPrivateKeyPEMNext
	staged.SPCertificatePEM = updated.SPCertificatePEMNext
	if _, _, err := loadExternalSAMLKeypair(staged, nil); err != nil {
		t.Fatalf("recovered staged keypair is invalid: %v", err)
	}
}

func TestRotateSAMLProviderCertificatesDoesNotReplaceMissingOrMalformedCertificate(t *testing.T) {
	for _, test := range []struct {
		name        string
		certificate []byte
		remove      bool
		mismatch    bool
	}{
		{name: "missing", remove: true},
		{name: "malformed", certificate: []byte("not a PEM certificate")},
		{name: "key mismatch", mismatch: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			directory := t.TempDir()
			provider := config.SAMLProviderConfig{Name: "example", AutoGenerateCert: true, CertExpiryDays: 365}
			server := &Server{
				Config:        &config.Config{Server: config.ServerConfig{Auth: config.ExternalAuthConfig{SAML: config.SAMLAuthConfig{Providers: []config.SAMLProviderConfig{provider}}}}},
				ConfigPath:    filepath.Join(directory, "server.yml"),
				encryptionKey: []byte("0123456789abcdef0123456789abcdef"),
			}
			certificate, privateKey, err := generateExternalSAMLKeypair(time.Now().UTC(), 365*24*time.Hour)
			if err != nil {
				t.Fatalf("generate test keypair: %v", err)
			}
			if _, err := server.persistSAMLProviderKeypair(context.Background(), provider.Name, certificate, privateKey, true); err != nil {
				t.Fatalf("persist test keypair: %v", err)
			}
			certificatePath := server.samlManagedCertificatePath(provider.Name)
			if test.remove {
				if err := os.Remove(certificatePath); err != nil {
					t.Fatalf("remove certificate: %v", err)
				}
				server.Config.Server.Auth.SAML.Providers[0].SPCertificatePEM = ""
			} else {
				certificateToWrite := test.certificate
				if test.mismatch {
					certificateToWrite, _, err = generateExternalSAMLKeypair(time.Now().UTC(), 365*24*time.Hour)
					if err != nil {
						t.Fatalf("generate mismatched certificate: %v", err)
					}
				}
				if err := os.WriteFile(certificatePath, certificateToWrite, 0600); err != nil {
					t.Fatalf("write test certificate: %v", err)
				}
				server.Config.Server.Auth.SAML.Providers[0].SPCertificatePEM = string(certificateToWrite)
			}
			secretBefore, err := config.ReadExternalAuthSecrets(config.ExternalAuthSecretsPath(server.ConfigPath), server.encryptionKey, "saml", provider.Name, providerSecretField("saml"))
			if err != nil {
				t.Fatalf("read original private key: %v", err)
			}
			if err := server.rotateExpiringSAMLProviderCertificates(context.Background()); err == nil {
				t.Fatal("rotation accepted a missing or malformed certificate")
			}
			secretAfter, err := config.ReadExternalAuthSecrets(config.ExternalAuthSecretsPath(server.ConfigPath), server.encryptionKey, "saml", provider.Name, providerSecretField("saml"))
			if err != nil {
				t.Fatalf("read private key after failed rotation: %v", err)
			}
			if secretAfter != secretBefore {
				t.Fatal("failed scheduled rotation replaced the stored private key")
			}
		})
	}
}
