package server

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/config"
)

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
