package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/server/store"
)

const samlCertificateRotationLeadTime = 30 * 24 * time.Hour
const samlCertificateRotationLeaseKey = "saml.certificate_rotation.lease"

type samlCertificateRotationLease struct {
	NodeID    string `json:"node_id"`
	Token     string `json:"token"`
	ExpiresAt int64  `json:"expires_at"`
}

func (s *Server) withSAMLRotationLease(ctx context.Context, operation func() error) (bool, error) {
	shared, isShared := s.Store.(store.SharedClusterNodeStore)
	if !isShared || !shared.IsSharedClusterStore() {
		return true, operation()
	}
	state, ok := s.Store.(store.ClusterStateStore)
	if !ok {
		return false, errors.New("shared SAML rotation lease storage is unavailable")
	}
	var tokenBytes [16]byte
	if _, err := rand.Read(tokenBytes[:]); err != nil {
		return false, fmt.Errorf("create SAML rotation lease token: %w", err)
	}
	lease := samlCertificateRotationLease{NodeID: s.localClusterNodeID(), Token: fmt.Sprintf("%x", tokenBytes[:]), ExpiresAt: time.Now().UTC().Add(10 * time.Minute).Unix()}
	if lease.NodeID == "" {
		return false, errors.New("local cluster node ID is unavailable for SAML rotation")
	}
	encodedLease, err := json.Marshal(lease)
	if err != nil {
		return false, err
	}
	leaseValue := string(encodedLease)
	for attempt := 0; attempt < 5; attempt++ {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		current, err := state.GetClusterState(ctx, samlCertificateRotationLeaseKey)
		if err != nil {
			return false, fmt.Errorf("read shared SAML rotation lease: %w", err)
		}
		if current != "" {
			var active samlCertificateRotationLease
			if json.Unmarshal([]byte(current), &active) == nil && active.ExpiresAt > time.Now().UTC().Unix() {
				return false, nil
			}
		}
		won, err := state.CompareAndSwapClusterState(ctx, samlCertificateRotationLeaseKey, current, leaseValue, nil)
		if err != nil {
			return false, fmt.Errorf("acquire shared SAML rotation lease: %w", err)
		}
		if !won {
			continue
		}
		defer func() {
			released := lease
			released.ExpiresAt = 0
			encodedReleased, marshalErr := json.Marshal(released)
			if marshalErr != nil {
				return
			}
			releaseCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_, _ = state.CompareAndSwapClusterState(releaseCtx, samlCertificateRotationLeaseKey, leaseValue, string(encodedReleased), nil)
		}()
		return true, operation()
	}
	return false, errors.New("shared SAML rotation lease changed repeatedly")
}

func (s *Server) persistSAMLRotationSecret(ctx context.Context, name, field, value string) error {
	if err := config.UpdateExternalAuthSecrets(config.ExternalAuthSecretsPath(s.ConfigPath), s.currentEncryptionKey(), "saml", name, field, value); err != nil {
		return err
	}
	shared, ok := s.Store.(store.SharedClusterNodeStore)
	if !ok || !shared.IsSharedClusterStore() {
		return nil
	}
	if _, err := s.reconcileClusterSecrets(ctx); err != nil {
		return fmt.Errorf("synchronize SAML private key in shared secrets: %w", err)
	}
	actual, err := config.ReadExternalAuthSecretsWithFallback(config.ExternalAuthSecretsPath(s.ConfigPath), s.currentEncryptionKey(), s.previousEncryptionKeyForRead(), "saml", name, field)
	if err != nil {
		return err
	}
	if actual != value {
		return errors.New("SAML private key lost a shared secret compare-and-swap")
	}
	return nil
}

func samlCertificateRotationThreshold(days int) time.Duration {
	threshold := samlCertificateRotationLeadTime
	shorterThreshold := samlCertificateValidity(days) / 10
	if shorterThreshold < threshold {
		return shorterThreshold
	}
	return threshold
}

func samlCertificateNeedsRotation(notAfter, now time.Time, threshold time.Duration) bool {
	return !notAfter.After(now.Add(threshold))
}

func (s *Server) rotateExpiringSAMLProviderCertificates(ctx context.Context) error {
	_, err := s.withSAMLRotationLease(ctx, func() error {
		return s.rotateExpiringSAMLProviderCertificatesUnlocked(ctx)
	})
	return err
}

func (s *Server) rotateExpiringSAMLProviderCertificatesUnlocked(ctx context.Context) error {
	s.configMu.RLock()
	if s.Config == nil {
		s.configMu.RUnlock()
		return fmt.Errorf("server configuration is unavailable")
	}
	providers := append([]config.SAMLProviderConfig(nil), s.Config.Server.Auth.SAML.Providers...)
	s.configMu.RUnlock()
	var rotationErrors []error
	now := time.Now().UTC()
	for _, provider := range providers {
		if err := ctx.Err(); err != nil {
			return errors.Join(append(rotationErrors, err)...)
		}
		if !externalProviderNamePattern.MatchString(provider.Name) {
			rotationErrors = append(rotationErrors, fmt.Errorf("invalid SAML provider name %q", provider.Name))
			continue
		}
		if err := s.hydrateExternalProviderSecret("saml", &provider); err != nil {
			rotationErrors = append(rotationErrors, fmt.Errorf("read SAML private key %s: %w", provider.Name, err))
			continue
		}
		if !provider.AutoGenerateCert {
			if provider.SPPrivateKeyPEMNext != "" || provider.SPCertificatePEMNext != "" || provider.SPPromoteAt != "" {
				if err := s.clearSAMLRotationStage(ctx, provider.Name); err != nil {
					rotationErrors = append(rotationErrors, fmt.Errorf("clear staged SAML keypair %s: %w", provider.Name, err))
				}
			}
			continue
		}
		if err := s.reconcileSAMLProviderRotation(ctx, provider, now); err != nil {
			rotationErrors = append(rotationErrors, fmt.Errorf("rotate SAML certificate %s: %w", provider.Name, err))
			continue
		}
	}
	return errors.Join(rotationErrors...)
}

func (s *Server) recoverSAMLProviderRotations(ctx context.Context) {
	if s == nil || s.Config == nil || !s.Config.Server.Auth.SAML.Enabled {
		return
	}
	_, err := s.withSAMLRotationLease(ctx, func() error {
		s.recoverSAMLProviderRotationsUnlocked(ctx)
		return nil
	})
	if err != nil {
		s.logSAMLProviderStartupFailure("cluster", err)
	}
}

func (s *Server) recoverSAMLProviderRotationsUnlocked(ctx context.Context) {
	s.configMu.RLock()
	providers := append([]config.SAMLProviderConfig(nil), s.Config.Server.Auth.SAML.Providers...)
	s.configMu.RUnlock()
	for _, provider := range providers {
		if provider.SPPrivateKeyPEMNext == "" && provider.SPCertificatePEMNext == "" && provider.SPPromoteAt == "" {
			continue
		}
		if err := s.hydrateExternalProviderSecret("saml", &provider); err != nil {
			s.logSAMLProviderStartupFailure(provider.Name, err)
			continue
		}
		if !provider.AutoGenerateCert {
			if err := s.clearSAMLRotationStage(ctx, provider.Name); err != nil {
				s.logSAMLProviderStartupFailure(provider.Name, err)
			}
			continue
		}
		if err := s.reconcileSAMLProviderRotation(ctx, provider, time.Now().UTC()); err != nil {
			s.logSAMLProviderStartupFailure(provider.Name, err)
		}
	}
}

func (s *Server) reconcileSAMLProviderRotation(ctx context.Context, provider config.SAMLProviderConfig, now time.Time) error {
	certificatePEM := []byte(provider.SPCertificatePEM)
	if len(certificatePEM) == 0 {
		var err error
		certificatePEM, err = os.ReadFile(s.samlManagedCertificatePath(provider.Name))
		if err != nil {
			return fmt.Errorf("read current certificate: %w", err)
		}
	}
	certificateBlock, _ := pem.Decode(certificatePEM)
	if certificateBlock == nil || certificateBlock.Type != "CERTIFICATE" {
		return errors.New("current SAML certificate PEM is invalid")
	}
	certificate, err := x509.ParseCertificate(certificateBlock.Bytes)
	if err != nil || now.Before(certificate.NotBefore) || now.After(certificate.NotAfter) {
		return errors.New("current SAML certificate is invalid or expired")
	}
	currentSigner, err := parseSAMLPrivateKey([]byte(provider.SPPrivateKeyPEM))
	if err != nil {
		return fmt.Errorf("validate current private key: %w", err)
	}
	currentPublic, err := x509.MarshalPKIXPublicKey(currentSigner.Public())
	if err != nil {
		return fmt.Errorf("validate current keypair: %w", err)
	}
	certificatePublic, err := x509.MarshalPKIXPublicKey(certificate.PublicKey)
	if err != nil {
		return fmt.Errorf("validate current certificate: %w", err)
	}
	currentKeyMatches := bytes.Equal(currentPublic, certificatePublic)
	if provider.SPPrivateKeyPEMNext != "" && provider.SPCertificatePEMNext == "" {
		nextSigner, keyErr := parseSAMLPrivateKey([]byte(provider.SPPrivateKeyPEMNext))
		if keyErr == nil {
			nextPublic, nextErr := x509.MarshalPKIXPublicKey(nextSigner.Public())
			if nextErr == nil && bytes.Equal(certificatePublic, nextPublic) {
				return s.clearSAMLRotationStage(ctx, provider.Name)
			}
		}
		if !currentKeyMatches {
			return errors.New("current SAML certificate does not match its private key")
		}
		nextCertificate, err := generateSAMLSigningCertificateFromKey(now, samlCertificateValidity(provider.CertExpiryDays), provider.SPPrivateKeyPEMNext)
		if err != nil {
			return fmt.Errorf("recover staged certificate: %w", err)
		}
		return s.saveSAMLRotationConfig(ctx, provider.Name, func(current *config.SAMLProviderConfig) {
			current.SPCertificatePEMNext = string(nextCertificate)
			current.SPPromoteAt = now.Add(7 * 24 * time.Hour).Format(time.RFC3339)
		})
	}
	if provider.SPCertificatePEMNext != "" && provider.SPPrivateKeyPEMNext == "" {
		if err := s.saveSAMLRotationConfig(ctx, provider.Name, func(current *config.SAMLProviderConfig) {
			current.SPCertificatePEMNext = ""
			current.SPPromoteAt = ""
		}); err != nil {
			return err
		}
		return s.persistSAMLRotationSecret(ctx, provider.Name, "sp_private_key_pem_next", "")
	}
	if provider.SPCertificatePEMNext != "" && provider.SPPrivateKeyPEMNext != "" {
		stagedProvider := provider
		stagedProvider.SPCertificatePEM = provider.SPCertificatePEMNext
		stagedProvider.SPPrivateKeyPEM = provider.SPPrivateKeyPEMNext
		if _, _, err := loadExternalSAMLKeypair(stagedProvider, nil); err != nil {
			return fmt.Errorf("validate staged keypair: %w", err)
		}
		if strings.TrimSpace(provider.SPPromoteAt) == "" {
			return s.saveSAMLRotationConfig(ctx, provider.Name, func(current *config.SAMLProviderConfig) {
				current.SPPromoteAt = now.Add(7 * 24 * time.Hour).Format(time.RFC3339)
			})
		}
		promoteAt, err := time.Parse(time.RFC3339, provider.SPPromoteAt)
		if err != nil {
			return fmt.Errorf("parse staged promotion time: %w", err)
		}
		if bytes.Equal(certificate.Raw, parseSAMLPEMCertificate(provider.SPCertificatePEMNext)) && provider.SPPrivateKeyPEM == provider.SPPrivateKeyPEMNext {
			return s.clearSAMLRotationStage(ctx, provider.Name)
		}
		if !currentKeyMatches && provider.SPPrivateKeyPEM != provider.SPPrivateKeyPEMNext {
			return errors.New("current SAML certificate does not match its private key")
		}
		if !now.Before(promoteAt) {
			if err := s.persistSAMLRotationSecret(ctx, provider.Name, "sp_private_key_pem", provider.SPPrivateKeyPEMNext); err != nil {
				return err
			}
			if err := s.saveSAMLRotationConfig(ctx, provider.Name, func(current *config.SAMLProviderConfig) {
				current.SPCertificatePEM = current.SPCertificatePEMNext
			}); err != nil {
				return err
			}
			if err := s.clearSAMLRotationStage(ctx, provider.Name); err != nil {
				return err
			}
			if s.Logger != nil && s.Logger.Server != nil {
				s.Logger.Server.Printf("SAML service-provider certificate promoted for %s", provider.Name)
			}
		}
		return nil
	}
	if !currentKeyMatches {
		return errors.New("current SAML certificate does not match its private key")
	}
	if !samlCertificateNeedsRotation(certificate.NotAfter, now, samlCertificateRotationThreshold(provider.CertExpiryDays)) {
		return nil
	}
	newCertificate, newPrivateKey, err := generateExternalSAMLKeypair(now, samlCertificateValidity(provider.CertExpiryDays))
	if err != nil {
		return err
	}
	if err := s.persistSAMLRotationSecret(ctx, provider.Name, "sp_private_key_pem_next", string(newPrivateKey)); err != nil {
		return err
	}
	if err := s.saveSAMLRotationConfig(ctx, provider.Name, func(current *config.SAMLProviderConfig) {
		if current.SPCertificatePEM == "" {
			current.SPCertificatePEM = string(certificatePEM)
		}
		current.SPCertificatePEMNext = string(newCertificate)
		current.SPPromoteAt = now.Add(7 * 24 * time.Hour).Format(time.RFC3339)
	}); err != nil {
		return err
	}
	if s.Logger != nil && s.Logger.Server != nil {
		s.Logger.Server.Printf("SAML service-provider certificate staged for %s with promotion at %s", provider.Name, now.Add(7*24*time.Hour).Format(time.RFC3339))
	}
	return nil
}

func (s *Server) saveSAMLRotationConfig(ctx context.Context, name string, update func(*config.SAMLProviderConfig)) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.configMu.Lock()
	defer s.configMu.Unlock()
	if s.Config == nil || s.ConfigPath == "" {
		return errors.New("SAML configuration is unavailable")
	}
	for i := range s.Config.Server.Auth.SAML.Providers {
		if s.Config.Server.Auth.SAML.Providers[i].Name != name {
			continue
		}
		previous := s.Config.Server.Auth.SAML.Providers[i]
		update(&s.Config.Server.Auth.SAML.Providers[i])
		if err := config.Save(s.Config, s.ConfigPath); err != nil {
			s.Config.Server.Auth.SAML.Providers[i] = previous
			return err
		}
		s.invalidateSAMLServiceProvider(name)
		return nil
	}
	return errors.New("SAML provider no longer exists")
}

func (s *Server) clearSAMLRotationConfig(ctx context.Context, name string) error {
	return s.saveSAMLRotationConfig(ctx, name, func(provider *config.SAMLProviderConfig) {
		provider.SPCertificatePEMNext = ""
	})
}

func (s *Server) clearSAMLRotationStage(ctx context.Context, name string) error {
	if err := s.clearSAMLRotationConfig(ctx, name); err != nil {
		return err
	}
	if err := s.saveSAMLRotationConfig(ctx, name, func(provider *config.SAMLProviderConfig) {
		provider.SPPromoteAt = ""
	}); err != nil {
		return err
	}
	return s.persistSAMLRotationSecret(ctx, name, "sp_private_key_pem_next", "")
}

func parseSAMLPEMCertificate(certificatePEM string) []byte {
	block, _ := pem.Decode([]byte(certificatePEM))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil
	}
	return certificate.Raw
}

func generateSAMLSigningCertificateFromKey(now time.Time, validity time.Duration, privateKeyPEM string) ([]byte, error) {
	if validity <= 0 || validity > 20*365*24*time.Hour {
		return nil, errors.New("SAML SP certificate validity must be greater than zero and no more than twenty years")
	}
	signer, err := parseSAMLPrivateKey([]byte(privateKeyPEM))
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("generate SAML SP certificate serial: %w", err)
	}
	if serial.Sign() == 0 {
		serial.SetInt64(1)
	}
	template := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "CasSpeed SAML Service Provider"}, NotBefore: now.UTC().Add(-5 * time.Minute), NotAfter: now.UTC().Add(validity), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, template, template, signer.Public(), signer)
	if err != nil {
		return nil, fmt.Errorf("create recovered SAML SP certificate: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}
