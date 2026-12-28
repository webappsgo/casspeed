package server

import (
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/casapps/casspeed/src/config"
	"github.com/go-acme/lego/v5/acme"
	"github.com/go-acme/lego/v5/certcrypto"
	"github.com/go-acme/lego/v5/certificate"
	"github.com/go-acme/lego/v5/challenge"
	"github.com/go-acme/lego/v5/challenge/tlsalpn01"
	"github.com/go-acme/lego/v5/lego"
	"github.com/go-acme/lego/v5/providers/dns"
	"github.com/go-acme/lego/v5/registration"
	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
	"gopkg.in/yaml.v3"
)

const (
	legoProductionDirectory = "https://acme-v02.api.letsencrypt.org/directory"
	legoStagingDirectory    = "https://acme-staging-v02.api.letsencrypt.org/directory"
)

var (
	legoEnvironmentMu sync.Mutex
	legoIssuanceMu    sync.Mutex
	acmeChallengeData = &acmeChallengeStore{http: map[string]string{}, tls: map[string]*tls.Certificate{}}
	acmeVariableName  = regexp.MustCompile(`[A-Z][A-Z0-9_]{0,63}`)
	acmeEnvName       = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)
	acmeReservedEnv   = map[string]struct{}{"PATH": {}, "HOME": {}, "TMPDIR": {}, "LD_PRELOAD": {}, "DYLD_INSERT_LIBRARIES": {}, "GOENV": {}, "GOTOOLCHAIN": {}}
)

func prepareACMEDNSCredentials(cfg *config.Config, configPath string, key []byte, previousKeys ...[]byte) error {
	if cfg == nil {
		return nil
	}
	credentials := cfg.Server.SSL.LetsEncrypt.DNSCredentials
	secretsPath := filepath.Join(filepath.Dir(configPath), "secrets.yml")
	if len(credentials) > 0 {
		encrypted, err := encryptACMEDNSCredentials(key, credentials)
		if err != nil {
			return err
		}
		cfg.Server.SSL.LetsEncrypt.DNSCredentials = encrypted
		if err := config.Save(cfg, configPath); err != nil {
			cfg.Server.SSL.LetsEncrypt.DNSCredentials = credentials
			return fmt.Errorf("stage encrypted DNS credentials: %w", err)
		}
		if err := config.SaveEncryptedACMEDNSCredentials(secretsPath, key, encrypted); err != nil {
			return fmt.Errorf("persist encrypted DNS credentials: %w", err)
		}
		cfg.Server.SSL.LetsEncrypt.DNSCredentials = nil
		if err := config.Save(cfg, configPath); err != nil {
			cfg.Server.SSL.LetsEncrypt.DNSCredentials = encrypted
			return fmt.Errorf("remove DNS credentials from server configuration: %w", err)
		}
	}
	encrypted, err := config.LoadEncryptedACMEDNSCredentials(secretsPath, key)
	if err != nil && len(previousKeys) > 0 && len(previousKeys[0]) == 32 {
		if rotationErr := reencryptACMEDNSCredentials(configPath, previousKeys[0], key); rotationErr != nil {
			return fmt.Errorf("recover DNS credentials during encryption-key rotation: %w", rotationErr)
		}
		encrypted, err = config.LoadEncryptedACMEDNSCredentials(secretsPath, key)
	}
	if err != nil {
		return fmt.Errorf("load DNS credentials from secrets file: %w", err)
	}
	cfg.Server.SSL.LetsEncrypt.DNSCredentials = encrypted
	return nil
}

func persistACMEDNSCredentials(cfg *config.Config, configPath string, key []byte) error {
	if cfg == nil {
		return nil
	}
	credentials := cfg.Server.SSL.LetsEncrypt.DNSCredentials
	encrypted, err := encryptACMEDNSCredentials(key, credentials)
	if err != nil {
		return err
	}
	secretsPath := filepath.Join(filepath.Dir(configPath), "secrets.yml")
	if len(encrypted) > 0 {
		cfg.Server.SSL.LetsEncrypt.DNSCredentials = encrypted
		if err := config.Save(cfg, configPath); err != nil {
			return fmt.Errorf("stage encrypted DNS credentials: %w", err)
		}
	}
	if err := config.SaveEncryptedACMEDNSCredentials(secretsPath, key, encrypted); err != nil {
		return fmt.Errorf("persist encrypted DNS credentials: %w", err)
	}
	cfg.Server.SSL.LetsEncrypt.DNSCredentials = nil
	if err := config.Save(cfg, configPath); err != nil {
		cfg.Server.SSL.LetsEncrypt.DNSCredentials = encrypted
		return fmt.Errorf("remove DNS credentials from server configuration: %w", err)
	}
	cfg.Server.SSL.LetsEncrypt.DNSCredentials = encrypted
	return nil
}

// reencryptACMEDNSCredentials migrates every stored DNS credential to the active key.
// Values already written with the active key are safe to process again after a restart.
func reencryptACMEDNSCredentials(configPath string, previousKey, currentKey []byte) error {
	if len(previousKey) != 32 || len(currentKey) != 32 {
		return errors.New("server encryption key is unavailable")
	}
	secretsPath := filepath.Join(filepath.Dir(configPath), "secrets.yml")
	data, err := os.ReadFile(secretsPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("read DNS credential secrets: %w", err)
	}
	values := map[string]any{}
	if err := yaml.Unmarshal(data, &values); err != nil {
		return fmt.Errorf("parse DNS credential secrets: %w", err)
	}
	serverValues, _ := values["server"].(map[string]any)
	sslValues, _ := serverValues["ssl"].(map[string]any)
	letsencryptValues, _ := sslValues["letsencrypt"].(map[string]any)
	stored, _ := letsencryptValues["dns_credentials"].(map[string]any)
	if len(stored) == 0 {
		return nil
	}
	plain := make(map[string]string, len(stored))
	for name, raw := range stored {
		value, ok := raw.(string)
		if !ok || value == "" {
			return fmt.Errorf("DNS credential %s is invalid", name)
		}
		decrypted, currentErr := decryptACMEDNSCredential(currentKey, value)
		if currentErr != nil {
			decrypted, err = decryptACMEDNSCredential(previousKey, value)
			if err != nil {
				return fmt.Errorf("DNS credential %s cannot be decrypted by either rotation key", name)
			}
		}
		plain[name] = decrypted
	}
	encrypted, err := encryptACMEDNSCredentials(currentKey, plain)
	if err != nil {
		return err
	}
	return config.SaveEncryptedACMEDNSCredentials(secretsPath, currentKey, encrypted)
}

func maskedACMEDNSCredentials(credentials map[string]string) map[string]string {
	if len(credentials) == 0 {
		return map[string]string{}
	}
	masked := make(map[string]string, len(credentials))
	for name := range credentials {
		masked[name] = "********"
	}
	return masked
}

func plainACMEDNSCredentials(key []byte, credentials map[string]string, previousKeys ...[]byte) (map[string]string, error) {
	plain := make(map[string]string, len(credentials))
	for name, value := range credentials {
		if strings.HasPrefix(value, "enc:v1:") {
			decrypted, err := decryptACMEDNSCredential(key, value)
			if err != nil && len(previousKeys) > 0 && len(previousKeys[0]) == 32 {
				decrypted, err = decryptACMEDNSCredential(previousKeys[0], value)
			}
			if err != nil {
				return nil, fmt.Errorf("DNS credential %s cannot be decrypted", name)
			}
			plain[name] = decrypted
		} else {
			plain[name] = value
		}
	}
	return plain, nil
}

type acmeChallengeStore struct {
	sync.RWMutex
	http map[string]string
	tls  map[string]*tls.Certificate
}

func (p *acmeChallengeStore) Present(_ context.Context, domain, token, keyAuth string) error {
	p.Lock()
	defer p.Unlock()
	if token == "" || keyAuth == "" || domain == "" {
		return errors.New("ACME challenge is incomplete")
	}
	p.http[domain+"\x00"+token] = keyAuth
	certificate, err := tlsalpn01.ChallengeCert(domain, keyAuth)
	if err != nil {
		delete(p.http, domain+"\x00"+token)
		return fmt.Errorf("create TLS-ALPN challenge certificate: %w", err)
	}
	p.tls[domain] = certificate
	return nil
}

func (p *acmeChallengeStore) CleanUp(_ context.Context, domain, token, _ string) error {
	p.Lock()
	defer p.Unlock()
	delete(p.http, domain+"\x00"+token)
	delete(p.tls, domain)
	return nil
}

func (p *acmeChallengeStore) response(domain, token string) (string, bool) {
	p.RLock()
	defer p.RUnlock()
	value, ok := p.http[domain+"\x00"+token]
	return value, ok
}

func (p *acmeChallengeStore) certificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if hello == nil || !containsString(hello.SupportedProtos, tlsalpn01.ACMETLS1Protocol) {
		return nil, nil
	}
	p.RLock()
	defer p.RUnlock()
	cert, ok := p.tls[strings.TrimSuffix(strings.ToLower(hello.ServerName), ".")]
	if !ok {
		return nil, nil
	}
	return cert, nil
}

// handleACMEHTTPChallenge serves only challenges currently being solved by lego.
func (s *Server) handleACMEHTTPChallenge(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet || strings.Contains(r.URL.Path, "..") {
		http.NotFound(w, r)
		return
	}
	token := strings.TrimPrefix(r.URL.Path, "/.well-known/acme-challenge/")
	if token == "" || strings.Contains(token, "/") {
		http.NotFound(w, r)
		return
	}
	host := r.Host
	if parsedHost, _, err := net.SplitHostPort(host); err == nil {
		host = parsedHost
	}
	value, ok := acmeChallengeData.response(strings.TrimSuffix(strings.ToLower(host), "."), token)
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(value))
}

// acmeTLSCertificate returns a temporary certificate only for an active ACME-TLS/1 challenge.
func (s *Server) acmeTLSCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	return acmeChallengeData.certificate(hello)
}

func (s *Server) httpsTLSConfig() *tls.Config {
	minimum := uint16(tls.VersionTLS12)
	s.configMu.RLock()
	if strings.ReplaceAll(s.Config.Server.SSL.MinVersion, " ", "") == "TLS1.3" {
		minimum = tls.VersionTLS13
	}
	s.configMu.RUnlock()
	return &tls.Config{MinVersion: minimum, GetCertificate: s.tlsCertificate}
}

func (s *Server) tlsCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if hello == nil {
		return nil, errors.New("TLS client hello is unavailable")
	}
	if certificate, err := s.acmeTLSCertificate(hello); err != nil || certificate != nil {
		return certificate, err
	}
	s.configMu.RLock()
	settings := s.Config.Server.SSL
	configDir := filepath.Dir(s.ConfigPath)
	s.configMu.RUnlock()
	candidatePairs := [][2]string{}
	if settings.Cert != "" && settings.Key != "" {
		candidatePairs = append(candidatePairs, [2]string{settings.Cert, settings.Key})
	}
	host := strings.TrimSuffix(strings.ToLower(hello.ServerName), ".")
	if host != "" {
		systemHosts := []string{host, strings.TrimSuffix(strings.ToLower(startupFQDN()), ".")}
		seen := make(map[string]bool, len(systemHosts))
		for _, systemHost := range systemHosts {
			if systemHost == "" || seen[systemHost] {
				continue
			}
			seen[systemHost] = true
			for _, certificate := range []string{"fullchain.pem", "cert.pem"} {
				directory := filepath.Join("/etc/letsencrypt/live", systemHost)
				candidatePairs = append(candidatePairs, [2]string{filepath.Join(directory, certificate), filepath.Join(directory, "privkey.pem")})
			}
		}
	}
	domainSetting := strings.Join(requestDomains(), ",")
	if domainSetting == "" {
		domainSetting, _ = os.Hostname()
	}
	if domainSetting == "" {
		domainSetting = strings.TrimSpace(os.Getenv("HOSTNAME"))
	}
	if domains := resolveACMEDomains(settings.LetsEncrypt.Domains, startupFQDN(), domainSetting); len(domains) > 0 {
		certificateName := strings.TrimPrefix(domains[0], "*.")
		directory := filepath.Join(configDir, "ssl", "letsencrypt", certificateName)
		if settings.LetsEncrypt.Staging {
			directory = filepath.Join(configDir, "ssl", "letsencrypt", "staging", certificateName)
		}
		candidatePairs = append(candidatePairs, [2]string{filepath.Join(directory, "fullchain.pem"), filepath.Join(directory, "privkey.pem")})
	}
	if host != "" {
		for _, directory := range []string{
			filepath.Join(configDir, "ssl", "letsencrypt", host),
			filepath.Join(configDir, "ssl", "letsencrypt", "staging", host),
			filepath.Join(configDir, "ssl", "local", host),
		} {
			candidatePairs = append(candidatePairs, [2]string{filepath.Join(directory, "fullchain.pem"), filepath.Join(directory, "privkey.pem")})
			candidatePairs = append(candidatePairs, [2]string{filepath.Join(directory, "cert.pem"), filepath.Join(directory, "privkey.pem")})
		}
	}
	for _, pair := range candidatePairs {
		certificate, err := tls.LoadX509KeyPair(pair[0], pair[1])
		if err == nil && certificateMatchesTLSHost(&certificate, host, time.Now()) {
			return &certificate, nil
		}
	}
	return nil, errors.New("no usable TLS certificate is configured")
}

func certificateMatchesTLSHost(certificate *tls.Certificate, host string, now time.Time) bool {
	if certificate == nil || len(certificate.Certificate) == 0 || host == "" {
		return false
	}
	leaf := certificate.Leaf
	if leaf == nil {
		var err error
		leaf, err = x509.ParseCertificate(certificate.Certificate[0])
		if err != nil {
			return false
		}
	}
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return false
	}
	if err := leaf.VerifyHostname(host); err == nil {
		return true
	}
	if len(leaf.DNSNames) == 0 && leaf.Subject.CommonName != "" {
		commonNameCertificate := x509.Certificate{DNSNames: []string{leaf.Subject.CommonName}}
		return commonNameCertificate.VerifyHostname(host) == nil
	}
	return false
}

func (s *Server) validateACMEDNSAtStartup() error {
	if s.Config == nil {
		return errors.New("server configuration is unavailable")
	}
	s.configMu.RLock()
	settings := s.Config.Server.SSL.LetsEncrypt
	key := s.currentEncryptionKey()
	s.configMu.RUnlock()
	if settings.DNSProvider == "" && len(settings.DNSCredentials) == 0 {
		return nil
	}
	credentials, err := decryptACMEDNSCredentials(key, settings.DNSCredentials, s.previousEncryptionKeyForRead())
	if err != nil {
		return errors.New("DNS provider credentials are unavailable")
	}
	return validateLegoDNSProvider(settings.DNSProvider, credentials)
}

func (s *Server) runScheduledSSLRenewal(ctx context.Context) error {
	if s.Config == nil {
		return errors.New("server configuration is unavailable")
	}
	s.configMu.RLock()
	enabled := s.Config.Server.SSL.LetsEncrypt.Enabled
	s.configMu.RUnlock()
	if !enabled {
		return nil
	}
	_, err := s.runSSLRenewal(ctx, false)
	return err
}

type legoAccount struct {
	Email        string                `json:"email"`
	Registration *acme.ExtendedAccount `json:"registration,omitempty"`
	PrivateKey   string                `json:"private_key"`
	Pending      bool                  `json:"pending_registration,omitempty"`
	key          crypto.Signer
}

func (a *legoAccount) GetEmail() string { return a.Email }

func (a *legoAccount) GetRegistration() *acme.ExtendedAccount { return a.Registration }

func (a *legoAccount) GetPrivateKey() crypto.Signer { return a.key }

// legoDNSProviders returns the provider identifiers supported by the bundled lego version.
func legoDNSProviders() []string {
	providers := dns.GetProviderCodes()
	providers = append(providers, "dnsupdate")
	sort.Strings(providers)
	return providers
}

// encryptACMEDNSCredentials converts submitted credentials to the shared enc:v1 envelope.
func encryptACMEDNSCredentials(key []byte, credentials map[string]string) (map[string]string, error) {
	if len(key) != 32 {
		return nil, errors.New("server encryption key is unavailable")
	}
	result := make(map[string]string, len(credentials))
	for name, value := range credentials {
		if name == "" || value == "" {
			return nil, errors.New("DNS credential names and values are required")
		}
		if strings.HasPrefix(value, "enc:v1:") {
			if _, err := decryptACMEDNSCredential(key, value); err != nil {
				return nil, errors.New("DNS credential cannot be decrypted with the current encryption key")
			}
			result[name] = value
			continue
		}
		sealed, err := encryptSecret(key, []byte(value))
		if err != nil {
			return nil, err
		}
		result[name] = "enc:v1:" + base64.StdEncoding.EncodeToString(sealed)
	}
	return result, nil
}

func decryptACMEDNSCredentials(key []byte, credentials map[string]string, previousKeys ...[]byte) (map[string]string, error) {
	if len(key) != 32 {
		return nil, errors.New("server encryption key is unavailable")
	}
	result := make(map[string]string, len(credentials))
	for name, value := range credentials {
		plain, err := decryptACMEDNSCredential(key, value)
		if err != nil && len(previousKeys) > 0 && len(previousKeys[0]) == 32 {
			plain, err = decryptACMEDNSCredential(previousKeys[0], value)
		}
		if err != nil {
			return nil, fmt.Errorf("decrypt DNS credential %s: %w", name, err)
		}
		result[name] = plain
	}
	return result, nil
}

func decryptACMEDNSCredential(key []byte, value string) (string, error) {
	if !strings.HasPrefix(value, "enc:v1:") {
		return "", errors.New("credential is not encrypted")
	}
	sealed, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(value, "enc:v1:"))
	if err != nil {
		return "", errors.New("credential envelope is invalid")
	}
	plain, err := decryptSecret(key, sealed)
	if err != nil {
		return "", errors.New("credential authentication failed")
	}
	return string(plain), nil
}

func encryptSecret(key, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return aead.Seal(nonce, nonce, plaintext, nil), nil
}

func decryptSecret(key, sealed []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(sealed) < aead.NonceSize()+aead.Overhead() {
		return nil, errors.New("credential envelope is truncated")
	}
	nonce := sealed[:aead.NonceSize()]
	return aead.Open(nil, nonce, sealed[aead.NonceSize():], nil)
}

// validateLegoDNSProvider constructs the configured provider with temporary credentials.
func validateLegoDNSProvider(name string, credentials map[string]string) error {
	if strings.TrimSpace(name) == "" {
		return errors.New("DNS provider is required")
	}
	_, err := withLegoProviderEnvironment(legoDNSCredentials(name, credentials), func() (challenge.Provider, error) {
		return dns.NewDNSChallengeProviderByName(legoDNSProviderName(name))
	})
	if err == nil {
		return nil
	}
	for _, match := range acmeVariableName.FindAllString(err.Error(), -1) {
		if strings.Contains(match, "_") && dnsCredentialNamePattern.MatchString(match) {
			return fmt.Errorf("DNS provider configuration requires %s", match)
		}
	}
	return errors.New("DNS provider configuration is invalid")
}

func legoDNSProviderName(name string) string {
	if strings.EqualFold(strings.TrimSpace(name), "dnsupdate") {
		return "rfc2136"
	}
	return strings.TrimSpace(name)
}

func legoDNSCredentials(name string, credentials map[string]string) map[string]string {
	result := make(map[string]string, len(credentials)+2)
	for key, value := range credentials {
		result[key] = value
	}
	if !strings.EqualFold(legoDNSProviderName(name), "rfc2136") {
		return result
	}
	for key, value := range credentials {
		if strings.HasPrefix(key, "RFC2136_") {
			legoName := "DNSUPDATE_" + strings.TrimPrefix(key, "RFC2136_")
			if existing, ok := result[legoName]; ok && existing != value {
				continue
			}
			result[legoName] = value
		}
	}
	return result
}

func withLegoProviderEnvironment[T any](credentials map[string]string, construct func() (T, error)) (T, error) {
	legoEnvironmentMu.Lock()
	defer legoEnvironmentMu.Unlock()
	previous := make(map[string]struct {
		value string
		set   bool
	}, len(credentials))
	for name, value := range credentials {
		if !acmeEnvName.MatchString(name) || strings.ContainsAny(name, "=\x00") || strings.ContainsRune(value, '\x00') {
			var zero T
			return zero, errors.New("DNS provider environment contains an invalid entry")
		}
		if _, reserved := acmeReservedEnv[name]; reserved {
			var zero T
			return zero, errors.New("DNS provider environment contains a reserved variable")
		}
		prior, exists := os.LookupEnv(name)
		previous[name] = struct {
			value string
			set   bool
		}{prior, exists}
	}
	defer func() {
		for name, prior := range previous {
			if prior.set {
				_ = os.Setenv(name, prior.value)
			} else {
				_ = os.Unsetenv(name)
			}
		}
	}()
	for name, value := range credentials {
		if err := os.Setenv(name, value); err != nil {
			var zero T
			return zero, errors.New("unable to set temporary DNS provider environment")
		}
	}
	return construct()
}

func (s *Server) runSSLRenewal(ctx context.Context, force bool) (*x509.Certificate, error) {
	renewalExpected := force || s.managedCertificateNeedsRenewal()
	cert, err := s.performSSLRenewal(ctx, force)
	adminLink := "/server/" + configuredAdminPath(s.Config) + "/ssl"
	if err != nil {
		s.recordAdminSSLNotification(ctx, "ssl_renewal_failed", "error", "SSL certificate renewal failed", "The managed SSL certificate could not be renewed.", adminLink)
		return nil, err
	}
	if renewalExpected && cert != nil {
		s.recordAdminSSLNotification(ctx, "ssl_renewed", "success", "SSL certificate renewed", "The managed SSL certificate was renewed successfully.", adminLink)
	}
	return cert, nil
}

func (s *Server) managedCertificateNeedsRenewal() bool {
	if s.Config == nil {
		return true
	}
	s.configMu.RLock()
	settings := s.Config.Server.SSL.LetsEncrypt
	domainSetting := strings.Join(requestDomains(), ",")
	if domainSetting == "" {
		domainSetting, _ = os.Hostname()
	}
	if domainSetting == "" {
		domainSetting = strings.TrimSpace(os.Getenv("HOSTNAME"))
	}
	configPath := s.ConfigPath
	s.configMu.RUnlock()
	if !settings.Enabled {
		return false
	}
	domains := resolveACMEDomains(settings.Domains, startupFQDN(), domainSetting)
	if len(domains) == 0 {
		return true
	}
	base := filepath.Join(filepath.Dir(configPath), "ssl", "letsencrypt", strings.TrimPrefix(domains[0], "*."))
	if settings.Staging {
		base = filepath.Join(filepath.Dir(configPath), "ssl", "letsencrypt", "staging", strings.TrimPrefix(domains[0], "*."))
	}
	resourcePath := filepath.Join(base, "resource.json")
	resourceBytes, resourceErr := os.ReadFile(resourcePath)
	if resourceErr != nil {
		return true
	}
	var resource certificate.Resource
	if json.Unmarshal(resourceBytes, &resource) != nil || !sameACMEDomains(resource.Domains, domains) {
		return true
	}
	pemBytes, err := os.ReadFile(filepath.Join(base, "fullchain.pem"))
	return err != nil || certificateExpiresWithin(pemBytes, 30*24*time.Hour)
}

func (s *Server) recordAdminSSLNotification(ctx context.Context, key, kind, title, message, link string) {
	if err := s.NotifyAdminEvent(ctx, key, kind, title, message, link); err != nil && s.Logger != nil && s.Logger.Error != nil {
		s.Logger.Error.Printf("could not store administrator SSL notification: %v", err)
	}
}

func (s *Server) performSSLRenewal(ctx context.Context, force bool) (result *x509.Certificate, resultErr error) {
	shouldAttempt := force || s.managedCertificateNeedsRenewal()
	var rollbackCertificate func() error
	var previousDNSValidation *time.Time
	dnsValidationChanged := false
	legoIssuanceMu.Lock()
	defer legoIssuanceMu.Unlock()
	defer func() {
		if !shouldAttempt {
			return
		}
		if s.SchedulerStore == nil {
			if resultErr == nil {
				resultErr = errors.New("ACME status storage is unavailable")
			}
			return
		}
		code := classifyACMEError(resultErr)
		if storeErr := s.SchedulerStore.SetACMECertificateAttempt(ctx, time.Now().UTC(), code); storeErr != nil {
			if resultErr == nil {
				resultErr = errors.New("could not persist ACME attempt status")
			}
			_ = s.SchedulerStore.SetACMECertificateAttempt(ctx, time.Now().UTC(), "storage")
		}
		if resultErr != nil {
			if rollbackCertificate != nil {
				if rollbackErr := rollbackCertificate(); rollbackErr != nil && s.Logger != nil && s.Logger.Error != nil {
					s.Logger.Error.Printf("could not restore previous managed SSL certificate after failed attempt")
				}
			}
			if dnsValidationChanged {
				var restoreErr error
				if previousDNSValidation == nil {
					restoreErr = s.SchedulerStore.ClearACMEDNSValidatedAt(ctx)
				} else {
					restoreErr = s.SchedulerStore.SetACMEDNSValidatedAt(ctx, *previousDNSValidation)
				}
				if restoreErr != nil && s.Logger != nil && s.Logger.Error != nil {
					s.Logger.Error.Printf("could not restore DNS validation metadata after failed SSL attempt")
				}
			}
		}
	}()
	if s.Config == nil {
		return nil, errors.New("server configuration is unavailable")
	}
	s.configMu.RLock()
	settings := s.Config.Server.SSL
	domainSetting := strings.Join(requestDomains(), ",")
	if domainSetting == "" {
		domainSetting, _ = os.Hostname()
	}
	if domainSetting == "" {
		domainSetting = strings.TrimSpace(os.Getenv("HOSTNAME"))
	}
	configPath := s.ConfigPath
	key := s.currentEncryptionKey()
	s.configMu.RUnlock()
	if !settings.LetsEncrypt.Enabled {
		return nil, errors.New("ACME is disabled")
	}
	if settings.LetsEncrypt.Challenge != "http-01" && settings.LetsEncrypt.Challenge != "tls-alpn-01" && settings.LetsEncrypt.Challenge != "dns-01" {
		return nil, errors.New("ACME challenge type is invalid")
	}
	domains := resolveACMEDomains(settings.LetsEncrypt.Domains, startupFQDN(), domainSetting)
	if len(domains) == 0 {
		return nil, errors.New("ACME requires a configured public DNS name")
	}
	for _, domain := range domains {
		if err := validatePublicACMEDomain(domain); err != nil {
			return nil, err
		}
		if strings.HasPrefix(domain, "*.") && settings.LetsEncrypt.Challenge != "dns-01" {
			return nil, errors.New("wildcard certificates require a DNS-01 challenge")
		}
	}
	fqdn := domains[0]
	certificateName := strings.TrimPrefix(fqdn, "*.")
	if settings.LetsEncrypt.Challenge == "dns-01" {
		credentials, err := decryptACMEDNSCredentials(key, settings.LetsEncrypt.DNSCredentials, s.previousEncryptionKeyForRead())
		if err != nil {
			return nil, errors.New("DNS provider credentials are unavailable")
		}
		if err := validateLegoDNSProvider(settings.LetsEncrypt.DNSProvider, credentials); err != nil {
			return nil, err
		}
	}
	base := filepath.Join(filepath.Dir(configPath), "ssl", "letsencrypt", certificateName)
	if settings.LetsEncrypt.Staging {
		base = filepath.Join(filepath.Dir(configPath), "ssl", "letsencrypt", "staging", certificateName)
	}
	if err := os.MkdirAll(base, 0700); err != nil {
		return nil, fmt.Errorf("create managed certificate directory: %w", err)
	}
	if err := os.Chmod(base, 0700); err != nil {
		return nil, fmt.Errorf("secure managed certificate directory: %w", err)
	}
	accountPath := filepath.Join(filepath.Dir(base), "account.json")
	account, err := loadLegoAccount(accountPath, settings.LetsEncrypt.Email)
	if err != nil {
		return nil, err
	}
	legoConfig := lego.NewConfig(account)
	legoConfig.CADirURL = legoProductionDirectory
	if settings.LetsEncrypt.Staging {
		legoConfig.CADirURL = legoStagingDirectory
	}
	client, err := lego.NewClient(legoConfig)
	if err != nil {
		return nil, fmt.Errorf("initialize ACME client: %w", err)
	}
	if err := client.Challenge.SetHTTP01Provider(acmeChallengeData); err != nil {
		return nil, fmt.Errorf("configure HTTP-01 challenge: %w", err)
	}
	if err := client.Challenge.SetTLSALPN01Provider(acmeChallengeData); err != nil {
		return nil, fmt.Errorf("configure TLS-ALPN-01 challenge: %w", err)
	}
	if settings.LetsEncrypt.Challenge == "dns-01" {
		credentials, _ := decryptACMEDNSCredentials(key, settings.LetsEncrypt.DNSCredentials, s.previousEncryptionKeyForRead())
		provider, err := withLegoProviderEnvironment(legoDNSCredentials(settings.LetsEncrypt.DNSProvider, credentials), func() (challenge.Provider, error) {
			return dns.NewDNSChallengeProviderByName(legoDNSProviderName(settings.LetsEncrypt.DNSProvider))
		})
		if err != nil {
			return nil, errors.New("DNS provider configuration is invalid")
		}
		if err := client.Challenge.SetDNS01Provider(provider); err != nil {
			return nil, errors.New("DNS provider configuration is invalid")
		}
	}
	if account.Registration == nil {
		if !account.Pending {
			return nil, errors.New("saved ACME account registration state is invalid")
		}
		if err := saveLegoAccount(accountPath, account); err != nil {
			return nil, err
		}
		registered, resolveErr := client.Registration.ResolveAccountByKey(ctx)
		if resolveErr != nil {
			registered, err = client.Registration.Register(ctx, registration.RegisterOptions{TermsOfServiceAgreed: true})
		}
		if err != nil {
			return nil, errors.New("register ACME account failed")
		}
		if registered == nil {
			return nil, errors.New("ACME returned no account registration")
		}
		account.Registration = registered
		account.Pending = false
		if err := saveLegoAccount(accountPath, account); err != nil {
			return nil, err
		}
	}
	resourcePath := filepath.Join(base, "resource.json")
	resource := &certificate.Resource{Domains: append([]string(nil), domains...)}
	var issueErr error
	if stored, err := os.ReadFile(resourcePath); err == nil {
		if err := json.Unmarshal(stored, &resource); err != nil {
			return nil, errors.New("managed certificate metadata is invalid")
		}
		if sameACMEDomains(resource.Domains, domains) {
			certificatePEM, certErr := os.ReadFile(filepath.Join(base, "fullchain.pem"))
			privateKeyPEM, keyErr := os.ReadFile(filepath.Join(base, "privkey.pem"))
			if certErr != nil || keyErr != nil {
				return nil, errors.New("managed certificate files are incomplete")
			}
			resource.Certificate, resource.PrivateKey = certificatePEM, privateKeyPEM
			if force || certificateExpiresWithin(certificatePEM, 30*24*time.Hour) {
				resource, issueErr = client.Certificate.Renew(ctx, *resource, &certificate.RenewOptions{Bundle: true})
			} else {
				cert, parseErr := certcrypto.ParsePEMCertificate(certificatePEM)
				if parseErr != nil {
					return nil, errors.New("managed certificate is invalid")
				}
				return cert, nil
			}
		} else {
			resource, issueErr = client.Certificate.Obtain(ctx, certificate.ObtainRequest{Domains: domains, KeyType: certcrypto.EC256, Bundle: true})
		}
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("read managed certificate metadata: %w", err)
	} else {
		resource, issueErr = client.Certificate.Obtain(ctx, certificate.ObtainRequest{Domains: domains, KeyType: certcrypto.EC256, Bundle: true})
	}
	if issueErr != nil {
		return nil, errors.New("managed certificate issuance or renewal failed")
	}
	if resource == nil {
		return nil, errors.New("ACME returned no certificate")
	}
	cert, err := certcrypto.ParsePEMCertificate(resource.Certificate)
	if err != nil {
		return nil, errors.New("ACME returned an invalid certificate")
	}
	rollbackCertificate, err = saveManagedCertificateWithRollback(base, resource)
	if err != nil {
		return nil, err
	}
	if settings.LetsEncrypt.Challenge == "dns-01" {
		if s.SchedulerStore == nil {
			return nil, errors.New("DNS validation metadata storage is unavailable")
		}
		previousDNSValidation, err = s.SchedulerStore.GetACMEDNSValidatedAt(ctx)
		if err != nil {
			return nil, errors.New("DNS validation metadata is unavailable")
		}
		dnsValidationChanged = true
		if err := s.SchedulerStore.SetACMEDNSValidatedAt(ctx, time.Now().UTC()); err != nil {
			return nil, fmt.Errorf("record DNS certificate validation: %w", err)
		}
	}
	return cert, nil
}

func (s *Server) clearACMEDNSValidationIfChanged(ctx context.Context, previous, updated config.LetsEncryptConfig) error {
	key := s.currentEncryptionKey()
	oldCredentials, err := plainACMEDNSCredentials(key, previous.DNSCredentials, s.previousEncryptionKeyForRead())
	if err != nil {
		return errors.New("saved DNS credentials cannot be decrypted")
	}
	newCredentials, err := plainACMEDNSCredentials(key, updated.DNSCredentials, s.previousEncryptionKeyForRead())
	if err != nil {
		return errors.New("updated DNS credentials cannot be decrypted")
	}
	if previous.DNSProvider == updated.DNSProvider && sameACMEDNSCredentials(oldCredentials, newCredentials) {
		return nil
	}
	if s.SchedulerStore == nil {
		return errors.New("DNS validation metadata storage is unavailable")
	}
	return s.SchedulerStore.ClearACMEDNSValidatedAt(ctx)
}

func sameACMEDNSCredentials(left, right map[string]string) bool {
	if len(left) != len(right) {
		return false
	}
	for name, value := range left {
		if right[name] != value {
			return false
		}
	}
	return true
}

func loadLegoAccount(path, email string) (*legoAccount, error) {
	account := &legoAccount{Email: email}
	data, err := os.ReadFile(path)
	if err == nil {
		if json.Unmarshal(data, account) != nil || account.Email == "" || account.PrivateKey == "" {
			return nil, errors.New("saved ACME account is invalid")
		}
		account.Email = email
		key, parseErr := certcrypto.ParsePEMPrivateKey([]byte(account.PrivateKey))
		if parseErr != nil {
			return nil, errors.New("saved ACME account key is invalid")
		}
		account.key = key
		return account, nil
	}
	if !os.IsNotExist(err) {
		return nil, fmt.Errorf("read ACME account: %w", err)
	}
	key, err := certcrypto.GeneratePrivateKey(certcrypto.EC256)
	if err != nil {
		return nil, fmt.Errorf("generate ACME account key: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("encode ACME account key: %w", err)
	}
	account.key = key
	account.Pending = true
	account.PrivateKey = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	return account, nil
}

func saveLegoAccount(path string, account *legoAccount) error {
	data, err := json.Marshal(account)
	if err != nil {
		return fmt.Errorf("encode ACME account: %w", err)
	}
	return atomicPrivateWrite(path, data)
}

func saveManagedCertificate(dir string, resource *certificate.Resource) error {
	if resource == nil || len(resource.Certificate) == 0 || len(resource.PrivateKey) == 0 {
		return errors.New("ACME returned an incomplete certificate")
	}
	metadata, err := json.Marshal(resource)
	if err != nil {
		return fmt.Errorf("encode certificate metadata: %w", err)
	}
	for name, contents := range map[string][]byte{"fullchain.pem": resource.Certificate, "privkey.pem": resource.PrivateKey, "resource.json": metadata} {
		if err := atomicPrivateWrite(filepath.Join(dir, name), contents); err != nil {
			return fmt.Errorf("save managed certificate %s: %w", name, err)
		}
	}
	return nil
}

func saveManagedCertificateWithRollback(dir string, resource *certificate.Resource) (func() error, error) {
	previous := make(map[string][]byte, 3)
	absent := make(map[string]bool, 3)
	for _, name := range []string{"fullchain.pem", "privkey.pem", "resource.json"} {
		path := filepath.Join(dir, name)
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			absent[name] = true
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("inspect managed certificate file: %w", err)
		}
		if !info.Mode().IsRegular() {
			return nil, errors.New("managed certificate path is not a regular file")
		}
		contents, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read previous managed certificate: %w", err)
		}
		previous[name] = contents
	}
	rollback := func() error {
		for _, name := range []string{"fullchain.pem", "privkey.pem", "resource.json"} {
			path := filepath.Join(dir, name)
			if absent[name] {
				if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
					return err
				}
				continue
			}
			if err := atomicPrivateWriteRaw(path, previous[name]); err != nil {
				return err
			}
		}
		return nil
	}
	if err := saveManagedCertificate(dir, resource); err != nil {
		_ = rollback()
		return nil, err
	}
	return rollback, nil
}

func atomicPrivateWrite(path string, data []byte) error {
	return atomicPrivateWriteRaw(path, append(append([]byte(nil), data...), '\n'))
}

func atomicPrivateWriteRaw(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	temporary, err := os.CreateTemp(dir, ".acme-*")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		_ = os.Remove(temporaryPath)
		return err
	}
	if _, err := temporary.Write(data); err != nil {
		_ = temporary.Close()
		_ = os.Remove(temporaryPath)
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		_ = os.Remove(temporaryPath)
		return err
	}
	if err := temporary.Close(); err != nil {
		_ = os.Remove(temporaryPath)
		return err
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		_ = os.Remove(temporaryPath)
		return err
	}
	return nil
}

func certificateExpiresWithin(certificatePEM []byte, window time.Duration) bool {
	cert, err := certcrypto.ParsePEMCertificate(certificatePEM)
	return err != nil || !cert.NotAfter.After(time.Now().Add(window))
}

func validatePublicACMEDomain(domain string) error {
	domain = strings.TrimPrefix(domain, "*.")
	if domain == "" || net.ParseIP(domain) != nil || !strings.Contains(domain, ".") {
		return errors.New("ACME requires a public DNS name")
	}
	for _, suffix := range []string{".localhost", ".local", ".test", ".example", ".invalid", ".lan", ".internal", ".home", ".home.arpa", ".localdomain", ".intranet", ".corp", ".private", ".onion", ".i2p", ".exit"} {
		if strings.HasSuffix(domain, suffix) {
			return errors.New("ACME cannot issue certificates for this hostname")
		}
	}
	ascii, err := idna.Lookup.ToASCII(domain)
	if err != nil || len(ascii) > 253 || strings.ContainsAny(ascii, "/:@?#[]\\") {
		return errors.New("ACME requires a valid public DNS name")
	}
	for _, label := range strings.Split(ascii, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return errors.New("ACME requires a valid public DNS name")
		}
		for _, character := range label {
			if (character < 'a' || character > 'z') && (character < '0' || character > '9') && character != '-' {
				return errors.New("ACME requires a valid public DNS name")
			}
		}
	}
	return nil
}

func acmeDomains(setting string) []string {
	parts := strings.Split(setting, ",")
	domains := make([]string, 0, len(parts)+1)
	seen := make(map[string]struct{}, len(parts)+1)
	for _, part := range parts {
		domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(part)), ".")
		if domain == "" {
			continue
		}
		if _, ok := seen[domain]; ok {
			continue
		}
		seen[domain] = struct{}{}
		domains = append(domains, domain)
	}
	if len(domains) > 1 {
		base, err := publicsuffix.EffectiveTLDPlusOne(strings.TrimPrefix(domains[0], "*."))
		if err == nil {
			allSameBase := true
			for _, domain := range domains[1:] {
				otherBase, baseErr := publicsuffix.EffectiveTLDPlusOne(strings.TrimPrefix(domain, "*."))
				if baseErr != nil || otherBase != base {
					allSameBase = false
					break
				}
			}
			wildcard := "*." + base
			if allSameBase {
				if _, ok := seen[wildcard]; !ok {
					domains = append(domains, wildcard)
				}
			}
		}
	}
	return domains
}

func resolveACMEDomains(configured []string, fqdn, domainSetting string) []string {
	if len(configured) != 0 {
		return normalizeACMEDomainList(configured)
	}
	values := make([]string, 0, 1+strings.Count(domainSetting, ","))
	if strings.TrimSpace(fqdn) != "" {
		values = append(values, fqdn)
	}
	values = append(values, strings.Split(domainSetting, ",")...)
	if len(values) == 0 {
		if hostname, err := os.Hostname(); err == nil {
			values = append(values, hostname)
		}
	}
	return normalizeACMEDomainList(values)
}

func normalizeACMEDomainList(values []string) []string {
	domains := make([]string, 0, len(values))
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(value)), ".")
		if domain == "" {
			continue
		}
		if _, exists := seen[domain]; exists {
			continue
		}
		seen[domain] = struct{}{}
		domains = append(domains, domain)
	}
	return domains
}

func classifyACMEError(err error) string {
	if err == nil {
		return ""
	}
	message := strings.ToLower(err.Error())
	switch {
	case strings.Contains(message, "domain") || strings.Contains(message, "hostname"):
		return "domain"
	case strings.Contains(message, "dns") || strings.Contains(message, "provider") || strings.Contains(message, "credential"):
		return "provider"
	case strings.Contains(message, "challenge"):
		return "challenge"
	case strings.Contains(message, "account") || strings.Contains(message, "register") || strings.Contains(message, "registration"):
		return "account"
	case strings.Contains(message, "certificate") || strings.Contains(message, "issuance") || strings.Contains(message, "renewal"):
		return "issuance"
	case strings.Contains(message, "save") || strings.Contains(message, "storage") || strings.Contains(message, "record"):
		return "storage"
	case strings.Contains(message, "config") || strings.Contains(message, "disabled"):
		return "configuration"
	default:
		return "unknown"
	}
}

func sameACMEDomains(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if !strings.EqualFold(left[index], right[index]) {
			return false
		}
	}
	return true
}
