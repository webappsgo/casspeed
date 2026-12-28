package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/config"
	"github.com/go-acme/lego/v5/certificate"
	"github.com/go-acme/lego/v5/challenge/tlsalpn01"
)

func TestACMEDNSCredentialsUseAuthenticatedEncryption(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	plain := map[string]string{"CF_DNS_API_TOKEN": "test-secret-value"}
	encrypted, err := encryptACMEDNSCredentials(key, plain)
	if err != nil {
		t.Fatal(err)
	}
	if encrypted["CF_DNS_API_TOKEN"] == plain["CF_DNS_API_TOKEN"] || !strings.HasPrefix(encrypted["CF_DNS_API_TOKEN"], "enc:v1:") {
		t.Fatal("DNS credential was not encrypted")
	}
	decrypted, err := decryptACMEDNSCredentials(key, encrypted)
	if err != nil {
		t.Fatal(err)
	}
	if decrypted["CF_DNS_API_TOKEN"] != plain["CF_DNS_API_TOKEN"] {
		t.Fatal("DNS credential did not round-trip")
	}
	wrongKey := []byte("abcdef0123456789abcdef0123456789")
	if _, err := decryptACMEDNSCredentials(wrongKey, encrypted); err == nil {
		t.Fatal("credential decrypted with the wrong key")
	}
}

func TestPrepareACMEDNSCredentialsMovesValuesToSecretsFile(t *testing.T) {
	configDir := t.TempDir()
	configPath := filepath.Join(configDir, "server.yml")
	secretsPath := filepath.Join(configDir, "secrets.yml")
	key := []byte("0123456789abcdef0123456789abcdef")
	plain := "dns-provider-secret"
	if err := os.WriteFile(secretsPath, []byte("server:\n  security:\n    encryption_key: "+base64.StdEncoding.EncodeToString(key)+"\n    encryption_key_version: 1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Server.SSL.LetsEncrypt.DNSProvider = "cloudflare"
	cfg.Server.SSL.LetsEncrypt.DNSCredentials = map[string]string{"CF_DNS_API_TOKEN": plain}
	if err := config.Save(cfg, configPath); err != nil {
		t.Fatal(err)
	}
	if err := prepareACMEDNSCredentials(cfg, configPath, key); err != nil {
		t.Fatal(err)
	}
	serverYAML, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serverYAML), plain) || strings.Contains(string(serverYAML), "dns_credentials") {
		t.Fatalf("server.yml retained a DNS credential: %s", serverYAML)
	}
	secretsYAML, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(secretsYAML), plain) || !strings.Contains(string(secretsYAML), "enc:v1:") {
		t.Fatalf("secrets.yml did not store only encrypted DNS credentials: %s", secretsYAML)
	}
	stored := cfg.Server.SSL.LetsEncrypt.DNSCredentials["CF_DNS_API_TOKEN"]
	if value, err := decryptACMEDNSCredential(key, stored); err != nil || value != plain {
		t.Fatalf("in-memory DNS credential = %q, err=%v", value, err)
	}

	reloaded, err := config.Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := prepareACMEDNSCredentials(reloaded, configPath, key); err != nil {
		t.Fatal(err)
	}
	if value, err := decryptACMEDNSCredential(key, reloaded.Server.SSL.LetsEncrypt.DNSCredentials["CF_DNS_API_TOKEN"]); err != nil || value != plain {
		t.Fatalf("reloaded DNS credential = %q, err=%v", value, err)
	}
}

func TestReencryptACMEDNSCredentialsUsesCurrentKeyAndIsRestartSafe(t *testing.T) {
	configDir := t.TempDir()
	configPath := filepath.Join(configDir, "server.yml")
	secretsPath := filepath.Join(configDir, "secrets.yml")
	previousKey := []byte("0123456789abcdef0123456789abcdef")
	currentKey := []byte("abcdef0123456789abcdef0123456789")
	if err := os.WriteFile(secretsPath, []byte("server:\n  security:\n    encryption_key: "+base64.StdEncoding.EncodeToString(previousKey)+"\n    encryption_key_version: 1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	legacy, err := encryptACMEDNSCredentials(previousKey, map[string]string{"CF_DNS_API_TOKEN": "rotation-secret"})
	if err != nil {
		t.Fatal(err)
	}
	if err := config.SaveEncryptedACMEDNSCredentials(secretsPath, previousKey, legacy); err != nil {
		t.Fatal(err)
	}
	if err := prepareACMEDNSCredentials(config.Default(), configPath, currentKey, previousKey); err != nil {
		t.Fatalf("recover old-key credentials during startup: %v", err)
	}
	stored, err := config.LoadEncryptedACMEDNSCredentials(secretsPath, currentKey)
	if err != nil {
		t.Fatal(err)
	}
	if value, err := decryptACMEDNSCredential(currentKey, stored["CF_DNS_API_TOKEN"]); err != nil || value != "rotation-secret" {
		t.Fatalf("rotated credential = %q, err=%v", value, err)
	}
	if err := reencryptACMEDNSCredentials(configPath, previousKey, currentKey); err != nil {
		t.Fatalf("re-running interrupted rotation recovery: %v", err)
	}
	if _, err := config.LoadEncryptedACMEDNSCredentials(secretsPath, currentKey); err != nil {
		t.Fatalf("credential was not readable after recovery rerun: %v", err)
	}
}

func TestTLSConfigAutomaticallyServesRenewedManagedCertificate(t *testing.T) {
	configDir := t.TempDir()
	configPath := filepath.Join(configDir, "server.yml")
	cfg := config.Default()
	server := minimalServer()
	server.Config = cfg
	server.ConfigPath = configPath
	server.Config.Server.SSL.LetsEncrypt.Enabled = true
	server.encryptionKey = []byte("0123456789abcdef0123456789abcdef")
	t.Setenv("DOMAIN", "renewed.example.com")
	certificateDir := filepath.Join(configDir, "ssl", "letsencrypt", "renewed.example.com")
	if err := os.MkdirAll(certificateDir, 0700); err != nil {
		t.Fatal(err)
	}
	writePair := func(serial int64) {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		template := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: "renewed.example.com"}, DNSNames: []string{"renewed.example.com"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature,
		}
		der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		privateDER, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(certificateDir, "fullchain.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(certificateDir, "privkey.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER}), 0600); err != nil {
			t.Fatal(err)
		}
	}
	getSerial := func() string {
		t.Helper()
		certificate, err := server.httpsTLSConfig().GetCertificate(&tls.ClientHelloInfo{ServerName: "renewed.example.com"})
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := x509.ParseCertificate(certificate.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		return parsed.SerialNumber.String()
	}
	writePair(1)
	source, expiry := server.activeCertificateMetadata(server.Config.Server.SSL)
	if source != "app" || expiry == nil {
		t.Fatalf("active managed certificate metadata = %q, %v; want app and expiry", source, expiry)
	}
	activeCert, err := tlsLoadCertificate(filepath.Join(certificateDir, "fullchain.pem"), filepath.Join(certificateDir, "privkey.pem"))
	expiryValue, ok := expiry.(string)
	if err != nil || !ok || expiryValue != activeCert.NotAfter.UTC().Format(time.RFC3339) {
		t.Fatalf("reported managed certificate expiry = %v, parse error = %v", expiry, err)
	}
	userCertificatePath := filepath.Join(t.TempDir(), "cert.pem")
	userKeyPath := filepath.Join(filepath.Dir(userCertificatePath), "key.pem")
	certificateBytes, err := os.ReadFile(filepath.Join(certificateDir, "fullchain.pem"))
	if err != nil {
		t.Fatal(err)
	}
	keyBytes, err := os.ReadFile(filepath.Join(certificateDir, "privkey.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(userCertificatePath, certificateBytes, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(userKeyPath, keyBytes, 0600); err != nil {
		t.Fatal(err)
	}
	userSource, userExpiry := server.activeCertificateMetadata(config.SSLConfig{Cert: userCertificatePath, Key: userKeyPath})
	if userSource != "user" || userExpiry == nil || userExpiry != expiry {
		t.Fatalf("user certificate metadata = %q, %v; want user and active expiry", userSource, userExpiry)
	}
	if certificateSourceForPath("/etc/letsencrypt/live/example.com/fullchain.pem", configDir) != "system" || certificateSourceForPath(filepath.Join(configDir, "ssl", "local", "example.com", "cert.pem"), configDir) != "user" {
		t.Fatal("system or user certificate source classification is incorrect")
	}
	if serial := getSerial(); serial != "1" {
		t.Fatalf("initial served certificate serial = %s, want 1", serial)
	}
	writePair(2)
	if serial := getSerial(); serial != "2" {
		t.Fatalf("renewed served certificate serial = %s, want 2 without listener restart", serial)
	}
}

func TestWithLegoProviderEnvironmentRestoresProcessEnvironment(t *testing.T) {
	const name = "CASPEED_ACME_ENV_TEST"
	if err := os.Setenv(name, "original"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Unsetenv(name) })
	got, err := withLegoProviderEnvironment(map[string]string{name: "temporary"}, func() (string, error) {
		return os.Getenv(name), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if got != "temporary" {
		t.Fatalf("constructor saw %q, want temporary value", got)
	}
	if got := os.Getenv(name); got != "original" {
		t.Fatalf("process environment remained %q, want original value", got)
	}
}

func TestACMEChallengeStoreServesOnlyActiveHTTPChallenge(t *testing.T) {
	store := &acmeChallengeStore{http: map[string]string{}, tls: map[string]*tls.Certificate{}}
	if err := store.Present(context.Background(), "example.com", "token-value", "token-value.key-auth"); err != nil {
		t.Fatal(err)
	}
	if value, ok := store.response("example.com", "token-value"); !ok || value != "token-value.key-auth" {
		t.Fatalf("challenge response = %q, %t", value, ok)
	}
	if err := store.CleanUp(context.Background(), "example.com", "token-value", "token-value.key-auth"); err != nil {
		t.Fatal(err)
	}
	if _, ok := store.response("example.com", "token-value"); ok {
		t.Fatal("cleaned challenge is still available")
	}
}

func TestACMEHTTPChallengeHandlerServesOnlyActiveGETTokens(t *testing.T) {
	acmeChallengeData = &acmeChallengeStore{http: map[string]string{}, tls: map[string]*tls.Certificate{}}
	t.Cleanup(func() {
		acmeChallengeData = &acmeChallengeStore{http: map[string]string{}, tls: map[string]*tls.Certificate{}}
	})
	if err := acmeChallengeData.Present(context.Background(), "example.com", "active-token", "active-token.key-auth"); err != nil {
		t.Fatal(err)
	}
	server := minimalServer()
	request := httptest.NewRequest(http.MethodGet, "http://example.com/.well-known/acme-challenge/active-token", nil)
	request.Host = "EXAMPLE.COM:80"
	response := httptest.NewRecorder()
	server.handleACMEHTTPChallenge(response, request)
	if response.Code != http.StatusOK || response.Body.String() != "active-token.key-auth" || response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Fatalf("active challenge response = %d headers=%v body=%q", response.Code, response.Header(), response.Body.String())
	}

	for _, test := range []struct {
		method string
		path   string
	}{
		{method: http.MethodPost, path: "/.well-known/acme-challenge/active-token"},
		{method: http.MethodGet, path: "/.well-known/acme-challenge/../active-token"},
		{method: http.MethodGet, path: "/.well-known/acme-challenge/active-token/extra"},
		{method: http.MethodGet, path: "/.well-known/acme-challenge/missing"},
	} {
		request := httptest.NewRequest(test.method, "http://example.com"+test.path, nil)
		response := httptest.NewRecorder()
		server.handleACMEHTTPChallenge(response, request)
		if response.Code != http.StatusNotFound {
			t.Errorf("challenge %s %s returned %d, want 404", test.method, test.path, response.Code)
		}
	}
}

func TestTLSCertificateSelectsActiveACMEALPNChallenge(t *testing.T) {
	acmeChallengeData = &acmeChallengeStore{http: map[string]string{}, tls: map[string]*tls.Certificate{}}
	t.Cleanup(func() {
		acmeChallengeData = &acmeChallengeStore{http: map[string]string{}, tls: map[string]*tls.Certificate{}}
	})
	if err := acmeChallengeData.Present(context.Background(), "example.com", "active-token", "active-token.key-auth"); err != nil {
		t.Fatal(err)
	}
	server := minimalServer()
	certificate, err := server.tlsCertificate(&tls.ClientHelloInfo{ServerName: "EXAMPLE.COM.", SupportedProtos: []string{tlsalpn01.ACMETLS1Protocol}})
	if err != nil || certificate == nil {
		t.Fatalf("ACME TLS-ALPN certificate = %v, %v", certificate, err)
	}
	certificatePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Certificate[0]})
	if certificateExpiresWithin(certificatePEM, 0) {
		t.Fatal("new ACME challenge certificate is expired")
	}
	if !certificateExpiresWithin(certificatePEM, 365*24*time.Hour) || !certificateExpiresWithin([]byte("invalid"), time.Hour) {
		t.Fatal("certificate renewal window did not include near-expiry and invalid certificates")
	}
	if certificate, err := server.tlsCertificate(&tls.ClientHelloInfo{ServerName: "example.com"}); err == nil || certificate != nil {
		t.Fatalf("inactive ACME challenge returned certificate %v, error %v", certificate, err)
	}
}

func TestCertificateMatchesTLSHostRequiresMatchingCurrentCertificate(t *testing.T) {
	now := time.Now().UTC()
	for _, testCase := range []struct {
		name       string
		commonName string
		dnsNames   []string
		notBefore  time.Time
		notAfter   time.Time
		want       bool
	}{
		{name: "SAN match", commonName: "other.example.com", dnsNames: []string{"example.com"}, notBefore: now.Add(-time.Hour), notAfter: now.Add(time.Hour), want: true},
		{name: "CN match", commonName: "example.com", notBefore: now.Add(-time.Hour), notAfter: now.Add(time.Hour), want: true},
		{name: "hostname mismatch", commonName: "other.example.com", dnsNames: []string{"other.example.com"}, notBefore: now.Add(-time.Hour), notAfter: now.Add(time.Hour)},
		{name: "expired", commonName: "example.com", dnsNames: []string{"example.com"}, notBefore: now.Add(-2 * time.Hour), notAfter: now.Add(-time.Second)},
		{name: "not yet valid", commonName: "example.com", dnsNames: []string{"example.com"}, notBefore: now.Add(time.Second), notAfter: now.Add(time.Hour)},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			template := &x509.Certificate{
				SerialNumber: big.NewInt(1),
				Subject:      pkix.Name{CommonName: testCase.commonName},
				DNSNames:     testCase.dnsNames,
				NotBefore:    testCase.notBefore,
				NotAfter:     testCase.notAfter,
			}
			der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
			if err != nil {
				t.Fatal(err)
			}
			certificate := &tls.Certificate{Certificate: [][]byte{der}}
			if got := certificateMatchesTLSHost(certificate, "example.com", now); got != testCase.want {
				t.Fatalf("certificateMatchesTLSHost() = %t, want %t", got, testCase.want)
			}
		})
	}
}

func TestRunSSLRenewalRejectsDisabledAndUnsupportedChallenge(t *testing.T) {
	server := minimalServer()
	server.Config.Server.SSL.LetsEncrypt.Enabled = false
	if _, err := server.runSSLRenewal(context.Background(), false); err == nil {
		t.Fatal("disabled ACME renewal succeeded")
	}
	server.Config.Server.SSL.LetsEncrypt.Enabled = true
	server.Config.Server.SSL.LetsEncrypt.Challenge = "unsupported"
	if _, err := server.runSSLRenewal(context.Background(), false); err == nil {
		t.Fatal("unsupported ACME challenge succeeded")
	}
}

func TestResolveACMEDomainsUsesConfiguredSANsAndFQDNFallback(t *testing.T) {
	configured := resolveACMEDomains([]string{"WWW.Example.com.", "api.example.com"}, "primary.example.com", "alt.example.com")
	wantConfigured := []string{"www.example.com", "api.example.com"}
	if !sameACMEDomains(configured, wantConfigured) {
		t.Fatalf("configured SAN list = %#v; want %#v", configured, wantConfigured)
	}
	fallback := resolveACMEDomains(nil, "primary.example.com", "alt.example.com,second.example.com")
	wantFallback := []string{"primary.example.com", "alt.example.com", "second.example.com"}
	if !sameACMEDomains(fallback, wantFallback) {
		t.Fatalf("fallback SAN list = %#v; want %#v", fallback, wantFallback)
	}
}

func TestACMEErrorClassIsBoundedAndSanitized(t *testing.T) {
	for _, testCase := range []struct {
		err  error
		want string
	}{
		{errors.New("DNS provider rejected credential private-value"), "provider"},
		{errors.New("challenge setup failed"), "challenge"},
		{errors.New("ACME registration failed"), "account"},
		{errors.New("managed certificate issuance failed at /private/path"), "issuance"},
		{errors.New("unclassified private-value /private/path"), "unknown"},
	} {
		if got := classifyACMEError(testCase.err); got != testCase.want {
			t.Errorf("classifyACMEError(%q) = %q; want %q", testCase.err, got, testCase.want)
		}
	}
}

func TestManagedCertificateRollbackRestoresPriorFilesAndRemovesNewFiles(t *testing.T) {
	directory := t.TempDir()
	operatorCertificatePath := filepath.Join(t.TempDir(), "operator-cert.pem")
	if err := os.WriteFile(operatorCertificatePath, []byte("operator certificate"), 0600); err != nil {
		t.Fatal(err)
	}
	previous := &certificate.Resource{Domains: []string{"old.example.com"}, Certificate: []byte("old certificate"), PrivateKey: []byte("old private key")}
	if _, err := saveManagedCertificateWithRollback(directory, previous); err != nil {
		t.Fatal(err)
	}
	updated := &certificate.Resource{Domains: []string{"new.example.com"}, Certificate: []byte("new certificate"), PrivateKey: []byte("new private key")}
	rollback, err := saveManagedCertificateWithRollback(directory, updated)
	if err != nil {
		t.Fatal(err)
	}
	if err := rollback(); err != nil {
		t.Fatalf("restore previous certificate after status persistence failure: %v", err)
	}
	for name, want := range map[string]string{"fullchain.pem": "old certificate\n", "privkey.pem": "old private key\n"} {
		got, err := os.ReadFile(filepath.Join(directory, name))
		if err != nil || string(got) != want {
			t.Errorf("restored %s = %q, %v; want %q", name, got, err, want)
		}
	}

	newDirectory := filepath.Join(t.TempDir(), "new")
	newRollback, err := saveManagedCertificateWithRollback(newDirectory, updated)
	if err != nil {
		t.Fatal(err)
	}
	if err := newRollback(); err != nil {
		t.Fatalf("remove new certificate after failed status persistence: %v", err)
	}
	for _, name := range []string{"fullchain.pem", "privkey.pem", "resource.json"} {
		if _, err := os.Lstat(filepath.Join(newDirectory, name)); !os.IsNotExist(err) {
			t.Errorf("rolled-back new certificate file %s still exists: %v", name, err)
		}
	}
	if contents, err := os.ReadFile(operatorCertificatePath); err != nil || string(contents) != "operator certificate" {
		t.Fatalf("rollback changed operator certificate: %q, %v", contents, err)
	}
}

func TestACMEAccountPersistenceAndPrivateCertificateFiles(t *testing.T) {
	accountPath := filepath.Join(t.TempDir(), "accounts", "operator.json")
	account, err := loadLegoAccount(accountPath, "operator@example.com")
	if err != nil {
		t.Fatalf("create pending ACME account: %v", err)
	}
	if !account.Pending || account.key == nil || account.Email != "operator@example.com" {
		t.Fatalf("pending account = %#v", account)
	}
	if account.GetEmail() != account.Email || account.GetRegistration() != nil || account.GetPrivateKey() == nil {
		t.Fatal("ACME account adapter returned inconsistent lego account values")
	}
	if err := saveLegoAccount(accountPath, account); err != nil {
		t.Fatalf("save ACME account: %v", err)
	}
	info, err := os.Stat(accountPath)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("ACME account permissions = %v, err=%v", info, err)
	}
	reloaded, err := loadLegoAccount(accountPath, "updated@example.com")
	if err != nil || reloaded.key == nil || reloaded.Email != "updated@example.com" {
		t.Fatalf("reload ACME account = %#v, err=%v", reloaded, err)
	}
	if err := os.WriteFile(accountPath, []byte(`{"email":"operator@example.com","private_key":"invalid"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadLegoAccount(accountPath, "operator@example.com"); err == nil {
		t.Fatal("invalid saved ACME account was accepted")
	}
	if err := saveManagedCertificate(filepath.Join(t.TempDir(), "managed"), nil); err == nil {
		t.Fatal("nil ACME certificate resource was accepted")
	}
	certificateDir := filepath.Join(t.TempDir(), "managed")
	resource := &certificate.Resource{Certificate: []byte("certificate"), PrivateKey: []byte("private key")}
	if err := saveManagedCertificate(certificateDir, resource); err != nil {
		t.Fatalf("save managed certificate: %v", err)
	}
	for _, name := range []string{"fullchain.pem", "privkey.pem", "resource.json"} {
		path := filepath.Join(certificateDir, name)
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Errorf("managed certificate file %s permissions = %v, err=%v", name, info, err)
		}
	}
	blockedParent := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(blockedParent, []byte("file"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := atomicPrivateWrite(filepath.Join(blockedParent, "child"), []byte("data")); err == nil {
		t.Fatal("private write succeeded under a regular file")
	}
}

func TestACMETLSConfigAndValidationHelpers(t *testing.T) {
	server := minimalServer()
	if got := server.httpsTLSConfig().MinVersion; got != tls.VersionTLS12 {
		t.Fatalf("default TLS minimum = %d", got)
	}
	server.Config.Server.SSL.MinVersion = "TLS 1.3"
	if got := server.httpsTLSConfig().MinVersion; got != tls.VersionTLS13 {
		t.Fatalf("configured TLS minimum = %d", got)
	}
	if err := server.runScheduledSSLRenewal(context.Background()); err != nil {
		t.Fatalf("disabled scheduled renewal: %v", err)
	}
	server.Config = nil
	if err := server.runScheduledSSLRenewal(context.Background()); err == nil {
		t.Fatal("scheduled renewal without configuration succeeded")
	}
	if legoDNSProviderName(" DNSUPDATE ") != "rfc2136" || legoDNSProviderName("cloudflare") != "cloudflare" {
		t.Fatal("DNS provider alias normalization failed")
	}
	credentials := legoDNSCredentials("dnsupdate", map[string]string{"RFC2136_TSIG_KEY": "secret", "DNSUPDATE_TSIG_KEY": "explicit"})
	if credentials["DNSUPDATE_TSIG_KEY"] != "explicit" {
		t.Fatal("explicit lego DNS credential was overwritten")
	}
	credentials = legoDNSCredentials("dnsupdate", map[string]string{"RFC2136_TSIG_KEY": "secret"})
	if credentials["DNSUPDATE_TSIG_KEY"] != "secret" {
		t.Fatal("RFC2136 credential alias was not mapped")
	}
	if err := validateLegoDNSProvider("", nil); err == nil {
		t.Fatal("empty DNS provider was accepted")
	}
	if err := validateLegoDNSProvider("not-a-provider", nil); err == nil {
		t.Fatal("unsupported DNS provider was accepted")
	}
	masked := maskedACMEDNSCredentials(map[string]string{"API_TOKEN": "never-return-this"})
	if masked["API_TOKEN"] != "********" {
		t.Fatalf("masked DNS credentials = %#v", masked)
	}
	key := []byte("0123456789abcdef0123456789abcdef")
	sealedCredentials, err := encryptACMEDNSCredentials(key, map[string]string{"SEALED": "encrypted-value"})
	if err != nil {
		t.Fatal(err)
	}
	plain, err := plainACMEDNSCredentials(key, map[string]string{"PLAIN": "plain-value", "SEALED": sealedCredentials["SEALED"]})
	if err != nil || plain["PLAIN"] != "plain-value" || plain["SEALED"] != "encrypted-value" {
		t.Fatalf("plain DNS credentials = %#v, err=%v", plain, err)
	}
	if _, err := plainACMEDNSCredentials(nil, map[string]string{"SEALED": sealedCredentials["SEALED"]}); err == nil {
		t.Fatal("encrypted DNS credential decrypted without a key")
	}
}

func TestValidatePublicACMEDomainRejectsLocalAndAddressHosts(t *testing.T) {
	for _, domain := range []string{"", "127.0.0.1", "service.internal", "host.onion", "example.test"} {
		if err := validatePublicACMEDomain(domain); err == nil {
			t.Errorf("validatePublicACMEDomain(%q) succeeded", domain)
		}
	}
	if err := validatePublicACMEDomain("speed.example.com"); err != nil {
		t.Fatalf("public DNS name was rejected: %v", err)
	}
}

func TestACMEDomainsInfersWildcardAcrossMultiLabelSuffix(t *testing.T) {
	domains := acmeDomains("example.co.uk,www.example.co.uk,api.example.co.uk")
	want := []string{"example.co.uk", "www.example.co.uk", "api.example.co.uk", "*.example.co.uk"}
	if !sameACMEDomains(domains, want) {
		t.Fatalf("ACME domains = %v, want %v", domains, want)
	}
	if err := validatePublicACMEDomain("*.example.co.uk"); err != nil {
		t.Fatalf("valid wildcard name was rejected: %v", err)
	}
}
