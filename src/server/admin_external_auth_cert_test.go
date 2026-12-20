package server

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/config"
)

func TestAdminSAMLProviderCertificateUploadPersistsEncryptedKey(t *testing.T) {
	dir := t.TempDir()
	provider := config.SAMLProviderConfig{
		Name:       "example",
		SPEntityID: "https://sp.example.test/metadata",
		ACSURL:     "https://sp.example.test/acs",
	}
	server := &Server{
		Config:        &config.Config{Server: config.ServerConfig{Auth: config.ExternalAuthConfig{SAML: config.SAMLAuthConfig{Providers: []config.SAMLProviderConfig{provider}}}}},
		ConfigPath:    filepath.Join(dir, "server.yml"),
		encryptionKey: []byte("0123456789abcdef0123456789abcdef"),
	}
	certificatePEM, privateKeyPEM, err := generateExternalSAMLKeypair(time.Now().UTC(), 24*time.Hour)
	if err != nil {
		t.Fatalf("generate test keypair: %v", err)
	}
	body, err := json.Marshal(samlProviderCertificateRequest{
		Action:         "upload",
		CertificatePEM: string(certificatePEM),
		PrivateKeyPEM:  string(privateKeyPEM),
	})
	if err != nil {
		t.Fatalf("encode certificate request: %v", err)
	}
	request := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(string(body)))
	response := httptest.NewRecorder()
	server.handleAdminSAMLProviderCertificate(response, request, provider.Name)
	if response.Code != http.StatusOK {
		t.Fatalf("certificate upload = %d %s", response.Code, response.Body.String())
	}

	certificatePath := filepath.Join(dir, "saml", provider.Name+".crt")
	if got, err := os.ReadFile(certificatePath); err != nil || string(got) != string(certificatePEM) {
		t.Fatalf("saved certificate = %q, %v", got, err)
	}
	secretPath := config.ExternalAuthSecretsPath(server.ConfigPath)
	secretData, err := os.ReadFile(secretPath)
	if err != nil {
		t.Fatalf("read encrypted provider secrets: %v", err)
	}
	if strings.Contains(string(secretData), string(privateKeyPEM)) || !strings.Contains(string(secretData), "enc:v1:") {
		t.Fatalf("private key was not encrypted at rest: %s", secretData)
	}
	secret, err := config.ReadExternalAuthSecrets(secretPath, server.encryptionKey, "saml", provider.Name, providerSecretField("saml"))
	if err != nil || secret != string(privateKeyPEM) {
		t.Fatalf("decrypted SAML private key mismatch: err=%v", err)
	}
}

func TestSAMLPageUploadLimitsAndCertificateSummary(t *testing.T) {
	certificatePEM, _, err := generateExternalSAMLKeypair(time.Now().UTC(), 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	file, err := writer.CreateFormFile("certificate_file", "provider.crt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write(certificatePEM); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/", &body)
	request.Header.Set("Content-Type", writer.FormDataContentType())
	if err := request.ParseMultipartForm(int64(maxSAMLKeyBytes)); err != nil {
		t.Fatal(err)
	}
	if got, err := readSAMLPageUpload(request, "certificate_file"); err != nil || !bytes.Equal(got, certificatePEM) {
		t.Fatalf("read uploaded certificate: bytes=%d err=%v", len(got), err)
	}
	if _, err := readSAMLPageUpload(request, "missing"); err == nil {
		t.Fatal("missing upload field was accepted")
	}

	directory := t.TempDir()
	path := filepath.Join(directory, "provider.crt")
	if err := os.WriteFile(path, certificatePEM, 0600); err != nil {
		t.Fatal(err)
	}
	request = httptest.NewRequest(http.MethodGet, "https://casspeed.test/", nil)
	pemText, fingerprint, expiry := samlProviderCertificateSummary(config.SAMLProviderConfig{SPCertPath: path}, request)
	if pemText == "" || len(fingerprint) != 64 || expiry == "" {
		t.Fatalf("certificate summary = (%d bytes, %q, %q)", len(pemText), fingerprint, expiry)
	}
	missingPEM, missingFingerprint, missingExpiry := samlProviderCertificateSummary(config.SAMLProviderConfig{SPCertPath: filepath.Join(directory, "missing.crt")}, request)
	if missingPEM != "" || missingFingerprint != "" || missingExpiry != "" {
		t.Fatalf("missing certificate summary = (%q, %q, %q)", missingPEM, missingFingerprint, missingExpiry)
	}
	if err := os.WriteFile(path, []byte("not PEM"), 0600); err != nil {
		t.Fatal(err)
	}
	invalidPEM, invalidFingerprint, invalidExpiry := samlProviderCertificateSummary(config.SAMLProviderConfig{SPCertPath: path}, request)
	if invalidPEM != "" || invalidFingerprint != "" || invalidExpiry != "" {
		t.Fatalf("invalid certificate summary = (%q, %q, %q)", invalidPEM, invalidFingerprint, invalidExpiry)
	}
	if got := adminExternalProviderAPITestPath(config.Default(), "saml", "provider/name"); got != "/api/v1/server/administration/security/auth/saml/providers/provider%2Fname/test" {
		t.Fatalf("SAML test endpoint path = %q", got)
	}
}

func TestSAMLPageUploadRejectsOversizedFile(t *testing.T) {
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	file, err := writer.CreateFormFile("certificate_file", "large.crt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write(bytes.Repeat([]byte("x"), maxSAMLKeyBytes+1)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/", &body)
	request.Header.Set("Content-Type", writer.FormDataContentType())
	if err := request.ParseMultipartForm(int64(maxSAMLKeyBytes)); err != nil {
		t.Fatal(err)
	}
	if _, err := readSAMLPageUpload(request, "certificate_file"); err == nil || !strings.Contains(err.Error(), "size limit") {
		t.Fatalf("oversized upload error = %v", err)
	}
}

func TestAdminSAMLProviderCertificateRejectsMismatchedKeypair(t *testing.T) {
	dir := t.TempDir()
	provider := config.SAMLProviderConfig{Name: "example"}
	server := &Server{
		Config:        &config.Config{Server: config.ServerConfig{Auth: config.ExternalAuthConfig{SAML: config.SAMLAuthConfig{Providers: []config.SAMLProviderConfig{provider}}}}},
		ConfigPath:    filepath.Join(dir, "server.yml"),
		encryptionKey: []byte("0123456789abcdef0123456789abcdef"),
	}
	certificatePEM, _, err := generateExternalSAMLKeypair(time.Now().UTC(), 24*time.Hour)
	if err != nil {
		t.Fatalf("generate test certificate: %v", err)
	}
	_, wrongPrivateKeyPEM, err := generateExternalSAMLKeypair(time.Now().UTC(), 24*time.Hour)
	if err != nil {
		t.Fatalf("generate mismatched test key: %v", err)
	}
	body, err := json.Marshal(samlProviderCertificateRequest{
		Action:         "upload",
		CertificatePEM: string(certificatePEM),
		PrivateKeyPEM:  string(wrongPrivateKeyPEM),
	})
	if err != nil {
		t.Fatalf("encode certificate request: %v", err)
	}
	request := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(string(body)))
	response := httptest.NewRecorder()
	server.handleAdminSAMLProviderCertificate(response, request, provider.Name)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("mismatched keypair status = %d; want %d: %s", response.Code, http.StatusBadRequest, response.Body.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "saml", provider.Name+".crt")); !os.IsNotExist(err) {
		t.Fatalf("invalid keypair created a certificate file: err=%v", err)
	}
}
