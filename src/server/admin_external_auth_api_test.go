package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/casapps/casspeed/src/config"
)

func TestAdminExternalAuthAPICreatesEncryptedProviderAndMasksSecret(t *testing.T) {
	dir := t.TempDir()
	server := &Server{
		Config:        config.Default(),
		ConfigPath:    filepath.Join(dir, "server.yml"),
		encryptionKey: []byte("0123456789abcdef0123456789abcdef"),
	}
	body := `{"name":"example","display_name":"Example IdP","issuer":"https://idp.example.test","client_id":"client","client_secret":"private-value","pkce":true,"use_state":true,"use_nonce":true}`
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/security/auth/oidc/providers", strings.NewReader(body))
	response := httptest.NewRecorder()
	server.handleAdminExternalAuthAPI(response, request)
	if response.Code != http.StatusCreated {
		t.Fatalf("create provider = %d %s", response.Code, response.Body.String())
	}
	if strings.Contains(response.Body.String(), "private-value") || !strings.Contains(response.Body.String(), `"client_secret_configured":true`) {
		t.Fatalf("create response exposed or failed to mark configured secret: %s", response.Body.String())
	}
	secretData, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatalf("read secrets file: %v", err)
	}
	if strings.Contains(string(secretData), "private-value") || !strings.Contains(string(secretData), "enc:v1:") {
		t.Fatalf("provider secret is not encrypted at rest: %s", secretData)
	}
	get := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/security/auth/oidc/providers/example", nil)
	readResponse := httptest.NewRecorder()
	server.handleAdminExternalAuthAPI(readResponse, get)
	if readResponse.Code != http.StatusOK || strings.Contains(readResponse.Body.String(), "private-value") || !strings.Contains(readResponse.Body.String(), `"client_secret_configured":true`) {
		t.Fatalf("provider read = %d %s", readResponse.Code, readResponse.Body.String())
	}
}

func TestAdminExternalAuthAPIRejectsUnsafeOIDCConfiguration(t *testing.T) {
	server := &Server{Config: config.Default(), ConfigPath: filepath.Join(t.TempDir(), "server.yml"), encryptionKey: []byte("0123456789abcdef0123456789abcdef")}
	body := `{"name":"unsafe","display_name":"Unsafe","issuer":"http://idp.example.test","client_id":"client","pkce":false,"use_state":true,"use_nonce":true}`
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/security/auth/oidc/providers", strings.NewReader(body))
	response := httptest.NewRecorder()
	server.handleAdminExternalAuthAPI(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("unsafe provider create = %d %s", response.Code, response.Body.String())
	}
}

func TestAdminExternalAuthAPISAMLProviderKeypairLifecycle(t *testing.T) {
	dir := t.TempDir()
	server := &Server{
		Config:        config.Default(),
		ConfigPath:    filepath.Join(dir, "server.yml"),
		encryptionKey: []byte("0123456789abcdef0123456789abcdef"),
	}
	basePath := "/api/v1/server/administration/security/auth/saml/providers"
	call := func(method, path, body string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, path, strings.NewReader(body))
		response := httptest.NewRecorder()
		server.handleAdminExternalAuthAPI(response, request)
		return response
	}
	createBody := `{"name":"example","display_name":"Example IdP","idp_metadata_url":"https://idp.example.test/metadata","sp_entity_id":"https://sp.example.test/entity","acs_url":"https://sp.example.test/acs","enabled":false}`
	if response := call(http.MethodPost, basePath, createBody); response.Code != http.StatusCreated {
		t.Fatalf("create disabled provider = %d %s", response.Code, response.Body.String())
	}
	certificatePath := server.samlManagedCertificatePath("example")
	if _, err := os.Stat(certificatePath); !os.IsNotExist(err) {
		t.Fatalf("disabled provider unexpectedly has generated certificate: stat err=%v", err)
	}
	providerPath := basePath + "/example"
	if response := call(http.MethodPatch, providerPath, `{"enabled":true}`); response.Code != http.StatusOK {
		t.Fatalf("first enable = %d %s", response.Code, response.Body.String())
	}
	certificateBeforeDisable, err := os.ReadFile(certificatePath)
	if err != nil {
		t.Fatalf("read generated certificate: %v", err)
	}
	secret, err := config.ReadExternalAuthSecrets(config.ExternalAuthSecretsPath(server.ConfigPath), server.encryptionKey, "saml", "example", providerSecretField("saml"))
	if err != nil || secret == "" {
		t.Fatalf("read generated encrypted key: empty=%t err=%v", secret == "", err)
	}
	if response := call(http.MethodPatch, providerPath, `{"enabled":false}`); response.Code != http.StatusOK {
		t.Fatalf("disable provider = %d %s", response.Code, response.Body.String())
	}
	certificateAfterDisable, err := os.ReadFile(certificatePath)
	if err != nil || string(certificateAfterDisable) != string(certificateBeforeDisable) {
		t.Fatalf("disable changed the managed certificate: err=%v", err)
	}
	secretAfterDisable, err := config.ReadExternalAuthSecrets(config.ExternalAuthSecretsPath(server.ConfigPath), server.encryptionKey, "saml", "example", providerSecretField("saml"))
	if err != nil || secretAfterDisable != secret {
		t.Fatalf("disable changed the private key: same=%t err=%v", secretAfterDisable == secret, err)
	}
	if err := config.UpdateExternalAuthSecrets(config.ExternalAuthSecretsPath(server.ConfigPath), server.encryptionKey, "saml", "example", "sp_private_key_pem_next", "staged-private-key"); err != nil {
		t.Fatalf("store staged private key: %v", err)
	}
	if response := call(http.MethodDelete, providerPath, ""); response.Code != http.StatusOK {
		t.Fatalf("delete provider = %d %s", response.Code, response.Body.String())
	}
	if _, err := os.Stat(certificatePath); !os.IsNotExist(err) {
		t.Fatalf("deleted provider certificate remains: stat err=%v", err)
	}
	secretAfterDelete, err := config.ReadExternalAuthSecrets(config.ExternalAuthSecretsPath(server.ConfigPath), server.encryptionKey, "saml", "example", providerSecretField("saml"))
	if err != nil || secretAfterDelete != "" {
		t.Fatalf("deleted provider private key remains: empty=%t err=%v", secretAfterDelete == "", err)
	}
	stagedSecretAfterDelete, err := config.ReadExternalAuthSecrets(config.ExternalAuthSecretsPath(server.ConfigPath), server.encryptionKey, "saml", "example", "sp_private_key_pem_next")
	if err != nil || stagedSecretAfterDelete != "" {
		t.Fatalf("deleted provider staged private key remains: empty=%t err=%v", stagedSecretAfterDelete == "", err)
	}
}
