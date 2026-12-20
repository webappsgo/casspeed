package server

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/config"
	"github.com/supatype/saml"
)

func TestSAMLAssertionReplayCacheConsumesOnce(t *testing.T) {
	cache := newSAMLAssertionReplayCache()
	expiresAt := time.Now().Add(time.Minute)
	if err := cache.Consume("assertion-1", expiresAt); err != nil {
		t.Fatalf("consume first assertion: %v", err)
	}
	if err := cache.Consume("assertion-1", expiresAt); err == nil {
		t.Fatal("expected replayed assertion to be rejected")
	}
}

func TestSAMLMetadataPublishesCurrentAndStagedCertificates(t *testing.T) {
	currentPEM, currentKeyPEM, err := generateExternalSAMLKeypair(time.Now().UTC(), 365*24*time.Hour)
	if err != nil {
		t.Fatalf("generate current keypair: %v", err)
	}
	nextPEM, nextKeyPEM, err := generateExternalSAMLKeypair(time.Now().UTC(), 365*24*time.Hour)
	if err != nil {
		t.Fatalf("generate staged keypair: %v", err)
	}
	current, _, err := loadExternalSAMLKeypair(config.SAMLProviderConfig{SPCertificatePEM: string(currentPEM), SPPrivateKeyPEM: string(currentKeyPEM)}, nil)
	if err != nil {
		t.Fatalf("load current keypair: %v", err)
	}
	provider := &externalSAMLServiceProvider{
		sp:     &saml.ServiceProvider{EntityID: "https://sp.example.test/saml", Certificate: current, SignatureMethod: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"},
		config: config.SAMLProviderConfig{SPCertificatePEMNext: string(nextPEM), SPPrivateKeyPEMNext: string(nextKeyPEM)},
	}
	metadata, err := provider.metadataXML()
	if err != nil {
		t.Fatalf("marshal SAML metadata: %v", err)
	}
	currentBlock, _ := pem.Decode(currentPEM)
	nextBlock, _ := pem.Decode(nextPEM)
	if currentBlock == nil || nextBlock == nil {
		t.Fatal("generated certificate PEM could not be decoded")
	}
	currentCertificate, err := x509.ParseCertificate(currentBlock.Bytes)
	if err != nil {
		t.Fatalf("parse current certificate: %v", err)
	}
	nextCertificate, err := x509.ParseCertificate(nextBlock.Bytes)
	if err != nil {
		t.Fatalf("parse staged certificate: %v", err)
	}
	if !strings.Contains(string(metadata), base64.StdEncoding.EncodeToString(currentCertificate.Raw)) || !strings.Contains(string(metadata), base64.StdEncoding.EncodeToString(nextCertificate.Raw)) {
		t.Fatal("SAML metadata does not publish both current and staged certificates")
	}
}

func TestSAMLProviderKeypairGenerationIsIdempotentAndEncrypted(t *testing.T) {
	directory := t.TempDir()
	provider := config.SAMLProviderConfig{Name: "workforce", Enabled: true, AutoGenerateCert: true, CertExpiryDays: 365}
	cfg := config.Default()
	cfg.Server.Auth.SAML.Enabled = true
	cfg.Server.Auth.SAML.Providers = []config.SAMLProviderConfig{provider}
	server := &Server{Config: cfg, ConfigPath: filepath.Join(directory, "server.yml"), encryptionKey: []byte("01234567890123456789012345678901")}
	const callers = 8
	keys := make([]string, callers)
	var wg sync.WaitGroup
	for index := range callers {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			stored, err := server.ensureSAMLProviderKeypair(provider.Name)
			if err != nil {
				t.Errorf("ensure provider keypair: %v", err)
				return
			}
			keys[index] = stored.SPPrivateKeyPEM
		}(index)
	}
	wg.Wait()
	for index, key := range keys {
		if key == "" || key != keys[0] {
			t.Fatalf("caller %d received a different provider keypair", index)
		}
	}
	if _, err := os.Stat(server.samlManagedCertificatePath(provider.Name)); err != nil {
		t.Fatalf("managed provider certificate: %v", err)
	}
	secret, err := config.ReadExternalAuthSecrets(config.ExternalAuthSecretsPath(server.ConfigPath), server.encryptionKey, "saml", provider.Name, providerSecretField("saml"))
	if err != nil || secret != keys[0] {
		t.Fatalf("encrypted provider secret read = matching:%t err=%v", secret == keys[0], err)
	}
	serverYAML, err := os.ReadFile(server.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serverYAML), keys[0]) {
		t.Fatal("SAML private key was written to server.yml")
	}
}

func TestSAMLClockSkewBounds(t *testing.T) {
	if skew, err := samlClockSkew(""); err != nil || skew != 2*time.Minute {
		t.Fatalf("default skew = %s, err = %v", skew, err)
	}
	for _, value := range []string{"-1s", "11m", "not-a-duration"} {
		if _, err := samlClockSkew(value); err == nil {
			t.Errorf("expected invalid clock skew %q to be rejected", value)
		}
	}
}

func TestSAMLAttributeMappingAndGroupDeduplication(t *testing.T) {
	assertion := &saml.Assertion{
		AttributeStatements: []saml.AttributeStatement{{Attributes: []saml.Attribute{
			{Name: "uid", Values: []saml.AttributeValue{{Value: "alice"}}},
			{Name: "mail", FriendlyName: "email-address", Values: []saml.AttributeValue{{Value: "alice@example.test"}}},
			{Name: "memberOf", Values: []saml.AttributeValue{{Value: "admins"}, {Value: "admins"}, {Value: "users"}}},
		}}},
	}
	mapping := map[string]string{"username": "uid", "email": "mail", "groups": "memberOf"}
	values := samlMappedAttributes(assertion, mapping)
	identity := &externalSAMLIdentity{Groups: uniqueSAMLValues(values["groups"])}
	if values["username"][0] != "alice" || values["email"][0] != "alice@example.test" {
		t.Fatalf("unexpected mapped attributes: %#v", values)
	}
	if len(identity.Groups) != 2 || identity.Groups[0] != "admins" || identity.Groups[1] != "users" {
		t.Fatalf("unexpected groups: %#v", identity.Groups)
	}
}

func TestSAMLTransientNameIDRequiresStableExternalID(t *testing.T) {
	assertion := &saml.Assertion{AuthnStatements: []saml.AuthnStatement{{SessionIndex: "session-123"}}, Subject: &saml.Subject{NameID: &saml.NameID{
		Value: "temporary-id", Format: string(saml.TransientNameIDFormat),
	}}}
	if _, err := externalSAMLIdentityFromAssertion(assertion, map[string][]string{}, config.SAMLProviderConfig{}); err == nil {
		t.Fatal("expected transient NameID without stable external_id to be rejected")
	}
	values := map[string][]string{"external_id": {"directory-id"}, "email": {"alice@example.test"}}
	identity, err := externalSAMLIdentityFromAssertion(assertion, values, config.SAMLProviderConfig{AttributeMapping: map[string]string{"external_id": "employeeNumber"}})
	if err != nil {
		t.Fatalf("accept stable mapped external_id: %v", err)
	}
	if identity.ExternalID != "directory-id" {
		t.Fatalf("external ID = %q, want directory-id", identity.ExternalID)
	}
	if identity.NameID != "temporary-id" || identity.SessionIndex != "session-123" {
		t.Fatalf("SAML logout identity = NameID %q, session index %q", identity.NameID, identity.SessionIndex)
	}
}

func TestSAMLemailNameIDRequiresMappedStableExternalID(t *testing.T) {
	assertion := &saml.Assertion{Subject: &saml.Subject{NameID: &saml.NameID{Value: "alice@example.test", Format: string(saml.EmailAddressNameIDFormat)}}}
	values := map[string][]string{"email": {"alice@example.test"}, "external_id": {"alice@example.test"}}
	if _, err := externalSAMLIdentityFromAssertion(assertion, values, config.SAMLProviderConfig{}); err == nil {
		t.Fatal("email NameID without an explicit stable external_id mapping was accepted")
	}
	provider := config.SAMLProviderConfig{AttributeMapping: map[string]string{"external_id": "employeeNumber"}}
	if _, err := externalSAMLIdentityFromAssertion(assertion, values, provider); err == nil {
		t.Fatal("mutable email was accepted as the external identity")
	}
	values["external_id"] = []string{"directory-123"}
	identity, err := externalSAMLIdentityFromAssertion(assertion, values, provider)
	if err != nil || identity.ExternalID != "directory-123" {
		t.Fatalf("mapped stable email NameID identity = %#v, err=%v", identity, err)
	}
}

func TestPublicSAMLProviderMetadataServesConfiguredProvider(t *testing.T) {
	certificatePEM, privateKeyPEM, err := generateExternalSAMLKeypair(time.Now().UTC(), 24*time.Hour)
	if err != nil {
		t.Fatalf("generate SAML service-provider keypair: %v", err)
	}
	certificateBlock, _ := pem.Decode(certificatePEM)
	if certificateBlock == nil {
		t.Fatal("generated certificate is not PEM encoded")
	}
	certificate, err := x509.ParseCertificate(certificateBlock.Bytes)
	if err != nil {
		t.Fatalf("parse service-provider certificate: %v", err)
	}
	encodedIDPCertificate := base64.StdEncoding.EncodeToString(certificate.Raw)
	idpMetadata := fmt.Sprintf(`<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="https://idp.example.test/entity">
<md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
<md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>%s</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.test/sso"/>
</md:IDPSSODescriptor></md:EntityDescriptor>`, encodedIDPCertificate)
	certPath := filepath.Join(t.TempDir(), "sp.crt")
	if err := os.WriteFile(certPath, certificatePEM, 0600); err != nil {
		t.Fatal(err)
	}
	provider := config.SAMLProviderConfig{
		Enabled: true, Name: "example", IDPMetadataXML: idpMetadata,
		SPEntityID: "https://sp.example.test/metadata", ACSURL: "https://sp.example.test/acs",
		SPCertPath: certPath, SPPrivateKeyPEM: string(privateKeyPEM),
	}
	server := &Server{Config: &config.Config{Server: config.ServerConfig{Auth: config.ExternalAuthConfig{
		SAML: config.SAMLAuthConfig{Enabled: true, Providers: []config.SAMLProviderConfig{provider}},
	}}}}

	method := httptest.NewRecorder()
	server.handlePublicSAMLProviderMetadata(method, httptest.NewRequest(http.MethodPost, "/server/auth/saml/example/metadata", nil), provider.Name)
	if method.Code != http.StatusMethodNotAllowed || method.Header().Get("Allow") != http.MethodGet {
		t.Fatalf("POST metadata response = %d Allow=%q", method.Code, method.Header().Get("Allow"))
	}

	response := httptest.NewRecorder()
	server.handlePublicSAMLProviderMetadata(response, httptest.NewRequest(http.MethodGet, "/server/auth/saml/example/metadata", nil), provider.Name)
	if response.Code != http.StatusOK {
		t.Fatalf("GET metadata response = %d: %s", response.Code, response.Body.String())
	}
	if response.Header().Get("Content-Type") != "application/samlmetadata+xml; charset=utf-8" || response.Header().Get("Cache-Control") != "no-store" || !strings.Contains(response.Header().Get("Content-Disposition"), "example-metadata.xml") {
		t.Fatalf("SAML metadata headers = %v", response.Header())
	}
	if !strings.Contains(response.Body.String(), provider.SPEntityID) || !strings.Contains(response.Body.String(), provider.ACSURL) {
		t.Fatalf("metadata omits the configured entity or ACS URL: %s", response.Body.String())
	}
	first, err := server.newSAMLServiceProvider(context.Background(), provider)
	if err != nil {
		t.Fatalf("build cached SAML provider: %v", err)
	}
	second, err := server.newSAMLServiceProvider(context.Background(), provider)
	if err != nil || first != second {
		t.Fatalf("unchanged SAML provider instance was not reused: first=%p second=%p err=%v", first, second, err)
	}
	updated := provider
	updated.ClockSkew = "3m"
	third, err := server.newSAMLServiceProvider(context.Background(), updated)
	if err != nil || third == first || third.config.ClockSkew != "3m" {
		t.Fatalf("changed SAML provider instance was not replaced: first=%p third=%p config=%q err=%v", first, third, third.config.ClockSkew, err)
	}
	server.invalidateSAMLServiceProvider(provider.Name)
	if _, ok := server.samlServices[provider.Name]; ok {
		t.Fatal("invalidated SAML provider instance remains cached")
	}

	server.Config.Server.Auth.SAML.Enabled = false
	disabled := httptest.NewRecorder()
	server.handlePublicSAMLProviderMetadata(disabled, httptest.NewRequest(http.MethodGet, "/server/auth/saml/example/metadata", nil), provider.Name)
	if disabled.Code != http.StatusNotFound {
		t.Fatalf("disabled provider metadata status = %d, want %d", disabled.Code, http.StatusNotFound)
	}
}
