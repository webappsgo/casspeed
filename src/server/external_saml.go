package server

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/beevik/etree"
	"github.com/casapps/casspeed/src/config"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/supatype/saml"
	"github.com/supatype/saml/samlsp"
)

const (
	maxSAMLMetadataBytes = 1 << 20
	maxSAMLResponseBytes = 2 << 20
	maxSAMLKeyBytes      = 1 << 20
)

type externalSAMLIdentity struct {
	NameID        string
	ExternalID    string
	NameIDFormat  string
	SessionIndex  string
	Username      string
	Email         string
	DisplayName   string
	EmailVerified bool
	Groups        []string
	Attributes    map[string][]string
}

var errSAMLExternalIDUnavailable = errors.New("SAML stable external_id is unavailable")

type externalSAMLServiceProvider struct {
	sp          *saml.ServiceProvider
	config      config.SAMLProviderConfig
	idpEntityID string
	idpSSOURL   string
	replayCache saml.AssertionReplayCache
}

type samlAssertionReplayCache struct {
	mu      sync.Mutex
	entries map[string]time.Time
}

func newSAMLAssertionReplayCache() *samlAssertionReplayCache {
	return &samlAssertionReplayCache{entries: make(map[string]time.Time)}
}

var externalSAMLReplayCache = newSAMLAssertionReplayCache()

func (cache *samlAssertionReplayCache) Consume(assertionID string, expiresAt time.Time) error {
	assertionID = strings.TrimSpace(assertionID)
	if assertionID == "" || expiresAt.IsZero() {
		return errors.New("SAML replay entry is invalid")
	}
	cache.mu.Lock()
	defer cache.mu.Unlock()
	now := time.Now().UTC()
	for id, expiry := range cache.entries {
		if !now.Before(expiry) {
			delete(cache.entries, id)
		}
	}
	if _, exists := cache.entries[assertionID]; exists {
		return errors.New("SAML assertion replay detected")
	}
	if len(cache.entries) >= 100_000 {
		return errors.New("SAML replay cache capacity reached")
	}
	cache.entries[assertionID] = expiresAt.UTC()
	return nil
}

// newExternalSAMLServiceProvider validates IdP metadata and assembles an SP. The
// caller supplies a public certificate when using a generated keypair; private
// material remains in the encrypted provider secret or a protected key path.
func newExternalSAMLServiceProvider(ctx context.Context, provider config.SAMLProviderConfig, spCertificatePEM []byte, replayCache saml.AssertionReplayCache) (*externalSAMLServiceProvider, error) {
	if replayCache == nil {
		replayCache = newSAMLAssertionReplayCache()
	}
	if err := validateSAMLProvider(provider); err != nil {
		return nil, err
	}
	metadata, err := loadExternalSAMLMetadata(ctx, provider)
	if err != nil {
		return nil, err
	}
	if metadata.EntityID == "" || len(metadata.IDPSSODescriptors) == 0 {
		return nil, errors.New("SAML metadata does not describe an identity provider")
	}
	var idpSSOURL, idpCertificate string
	for _, idp := range metadata.IDPSSODescriptors {
		for _, endpoint := range idp.SingleSignOnServices {
			if endpoint.Binding == saml.HTTPRedirectBinding && validHTTPSURL(endpoint.Location) {
				idpSSOURL = endpoint.Location
				break
			}
		}
		if idpSSOURL == "" {
			for _, endpoint := range idp.SingleSignOnServices {
				if endpoint.Binding == saml.HTTPPostBinding && validHTTPSURL(endpoint.Location) {
					idpSSOURL = endpoint.Location
					break
				}
			}
		}
		if idpSSOURL != "" {
			idpCertificate = firstSAMLSigningCertificate(idp)
			if idpCertificate != "" {
				break
			}
			idpSSOURL = ""
		}
	}
	if idpSSOURL == "" || idpCertificate == "" {
		return nil, errors.New("SAML metadata must include an HTTPS SSO endpoint and a signing certificate")
	}
	spCert, spKey, err := loadExternalSAMLKeypair(provider, spCertificatePEM)
	if err != nil {
		return nil, err
	}
	metadataURL, err := url.Parse(provider.SPEntityID)
	if err != nil || !validHTTPSURL(provider.SPEntityID) {
		return nil, errors.New("SAML SP entity ID must be an HTTPS URL")
	}
	acsURL, _ := url.Parse(provider.ACSURL)
	sloURL, err := url.Parse(strings.TrimSuffix(provider.ACSURL, "/acs") + "/slo/callback")
	if err != nil || !validHTTPSURL(sloURL.String()) {
		return nil, errors.New("SAML SP SLO callback URL must be HTTPS")
	}
	if _, err := samlClockSkew(provider.ClockSkew); err != nil {
		return nil, err
	}
	serviceProvider := &saml.ServiceProvider{
		EntityID:              provider.SPEntityID,
		Key:                   spKey,
		Certificate:           spCert,
		MetadataURL:           *metadataURL,
		AcsURL:                *acsURL,
		SloURL:                *sloURL,
		IDPMetadata:           metadata,
		IDPCertificate:        &idpCertificate,
		AllowIDPInitiated:     provider.AllowIDPInitiated,
		AuthnNameIDFormat:     saml.NameIDFormat(provider.NameIDFormat),
		MetadataValidDuration: 24 * time.Hour,
		ReplayCache:           replayCache,
		HTTPClient:            samlHTTPClient(),
	}
	if serviceProvider.AuthnNameIDFormat == "" {
		serviceProvider.AuthnNameIDFormat = saml.PersistentNameIDFormat
	}
	if provider.SignRequests {
		switch spKey.(type) {
		case *rsa.PrivateKey:
			serviceProvider.SignatureMethod = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
		case *ecdsa.PrivateKey:
			serviceProvider.SignatureMethod = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"
		default:
			return nil, errors.New("SAML SP private key type cannot sign requests")
		}
	}
	return &externalSAMLServiceProvider{sp: serviceProvider, config: provider, idpEntityID: metadata.EntityID, idpSSOURL: idpSSOURL, replayCache: replayCache}, nil
}

func (provider *externalSAMLServiceProvider) validateProtocolSignature(root *etree.Element) error {
	if provider == nil || provider.sp == nil || provider.sp.IDPCertificate == nil || root == nil {
		return errors.New("SAML IdP signing certificate is unavailable")
	}
	certificateDER, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(*provider.sp.IDPCertificate), ""))
	if err != nil {
		return fmt.Errorf("decode IdP signing certificate: %w", err)
	}
	certificate, err := x509.ParseCertificate(certificateDER)
	if err != nil {
		return fmt.Errorf("parse IdP signing certificate: %w", err)
	}
	certificateStore := dsig.MemoryX509CertificateStore{Roots: []*x509.Certificate{certificate}}
	validationContext := dsig.NewDefaultValidationContext(&certificateStore)
	validationContext.IdAttribute = "ID"
	if _, err := validationContext.Validate(root); err != nil {
		return fmt.Errorf("validate SAML protocol signature: %w", err)
	}
	return nil
}

func validateSAMLProvider(provider config.SAMLProviderConfig) error {
	if strings.TrimSpace(provider.Name) == "" || !validHTTPSURL(provider.SPEntityID) || !validHTTPSURL(provider.ACSURL) {
		return errors.New("SAML provider name, HTTPS SP entity ID, and HTTPS ACS URL are required")
	}
	if (strings.TrimSpace(provider.IDPMetadataURL) == "") == (strings.TrimSpace(provider.IDPMetadataXML) == "") {
		return errors.New("configure exactly one SAML IdP metadata URL or inline XML document")
	}
	if provider.NameIDFormat != "" && provider.NameIDFormat != string(saml.PersistentNameIDFormat) && provider.NameIDFormat != string(saml.TransientNameIDFormat) && provider.NameIDFormat != string(saml.EmailAddressNameIDFormat) && provider.NameIDFormat != string(saml.UnspecifiedNameIDFormat) {
		return errors.New("unsupported SAML NameID format")
	}
	return nil
}

func loadExternalSAMLMetadata(ctx context.Context, provider config.SAMLProviderConfig) (*saml.EntityDescriptor, error) {
	if inline := strings.TrimSpace(provider.IDPMetadataXML); inline != "" {
		if len(inline) > maxSAMLMetadataBytes {
			return nil, errors.New("SAML IdP metadata exceeds 1 MiB")
		}
		metadata, err := samlsp.ParseMetadata([]byte(inline))
		if err != nil {
			return nil, fmt.Errorf("parse SAML IdP metadata: %w", err)
		}
		return validateExternalSAMLMetadata(metadata)
	}
	if !validHTTPSURL(provider.IDPMetadataURL) {
		return nil, errors.New("SAML IdP metadata URL must use HTTPS")
	}
	requestContext, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(requestContext, http.MethodGet, provider.IDPMetadataURL, nil)
	if err != nil {
		return nil, fmt.Errorf("create SAML metadata request: %w", err)
	}
	response, err := samlHTTPClient().Do(request)
	if err != nil {
		return nil, fmt.Errorf("fetch SAML IdP metadata: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("SAML IdP metadata returned HTTP %d", response.StatusCode)
	}
	if response.ContentLength > maxSAMLMetadataBytes {
		return nil, errors.New("SAML IdP metadata exceeds 1 MiB")
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, maxSAMLMetadataBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read SAML IdP metadata: %w", err)
	}
	if len(data) > maxSAMLMetadataBytes {
		return nil, errors.New("SAML IdP metadata exceeds 1 MiB")
	}
	metadata, err := samlsp.ParseMetadata(data)
	if err != nil {
		return nil, fmt.Errorf("parse SAML IdP metadata: %w", err)
	}
	return validateExternalSAMLMetadata(metadata)
}

func validateExternalSAMLMetadata(metadata *saml.EntityDescriptor) (*saml.EntityDescriptor, error) {
	if metadata == nil || strings.TrimSpace(metadata.EntityID) == "" {
		return nil, errors.New("SAML metadata has no entity ID")
	}
	if !metadata.ValidUntil.IsZero() && !time.Now().Before(metadata.ValidUntil) {
		return nil, errors.New("SAML IdP metadata has expired")
	}
	validIDP := false
	for _, descriptor := range metadata.IDPSSODescriptors {
		if len(descriptor.SingleSignOnServices) > 0 {
			validIDP = true
			if descriptor.ValidUntil != nil && !time.Now().Before(*descriptor.ValidUntil) {
				return nil, errors.New("SAML IdP role metadata has expired")
			}
		}
	}
	if !validIDP {
		return nil, errors.New("SAML metadata has no IdP SSO descriptor")
	}
	return metadata, nil
}

func firstSAMLSigningCertificate(descriptor saml.IDPSSODescriptor) string {
	for _, key := range descriptor.KeyDescriptors {
		if key.Use != "" && key.Use != "signing" {
			continue
		}
		for _, encoded := range key.KeyInfo.X509Data.X509Certificates {
			value := strings.Join(strings.Fields(encoded.Data), "")
			data, err := base64.StdEncoding.DecodeString(value)
			if err != nil {
				continue
			}
			certificate, err := x509.ParseCertificate(data)
			if err != nil || time.Now().Before(certificate.NotBefore) || time.Now().After(certificate.NotAfter) {
				continue
			}
			return value
		}
	}
	return ""
}

func loadExternalSAMLKeypair(provider config.SAMLProviderConfig, suppliedCertificatePEM []byte) (*x509.Certificate, crypto.Signer, error) {
	certificatePEM := suppliedCertificatePEM
	if len(certificatePEM) == 0 && provider.SPCertificatePEM != "" {
		certificatePEM = []byte(provider.SPCertificatePEM)
	}
	privateKeyPEM := []byte(provider.SPPrivateKeyPEM)
	if len(certificatePEM) == 0 && provider.SPCertPath != "" {
		data, err := readSAMLPEM(provider.SPCertPath)
		if err != nil {
			return nil, nil, fmt.Errorf("read SAML SP certificate: %w", err)
		}
		certificatePEM = data
	}
	if provider.SPKeyPath != "" {
		data, err := readSAMLPEM(provider.SPKeyPath)
		if err != nil {
			return nil, nil, fmt.Errorf("read SAML SP private key: %w", err)
		}
		privateKeyPEM = data
	}
	if len(certificatePEM) == 0 || len(privateKeyPEM) == 0 {
		return nil, nil, errors.New("SAML SP certificate and private key are not configured")
	}
	certificateBlock, _ := pem.Decode(certificatePEM)
	if certificateBlock == nil || certificateBlock.Type != "CERTIFICATE" {
		return nil, nil, errors.New("SAML SP certificate PEM is invalid")
	}
	certificate, err := x509.ParseCertificate(certificateBlock.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("parse SAML SP certificate: %w", err)
	}
	key, err := parseSAMLPrivateKey(privateKeyPEM)
	if err != nil {
		return nil, nil, err
	}
	publicDER, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return nil, nil, fmt.Errorf("marshal SAML SP private key: %w", err)
	}
	certificateDER, err := x509.MarshalPKIXPublicKey(certificate.PublicKey)
	if err != nil || !bytes.Equal(publicDER, certificateDER) {
		return nil, nil, errors.New("SAML SP certificate does not match its private key")
	}
	if time.Now().Before(certificate.NotBefore) || time.Now().After(certificate.NotAfter) {
		return nil, nil, errors.New("SAML SP certificate is not currently valid")
	}
	return certificate, key, nil
}

func readSAMLPEM(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, maxSAMLKeyBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxSAMLKeyBytes {
		return nil, errors.New("PEM file exceeds 1 MiB")
	}
	return data, nil
}

func parseSAMLPrivateKey(data []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("SAML SP private key PEM is invalid")
	}
	var parsed any
	var err error
	switch block.Type {
	case "RSA PRIVATE KEY":
		parsed, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	case "PRIVATE KEY":
		parsed, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		parsed, err = x509.ParseECPrivateKey(block.Bytes)
	default:
		return nil, errors.New("SAML SP private key PEM type is unsupported")
	}
	if err != nil {
		return nil, fmt.Errorf("parse SAML SP private key: %w", err)
	}
	signer, ok := parsed.(crypto.Signer)
	if !ok {
		return nil, errors.New("SAML SP private key cannot sign")
	}
	return signer, nil
}

func (provider *externalSAMLServiceProvider) begin(relayState string) (redirectURL string, requestID string, err error) {
	if relayState == "" || len(relayState) > 80 {
		return "", "", errors.New("SAML RelayState must be a bounded opaque value")
	}
	request, err := provider.sp.MakeAuthenticationRequest(provider.idpSSOURL, saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	if err != nil {
		return "", "", fmt.Errorf("create SAML AuthnRequest: %w", err)
	}
	nameIDFormat := string(provider.sp.AuthnNameIDFormat)
	allowCreate := true
	request.NameIDPolicy = &saml.NameIDPolicy{Format: &nameIDFormat, AllowCreate: &allowCreate}
	redirect, err := request.Redirect(relayState, provider.sp)
	if err != nil {
		return "", "", fmt.Errorf("sign SAML AuthnRequest: %w", err)
	}
	return redirect.String(), request.ID, nil
}

func (provider *externalSAMLServiceProvider) metadataXML() ([]byte, error) {
	metadata := provider.sp.Metadata()
	if provider.config.SPCertificatePEMNext != "" {
		block, _ := pem.Decode([]byte(provider.config.SPCertificatePEMNext))
		if block == nil || block.Type != "CERTIFICATE" {
			return nil, errors.New("staged SAML SP certificate PEM is invalid")
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse staged SAML SP certificate: %w", err)
		}
		stagedProvider := provider.config
		stagedProvider.SPCertificatePEM = provider.config.SPCertificatePEMNext
		stagedProvider.SPPrivateKeyPEM = provider.config.SPPrivateKeyPEMNext
		if _, _, err := loadExternalSAMLKeypair(stagedProvider, nil); err != nil {
			return nil, fmt.Errorf("validate staged SAML SP keypair: %w", err)
		}
		encoded := saml.X509Certificate{Data: base64.StdEncoding.EncodeToString(certificate.Raw)}
		for i := range metadata.SPSSODescriptors {
			for j := range metadata.SPSSODescriptors[i].KeyDescriptors {
				metadata.SPSSODescriptors[i].KeyDescriptors[j].KeyInfo.X509Data.X509Certificates = append(metadata.SPSSODescriptors[i].KeyDescriptors[j].KeyInfo.X509Data.X509Certificates, encoded)
			}
		}
	}
	data, err := xml.MarshalIndent(metadata, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal SAML SP metadata: %w", err)
	}
	return append([]byte(xml.Header), data...), nil
}

func (provider *externalSAMLServiceProvider) parseResponse(request *http.Request, possibleRequestIDs []string) (*externalSAMLIdentity, error) {
	response, parsedRequest, err := decodeSAMLResponseRequest(request)
	if err != nil {
		return nil, err
	}
	if response.Destination != provider.config.ACSURL {
		return nil, errors.New("SAML response destination does not match the ACS URL")
	}
	if response.Issuer == nil || response.Issuer.Value != provider.idpEntityID {
		return nil, errors.New("SAML response issuer does not match IdP metadata")
	}
	if response.InResponseTo == "" {
		if !provider.config.AllowIDPInitiated || len(possibleRequestIDs) != 0 {
			return nil, errors.New("unsolicited SAML response is not allowed")
		}
	} else if !containsSAMLString(possibleRequestIDs, response.InResponseTo) {
		return nil, errors.New("SAML response InResponseTo does not match a pending request")
	}
	assertion, err := provider.sp.ParseResponse(parsedRequest, possibleRequestIDs)
	if err != nil {
		return nil, fmt.Errorf("validate SAML response: %w", err)
	}
	if assertion == nil || assertion.Signature == nil {
		return nil, errors.New("SAML assertion must be signed")
	}
	if assertion.Issuer.Value != provider.idpEntityID {
		return nil, errors.New("SAML assertion issuer does not match IdP metadata")
	}
	clockSkew, err := samlClockSkew(provider.config.ClockSkew)
	if err != nil {
		return nil, err
	}
	if err := validateSAMLAssertionConditions(assertion, response.InResponseTo, provider.config.SPEntityID, provider.config.ACSURL, time.Now().UTC(), clockSkew); err != nil {
		return nil, err
	}
	values := samlMappedAttributes(assertion, provider.config.AttributeMapping)
	return externalSAMLIdentityFromAssertion(assertion, values, provider.config)
}

func decodeSAMLResponseRequest(request *http.Request) (*saml.Response, *http.Request, error) {
	if request == nil || request.Method != http.MethodPost {
		return nil, nil, errors.New("SAML ACS requires an HTTP POST")
	}
	clone := request.Clone(request.Context())
	clone.Body = http.MaxBytesReader(nil, request.Body, maxSAMLResponseBytes)
	if err := clone.ParseForm(); err != nil {
		return nil, nil, fmt.Errorf("parse SAML ACS form: %w", err)
	}
	encoded := clone.Form.Get("SAMLResponse")
	if encoded == "" {
		return nil, nil, errors.New("SAMLResponse is required")
	}
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(decoded) > maxSAMLResponseBytes {
		return nil, nil, errors.New("SAMLResponse encoding or size is invalid")
	}
	var response saml.Response
	if err := xml.Unmarshal(decoded, &response); err != nil {
		return nil, nil, fmt.Errorf("decode SAML response envelope: %w", err)
	}
	return &response, clone, nil
}

func validateSAMLAssertionConditions(assertion *saml.Assertion, inResponseTo, entityID, acsURL string, now time.Time, skew time.Duration) error {
	if assertion.Conditions == nil {
		return errors.New("SAML assertion Conditions are required")
	}
	conditions := assertion.Conditions
	if conditions.NotOnOrAfter.IsZero() || !now.Add(-skew).Before(conditions.NotOnOrAfter) {
		return errors.New("SAML assertion has expired")
	}
	if !conditions.NotBefore.IsZero() && now.Add(skew).Before(conditions.NotBefore) {
		return errors.New("SAML assertion is not yet valid")
	}
	if len(conditions.AudienceRestrictions) == 0 {
		return errors.New("SAML assertion must include an audience restriction")
	}
	for _, restriction := range conditions.AudienceRestrictions {
		if restriction.Audience.Value != entityID {
			return errors.New("SAML assertion audience does not match the SP entity ID")
		}
	}
	if assertion.Subject == nil || len(assertion.Subject.SubjectConfirmations) == 0 {
		return errors.New("SAML assertion subject confirmation is required")
	}
	for _, confirmation := range assertion.Subject.SubjectConfirmations {
		data := confirmation.SubjectConfirmationData
		if confirmation.Method != "urn:oasis:names:tc:SAML:2.0:cm:bearer" || data == nil || data.Recipient != acsURL {
			continue
		}
		if inResponseTo != "" && data.InResponseTo != inResponseTo {
			continue
		}
		if !data.NotOnOrAfter.IsZero() && !now.Add(-skew).Before(data.NotOnOrAfter) {
			continue
		}
		if !data.NotBefore.IsZero() && now.Add(skew).Before(data.NotBefore) {
			continue
		}
		return nil
	}
	return errors.New("SAML assertion recipient or subject confirmation does not match the ACS request")
}

func samlMappedAttributes(assertion *saml.Assertion, mapping map[string]string) map[string][]string {
	values := make(map[string][]string)
	for _, statement := range assertion.AttributeStatements {
		for _, attribute := range statement.Attributes {
			values[attribute.Name] = append(values[attribute.Name], samlAttributeValues(attribute.Values)...)
			if attribute.FriendlyName != "" {
				values[attribute.FriendlyName] = append(values[attribute.FriendlyName], samlAttributeValues(attribute.Values)...)
			}
		}
	}
	result := make(map[string][]string)
	for _, field := range []string{"username", "email", "name", "groups", "external_id", "email_verified"} {
		name := strings.TrimSpace(mapping[field])
		if name == "" {
			name = field
		}
		result[field] = append([]string(nil), values[name]...)
	}
	return result
}

func samlAttributeValues(values []saml.AttributeValue) []string {
	result := make([]string, 0, len(values))
	for _, value := range values {
		if value.NameID != nil {
			result = append(result, value.NameID.Value)
		} else if strings.TrimSpace(value.Value) != "" {
			result = append(result, value.Value)
		}
	}
	return result
}

func externalSAMLIdentityFromAssertion(assertion *saml.Assertion, values map[string][]string, provider config.SAMLProviderConfig) (*externalSAMLIdentity, error) {
	if assertion.Subject == nil || assertion.Subject.NameID == nil || strings.TrimSpace(assertion.Subject.NameID.Value) == "" {
		return nil, errors.New("SAML assertion has no NameID")
	}
	nameID := assertion.Subject.NameID
	externalID := firstSAMLValue(values["external_id"])
	if nameID.Format == string(saml.PersistentNameIDFormat) {
		externalID = strings.TrimSpace(nameID.Value)
	} else if strings.TrimSpace(provider.AttributeMapping["external_id"]) == "" || externalID == "" || strings.EqualFold(externalID, nameID.Value) || strings.EqualFold(externalID, firstSAMLValue(values["email"])) || strings.EqualFold(externalID, firstSAMLValue(values["name"])) {
		return nil, errSAMLExternalIDUnavailable
	}
	if externalID == "" {
		return nil, errors.New("SAML external identity is empty")
	}
	if nameID.Format != string(saml.PersistentNameIDFormat) && len(values["external_id"]) == 0 {
		return nil, errSAMLExternalIDUnavailable
	}
	verified := strings.EqualFold(firstSAMLValue(values["email_verified"]), "true")
	groups := uniqueSAMLValues(values["groups"])
	sessionIndex := ""
	for _, statement := range assertion.AuthnStatements {
		if statement.SessionIndex != "" {
			sessionIndex = statement.SessionIndex
			break
		}
	}
	return &externalSAMLIdentity{
		NameID: nameID.Value, ExternalID: externalID, NameIDFormat: nameID.Format, SessionIndex: sessionIndex,
		Username: firstSAMLValue(values["username"]), Email: firstSAMLValue(values["email"]),
		DisplayName: firstSAMLValue(values["name"]), EmailVerified: verified,
		Groups: groups, Attributes: values,
	}, nil
}

func firstSAMLValue(values []string) string {
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			return value
		}
	}
	return ""
}

func uniqueSAMLValues(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		if strings.TrimSpace(value) == "" {
			continue
		}
		if _, exists := seen[value]; exists {
			continue
		}
		seen[value] = struct{}{}
		result = append(result, value)
	}
	return result
}

func containsSAMLString(values []string, candidate string) bool {
	for _, value := range values {
		if value == candidate {
			return true
		}
	}
	return false
}

func generateExternalSAMLKeypair(now time.Time, validity time.Duration) ([]byte, []byte, error) {
	if validity <= 0 || validity > 20*365*24*time.Hour {
		return nil, nil, errors.New("SAML SP certificate validity must be greater than zero and no more than twenty years")
	}
	privateKey, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return nil, nil, fmt.Errorf("generate SAML SP RSA key: %w", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, nil, fmt.Errorf("generate SAML SP certificate serial: %w", err)
	}
	if serial.Sign() == 0 {
		serial.SetInt64(1)
	}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "CasSpeed SAML Service Provider"},
		NotBefore:             now.UTC().Add(-5 * time.Minute),
		NotAfter:              now.UTC().Add(validity),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		return nil, nil, fmt.Errorf("create SAML SP self-signed certificate: %w", err)
	}
	privateDER := x509.MarshalPKCS1PrivateKey(privateKey)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: privateDER}), nil
}

func samlHTTPClient() *http.Client {
	return &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(request *http.Request, via []*http.Request) error {
		if len(via) >= 3 || !strings.EqualFold(request.URL.Scheme, "https") {
			return errors.New("SAML metadata redirects must remain HTTPS and stay below three hops")
		}
		return nil
	}}
}

func samlClockSkew(value string) (time.Duration, error) {
	if strings.TrimSpace(value) == "" {
		return 2 * time.Minute, nil
	}
	skew, err := time.ParseDuration(value)
	if err != nil || skew < 0 || skew > 10*time.Minute {
		return 0, errors.New("SAML clock skew must be between zero and ten minutes")
	}
	return skew, nil
}
