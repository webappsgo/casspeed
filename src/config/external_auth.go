package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// ExternalAuthConfig contains identity-provider settings shared by user and administrator login.
type ExternalAuthConfig struct {
	OIDC OIDCAuthConfig `yaml:"oidc" json:"oidc"`
	LDAP LDAPAuthConfig `yaml:"ldap" json:"ldap"`
	SAML SAMLAuthConfig `yaml:"saml" json:"saml"`
}

type OIDCAuthConfig struct {
	Enabled   bool                 `yaml:"enabled" json:"enabled"`
	Providers []OIDCProviderConfig `yaml:"providers" json:"providers"`
}

type OIDCProviderConfig struct {
	Enabled                bool                     `yaml:"enabled" json:"enabled"`
	Name                   string                   `yaml:"name" json:"name"`
	DisplayName            string                   `yaml:"display_name" json:"display_name"`
	Issuer                 string                   `yaml:"issuer" json:"issuer"`
	DiscoveryURL           string                   `yaml:"discovery_url,omitempty" json:"discovery_url,omitempty"`
	ClientID               string                   `yaml:"client_id" json:"client_id"`
	ClientSecret           string                   `yaml:"-" json:"client_secret,omitempty"`
	RedirectURI            string                   `yaml:"redirect_uri,omitempty" json:"redirect_uri,omitempty"`
	Scopes                 []string                 `yaml:"scopes" json:"scopes"`
	AutoRegister           bool                     `yaml:"auto_register" json:"auto_register"`
	ClaimsMapping          map[string]string        `yaml:"claims_mapping" json:"claims_mapping"`
	UsernameResolution     UsernameResolutionConfig `yaml:"username_resolution" json:"username_resolution"`
	AdminGroups            []string                 `yaml:"admin_groups" json:"admin_groups"`
	RoleMapping            map[string][]string      `yaml:"role_mapping" json:"role_mapping"`
	PKCE                   bool                     `yaml:"pkce" json:"pkce"`
	UseState               bool                     `yaml:"use_state" json:"use_state"`
	UseNonce               bool                     `yaml:"use_nonce" json:"use_nonce"`
	DiscoveryCacheTTL      string                   `yaml:"discovery_cache_ttl" json:"discovery_cache_ttl"`
	ClockSkew              string                   `yaml:"clock_skew" json:"clock_skew"`
	TokenRefreshInterval   string                   `yaml:"token_refresh_interval" json:"token_refresh_interval"`
	RPInitiatedLogout      bool                     `yaml:"rp_initiated_logout" json:"rp_initiated_logout"`
	BackchannelLogout      bool                     `yaml:"backchannel_logout" json:"backchannel_logout"`
	RevokeSessionsOnDelete bool                     `yaml:"revoke_sessions_on_delete" json:"revoke_sessions_on_delete"`
}

type UsernameResolutionConfig struct {
	Mode                    string `yaml:"mode" json:"mode"`
	AllowCustomOnFirstLogin bool   `yaml:"allow_custom_on_first_login" json:"allow_custom_on_first_login"`
}

type LDAPAuthConfig struct {
	Enabled   bool                 `yaml:"enabled" json:"enabled"`
	Providers []LDAPProviderConfig `yaml:"providers" json:"providers"`
}

type LDAPProviderConfig struct {
	Enabled            bool                     `yaml:"enabled" json:"enabled"`
	Name               string                   `yaml:"name" json:"name"`
	DisplayName        string                   `yaml:"display_name" json:"display_name"`
	Server             string                   `yaml:"server" json:"server"`
	BindDN             string                   `yaml:"bind_dn" json:"bind_dn"`
	BindPassword       string                   `yaml:"-" json:"bind_password,omitempty"`
	BaseDN             string                   `yaml:"base_dn" json:"base_dn"`
	UserFilter         string                   `yaml:"user_filter" json:"user_filter"`
	GroupBaseDN        string                   `yaml:"group_base_dn,omitempty" json:"group_base_dn,omitempty"`
	GroupFilter        string                   `yaml:"group_filter,omitempty" json:"group_filter,omitempty"`
	AutoRegister       bool                     `yaml:"auto_register" json:"auto_register"`
	Attributes         map[string]string        `yaml:"attributes" json:"attributes"`
	UsernameResolution UsernameResolutionConfig `yaml:"username_resolution" json:"username_resolution"`
	AdminGroups        []string                 `yaml:"admin_groups" json:"admin_groups"`
	RoleMapping        map[string][]string      `yaml:"role_mapping" json:"role_mapping"`
	TLSMode            string                   `yaml:"tls_mode" json:"tls_mode"`
	TLSVerify          bool                     `yaml:"tls_verify" json:"tls_verify"`
	ConnectTimeout     string                   `yaml:"connect_timeout" json:"connect_timeout"`
	RequestTimeout     string                   `yaml:"request_timeout" json:"request_timeout"`
	Pool               LDAPPoolConfig           `yaml:"pool" json:"pool"`
	FailoverServers    []string                 `yaml:"failover_servers" json:"failover_servers"`
	FollowReferrals    bool                     `yaml:"follow_referrals" json:"follow_referrals"`
	PageSize           int                      `yaml:"page_size" json:"page_size"`
	NestedGroups       bool                     `yaml:"nested_groups" json:"nested_groups"`
	BindFailureBackoff string                   `yaml:"bind_failure_backoff" json:"bind_failure_backoff"`
}

type LDAPPoolConfig struct {
	MaxConns  int  `yaml:"max_conns" json:"max_conns"`
	MaxIdle   int  `yaml:"max_idle" json:"max_idle"`
	Reconnect bool `yaml:"reconnect" json:"reconnect"`
}

type SAMLAuthConfig struct {
	Enabled   bool                 `yaml:"enabled" json:"enabled"`
	Providers []SAMLProviderConfig `yaml:"providers" json:"providers"`
}

type SAMLProviderConfig struct {
	Enabled              bool                     `yaml:"enabled" json:"enabled"`
	Name                 string                   `yaml:"name" json:"name"`
	DisplayName          string                   `yaml:"display_name" json:"display_name"`
	IDPMetadataURL       string                   `yaml:"idp_metadata_url,omitempty" json:"idp_metadata_url,omitempty"`
	IDPMetadataXML       string                   `yaml:"idp_metadata_xml,omitempty" json:"idp_metadata_xml,omitempty"`
	SPEntityID           string                   `yaml:"sp_entity_id" json:"sp_entity_id"`
	ACSURL               string                   `yaml:"acs_url" json:"acs_url"`
	WantAssertionsSigned bool                     `yaml:"want_assertions_signed" json:"want_assertions_signed"`
	SignRequests         bool                     `yaml:"sign_requests" json:"sign_requests"`
	ClockSkew            string                   `yaml:"clock_skew" json:"clock_skew"`
	AutoRegister         bool                     `yaml:"auto_register" json:"auto_register"`
	AttributeMapping     map[string]string        `yaml:"attribute_mapping" json:"attribute_mapping"`
	UsernameResolution   UsernameResolutionConfig `yaml:"username_resolution" json:"username_resolution"`
	AdminGroups          []string                 `yaml:"admin_groups" json:"admin_groups"`
	RoleMapping          map[string][]string      `yaml:"role_mapping" json:"role_mapping"`
	NameIDFormat         string                   `yaml:"nameid_format" json:"nameid_format"`
	AutoGenerateCert     bool                     `yaml:"auto_generate_cert" json:"auto_generate_cert"`
	SPCertPath           string                   `yaml:"sp_cert_path" json:"sp_cert_path"`
	SPKeyPath            string                   `yaml:"sp_key_path" json:"sp_key_path"`
	SPCertificatePEM     string                   `yaml:"sp_certificate_pem,omitempty" json:"sp_certificate_pem,omitempty"`
	SPCertificatePEMNext string                   `yaml:"sp_certificate_pem_next,omitempty" json:"sp_certificate_pem_next,omitempty"`
	SPPromoteAt          string                   `yaml:"sp_promote_at,omitempty" json:"sp_promote_at,omitempty"`
	SPPrivateKeyPEM      string                   `yaml:"-" json:"sp_private_key_pem,omitempty"`
	SPPrivateKeyPEMNext  string                   `yaml:"-" json:"-"`
	CertExpiryDays       int                      `yaml:"cert_expiry_days" json:"cert_expiry_days"`
	SLOEnabled           bool                     `yaml:"slo_enabled" json:"slo_enabled"`
	IDPSLOURL            string                   `yaml:"idp_slo_url,omitempty" json:"idp_slo_url,omitempty"`
	AllowIDPInitiated    bool                     `yaml:"allow_idp_initiated" json:"allow_idp_initiated"`
}

// UpdateExternalAuthSecrets stores provider secrets encrypted in secrets.yml.
func UpdateExternalAuthSecrets(path string, key []byte, kind, name, field, value string) error {
	if len(key) != 32 {
		return fmt.Errorf("encryption key must be 32 bytes")
	}
	if kind != "oidc" && kind != "ldap" && kind != "saml" {
		return fmt.Errorf("invalid provider type")
	}
	if field != "client_secret" && field != "bind_password" && field != "sp_private_key_pem" && field != "sp_private_key_pem_next" {
		return fmt.Errorf("invalid secret field")
	}
	values := map[string]any{}
	if data, err := os.ReadFile(path); err == nil {
		if err := yaml.Unmarshal(data, &values); err != nil {
			return fmt.Errorf("parse secrets file: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("read secrets file: %w", err)
	}
	server, ok := values["server"].(map[string]any)
	if !ok {
		server = map[string]any{}
		values["server"] = server
	}
	auth, ok := server["auth"].(map[string]any)
	if !ok {
		auth = map[string]any{}
		server["auth"] = auth
	}
	providerSection, ok := auth[kind].(map[string]any)
	if !ok {
		providerSection = map[string]any{}
		auth[kind] = providerSection
	}
	entries, _ := providerSection["providers"].([]any)
	filtered := make([]any, 0, len(entries)+1)
	merged := map[string]any{"name": name}
	for _, entry := range entries {
		record, _ := entry.(map[string]any)
		entryName, _ := record["name"].(string)
		if entryName != name {
			filtered = append(filtered, entry)
			continue
		}
		for key, value := range record {
			if key != "name" {
				merged[key] = value
			}
		}
	}
	if value == "" {
		delete(merged, field)
	} else {
		encoded, err := encryptSecretValue(key, value)
		if err != nil {
			return err
		}
		merged[field] = encoded
	}
	if len(merged) > 1 {
		filtered = append(filtered, merged)
	}
	if len(filtered) == 0 {
		delete(providerSection, "providers")
	} else {
		providerSection["providers"] = filtered
	}
	if len(providerSection) == 0 {
		delete(auth, kind)
	}
	if len(auth) == 0 {
		delete(server, "auth")
	}
	return writeSecretsAtomic(path, values)
}

// ReadExternalAuthSecrets retrieves a configured provider secret without exposing ciphertext.
func ReadExternalAuthSecrets(path string, key []byte, kind, name, field string) (string, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	values := map[string]any{}
	if err := yaml.Unmarshal(data, &values); err != nil {
		return "", err
	}
	server, _ := values["server"].(map[string]any)
	auth, _ := server["auth"].(map[string]any)
	section, _ := auth[kind].(map[string]any)
	entries, _ := section["providers"].([]any)
	encoded := ""
	for _, entry := range entries {
		record, _ := entry.(map[string]any)
		entryName, _ := record["name"].(string)
		if entryName == name {
			encoded, _ = record[field].(string)
			break
		}
	}
	if encoded == "" {
		return "", nil
	}
	if !strings.HasPrefix(encoded, "enc:v1:") {
		return "", fmt.Errorf("provider secret is not encrypted")
	}
	return decryptSecretValue(key, encoded)
}

// ExternalAuthSecretsPath returns the installation secrets path for a server config path.
func ExternalAuthSecretsPath(configPath string) string {
	return filepath.Join(filepath.Dir(configPath), "secrets.yml")
}

// LoadExternalAuthSecrets hydrates provider credentials from the private secrets file.
func LoadExternalAuthSecrets(cfg *Config, secretsPath string, key []byte) error {
	if cfg == nil {
		return fmt.Errorf("configuration is required")
	}
	for i := range cfg.Server.Auth.OIDC.Providers {
		provider := &cfg.Server.Auth.OIDC.Providers[i]
		secret, err := ReadExternalAuthSecrets(secretsPath, key, "oidc", provider.Name, "client_secret")
		if err != nil {
			return fmt.Errorf("load OIDC provider %q secret: %w", provider.Name, err)
		}
		provider.ClientSecret = secret
	}
	for i := range cfg.Server.Auth.LDAP.Providers {
		provider := &cfg.Server.Auth.LDAP.Providers[i]
		secret, err := ReadExternalAuthSecrets(secretsPath, key, "ldap", provider.Name, "bind_password")
		if err != nil {
			return fmt.Errorf("load LDAP provider %q secret: %w", provider.Name, err)
		}
		provider.BindPassword = secret
	}
	for i := range cfg.Server.Auth.SAML.Providers {
		provider := &cfg.Server.Auth.SAML.Providers[i]
		secret, err := ReadExternalAuthSecrets(secretsPath, key, "saml", provider.Name, "sp_private_key_pem")
		if err != nil {
			return fmt.Errorf("load SAML provider %q secret: %w", provider.Name, err)
		}
		provider.SPPrivateKeyPEM = secret
		secret, err = ReadExternalAuthSecrets(secretsPath, key, "saml", provider.Name, "sp_private_key_pem_next")
		if err != nil {
			return fmt.Errorf("load staged SAML provider %q secret: %w", provider.Name, err)
		}
		provider.SPPrivateKeyPEMNext = secret
	}
	return nil
}
