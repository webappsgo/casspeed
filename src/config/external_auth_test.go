package config

import (
	"path/filepath"
	"testing"
)

func TestLoadExternalAuthSecretsHydratesAllProviderTypes(t *testing.T) {
	dir := t.TempDir()
	secretsPath := filepath.Join(dir, "secrets.yml")
	key := []byte("0123456789abcdef0123456789abcdef")
	for _, secret := range []struct {
		kind, name, field, value string
	}{
		{"oidc", "oidc-one", "client_secret", "oidc-secret"},
		{"ldap", "ldap-one", "bind_password", "ldap-secret"},
		{"saml", "saml-one", "sp_private_key_pem", "saml-private-key"},
		{"saml", "saml-one", "sp_private_key_pem_next", "saml-next-private-key"},
	} {
		if err := UpdateExternalAuthSecrets(secretsPath, key, secret.kind, secret.name, secret.field, secret.value); err != nil {
			t.Fatalf("store %s secret: %v", secret.kind, err)
		}
	}
	cfg := Default()
	cfg.Server.Auth.OIDC.Providers = []OIDCProviderConfig{{Name: "oidc-one"}}
	cfg.Server.Auth.LDAP.Providers = []LDAPProviderConfig{{Name: "ldap-one"}}
	cfg.Server.Auth.SAML.Providers = []SAMLProviderConfig{{Name: "saml-one"}}
	if err := LoadExternalAuthSecrets(cfg, secretsPath, key); err != nil {
		t.Fatalf("load external auth secrets: %v", err)
	}
	if cfg.Server.Auth.OIDC.Providers[0].ClientSecret != "oidc-secret" || cfg.Server.Auth.LDAP.Providers[0].BindPassword != "ldap-secret" || cfg.Server.Auth.SAML.Providers[0].SPPrivateKeyPEM != "saml-private-key" || cfg.Server.Auth.SAML.Providers[0].SPPrivateKeyPEMNext != "saml-next-private-key" {
		t.Fatal("one or more external provider secrets were not hydrated")
	}
	if err := UpdateExternalAuthSecrets(secretsPath, key, "saml", "saml-one", "sp_private_key_pem", ""); err != nil {
		t.Fatalf("clear current SAML secret: %v", err)
	}
	staged, err := ReadExternalAuthSecrets(secretsPath, key, "saml", "saml-one", "sp_private_key_pem_next")
	if err != nil || staged != "saml-next-private-key" {
		t.Fatalf("clearing the current key changed the staged key: err=%v", err)
	}
}
