package config

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func TestEnsureWebhookSecretsGeneratesPrivatePerTransportKeys(t *testing.T) {
	configDir := t.TempDir()
	merged := map[string]any{"server": map[string]any{"contact": map[string]any{
		"admin":    map[string]any{"webhooks": map[string]any{"generic": "https://hooks.example.test/a"}},
		"security": map[string]any{"webhooks": map[string]any{"slack": "https://hooks.example.test/b"}},
	}}}
	secrets := map[string]any{}
	generated, err := ensureWebhookSecrets(configDir, merged, secrets)
	if err != nil {
		t.Fatal(err)
	}
	if len(generated) != 2 {
		t.Fatalf("generated keys=%v", generated)
	}
	for _, role := range []string{"admin", "security"} {
		transport := "generic"
		if role == "security" {
			transport = "slack"
		}
		value, ok := yamlPath(merged, "server", "contact", role, "webhooks", transport+"_secret").(string)
		if !ok {
			t.Fatalf("missing %s webhook secret", role)
		}
		decoded, err := hex.DecodeString(value)
		if err != nil || len(decoded) != 32 {
			t.Fatalf("%s secret decoded length=%d err=%v", role, len(decoded), err)
		}
		if endpoint, ok := yamlPath(secrets, "server", "contact", role, "webhooks", transport).(string); !ok || endpoint == "" {
			t.Fatalf("%s endpoint missing from secrets", role)
		}
	}
	info, err := os.Stat(filepath.Join(configDir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("secrets permissions=%#o", info.Mode().Perm())
	}
}

func TestEnsureWebhookSecretsReusesValidKeyAndRejectsMalformedKey(t *testing.T) {
	configDir := t.TempDir()
	secret := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	merged := map[string]any{"server": map[string]any{"contact": map[string]any{
		"admin": map[string]any{"webhooks": map[string]any{"generic": "https://hooks.example.test/a", "generic_secret": secret}},
	}}}
	secrets := map[string]any{}
	generated, err := ensureWebhookSecrets(configDir, merged, secrets)
	if err != nil || len(generated) != 0 {
		t.Fatalf("existing key generated=%v err=%v", generated, err)
	}
	malformed := map[string]any{"server": map[string]any{"contact": map[string]any{
		"admin": map[string]any{"webhooks": map[string]any{"generic": "https://hooks.example.test/a", "generic_secret": "not-hex"}},
	}}}
	if _, err := ensureWebhookSecrets(configDir, malformed, map[string]any{}); err == nil {
		t.Fatal("malformed existing webhook secret was accepted")
	}
}
