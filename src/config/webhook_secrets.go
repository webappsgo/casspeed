package config

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

// ensureWebhookSecrets creates the signing key for each configured webhook endpoint.
func ensureWebhookSecrets(configDir string, merged, secrets map[string]any) ([]string, error) {
	generated := make([]string, 0)
	changed := false
	for _, role := range []string{"admin", "security", "abuse", "general"} {
		webhooks, ok := yamlPath(merged, "server", "contact", role, "webhooks").(map[string]any)
		if !ok {
			continue
		}
		for transport, rawURL := range webhooks {
			if strings.HasSuffix(transport, "_secret") {
				continue
			}
			endpoint, ok := rawURL.(string)
			if !ok || strings.TrimSpace(endpoint) == "" {
				continue
			}
			if !pathExists(secrets, "server", "contact", role, "webhooks", transport) {
				setAtPath(secrets, []string{"server", "contact", role, "webhooks", transport}, endpoint)
				changed = true
			}
			secretKey := transport + "_secret"
			secret, _ := webhooks[secretKey].(string)
			if secret == "" {
				secretBytes := make([]byte, 32)
				if _, err := rand.Read(secretBytes); err != nil {
					return nil, fmt.Errorf("generate webhook signing secret for %s.%s: %w", role, transport, err)
				}
				secret = hex.EncodeToString(secretBytes)
				webhooks[secretKey] = secret
				setAtPath(secrets, []string{"server", "contact", role, "webhooks", secretKey}, secret)
				setAtPath(merged, []string{"server", "contact", role, "webhooks", secretKey}, secret)
				generated = append(generated, "server.contact."+role+".webhooks."+secretKey)
				changed = true
				continue
			}
			decoded, err := hex.DecodeString(secret)
			if err != nil || len(decoded) != 32 {
				return nil, errors.New("webhook signing secret must encode exactly 32 bytes of hex data")
			}
		}
	}
	if changed {
		if err := writeSecretsAtomic(filepath.Join(configDir, "secrets.yml"), secrets); err != nil {
			return nil, fmt.Errorf("persist webhook signing secrets: %w", err)
		}
	}
	return generated, nil
}
