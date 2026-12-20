package server

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/casapps/casspeed/src/server/store"
)

func TestBootstrapSecretsContainOnlySharedSecretClasses(t *testing.T) {
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	}()
	values := map[string]any{
		"server": map[string]any{
			"token":         "adm_one_time",
			"database":      map[string]any{"password": "database-password"},
			"metrics":       map[string]any{"auth": map[string]any{"tokens": map[string]any{"prometheus": "metrics-token"}}},
			"notifications": map[string]any{"webhooks": map[string]any{"alerts_secret": "webhook-secret"}},
		},
		"data": map[string]any{"cve": map[string]any{"api_key": "unrelated-secret"}},
	}
	encoded, err := marshalBootstrapSecrets(context.Background(), database, values)
	if err != nil {
		t.Fatal(err)
	}
	var shared map[string]string
	if err := json.Unmarshal(encoded, &shared); err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]string{
		"server.token":                                "adm_one_time",
		"server.database.password":                    "database-password",
		"server.metrics.auth.tokens.prometheus":       "metrics-token",
		"server.notifications.webhooks.alerts_secret": "webhook-secret",
	} {
		if shared[key] != want {
			t.Errorf("shared secret %s = %q, want %q", key, shared[key], want)
		}
	}
	for _, excluded := range []string{"data.cve.api_key"} {
		if _, ok := shared[excluded]; ok {
			t.Errorf("non-shared secret %s was included", excluded)
		}
	}
	for _, name := range []string{"installation_secret", "cookie_signing_key", "csrf_token_secret"} {
		if shared[name] == "" {
			t.Errorf("generated shared secret %s is missing", name)
		}
	}
}

func TestBootstrapEncryptionKeyVersionDefaultsAndReadsYAMLNumbers(t *testing.T) {
	if got := bootstrapEncryptionKeyVersion(map[string]any{}); got != 1 {
		t.Fatalf("default key version = %d, want 1", got)
	}
	values := map[string]any{"server": map[string]any{"security": map[string]any{"encryption_key_version": uint64(7)}}}
	if got := bootstrapEncryptionKeyVersion(values); got != 7 {
		t.Fatalf("key version = %d, want 7", got)
	}
}
