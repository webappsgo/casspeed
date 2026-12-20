package server

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/casapps/casspeed/src/config"
)

func TestApplyAdminDatabaseSettingsKeepsAndClearsWriteOnlySecrets(t *testing.T) {
	driver, rawURL, host, name, username, sslmode := "postgres", "", "db.example.test", "casspeed", "casspeed", "require"
	port := 5432
	input := adminDatabaseSettingsInput{
		Driver: &driver, URL: &rawURL, Host: &host, Port: &port, Name: &name,
		Username: &username, SSLMode: &sslmode,
	}
	current := config.Database{Driver: "postgres", Password: "old-password", Token: "old-token"}

	kept, err := applyAdminDatabaseSettings(current, input)
	if err != nil {
		t.Fatalf("apply settings with omitted secrets: %v", err)
	}
	if kept.Password != current.Password || kept.Token != current.Token {
		t.Fatal("omitted write-only secrets were not preserved")
	}

	input.Password = json.RawMessage(`""`)
	input.Token = json.RawMessage(`null`)
	updated, err := applyAdminDatabaseSettings(current, input)
	if err != nil {
		t.Fatalf("apply settings with empty and null secrets: %v", err)
	}
	if updated.Password != current.Password || updated.Token != "" {
		t.Fatal("empty secret should be preserved and null secret should be cleared")
	}
}

func TestAdminDatabaseUpdatedKeysExcludeSecretValues(t *testing.T) {
	input := adminDatabaseSettingsInput{Password: json.RawMessage(`"secret-value"`), Token: json.RawMessage(`"token-value"`)}
	joined := strings.Join(adminDatabaseUpdatedKeys(input), ",")
	if strings.Contains(joined, "secret-value") || strings.Contains(joined, "token-value") {
		t.Fatalf("audit key list contains a secret value: %s", joined)
	}
	if !strings.Contains(joined, "server.database.password") || !strings.Contains(joined, "server.database.token") {
		t.Fatalf("audit key list does not name updated secret fields: %s", joined)
	}
}
