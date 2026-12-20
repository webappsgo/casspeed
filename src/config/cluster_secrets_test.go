package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestClusterSecretValuesPreserveProviderIdentityCommentsAndPermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secrets.yml")
	initial := "# top level comment\nserver:\n  security:\n    # node-local key\n    encryption_key: local-key\n  database:\n    # shared credential\n    password: old-password\nauth:\n  providers:\n    - name: oidc\n      # provider secret\n      client_secret: old-client-secret\n"
	if err := os.WriteFile(path, []byte(initial), 0600); err != nil {
		t.Fatal(err)
	}
	values, err := ReadClusterSecretValues(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := values["server.security.encryption_key"]; exists {
		t.Fatal("node-local encryption key was shared")
	}
	if values["server.database.password"] != "old-password" || values["auth.providers.oidc.client_secret"] != "old-client-secret" {
		t.Fatalf("unexpected cluster secret values: %#v", values)
	}
	values["server.database.password"] = "new-password\n"
	values["auth.providers.oidc.client_secret"] = "new-client-secret\n"
	values["server.mail.password"] = "mail-password\n"
	if err := WriteClusterSecretValues(path, values); err != nil {
		t.Fatal(err)
	}
	written, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"# top level comment", "# node-local key", "encryption_key: local-key", "# shared credential", "# provider secret", "name: oidc", "password: new-password", "client_secret: new-client-secret"} {
		if !strings.Contains(string(written), want) {
			t.Errorf("written secrets.yml does not contain %q", want)
		}
	}
	updated, err := ReadClusterSecretValues(path)
	if err != nil || updated["server.mail.password"] != "mail-password" {
		t.Fatalf("new nested shared secret = %#v, %v", updated, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Errorf("secrets.yml mode = %o, want 600", info.Mode().Perm())
	}
}

func TestClusterSecretValuesRemoveRemoteDeletedProvider(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secrets.yml")
	if err := os.WriteFile(path, []byte("auth:\n  providers:\n    - name: oidc\n      client_secret: old\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := WriteClusterSecretValues(path, map[string]string{}); err != nil {
		t.Fatal(err)
	}
	values, err := ReadClusterSecretValues(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(values) != 0 {
		t.Fatalf("cluster secrets after removal = %#v, want empty", values)
	}
}

func TestClusterSecretEncryptionRoundTrip(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	encoded, err := EncryptClusterSecret(key, "secret-value")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(encoded, "secret-value") || !strings.HasPrefix(encoded, "enc:v1:") {
		t.Fatalf("encrypted cluster secret has invalid representation: %q", encoded)
	}
	decoded, err := DecryptClusterSecret(key, encoded)
	if err != nil || decoded != "secret-value" {
		t.Fatalf("decrypted cluster secret = %q, %v", decoded, err)
	}
}
