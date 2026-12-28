package store

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"time"
)

var generatedAppSecretNames = []string{"installation_secret", "cookie_signing_key", "csrf_token_secret"}

// InitializeAppSecrets creates every missing generated secret in one write transaction.
func (s *SQLiteStore) InitializeAppSecrets(ctx context.Context) (map[string][]byte, error) {
	generated := make(map[string]string, len(generatedAppSecretNames))
	for _, name := range generatedAppSecretNames {
		secret := make([]byte, 32)
		if _, err := rand.Read(secret); err != nil {
			return nil, err
		}
		generated[name] = base64.StdEncoding.EncodeToString(secret)
	}
	values := make(map[string][]byte, len(generatedAppSecretNames))
	err := s.WriteServer(ctx, func(tx sqlTransaction) error {
		updatedAt := time.Now().UTC().Format(time.RFC3339)
		for _, name := range generatedAppSecretNames {
			if _, err := tx.ExecContext(ctx, `INSERT INTO app_secrets(name,value,version,updated_at) VALUES(?,?,1,?) ON CONFLICT(name) DO NOTHING`, name, generated[name], updatedAt); err != nil {
				return err
			}
		}
		for _, name := range generatedAppSecretNames {
			var encoded string
			if err := tx.QueryRowContext(ctx, `SELECT value FROM app_secrets WHERE name=?`, name).Scan(&encoded); err != nil {
				return err
			}
			secret, err := base64.StdEncoding.DecodeString(encoded)
			if err != nil || len(secret) != 32 {
				return errors.New("stored application secret is invalid")
			}
			values[name] = secret
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return values, nil
}
