package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/server/store"
	"gopkg.in/yaml.v3"
)

func (s *Server) buildClusterBootstrapPayload(ctx context.Context, token, hostname string) (map[string]any, error) {
	if s == nil || s.Config == nil || s.Store == nil {
		return nil, errors.New("cluster bootstrap source is unavailable")
	}
	shared, ok := s.Store.(store.SharedClusterNodeStore)
	if !ok || !shared.IsSharedClusterStore() {
		return nil, errors.New("cluster bootstrap requires shared remote storage")
	}
	state, ok := s.Store.(store.ClusterStateStore)
	if !ok {
		return nil, errors.New("cluster state storage is unavailable")
	}
	clusterID, err := state.EnsureClusterID(ctx)
	if err != nil {
		return nil, fmt.Errorf("load cluster identity: %w", err)
	}
	s.seedClusterAPIKey(ctx)
	clusterName, err := clusterBootstrapName(ctx, state, s.Config)
	if err != nil {
		return nil, err
	}
	secrets, err := readBootstrapSecrets(s.SecretsPath)
	if err != nil {
		return nil, err
	}
	cipher, err := newClusterBootstrapCipher(token)
	if err != nil {
		return nil, err
	}
	database := s.Config.Server.Database
	cache := s.Config.Server.Cache
	connectionSecrets := bootstrapConnectionSecrets(secrets)
	databaseMap := map[string]any{
		"driver": database.Driver, "host": database.Host, "port": database.Port,
		"name": database.Name, "username": database.Username, "sslmode": database.SSLMode,
	}
	cacheMap := map[string]any{
		"type": cache.Type, "host": cache.Host, "port": cache.Port, "db": cache.DB,
		"username": cache.Username, "tls": cache.TLS, "tls_skip_verify": cache.TLSSkipVerify,
	}
	if databaseURL := connectionSecrets["server.database.url"]; databaseURL != "" {
		encoded, err := cipher.encrypt(clusterID, hostname, "database.url_encrypted", []byte(databaseURL))
		if err != nil {
			return nil, err
		}
		databaseMap["url_encrypted"] = encoded
	} else {
		password := connectionSecrets["server.database.password"]
		if password == "" {
			password = database.Password
		}
		encoded, err := cipher.encrypt(clusterID, hostname, "database.password_encrypted", []byte(password))
		if err != nil {
			return nil, err
		}
		databaseMap["password_encrypted"] = encoded
	}
	if databaseURL := strings.TrimSpace(database.URL); databaseURL != "" && connectionSecrets["server.database.url"] == "" {
		encoded, err := cipher.encrypt(clusterID, hostname, "database.url_encrypted", []byte(databaseURL))
		if err != nil {
			return nil, err
		}
		delete(databaseMap, "password_encrypted")
		databaseMap["url_encrypted"] = encoded
	}
	if cacheURL := connectionSecrets["server.cache.url"]; cacheURL != "" {
		encoded, err := cipher.encrypt(clusterID, hostname, "cache.url_encrypted", []byte(cacheURL))
		if err != nil {
			return nil, err
		}
		cacheMap["url_encrypted"] = encoded
	} else {
		password := connectionSecrets["server.cache.password"]
		if password == "" {
			password = cache.Password
		}
		encoded, err := cipher.encrypt(clusterID, hostname, "cache.password_encrypted", []byte(password))
		if err != nil {
			return nil, err
		}
		cacheMap["password_encrypted"] = encoded
	}
	if cacheURL := strings.TrimSpace(cache.URL); cacheURL != "" && connectionSecrets["server.cache.url"] == "" {
		encoded, err := cipher.encrypt(clusterID, hostname, "cache.url_encrypted", []byte(cacheURL))
		if err != nil {
			return nil, err
		}
		delete(cacheMap, "password_encrypted")
		cacheMap["url_encrypted"] = encoded
	}
	tlsFiles := make(map[string]string)
	for _, item := range []struct {
		field string
		path  string
		to    map[string]any
	}{
		{"database.ssl_ca", database.SSLCA, databaseMap},
		{"database.ssl_cert", database.SSLCert, databaseMap},
		{"database.ssl_key", database.SSLKey, databaseMap},
		{"cache.tls_ca", cache.TLSCA, cacheMap},
		{"cache.tls_cert", cache.TLSCert, cacheMap},
		{"cache.tls_key", cache.TLSKey, cacheMap},
	} {
		if strings.TrimSpace(item.path) == "" {
			item.to[strings.TrimPrefix(item.field, strings.SplitN(item.field, ".", 2)[0]+".")] = ""
			continue
		}
		name := filepath.Base(filepath.Clean(item.path))
		if name == "." || name == string(filepath.Separator) || strings.ContainsAny(name, `/\\`) {
			return nil, fmt.Errorf("invalid connection TLS file path for %s", item.field)
		}
		filePath := filepath.Join(filepath.Dir(s.ConfigPath), "ssl", name)
		info, err := os.Lstat(filePath)
		if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			if err != nil {
				return nil, fmt.Errorf("read connection TLS file %s: %w", name, err)
			}
			return nil, fmt.Errorf("connection TLS path %s is not a regular file", name)
		}
		data, err := os.ReadFile(filePath)
		if err != nil {
			return nil, fmt.Errorf("read connection TLS file %s: %w", name, err)
		}
		if len(data) > 2<<20 {
			return nil, fmt.Errorf("connection TLS file %s exceeds 2 MiB", name)
		}
		encoded := base64.StdEncoding.EncodeToString(data)
		if prior, exists := tlsFiles[name]; exists && prior != encoded {
			return nil, fmt.Errorf("connection TLS file name %s is ambiguous", name)
		}
		tlsFiles[name] = encoded
		item.to[strings.TrimPrefix(item.field, strings.SplitN(item.field, ".", 2)[0]+".")] = name
	}
	encryptionKey := s.encryptionKeySnapshot()
	if len(encryptionKey) != 32 {
		return nil, errors.New("cluster encryption key is unavailable")
	}
	encodedKey, err := cipher.encrypt(clusterID, hostname, "encryption.key_encrypted", encryptionKey)
	for index := range encryptionKey {
		encryptionKey[index] = 0
	}
	if err != nil {
		return nil, err
	}
	sharedSecrets, err := marshalBootstrapSecrets(ctx, s.Store, secrets)
	if err != nil {
		return nil, err
	}
	encodedSecrets, err := cipher.encrypt(clusterID, hostname, "secrets.encrypted", sharedSecrets)
	if err != nil {
		return nil, err
	}
	encodedTLSFiles, err := json.Marshal(tlsFiles)
	if err != nil {
		return nil, err
	}
	encodedTLS, err := cipher.encrypt(clusterID, hostname, "tls_files.encrypted", encodedTLSFiles)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"cluster":    map[string]any{"id": clusterID, "name": clusterName},
		"database":   databaseMap,
		"cache":      cacheMap,
		"encryption": map[string]any{"key_encrypted": encodedKey, "key_version": bootstrapEncryptionKeyVersion(secrets)},
		"secrets":    map[string]any{"encrypted": encodedSecrets},
		"tls_files":  map[string]any{"encrypted": encodedTLS},
	}, nil
}

func (s *Server) encryptionKeySnapshot() []byte {
	s.encryptionKeyMu.RLock()
	defer s.encryptionKeyMu.RUnlock()
	return append([]byte(nil), s.encryptionKey...)
}

func clusterBootstrapName(ctx context.Context, state store.ClusterStateStore, cfg *config.Config) (string, error) {
	encoded, err := state.GetClusterState(ctx, "cluster.name")
	if err != nil {
		return "", fmt.Errorf("load cluster name: %w", err)
	}
	if encoded != "" {
		var name string
		if err := json.Unmarshal([]byte(encoded), &name); err != nil || strings.TrimSpace(name) == "" {
			return "", errors.New("stored cluster name is invalid")
		}
		return name, nil
	}
	name := strings.TrimSpace(cfg.Server.Branding.Title)
	if name == "" {
		name = "Cluster"
	} else {
		name += " Cluster"
	}
	encodedName, err := json.Marshal(name)
	if err != nil {
		return "", err
	}
	if err := state.SetClusterState(ctx, "cluster.name", string(encodedName), nil); err != nil {
		return "", fmt.Errorf("persist cluster name: %w", err)
	}
	return name, nil
}

func readBootstrapSecrets(path string) (map[string]any, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read shared bootstrap secrets: %w", err)
	}
	values := make(map[string]any)
	if err := yaml.Unmarshal(data, &values); err != nil {
		return nil, fmt.Errorf("parse shared bootstrap secrets: %w", err)
	}
	return values, nil
}

func bootstrapConnectionSecrets(values map[string]any) map[string]string {
	secrets := make(map[string]string)
	for _, key := range []string{"server.token", "server.database.password", "server.database.url", "server.cache.password", "server.cache.url"} {
		if value, ok := bootstrapSecretAt(values, strings.Split(key, ".")...); ok {
			if text, ok := value.(string); ok && text != "" {
				secrets[key] = text
			}
		}
	}
	serverValues, _ := values["server"].(map[string]any)
	metrics, _ := serverValues["metrics"].(map[string]any)
	auth, _ := metrics["auth"].(map[string]any)
	tokens, _ := auth["tokens"].(map[string]any)
	for _, name := range []string{"prometheus", "grafana", "loki"} {
		if value, ok := tokens[name].(string); ok && value != "" {
			secrets["server.metrics.auth.tokens."+name] = value
		}
	}
	collectWebhookSecrets(secrets, "server", serverValues)
	return secrets
}

func collectWebhookSecrets(destination map[string]string, prefix string, values map[string]any) {
	for key, value := range values {
		path := prefix + "." + key
		switch nested := value.(type) {
		case map[string]any:
			collectWebhookSecrets(destination, path, nested)
		case string:
			if strings.Contains(strings.ToLower(path), "webhook") && strings.HasSuffix(key, "_secret") && nested != "" {
				destination[path] = nested
			}
		}
	}
}

func bootstrapSecretAt(values map[string]any, path ...string) (any, bool) {
	var current any = values
	for _, part := range path {
		object, ok := current.(map[string]any)
		if !ok {
			return nil, false
		}
		current, ok = object[part]
		if !ok {
			return nil, false
		}
	}
	return current, true
}

func marshalBootstrapSecrets(ctx context.Context, runtimeStore store.Store, values map[string]any) ([]byte, error) {
	shared := bootstrapConnectionSecrets(values)
	secretStore, ok := runtimeStore.(interface {
		GetOrCreateAppSecret(context.Context, string) ([]byte, error)
	})
	if !ok {
		return nil, errors.New("shared generated secrets are unavailable")
	}
	for _, name := range []string{"installation_secret", "cookie_signing_key", "csrf_token_secret"} {
		value, err := secretStore.GetOrCreateAppSecret(ctx, name)
		if err != nil {
			return nil, fmt.Errorf("load shared secret %s: %w", name, err)
		}
		shared[name] = string(value)
	}
	encoded, err := json.Marshal(shared)
	if err != nil {
		return nil, fmt.Errorf("encode shared bootstrap secrets: %w", err)
	}
	return encoded, nil
}

func bootstrapEncryptionKeyVersion(values map[string]any) int {
	value, ok := bootstrapSecretAt(values, "server", "security", "encryption_key_version")
	if !ok {
		return 1
	}
	switch version := value.(type) {
	case int:
		if version > 0 {
			return version
		}
	case uint64:
		if version > 0 {
			return int(version)
		}
	case int64:
		if version > 0 {
			return int(version)
		}
	case float64:
		if version > 0 {
			return int(version)
		}
	}
	return 1
}
