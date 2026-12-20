package config

import (
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func clearConnectionEnvironment(t *testing.T) {
	t.Helper()
	for _, key := range []string{
		"DATABASE_URL", "DATABASE_DRIVER", "DB_TYPE", "DB_HOST", "DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD",
		"CACHE_URL", "CACHE_TYPE", "CACHE_HOST", "CACHE_PORT", "CACHE_DB", "CACHE_USER", "CACHE_PASSWORD",
	} {
		t.Setenv(key, "")
	}
}

func readYAMLMap(t *testing.T, path string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	values := map[string]any{}
	if err := yaml.Unmarshal(data, &values); err != nil {
		t.Fatal(err)
	}
	return values
}

func nestedString(values map[string]any, path ...string) string {
	var current any = values
	for _, key := range path {
		mapping, ok := current.(map[string]any)
		if !ok {
			return ""
		}
		current = mapping[key]
	}
	value, _ := current.(string)
	return value
}

func TestLoadSeedsSeparateDatabaseFieldsAndKeepsPasswordSecret(t *testing.T) {
	clearConnectionEnvironment(t)
	configDir := t.TempDir()
	configPath := filepath.Join(configDir, "server.yml")
	password := " raw:@/password "
	t.Setenv("DB_TYPE", "postgres")
	t.Setenv("DB_HOST", "database.example.test")
	t.Setenv("DB_PORT", "5544")
	t.Setenv("DB_NAME", "speed")
	t.Setenv("DB_USER", "casspeed")
	t.Setenv("DB_PASSWORD", password)
	cfg, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Database.Driver != "postgres" || cfg.Server.Database.Host != "database.example.test" || cfg.Server.Database.Port != 5544 || cfg.Server.Database.Name != "speed" || cfg.Server.Database.Username != "casspeed" || cfg.Server.Database.Password != password {
		t.Fatalf("loaded database fields = %#v", cfg.Server.Database)
	}
	serverValues := readYAMLMap(t, configPath)
	if got := nestedString(serverValues, "server", "database", "password"); got != "" {
		t.Fatalf("server.yml contains database password %q", got)
	}
	if got := nestedString(readYAMLMap(t, filepath.Join(configDir, "secrets.yml")), "server", "database", "password"); got != password {
		t.Fatalf("secrets.yml database password = %q", got)
	}
}

func TestLoadDatabaseURLWinsOverSeparateEnvironment(t *testing.T) {
	clearConnectionEnvironment(t)
	configDir := t.TempDir()
	configPath := filepath.Join(configDir, "server.yml")
	connection := "postgres://dbuser:dbpass@database.example.test/speed" // trufflehog:ignore -- synthetic credential fixture
	t.Setenv("DATABASE_URL", connection)
	t.Setenv("DB_TYPE", "mysql")
	t.Setenv("DB_HOST", "ignored.example.test")
	t.Setenv("DB_PASSWORD", "ignored-secret")
	cfg, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Database.URL != connection || cfg.Server.Database.Driver != "postgres" {
		t.Fatalf("database URL/driver = %q/%q", cfg.Server.Database.URL, cfg.Server.Database.Driver)
	}
	if strings.Contains(string(mustRead(t, configPath)), "dbpass") || strings.Contains(string(mustRead(t, configPath)), "ignored-secret") {
		t.Fatal("credential-bearing environment values leaked to server.yml")
	}
	if got := nestedString(readYAMLMap(t, filepath.Join(configDir, "secrets.yml")), "server", "database", "url"); got != connection {
		t.Fatalf("secrets.yml database URL = %q", got)
	}
}

func TestLoadAcceptsPostgresURLWithUnixSocketHost(t *testing.T) {
	clearConnectionEnvironment(t)
	configDir := t.TempDir()
	configPath := filepath.Join(configDir, "server.yml")
	connection := "postgresql://casspeed:secret@/casspeed?host=/run/postgresql" // trufflehog:ignore -- synthetic credential fixture
	t.Setenv("DATABASE_URL", connection)
	cfg, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Database.URL != connection || cfg.Server.Database.Driver != "postgres" {
		t.Fatalf("database URL/driver = %q/%q", cfg.Server.Database.URL, cfg.Server.Database.Driver)
	}
}

func TestLoadSavesDatabaseURLWithoutCredentialsInServerConfig(t *testing.T) {
	clearConnectionEnvironment(t)
	configDir := t.TempDir()
	configPath := filepath.Join(configDir, "server.yml")
	connection := "postgres://database.example.test/speed"
	t.Setenv("DATABASE_URL", connection)
	cfg, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Database.URL != connection || cfg.Server.Database.Driver != "postgres" {
		t.Fatalf("database URL/driver = %q/%q", cfg.Server.Database.URL, cfg.Server.Database.Driver)
	}
	if got := nestedString(readYAMLMap(t, configPath), "server", "database", "url"); got != connection {
		t.Fatalf("server.yml database URL = %q", got)
	}
	secretPath := filepath.Join(configDir, "secrets.yml")
	if _, statErr := os.Stat(secretPath); statErr == nil {
		if got := nestedString(readYAMLMap(t, secretPath), "server", "database", "url"); got != "" {
			t.Fatalf("secrets.yml contains non-secret database URL %q", got)
		}
	} else if !os.IsNotExist(statErr) {
		t.Fatal(statErr)
	}
}

func TestLoadSupportsDeprecatedDatabaseDriverAlias(t *testing.T) {
	clearConnectionEnvironment(t)
	configDir := t.TempDir()
	configPath := filepath.Join(configDir, "server.yml")
	t.Setenv("DATABASE_DRIVER", "MariaDB")
	t.Setenv("DB_HOST", "database.example.test")
	cfg, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Database.Driver != "mysql" || cfg.Server.Database.Host != "database.example.test" {
		t.Fatalf("database driver/host = %q/%q", cfg.Server.Database.Driver, cfg.Server.Database.Host)
	}
}

func TestLoadSeedsSQLiteFilePathAndValidatesIt(t *testing.T) {
	clearConnectionEnvironment(t)
	configDir := t.TempDir()
	configPath := filepath.Join(configDir, "server.yml")
	databasePath := filepath.Join(t.TempDir(), "server.db")
	t.Setenv("DB_HOST", databasePath)
	cfg, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Database.Driver != "sqlite" || cfg.Server.Database.URL != "file://"+databasePath {
		t.Fatalf("SQLite database driver/URL = %q/%q", cfg.Server.Database.Driver, cfg.Server.Database.URL)
	}
	if err := cfg.ValidateDatabase(); err != nil {
		t.Fatalf("ValidateDatabase() rejected SQLite file URL: %v", err)
	}
	if got := nestedString(readYAMLMap(t, configPath), "server", "database", "url"); got != cfg.Server.Database.URL {
		t.Fatalf("saved SQLite URL = %q, want %q", got, cfg.Server.Database.URL)
	}
}

func TestSQLiteDatabasePathAcceptsOnlyAbsoluteFileForms(t *testing.T) {
	path := filepath.Join(t.TempDir(), "database file.db")
	for _, input := range []string{path, (&url.URL{Scheme: "file", Path: path}).String()} {
		got, ok, err := SQLiteDatabasePath(input)
		if err != nil || !ok || got != path {
			t.Fatalf("SQLiteDatabasePath(%q) = %q, %t, %v", input, got, ok, err)
		}
	}
	for _, input := range []string{"file:relative.db", "file://host/path.db", "file:///path.db?mode=ro"} {
		if _, _, err := SQLiteDatabasePath(input); err == nil {
			t.Fatalf("SQLiteDatabasePath(%q) accepted an unsupported form", input)
		}
	}
}

func TestLoadSeedsCacheFieldsAndKeepsPasswordSecret(t *testing.T) {
	clearConnectionEnvironment(t)
	configDir := t.TempDir()
	configPath := filepath.Join(configDir, "server.yml")
	password := " cache:@password "
	t.Setenv("CACHE_HOST", "cache.example.test")
	t.Setenv("CACHE_PORT", "6381")
	t.Setenv("CACHE_DB", "4")
	t.Setenv("CACHE_USER", "app")
	t.Setenv("CACHE_PASSWORD", password)
	cfg, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	cache := cfg.Server.Cache
	if cache.Type != "valkey" || cache.Host != "cache.example.test" || cache.Port != 6381 || cache.DB != 4 || cache.Username != "app" || cache.Password != password {
		t.Fatalf("loaded cache fields = %#v", cache)
	}
	if got := nestedString(readYAMLMap(t, filepath.Join(configDir, "secrets.yml")), "server", "cache", "password"); got != password {
		t.Fatalf("secrets.yml cache password = %q", got)
	}
	if got := nestedString(readYAMLMap(t, configPath), "server", "cache", "password"); got != "" {
		t.Fatalf("server.yml contains cache password %q", got)
	}
}

func TestLoadSeedsCacheUnixSocketURL(t *testing.T) {
	clearConnectionEnvironment(t)
	configDir := t.TempDir()
	configPath := filepath.Join(configDir, "server.yml")
	t.Setenv("CACHE_HOST", "unix:///run/valkey/valkey.sock")
	t.Setenv("CACHE_PASSWORD", "socket-password")
	t.Setenv("CACHE_DB", "3")
	cfg, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Cache.Type != "valkey" || cfg.Server.Cache.URL == "" {
		t.Fatalf("cache type/URL = %q/%q", cfg.Server.Cache.Type, cfg.Server.Cache.URL)
	}
	parsed, err := url.Parse(cfg.Server.Cache.URL)
	if err != nil || parsed.Scheme != "unix" || parsed.Path != "/run/valkey/valkey.sock" || parsed.Query().Get("db") != "3" {
		t.Fatalf("cache Unix URL = %q, parse error = %v", cfg.Server.Cache.URL, err)
	}
	if strings.Contains(string(mustRead(t, configPath)), "socket-password") {
		t.Fatal("cache socket password leaked to server.yml")
	}
	if got := nestedString(readYAMLMap(t, filepath.Join(configDir, "secrets.yml")), "server", "cache", "url"); got != cfg.Server.Cache.URL {
		t.Fatalf("secrets.yml cache URL = %q", got)
	}
}

func TestLoadCacheURLWinsOverSeparateCacheEnvironment(t *testing.T) {
	clearConnectionEnvironment(t)
	configDir := t.TempDir()
	configPath := filepath.Join(configDir, "server.yml")
	connection := "redis://cache.example.test:6379/2"
	t.Setenv("CACHE_URL", connection)
	t.Setenv("CACHE_TYPE", "valkey")
	t.Setenv("CACHE_HOST", "ignored.example.test")
	t.Setenv("CACHE_PASSWORD", "ignored-secret")
	cfg, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Cache.URL != connection || cfg.Server.Cache.Type != "redis" {
		t.Fatalf("cache URL/type = %q/%q", cfg.Server.Cache.URL, cfg.Server.Cache.Type)
	}
	serverConfig := string(mustRead(t, configPath))
	if strings.Contains(serverConfig, "ignored.example.test") || strings.Contains(serverConfig, "ignored-secret") {
		t.Fatal("ignored cache field values were persisted")
	}
	if got := nestedString(readYAMLMap(t, configPath), "server", "cache", "url"); got != connection {
		t.Fatalf("server.yml cache URL = %q", got)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
