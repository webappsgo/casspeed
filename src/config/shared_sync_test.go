package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestSharedConfigAreaAndAssetRoundTrip(t *testing.T) {
	source := t.TempDir()
	sourceData := t.TempDir()
	if err := os.MkdirAll(filepath.Join(source, "server.d"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "server.yml"), []byte("server:\n  port: 1234\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "server.d", "cluster.yml"), []byte("server:\n  branding:\n    title: Example\n    enabled: true\nproduct:\n  options: [one, two]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "server.d", "branding.yml"), []byte("server:\n  branding:\n    title: ignored hand edit\n"), 0600); err != nil {
		t.Fatal(err)
	}
	asset := []byte("asset-bytes")
	if err := os.MkdirAll(filepath.Join(sourceData, "assets"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sourceData, "assets", "logo.svg"), asset, 0600); err != nil {
		t.Fatal(err)
	}

	values, err := ReadSharedConfig(source, sourceData)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := values["server.port"]; ok {
		t.Fatal("node-local server.yml was included in shared config")
	}
	for key, want := range map[string]string{"server.branding.title": `"Example"`, "server.branding.enabled": "true", "product.options": `["one","two"]`} {
		if values[key] != want {
			t.Errorf("shared value %s = %q, want %q", key, values[key], want)
		}
	}
	var encodedAsset string
	if err := json.Unmarshal([]byte(values["assets.logo.svg"]), &encodedAsset); err != nil {
		t.Fatalf("decode asset row: %v", err)
	}

	destination := t.TempDir()
	destinationData := t.TempDir()
	if err := WriteSharedConfig(destination, values, destinationData); err != nil {
		t.Fatal(err)
	}
	gotAsset, err := os.ReadFile(filepath.Join(destinationData, "assets", "logo.svg"))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(gotAsset, asset) {
		t.Fatalf("asset content = %q, want %q", gotAsset, asset)
	}
	reloaded, err := ReadSharedConfig(destination, destinationData)
	if err != nil {
		t.Fatal(err)
	}
	for key, want := range values {
		if reloaded[key] != want {
			t.Errorf("round-trip value %s = %q, want %q", key, reloaded[key], want)
		}
	}
}

func TestMigrateBrandingAssetsMovesAndPreservesConflicts(t *testing.T) {
	configDir, dataDir := t.TempDir(), t.TempDir()
	legacy := filepath.Join(configDir, "assets")
	current := filepath.Join(dataDir, "assets")
	if err := os.MkdirAll(legacy, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(current, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacy, "logo.svg"), []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacy, "favicon.ico"), []byte("legacy"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(current, "logo.svg"), []byte("current"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := MigrateBrandingAssets(configDir, dataDir); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(filepath.Join(current, "logo.svg")); err != nil || string(data) != "current" {
		t.Fatalf("destination conflict was overwritten: %q, %v", data, err)
	}
	if data, err := os.ReadFile(filepath.Join(current, "favicon.ico")); err != nil || string(data) != "legacy" {
		t.Fatalf("legacy asset was not moved: %q, %v", data, err)
	}
	if _, err := os.Stat(filepath.Join(legacy, "logo.svg")); err != nil {
		t.Fatalf("conflicting legacy copy was not retained: %v", err)
	}
	if _, err := os.Stat(filepath.Join(legacy, "favicon.ico")); !os.IsNotExist(err) {
		t.Fatalf("moved source remains: %v", err)
	}
	info, err := os.Stat(filepath.Join(current, "favicon.ico"))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("migrated file mode = %v, err=%v", info.Mode().Perm(), err)
	}
}

func TestSharedConfigValuesUsesDottedKeysAndExcludesNodeSecrets(t *testing.T) {
	cfg := Default()
	cfg.Server.Branding.Title = "Shared title"
	cfg.Server.Port = "12345"
	cfg.Server.Cluster.NodeID = "node-local"
	cfg.Server.Cluster.DisplayName = "Local node"
	cfg.Server.Cluster.PublicURL = "https://local.example.test"
	cfg.Server.Cluster.PruneAfter = "2m"
	cfg.Server.Database.Password = "database-secret"
	values, err := SharedConfigValues(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if values["server.branding.title"] != `"Shared title"` {
		t.Fatalf("branding shared value = %q", values["server.branding.title"])
	}
	if values["server.cluster.prune_after"] != `"2m"` {
		t.Errorf("cluster pruning setting was not shared: %q", values["server.cluster.prune_after"])
	}
	for key, value := range values {
		if key == "server.port" || key == "server.cluster.node_id" || key == "server.cluster.display_name" || key == "server.cluster.public_url" || strings.Contains(key, "database.password") || strings.Contains(value, "database-secret") {
			t.Errorf("node-local or secret setting %q entered shared values", key)
		}
	}
}

func TestSaveWritesSharedConfigBeforeLocalFiles(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(path, []byte("existing: true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := Default()
	cfg.Server.Branding.Title = "Database first"
	called := false
	cfg.Runtime.SharedConfigSave = func(values map[string]string) error {
		called = true
		if values["server.branding.title"] != `"Database first"` {
			t.Fatalf("shared save values omitted the changed setting: %#v", values)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if string(data) != "existing: true\n" {
			t.Fatalf("local config changed before shared save: %q", data)
		}
		return nil
	}
	if err := Save(cfg, path); err != nil {
		t.Fatal(err)
	}
	if !called {
		t.Fatal("shared config save hook was not called")
	}
}

func TestWriteSharedConfigRejectsPathTraversal(t *testing.T) {
	if err := WriteSharedConfig(t.TempDir(), map[string]string{"assets.../logo.svg": `"YQ=="`}); err == nil {
		t.Fatal("expected unsafe asset path to be rejected")
	}
	if err := WriteSharedConfig(t.TempDir(), map[string]string{"branding.../title": `"unsafe"`}); err == nil {
		t.Fatal("expected unsafe area path to be rejected")
	}
}

func TestWriteSharedConfigAcceptsRootLanguage(t *testing.T) {
	directory := t.TempDir()
	if err := WriteSharedConfig(directory, map[string]string{"lang": `"fr"`}); err != nil {
		t.Fatalf("write root language setting: %v", err)
	}
	values, err := ReadSharedConfig(directory)
	if err != nil {
		t.Fatalf("read root language setting: %v", err)
	}
	if values["lang"] != `"fr"` {
		t.Fatalf("shared language = %q, want %q", values["lang"], `"fr"`)
	}
}

func TestWriteSharedConfigRemovesStaleSharedFilesAndPreservesNodeConfig(t *testing.T) {
	directory := t.TempDir()
	if err := os.MkdirAll(filepath.Join(directory, "server.d"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(directory, "assets"), 0700); err != nil {
		t.Fatal(err)
	}
	for path, content := range map[string]string{
		filepath.Join(directory, "server.yml"):          "server:\n  port: 8443\n",
		filepath.Join(directory, "server.d", "old.yml"): "old: true\n",
		filepath.Join(directory, "assets", "old.png"):   "old asset",
	} {
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := WriteSharedConfig(directory, map[string]string{"server.branding.title": `"current"`}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(directory, "server.d", "old.yml")); err != nil {
		t.Fatalf("operator drop-in was removed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(directory, "assets", "old.png")); !os.IsNotExist(err) {
		t.Fatalf("stale asset remains: %v", err)
	}
	serverConfig, err := os.ReadFile(filepath.Join(directory, "server.yml"))
	if err != nil || string(serverConfig) != "server:\n  port: 8443\n" {
		t.Fatalf("node-local server config changed: %q error=%v", serverConfig, err)
	}
}

func TestWriteSharedConfigTreatsAssetTombstonesAsDeletion(t *testing.T) {
	directory := t.TempDir()
	assetDir := filepath.Join(directory, "assets")
	if err := os.MkdirAll(assetDir, 0700); err != nil {
		t.Fatal(err)
	}
	assetPath := filepath.Join(assetDir, "logo.svg")
	if err := os.WriteFile(assetPath, []byte("<svg/>"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := WriteSharedConfig(directory, map[string]string{"assets.logo.svg": "null"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(assetPath); !os.IsNotExist(err) {
		t.Fatalf("tombstoned shared asset remains: %v", err)
	}
	info, err := os.Stat(filepath.Join(directory, "server.d", "cluster.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("generated cluster config permissions = %04o, want 0600", info.Mode().Perm())
	}
}
