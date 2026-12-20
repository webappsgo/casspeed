package config

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

const sharedAssetPrefix = "assets."

// MigrateBrandingAssets moves legacy config-directory assets into data/assets.
// Existing destination files win and the legacy copy is retained for operators.
func MigrateBrandingAssets(configDir, dataDir string) error {
	oldDir := filepath.Join(configDir, "assets")
	newDir := filepath.Join(dataDir, "assets")
	oldInfo, err := os.Lstat(oldDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect legacy branding asset directory: %w", err)
	}
	if !oldInfo.IsDir() || oldInfo.Mode()&os.ModeSymlink != 0 {
		return errors.New("legacy branding asset path is not a regular directory")
	}
	entries, err := os.ReadDir(oldDir)
	if err != nil {
		return fmt.Errorf("read legacy branding assets: %w", err)
	}
	if len(entries) == 0 {
		return os.Remove(oldDir)
	}
	if err := os.MkdirAll(newDir, 0700); err != nil {
		return fmt.Errorf("create branding asset directory: %w", err)
	}
	if err := os.Chmod(newDir, 0700); err != nil {
		return fmt.Errorf("secure branding asset directory: %w", err)
	}
	conflict := false
	for _, entry := range entries {
		if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 || !validSharedAssetName(entry.Name()) {
			return fmt.Errorf("invalid legacy branding asset %q", entry.Name())
		}
		source := filepath.Join(oldDir, entry.Name())
		destination := filepath.Join(newDir, entry.Name())
		info, err := os.Lstat(source)
		if err != nil {
			return fmt.Errorf("inspect legacy branding asset %q: %w", entry.Name(), err)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("legacy branding asset %q is not a regular file", entry.Name())
		}
		if _, err := os.Lstat(destination); err == nil {
			conflict = true
			log.Printf("WARN: keeping legacy branding asset %s because a data-directory asset already exists", entry.Name())
			continue
		} else if !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("inspect destination branding asset %q: %w", entry.Name(), err)
		}
		data, err := os.ReadFile(source)
		if err != nil {
			return fmt.Errorf("read legacy branding asset %q: %w", entry.Name(), err)
		}
		if len(data) > 256<<10 {
			return fmt.Errorf("legacy branding asset %q exceeds 256 KiB", entry.Name())
		}
		temporary, err := os.CreateTemp(newDir, ".asset-migration-*")
		if err != nil {
			return err
		}
		name := temporary.Name()
		if err = temporary.Chmod(info.Mode().Perm()); err == nil {
			_, err = temporary.Write(data)
		}
		if err == nil {
			err = temporary.Sync()
		}
		closeErr := temporary.Close()
		if err == nil {
			err = closeErr
		}
		if err == nil {
			err = os.Rename(name, destination)
		}
		if err != nil {
			_ = os.Remove(name)
			return fmt.Errorf("copy legacy branding asset %q: %w", entry.Name(), err)
		}
		copied, err := os.ReadFile(destination)
		if err != nil {
			return fmt.Errorf("read migrated branding asset %q for verification: %w", entry.Name(), err)
		}
		if !bytes.Equal(copied, data) {
			return fmt.Errorf("verify migrated branding asset %q: content differs", entry.Name())
		}
		if err := os.Remove(source); err != nil {
			return fmt.Errorf("remove migrated branding asset %q: %w", entry.Name(), err)
		}
	}
	if !conflict {
		if err := os.Remove(oldDir); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("remove empty legacy branding asset directory: %w", err)
		}
	} else {
		if err := os.Chmod(oldDir, 0700); err != nil {
			return fmt.Errorf("secure retained legacy branding asset directory: %w", err)
		}
		for _, entry := range entries {
			path := filepath.Join(oldDir, entry.Name())
			if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
				continue
			} else if err != nil {
				return fmt.Errorf("inspect retained legacy branding asset %q: %w", entry.Name(), err)
			}
			if err := os.Chmod(path, 0600); err != nil {
				return fmt.Errorf("secure retained legacy branding asset %q: %w", entry.Name(), err)
			}
		}
	}
	return nil
}

func sharedDataDirectory(configDir string, dataDirs []string) string {
	if len(dataDirs) > 0 && dataDirs[0] != "" {
		return dataDirs[0]
	}
	return configDir
}

func ReadSharedConfig(configDir string, dataDirs ...string) (map[string]string, error) {
	values := make(map[string]string)
	clusterPath := filepath.Join(configDir, "server.d", "cluster.yml")
	data, err := os.ReadFile(clusterPath)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("read generated cluster config: %w", err)
	}
	if err == nil {
		var tree map[string]any
		if err := yaml.Unmarshal(data, &tree); err != nil {
			return nil, fmt.Errorf("parse generated cluster config: %w", err)
		}
		if err := flattenSharedConfig(values, "", tree); err != nil {
			return nil, fmt.Errorf("flatten generated cluster config: %w", err)
		}
	}
	if err := readSharedAssets(values, filepath.Join(sharedDataDirectory(configDir, dataDirs), "assets")); err != nil {
		return nil, err
	}
	return values, nil
}

func readSharedAssets(values map[string]string, assetDir string) error {
	assets, err := os.ReadDir(assetDir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("read data assets: %w", err)
	}
	for _, asset := range assets {
		if asset.IsDir() || asset.Type()&os.ModeSymlink != 0 || !validSharedAssetName(asset.Name()) {
			continue
		}
		path := filepath.Join(assetDir, asset.Name())
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() {
			if err != nil {
				return fmt.Errorf("inspect asset %s: %w", asset.Name(), err)
			}
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read asset %s: %w", asset.Name(), err)
		}
		if len(data) > 256<<10 {
			return fmt.Errorf("asset %s exceeds the 256 KiB image limit", asset.Name())
		}
		encoded, err := json.Marshal(base64.StdEncoding.EncodeToString(data))
		if err != nil {
			return err
		}
		values[sharedAssetPrefix+asset.Name()] = string(encoded)
	}
	return nil
}

func SharedConfigValues(cfg *Config, dataDirs ...string) (map[string]string, error) {
	if cfg == nil {
		return nil, errors.New("configuration is unavailable")
	}
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return nil, fmt.Errorf("encode configuration: %w", err)
	}
	var tree map[string]any
	if err := yaml.Unmarshal(data, &tree); err != nil {
		return nil, fmt.Errorf("decode configuration: %w", err)
	}
	values := make(map[string]string)
	if err := flattenSharedConfigValues(values, "", tree); err != nil {
		return nil, err
	}
	if len(dataDirs) > 0 && dataDirs[0] != "" {
		if err := readSharedAssets(values, filepath.Join(dataDirs[0], "assets")); err != nil {
			return nil, err
		}
	}
	return values, nil
}

func flattenSharedConfigValues(destination map[string]string, prefix string, values map[string]any) error {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if key == "" || strings.ContainsAny(key, ". /\\") {
			return fmt.Errorf("invalid configuration key %q", key)
		}
		path := key
		if prefix != "" {
			path = prefix + "." + key
		}
		value := values[key]
		if nested, ok := value.(map[string]any); ok {
			if err := flattenSharedConfigValues(destination, path, nested); err != nil {
				return err
			}
			continue
		}
		if configNodeLocalPath(path) || configSecretPath(path) || sharedURLContainsSecret(path, value) {
			continue
		}
		encoded, err := json.Marshal(value)
		if err != nil {
			return err
		}
		destination[path] = string(encoded)
	}
	return nil
}

func sharedURLContainsSecret(path string, value any) bool {
	text, ok := value.(string)
	return ok && (path == "server.database.url" || path == "server.cache.url") && cacheURLHasCredential(text)
}

func WriteSharedConfig(configDir string, values map[string]string, dataDirs ...string) error {
	dataDir := sharedDataDirectory(configDir, dataDirs)
	root := make(map[string]any)
	assetNames := make(map[string]struct{})
	for key, encoded := range values {
		if strings.HasPrefix(key, sharedAssetPrefix) {
			name := strings.TrimPrefix(key, sharedAssetPrefix)
			if !validSharedAssetName(name) {
				return fmt.Errorf("invalid shared asset key %q", key)
			}
			if encoded == "null" {
				continue
			}
			var content string
			if err := json.Unmarshal([]byte(encoded), &content); err != nil {
				return fmt.Errorf("decode shared asset %s: %w", name, err)
			}
			data, err := base64.StdEncoding.DecodeString(content)
			if err != nil {
				return fmt.Errorf("decode shared asset content %s: %w", name, err)
			}
			if len(data) > 256<<10 {
				return fmt.Errorf("shared asset %s exceeds the 256 KiB image limit", name)
			}
			if err := atomicConfigWrite(filepath.Join(dataDir, "assets", name), data); err != nil {
				return fmt.Errorf("write shared asset %s: %w", name, err)
			}
			assetNames[name] = struct{}{}
			continue
		}
		parts := strings.Split(key, ".")
		if len(parts) < 2 || strings.ContainsAny(key, `/\\`) || configNodeLocalPath(key) || configSecretPath(key) {
			return fmt.Errorf("invalid shared config key %q", key)
		}
		var value any
		if err := json.Unmarshal([]byte(encoded), &value); err != nil {
			return fmt.Errorf("decode shared config value %s: %w", key, err)
		}
		if err := putSharedConfigValue(root, parts, value); err != nil {
			return fmt.Errorf("apply shared config value %s: %w", key, err)
		}
	}
	clusterDir := filepath.Join(configDir, "server.d")
	encoded, err := yaml.Marshal(root)
	if err != nil {
		return fmt.Errorf("encode generated cluster configuration: %w", err)
	}
	generated := []byte("# Generated from the cluster database. Do not edit: change shared settings in the admin panel, the CLI or the API.\n")
	generated = append(generated, encoded...)
	if err := atomicConfigWrite(filepath.Join(clusterDir, "cluster.yml"), generated); err != nil {
		return fmt.Errorf("write generated cluster configuration: %w", err)
	}
	assetDir := filepath.Join(dataDir, "assets")
	assetEntries, err := os.ReadDir(assetDir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("read local data assets: %w", err)
	}
	for _, entry := range assetEntries {
		if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 || !validSharedAssetName(entry.Name()) {
			continue
		}
		if _, exists := assetNames[entry.Name()]; exists {
			continue
		}
		if err := os.Remove(filepath.Join(assetDir, entry.Name())); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("remove stale shared asset %s: %w", entry.Name(), err)
		}
	}
	return nil
}

func flattenSharedConfig(destination map[string]string, prefix string, values map[string]any) error {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if key == "" || strings.ContainsAny(key, "./\\") {
			return fmt.Errorf("invalid configuration key %q", key)
		}
		path := key
		if prefix != "" {
			path = prefix + "." + key
		}
		value := values[key]
		if nested, ok := value.(map[string]any); ok {
			if err := flattenSharedConfig(destination, path, nested); err != nil {
				return err
			}
			continue
		}
		encoded, err := json.Marshal(value)
		if err != nil {
			return err
		}
		destination[path] = string(encoded)
	}
	return nil
}

func putSharedConfigValue(destination map[string]any, path []string, value any) error {
	if len(path) == 0 {
		return nil
	}
	key := path[0]
	if key == "" || strings.ContainsAny(key, "/\\") {
		return fmt.Errorf("invalid configuration key %q", key)
	}
	if len(path) == 1 {
		destination[key] = value
		return nil
	}
	nested, ok := destination[key].(map[string]any)
	if !ok {
		nested = make(map[string]any)
		destination[key] = nested
	}
	return putSharedConfigValue(nested, path[1:], value)
}

func validSharedAssetName(name string) bool {
	if name == "" || filepath.Base(name) != name || strings.ContainsAny(name, `/\\`) {
		return false
	}
	switch strings.ToLower(filepath.Ext(name)) {
	case ".svg", ".png", ".ico", ".webp", ".jpg", ".jpeg":
		return true
	default:
		return false
	}
}
