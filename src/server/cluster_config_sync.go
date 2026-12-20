package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/server/store"
)

func (s *Server) recoverStartupDatabase(ctx context.Context) error {
	if s == nil || !s.startupReadOnlyFallback || s.Config == nil {
		return errors.New("startup database recovery is not active")
	}
	configDir := filepath.Dir(s.ConfigPath)
	currentConfig, err := config.Load(s.ConfigPath)
	if err != nil {
		return fmt.Errorf("reload configuration for database recovery: %w", err)
	}
	if err := currentConfig.Validate(); err != nil {
		return fmt.Errorf("validate configuration for database recovery: %w", err)
	}
	dbDir := currentConfig.Runtime.DBDir
	if dbDir == "" {
		dbDir = filepath.Join(s.DataDir, "db")
	}
	dbPath := filepath.Join(dbDir, "users.db")
	databaseConfig := currentConfig.Server.Database
	databaseDriver := strings.ToLower(strings.TrimSpace(databaseConfig.Driver))
	var dbStore *store.SQLiteStore
	var runtimeStore store.Store
	switch databaseDriver {
	case "", "file", "sqlite", "sqlite2", "sqlite3":
		if err := migrateLegacySpeedtestDatabase(dbDir, dbPath); err != nil {
			return fmt.Errorf("recover local database: %w", err)
		}
		dbStore, err = store.NewSQLiteStoreWithPool(dbPath, databaseConfig.MaxOpen)
		runtimeStore = dbStore
	case "postgres", "pgsql", "postgresql":
		databaseConfig.Driver = "postgres"
		postgresStore, openErr := store.NewPostgresStoreFromConfig(databaseConfig)
		err = openErr
		if postgresStore != nil {
			dbStore = postgresStore.SQLiteStore
			runtimeStore = postgresStore
		}
	case "mysql", "mariadb":
		mysqlStore, openErr := store.NewMySQLStoreFromConfig(databaseConfig)
		err = openErr
		if mysqlStore != nil {
			dbStore = mysqlStore.SQLiteStore
			runtimeStore = mysqlStore
		}
	case "mssql", "sqlserver":
		databaseConfig.Driver = "mssql"
		mssqlStore, openErr := store.NewMSSQLStoreFromConfig(databaseConfig)
		err = openErr
		if mssqlStore != nil {
			dbStore = mssqlStore.SQLiteStore
			runtimeStore = mssqlStore
		}
	case "libsql", "turso":
		databaseConfig.Driver = "libsql"
		libSQLStore, openErr := store.NewLibSQLStoreFromConfig(databaseConfig)
		err = openErr
		if libSQLStore != nil {
			dbStore = libSQLStore.SQLiteStore
			runtimeStore = libSQLStore
		}
	default:
		return fmt.Errorf("database driver %q cannot be recovered", databaseConfig.Driver)
	}
	if err != nil {
		return fmt.Errorf("reconnect database: %w", err)
	}
	if dbStore == nil || runtimeStore == nil {
		return errors.New("database recovery returned no store")
	}
	defer func() { _ = dbStore.Close() }()
	if !databaseReady(ctx, runtimeStore) {
		return errors.New("reconnected database did not pass its readiness probe")
	}
	previousValues, err := config.ReadSharedConfig(configDir, s.DataDir)
	if err != nil {
		return fmt.Errorf("read last-synced configuration before recovery: %w", err)
	}
	candidate := *currentConfig
	if err := syncClusterConfigurationAtStartup(ctx, runtimeStore, &candidate, configDir, s.DataDir); err != nil {
		restoreErr := config.WriteSharedConfig(configDir, previousValues, s.DataDir)
		if restoreErr != nil {
			return fmt.Errorf("reconcile shared configuration during database recovery: %v; restore last-synced files: %w", err, restoreErr)
		}
		return fmt.Errorf("reconcile shared configuration during database recovery: %w", err)
	}
	loaded, err := config.Load(s.ConfigPath)
	if err == nil {
		err = loaded.Validate()
	}
	if err != nil {
		restoreErr := config.WriteSharedConfig(configDir, previousValues, s.DataDir)
		if restoreErr != nil {
			return fmt.Errorf("validate recovered configuration: %v; restore last-synced files: %w", err, restoreErr)
		}
		return fmt.Errorf("validate recovered configuration: %w", err)
	}
	values, err := config.ReadSharedConfig(configDir, s.DataDir)
	if err != nil {
		_ = config.WriteSharedConfig(configDir, previousValues, s.DataDir)
		return fmt.Errorf("read recovered shared configuration: %w", err)
	}
	s.startupSharedConfig = values
	*s.Config = *loaded
	return nil
}

func syncClusterConfigurationAtStartup(ctx context.Context, runtimeStore store.Store, cfg *config.Config, configDir string, dataDirs ...string) error {
	dataDir := configDir
	if len(dataDirs) > 0 && dataDirs[0] != "" {
		dataDir = dataDirs[0]
	}
	cluster, ok := runtimeStore.(store.SharedClusterNodeStore)
	if !ok || !cluster.IsSharedClusterStore() {
		return nil
	}
	syncStore, ok := runtimeStore.(store.SharedConfigStore)
	if !ok {
		return fmt.Errorf("shared database does not support configuration synchronization")
	}
	path := filepath.Join(configDir, "server.yml")
	localValues, err := config.SharedConfigValues(cfg, dataDir)
	if err != nil {
		return err
	}
	hostname, err := os.Hostname()
	if err != nil || strings.TrimSpace(hostname) == "" {
		hostname = "localhost"
	}
	nodeID := strings.TrimSpace(cfg.Server.Cluster.NodeID)
	if !validClusterNodeID(nodeID) {
		nodeID, err = defaultClusterNodeID(strings.ToLower(hostname))
		if err != nil {
			return err
		}
	}
	seeded, err := syncStore.SeedSharedConfig(ctx, localValues, "node:"+nodeID)
	if err != nil {
		return fmt.Errorf("seed shared configuration: %w", err)
	}
	entries, _, err := syncStore.ListSharedConfig(ctx)
	if err != nil {
		return fmt.Errorf("load shared configuration: %w", err)
	}
	values := make(map[string]string, len(entries))
	for _, entry := range entries {
		values[entry.Key] = entry.Value
	}
	if err := config.WriteSharedConfig(configDir, values, dataDir); err != nil {
		if !seeded {
			_ = config.WriteSharedConfig(configDir, localValues, dataDir)
		}
		return fmt.Errorf("materialize shared configuration: %w", err)
	}
	if !seeded {
		loaded, err := config.Load(path)
		if err != nil {
			_ = config.WriteSharedConfig(configDir, localValues, dataDir)
			return fmt.Errorf("reload shared configuration: %w", err)
		}
		runtime := cfg.Runtime
		*cfg = *loaded
		cfg.Runtime = runtime
	}
	return nil
}

func (s *Server) ApplyWatchedConfig(next *config.Config) ([]string, error) {
	if next == nil || s == nil || s.Config == nil {
		return nil, fmt.Errorf("configuration is unavailable")
	}
	if next.Runtime.SecretsUnreadable {
		cluster, ok := s.Store.(store.SharedClusterNodeStore)
		if !ok || !cluster.IsSharedClusterStore() {
			return s.ApplyConfigReload(next)
		}
	}
	if s.startupReadOnlyFallback {
		s.clusterConfigMu.Lock()
		defer s.clusterConfigMu.Unlock()
		if err := config.WriteSharedConfig(filepath.Dir(s.ConfigPath), s.startupSharedConfig, s.DataDir); err != nil {
			s.Config.Runtime.ConfigDegraded = true
			return nil, fmt.Errorf("restore last-synced shared configuration while database is unavailable: %w", err)
		}
		s.Config.Runtime.ConfigDegraded = true
		return nil, errors.New("shared configuration is read-only while the database is unavailable")
	}
	cluster, ok := s.Store.(store.SharedClusterNodeStore)
	if !ok || !cluster.IsSharedClusterStore() {
		return s.ApplyConfigReload(next)
	}
	shared, ok := s.Store.(store.SharedConfigStore)
	if !ok {
		return nil, fmt.Errorf("shared database does not support configuration synchronization")
	}
	s.clusterConfigMu.Lock()
	defer s.clusterConfigMu.Unlock()
	ctx := context.Background()
	entries, version, err := shared.ListSharedConfig(ctx)
	if err != nil {
		s.clusterConfigDegraded.Store(true)
		return nil, fmt.Errorf("read authoritative shared configuration: %w", err)
	}
	if err := writeSharedConfigEntries(filepath.Dir(s.ConfigPath), entries, s.DataDir); err != nil {
		s.clusterConfigDegraded.Store(true)
		return nil, fmt.Errorf("regenerate shared configuration: %w", err)
	}
	if !next.Runtime.SecretsUnreadable {
		if err := s.refreshClusterSecretsEncryptionKey(); err != nil {
			s.clusterSecretsDegraded.Store(true)
			return nil, fmt.Errorf("load encryption key for shared secrets synchronization: %w", err)
		}
		if _, err := s.reconcileClusterSecrets(ctx); err != nil {
			s.clusterSecretsDegraded.Store(true)
			return nil, fmt.Errorf("synchronize shared secrets after local change: %w", err)
		}
		s.clusterSecretsDegraded.Store(false)
	}
	latest, err := config.Load(s.ConfigPath)
	if err != nil {
		return nil, fmt.Errorf("reload merged configuration: %w", err)
	}
	if err := latest.Validate(); err != nil {
		return nil, fmt.Errorf("validate merged configuration: %w", err)
	}
	s.clusterConfigVersion = version
	s.clusterConfigLastFileSync = time.Now()
	s.clusterConfigDegraded.Store(false)
	return s.ApplyConfigReload(latest)
}

func (s *Server) refreshClusterSecretsEncryptionKey() error {
	secrets, err := config.ReadSecrets(s.SecretsPath)
	if err != nil {
		return err
	}
	if secrets.SecretsUnreadable {
		return errors.New("secrets file is unreadable")
	}
	if len(secrets.EncryptionKey) != 32 {
		return errors.New("secrets file does not contain a valid encryption key")
	}
	if len(s.currentEncryptionKey()) == 32 {
		return nil
	}
	s.encryptionKeyMu.Lock()
	s.encryptionKey = append([]byte(nil), secrets.EncryptionKey...)
	s.encryptionKeyMu.Unlock()
	return nil
}

func (s *Server) ReconcileSharedConfig(ctx context.Context, now time.Time) error {
	if s == nil {
		return nil
	}
	if s.startupReadOnlyFallback {
		s.clusterConfigMu.Lock()
		defer s.clusterConfigMu.Unlock()
		local, readErr := config.ReadSharedConfig(filepath.Dir(s.ConfigPath), s.DataDir)
		if readErr == nil && sharedConfigValuesEqual(local, s.startupSharedConfig) {
			return nil
		}
		if err := config.WriteSharedConfig(filepath.Dir(s.ConfigPath), s.startupSharedConfig, s.DataDir); err != nil {
			s.Config.Runtime.ConfigDegraded = true
			return fmt.Errorf("restore last-synced shared configuration during database outage: %w", err)
		}
		s.Config.Runtime.ConfigDegraded = true
		return nil
	}
	if s.Store == nil {
		return nil
	}
	cluster, ok := s.Store.(store.SharedClusterNodeStore)
	if !ok || !cluster.IsSharedClusterStore() {
		return nil
	}
	shared, ok := s.Store.(store.SharedConfigStore)
	if !ok {
		return fmt.Errorf("shared database does not support configuration synchronization")
	}
	s.clusterConfigMu.Lock()
	defer s.clusterConfigMu.Unlock()
	entries, version, err := shared.ListSharedConfig(ctx)
	if err != nil {
		s.clusterConfigDegraded.Store(true)
		return fmt.Errorf("poll shared configuration version: %w", err)
	}
	if version == s.clusterConfigVersion && !s.clusterConfigDegraded.Load() && !s.clusterConfigLastFileSync.IsZero() && now.Sub(s.clusterConfigLastFileSync) < 5*time.Minute {
		s.clusterConfigDegraded.Store(false)
		return nil
	}
	if err := writeSharedConfigEntries(filepath.Dir(s.ConfigPath), entries, s.DataDir); err != nil {
		s.clusterConfigDegraded.Store(true)
		return fmt.Errorf("sync shared configuration to local files: %w", err)
	}
	next, err := config.Load(s.ConfigPath)
	if err != nil {
		s.clusterConfigDegraded.Store(true)
		return fmt.Errorf("reload synchronized configuration: %w", err)
	}
	if err := next.Validate(); err != nil {
		s.clusterConfigDegraded.Store(true)
		return fmt.Errorf("validate synchronized configuration: %w", err)
	}
	if _, err := s.ApplyConfigReload(next); err != nil {
		s.clusterConfigDegraded.Store(true)
		return err
	}
	s.clusterConfigVersion = version
	s.clusterConfigLastFileSync = now
	s.clusterConfigDegraded.Store(false)
	return nil
}

func sharedConfigValuesEqual(left, right map[string]string) bool {
	if len(left) != len(right) {
		return false
	}
	for key, value := range left {
		if right[key] != value {
			return false
		}
	}
	return true
}

func writeSharedConfigEntries(configDir string, entries []store.SharedConfigEntry, dataDirs ...string) error {
	values := make(map[string]string, len(entries))
	for _, entry := range entries {
		values[entry.Key] = entry.Value
	}
	return config.WriteSharedConfig(configDir, values, dataDirs...)
}

func (s *Server) saveSharedAsset(name string, content []byte) (int64, bool, error) {
	cluster, ok := s.Store.(store.SharedClusterNodeStore)
	if !ok || !cluster.IsSharedClusterStore() {
		return 0, false, nil
	}
	shared, ok := s.Store.(store.SharedConfigStore)
	if !ok {
		return 0, true, fmt.Errorf("shared database does not support asset synchronization")
	}
	encoded, err := json.Marshal(base64.StdEncoding.EncodeToString(content))
	if err != nil {
		return 0, true, err
	}
	nodeID, err := configuredClusterNodeID(s.Config)
	if err != nil {
		return 0, true, err
	}
	revision, err := shared.CompareAndSwapSharedConfig(context.Background(), "assets."+name, string(encoded), 0, "node:"+nodeID)
	if err != nil {
		return 0, true, fmt.Errorf("persist shared asset %s: %w", name, err)
	}
	return revision, true, nil
}

func (s *Server) sharedAssetRevision(name string) (int64, bool) {
	cluster, ok := s.Store.(store.SharedClusterNodeStore)
	if !ok || !cluster.IsSharedClusterStore() {
		return 0, false
	}
	shared, ok := s.Store.(store.SharedConfigStore)
	if !ok {
		return 0, false
	}
	entries, _, err := shared.ListSharedConfig(context.Background())
	if err != nil {
		return 0, false
	}
	for _, entry := range entries {
		if entry.Key == "assets."+name {
			return entry.Revision, true
		}
	}
	return 0, false
}

func (s *Server) removeSharedAsset(name string, revision int64) error {
	cluster, ok := s.Store.(store.SharedClusterNodeStore)
	if !ok || !cluster.IsSharedClusterStore() {
		return nil
	}
	shared, ok := s.Store.(store.SharedConfigStore)
	if !ok {
		return fmt.Errorf("shared database does not support asset synchronization")
	}
	if revision <= 0 {
		return nil
	}
	nodeID, err := configuredClusterNodeID(s.Config)
	if err != nil {
		return err
	}
	_, err = shared.CompareAndSwapSharedConfig(context.Background(), "assets."+name, "null", revision, "node:"+nodeID)
	if err != nil {
		return fmt.Errorf("remove shared asset %s: %w", name, err)
	}
	return nil
}

func installSharedConfigSaveHook(runtimeStore store.Store, cfg *config.Config) error {
	cluster, ok := runtimeStore.(store.SharedClusterNodeStore)
	if !ok || !cluster.IsSharedClusterStore() {
		return nil
	}
	shared, ok := runtimeStore.(store.SharedConfigStore)
	if !ok {
		return fmt.Errorf("shared database does not support configuration synchronization")
	}
	nodeID, err := configuredClusterNodeID(cfg)
	if err != nil {
		return err
	}
	cfg.Runtime.SharedConfigSave = func(values map[string]string) error {
		ctx := context.Background()
		if err := saveSharedConfigValues(ctx, shared, values, "node:"+nodeID); err != nil {
			return err
		}
		entries, _, err := shared.ListSharedConfig(ctx)
		if err != nil {
			return fmt.Errorf("read saved shared configuration: %w", err)
		}
		return writeSharedConfigEntries(cfg.Runtime.ConfigDir, entries, cfg.Runtime.DataDir)
	}
	return nil
}
func configuredClusterNodeID(cfg *config.Config) (string, error) {
	if cfg == nil {
		return "", fmt.Errorf("configuration is unavailable")
	}
	nodeID := strings.TrimSpace(cfg.Server.Cluster.NodeID)
	if validClusterNodeID(nodeID) {
		return nodeID, nil
	}
	hostname, err := os.Hostname()
	if err != nil || strings.TrimSpace(hostname) == "" {
		hostname = "localhost"
	}
	return defaultClusterNodeID(strings.ToLower(hostname))
}

func saveSharedConfigValues(ctx context.Context, shared store.SharedConfigStore, values map[string]string, updatedBy string) error {
	return saveSharedConfigValuesWithAssetRetention(ctx, shared, values, updatedBy, true)
}

func saveSharedConfigValuesWithAssetRetention(ctx context.Context, shared store.SharedConfigStore, values map[string]string, updatedBy string, preserveAssets bool) error {
	entries, _, err := shared.ListSharedConfig(ctx)
	if err != nil {
		return fmt.Errorf("read shared configuration before save: %w", err)
	}
	current := make(map[string]store.SharedConfigEntry, len(entries))
	for _, entry := range entries {
		current[entry.Key] = entry
		if strings.HasPrefix(entry.Key, "app.") || preserveAssets && strings.HasPrefix(entry.Key, "assets.") {
			if _, exists := values[entry.Key]; !exists {
				values[entry.Key] = entry.Value
			}
		}
	}
	for key := range current {
		if _, exists := values[key]; !exists {
			values[key] = "null"
		}
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	changed := make([]sharedConfigSaveChange, 0, len(keys))
	for _, key := range keys {
		old, exists := current[key]
		if exists && old.Value == values[key] {
			continue
		}
		expectedRevision := int64(0)
		oldValue := "null"
		if exists {
			expectedRevision = old.Revision
			oldValue = old.Value
		}
		revision, saveErr := shared.CompareAndSwapSharedConfig(ctx, key, values[key], expectedRevision, updatedBy)
		if saveErr != nil {
			rollbackErr := rollbackSharedConfigSave(ctx, shared, changed, updatedBy)
			return errors.Join(fmt.Errorf("save shared setting %s: %w", key, saveErr), rollbackErr)
		}
		changed = append(changed, sharedConfigSaveChange{key: key, oldValue: oldValue, newRevision: revision})
	}
	return nil
}

type sharedConfigSaveChange struct {
	key         string
	oldValue    string
	newRevision int64
}

func rollbackSharedConfigSave(ctx context.Context, shared store.SharedConfigStore, changed []sharedConfigSaveChange, updatedBy string) error {
	var failures []error
	for index := len(changed) - 1; index >= 0; index-- {
		change := changed[index]
		if _, err := shared.CompareAndSwapSharedConfig(ctx, change.key, change.oldValue, change.newRevision, updatedBy); err != nil {
			failures = append(failures, fmt.Errorf("rollback shared setting %s: %w", change.key, err))
		}
	}
	return errors.Join(failures...)
}
