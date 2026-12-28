package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/casapps/casspeed/src/admin"
	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/logging"
	"github.com/casapps/casspeed/src/paths"
	"github.com/casapps/casspeed/src/server/store"
	"golang.org/x/term"
)

func maintenanceSetupConfirmation(scope string) string {
	if scope == "credentials" {
		return "RECOVER PRIMARY ADMIN CREDENTIALS"
	}
	return "RESET PRIMARY ADMIN MFA"
}

func handleMaintenanceSetup(appPaths *paths.Paths, args []string) error {
	if appPaths == nil {
		return fmt.Errorf("maintenance paths are unavailable")
	}
	tokenPath := filepath.Join(appPaths.Config, "setup_token.txt")
	databasePath := filepath.Join(appPaths.DB, "users.db")
	configured, err := loadMaintenanceRecoveryConfig(filepath.Join(appPaths.Config, "server.yml"))
	if err != nil {
		return fmt.Errorf("load existing configuration for database access: %w", err)
	}
	_, databaseErr := os.Stat(databasePath)
	if errorsIsNotExist(databaseErr) && !remoteDatabaseDriver(configured.Server.Database.Driver) {
		return initializeMaintenanceSetupToken(tokenPath, args)
	} else if databaseErr != nil && !errorsIsNotExist(databaseErr) {
		return fmt.Errorf("inspect users database: %w", databaseErr)
	}
	database, err := openMaintenanceRecoveryStore(configured, appPaths.DB)
	if err != nil {
		return err
	}
	defer func() { _ = database.Close() }()
	complete, err := database.GetSetupComplete(context.Background())
	if err != nil {
		return fmt.Errorf("read setup status: %w", err)
	}
	if !complete {
		if maintenanceClusterRecoveryEnabled(configured) {
			return initializeClusterMaintenanceSetupToken(database, args)
		}
		return initializeMaintenanceSetupToken(tokenPath, args)
	}
	if !runningAsRoot() {
		return fmt.Errorf("installed primary-admin recovery requires root privileges")
	}
	if len(args) == 0 {
		return fmt.Errorf("usage: --maintenance setup <credentials|mfa> --confirm \"typed confirmation\"")
	}
	scope := args[0]
	if scope != "credentials" && scope != "mfa" {
		return fmt.Errorf("recovery scope must be credentials or mfa")
	}
	confirmation := ""
	for index := 1; index < len(args); index++ {
		if args[index] != "--confirm" || index+1 >= len(args) || confirmation != "" {
			return fmt.Errorf("usage: --maintenance setup %s --confirm \"%s\"", scope, maintenanceSetupConfirmation(scope))
		}
		index++
		confirmation = args[index]
	}
	if confirmation == "" {
		if !term.IsTerminal(int(os.Stdin.Fd())) {
			return fmt.Errorf("--maintenance setup requires an interactive typed confirmation or --confirm")
		}
		fmt.Printf("Type %s to continue: ", maintenanceSetupConfirmation(scope))
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil {
			return fmt.Errorf("read typed confirmation: %w", err)
		}
		confirmation = strings.TrimSpace(line)
	}
	if confirmation != maintenanceSetupConfirmation(scope) {
		return fmt.Errorf("setup recovery confirmation did not match")
	}

	recoveryStore, ok := database.(store.PrimaryAdminRecoveryStore)
	if !ok {
		return fmt.Errorf("primary admin recovery storage is unavailable")
	}
	account, err := recoveryStore.GetPrimaryAdmin(context.Background())
	if err != nil || account == nil {
		return fmt.Errorf("active primary administrator was not found")
	}
	if scope == "mfa" {
		if err := recoveryStore.RecoverPrimaryAdminMFA(context.Background(), account.ID); err != nil {
			return fmt.Errorf("clear primary administrator MFA: %w", err)
		}
		logger, err := logging.New(appPaths.Log, configured.Server.Logs)
		if err != nil {
			return fmt.Errorf("open audit log: %w", err)
		}
		if err := logger.AuditLogError("admin.mfa_recovered", map[string]interface{}{"username": account.Username, "actor": "root"}); err != nil {
			_ = logger.Close(context.Background())
			return fmt.Errorf("audit primary administrator MFA recovery: %w", err)
		}
		if err := logger.Close(context.Background()); err != nil {
			return fmt.Errorf("close audit log: %w", err)
		}
		fmt.Println("Primary administrator MFA recovery completed. Password and API tokens were preserved.")
		return nil
	}
	var token string
	token, err = createMaintenanceSetupRecoveryToken(context.Background(), configured, database, appPaths.DB, tokenPath, "credentials")
	if err != nil {
		return err
	}
	if term.IsTerminal(int(os.Stdout.Fd())) {
		fmt.Printf("Credentials recovery token (shown once): %s\n", token)
	} else {
		fmt.Println("Credentials recovery is pending. Run --maintenance setup-token from an interactive root terminal to disclose a token.")
	}
	fmt.Println("Start the server and enter the token at the setup page to replace the primary admin password and profile API token.")
	return nil
}

func maintenanceClusterRecoveryEnabled(cfg *config.Config) bool {
	return cfg != nil && remoteDatabaseDriver(cfg.Server.Database.Driver)
}

func createMaintenanceSetupRecoveryToken(ctx context.Context, cfg *config.Config, database store.Store, dbDir, tokenPath, scope string) (string, error) {
	if !maintenanceClusterRecoveryEnabled(cfg) {
		return admin.CreateSetupRecoveryToken(tokenPath, scope)
	}
	if database == nil {
		var err error
		if cfg.Runtime.DBDir != "" {
			dbDir = cfg.Runtime.DBDir
		}
		database, err = openMaintenanceRecoveryStore(cfg, dbDir)
		if err != nil {
			return "", err
		}
		defer func() { _ = database.Close() }()
	}
	return createClusterSetupRecoveryToken(ctx, database, scope)
}

func createClusterSetupRecoveryToken(ctx context.Context, database store.Store, scope string) (string, error) {
	stateStore, ok := database.(store.ClusterStateStore)
	if !ok {
		return "", fmt.Errorf("shared cluster recovery state is unavailable")
	}
	if scope != "credentials" && scope != "restore" {
		return "", fmt.Errorf("unsupported setup recovery scope")
	}
	token, err := admin.GenerateSetupToken()
	if err != nil {
		return "", err
	}
	hash := sha256.Sum256([]byte(token))
	previous, err := stateStore.GetClusterState(ctx, "recovery.marker")
	if err != nil {
		return "", err
	}
	replacesRestore := false
	if previous != "" {
		var old struct {
			Scope           string `json:"scope"`
			ReplacesRestore bool   `json:"replaces_restore"`
		}
		if json.Unmarshal([]byte(previous), &old) != nil || (old.Scope != "restore" && old.Scope != "credentials") {
			return "", fmt.Errorf("existing cluster recovery marker is invalid")
		}
		replacesRestore = scope == "credentials" && (old.Scope == "restore" || old.ReplacesRestore)
	}
	encoded, err := json.Marshal(map[string]any{"scope": scope, "hash": hex.EncodeToString(hash[:]), "replaces_restore": replacesRestore})
	if err != nil {
		return "", err
	}
	won, err := stateStore.CompareAndSwapClusterState(ctx, "recovery.marker", previous, string(encoded), nil)
	if err != nil {
		return "", err
	}
	if !won {
		return "", fmt.Errorf("cluster recovery marker changed; retry setup recovery")
	}
	return token, nil
}

func rotateClusterSetupToken(ctx context.Context, database store.Store) (string, error) {
	stateStore, ok := database.(store.ClusterStateStore)
	if !ok {
		return "", fmt.Errorf("shared cluster recovery state is unavailable")
	}
	previous, err := stateStore.GetClusterState(ctx, "recovery.marker")
	if err != nil {
		return "", err
	}
	if previous == "" {
		return "", fmt.Errorf("setup is already complete")
	}
	var marker struct {
		Scope           string `json:"scope"`
		ReplacesRestore bool   `json:"replaces_restore"`
	}
	if json.Unmarshal([]byte(previous), &marker) != nil || (marker.Scope != "restore" && marker.Scope != "credentials") {
		return "", fmt.Errorf("shared cluster recovery marker is invalid")
	}
	token, err := admin.GenerateSetupToken()
	if err != nil {
		return "", err
	}
	hash := sha256.Sum256([]byte(token))
	encoded, err := json.Marshal(map[string]any{"scope": marker.Scope, "hash": hex.EncodeToString(hash[:]), "replaces_restore": marker.ReplacesRestore})
	if err != nil {
		return "", err
	}
	won, err := stateStore.CompareAndSwapClusterState(ctx, "recovery.marker", previous, string(encoded), nil)
	if err != nil {
		return "", err
	}
	if !won {
		return "", fmt.Errorf("cluster recovery marker changed; retry token rotation")
	}
	return token, nil
}

func rotateMaintenanceSetupToken(appPaths *paths.Paths) (string, error) {
	cfg, err := loadMaintenanceRecoveryConfig(filepath.Join(appPaths.Config, "server.yml"))
	if err != nil {
		return "", fmt.Errorf("load configuration for setup token rotation: %w", err)
	}
	if !maintenanceClusterRecoveryEnabled(cfg) {
		return admin.RotatePendingSetupToken(filepath.Join(appPaths.Config, "setup_token.txt"))
	}
	database, err := openMaintenanceRecoveryStore(cfg, appPaths.DB)
	if err != nil {
		return "", err
	}
	defer func() { _ = database.Close() }()
	stateStore, ok := database.(store.ClusterStateStore)
	if !ok {
		return "", fmt.Errorf("shared cluster setup state is unavailable")
	}
	recoveryMarker, err := stateStore.GetClusterState(context.Background(), "recovery.marker")
	if err != nil {
		return "", err
	}
	if recoveryMarker != "" {
		return rotateClusterSetupToken(context.Background(), database)
	}
	complete, err := database.GetSetupComplete(context.Background())
	if err != nil {
		return "", err
	}
	if complete {
		return "", fmt.Errorf("setup is already complete")
	}
	return admin.RotateSharedSetupToken(context.Background(), stateStore)
}

func initializeMaintenanceSetupToken(tokenPath string, args []string) error {
	if len(args) != 0 {
		return fmt.Errorf("first-run setup does not accept a recovery scope")
	}
	token, created, err := admin.LoadOrCreateSetupToken(tokenPath)
	if err != nil {
		return err
	}
	return reportSetupTokenInitialization(token, created)
}

func initializeClusterMaintenanceSetupToken(database store.Store, args []string) error {
	if len(args) != 0 {
		return fmt.Errorf("first-run setup does not accept a recovery scope")
	}
	stateStore, ok := database.(store.ClusterStateStore)
	if !ok {
		return fmt.Errorf("shared cluster setup state is unavailable")
	}
	token, created, err := admin.InitializeSharedSetupToken(context.Background(), stateStore, false)
	if err != nil {
		return err
	}
	return reportSetupTokenInitialization(token, created)
}

func reportSetupTokenInitialization(token string, created bool) error {
	if created && term.IsTerminal(int(os.Stdout.Fd())) {
		fmt.Printf("Setup token (shown once): %s\n", token)
	} else if created {
		fmt.Println("First-run setup state initialized. Run --maintenance setup-token from an interactive root terminal to disclose a token.")
	} else {
		fmt.Println("First-run setup is already pending; existing setup state was preserved.")
	}
	return nil
}

func maintenanceSetupComplete(appPaths *paths.Paths) (bool, error) {
	if appPaths == nil {
		return false, fmt.Errorf("maintenance paths are unavailable")
	}
	cfg, err := loadMaintenanceRecoveryConfig(filepath.Join(appPaths.Config, "server.yml"))
	if err != nil {
		return false, fmt.Errorf("load configuration for setup status: %w", err)
	}
	if _, err := os.Stat(filepath.Join(appPaths.DB, "users.db")); errorsIsNotExist(err) && !remoteDatabaseDriver(cfg.Server.Database.Driver) {
		return false, nil
	} else if err != nil && !errorsIsNotExist(err) {
		return false, fmt.Errorf("inspect users database: %w", err)
	}
	database, err := openMaintenanceRecoveryStore(cfg, appPaths.DB)
	if err != nil {
		return false, err
	}
	complete, statusErr := database.GetSetupComplete(context.Background())
	closeErr := database.Close()
	if statusErr != nil || closeErr != nil {
		return false, errors.Join(statusErr, closeErr)
	}
	return complete, nil
}

func openMaintenanceRecoveryStore(cfg *config.Config, dbDir string) (store.Store, error) {
	if cfg == nil {
		return nil, fmt.Errorf("configuration is unavailable")
	}
	database := cfg.Server.Database
	switch config.NormalizeDatabaseDriver(database.Driver) {
	case "", "sqlite":
		opened, err := store.NewSQLiteStore(filepath.Join(dbDir, "users.db"))
		if err != nil {
			return nil, fmt.Errorf("open users database: %w", err)
		}
		return opened, nil
	case "postgres":
		database.Driver = "postgres"
		opened, err := store.NewPostgresStoreFromConfig(database)
		if err != nil {
			return nil, fmt.Errorf("open configured PostgreSQL database: %w", err)
		}
		return opened, nil
	case "mysql":
		database.Driver = "mysql"
		opened, err := store.NewMySQLStoreFromConfig(database)
		if err != nil {
			return nil, fmt.Errorf("open configured MySQL database: %w", err)
		}
		return opened, nil
	case "mssql":
		database.Driver = "mssql"
		opened, err := store.NewMSSQLStoreFromConfig(database)
		if err != nil {
			return nil, fmt.Errorf("open configured SQL Server database: %w", err)
		}
		return opened, nil
	case "libsql":
		database.Driver = "libsql"
		opened, err := store.NewLibSQLStoreFromConfig(database)
		if err != nil {
			return nil, fmt.Errorf("open configured libSQL database: %w", err)
		}
		return opened, nil
	default:
		return nil, fmt.Errorf("unsupported configured database driver")
	}
}

func loadMaintenanceRecoveryConfig(path string) (*config.Config, error) {
	if _, err := os.Lstat(path); os.IsNotExist(err) {
		legacyPath := strings.TrimSuffix(path, filepath.Ext(path)) + ".yaml"
		if _, legacyErr := os.Lstat(legacyPath); os.IsNotExist(legacyErr) {
			return config.Default(), nil
		} else if legacyErr != nil {
			return nil, legacyErr
		}
	} else if err != nil {
		return nil, err
	}
	return config.Load(path)
}

func errorsIsNotExist(err error) bool {
	return err != nil && os.IsNotExist(err)
}
