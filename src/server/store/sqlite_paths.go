package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/casapps/casspeed/src/paths"
)

// NewSQLiteStoreWithPaths opens the server and user databases at explicit paths.
func NewSQLiteStoreWithPaths(serverPath, userPath string, readers int) (*SQLiteStore, error) {
	return NewSQLiteStoreWithPathsAndBackupDir(serverPath, userPath, "", readers)
}

// NewSQLiteStoreWithPathsAndBackupDir opens both databases and uses the configured backup directory for schema safety snapshots.
func NewSQLiteStoreWithPathsAndBackupDir(serverPath, userPath, backupDir string, readers int) (*SQLiteStore, error) {
	if err := os.MkdirAll(filepath.Dir(serverPath), 0700); err != nil {
		return nil, fmt.Errorf("creating server database directory: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(userPath), 0700); err != nil {
		return nil, fmt.Errorf("creating user database directory: %w", err)
	}
	serverPath, err := paths.ResolvePath(serverPath)
	if err != nil {
		return nil, fmt.Errorf("resolving server database path: %w", err)
	}
	userPath, err = paths.ResolvePath(userPath)
	if err != nil {
		return nil, fmt.Errorf("resolving user database path: %w", err)
	}
	userHandles, err := openSQLiteHandles(userPath, readers)
	if err != nil {
		return nil, fmt.Errorf("opening user database: %w", err)
	}
	serverHandles, err := openSQLiteHandles(serverPath, readers)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("opening server database: %w", err), userHandles.close())
	}
	store := &SQLiteStore{
		db:                             &instrumentedDB{DB: userHandles.write, readDB: userHandles.read},
		serverDB:                       &instrumentedDB{DB: serverHandles.write, readDB: serverHandles.read},
		ownsServerDatabase:             true,
		serverPath:                     serverPath,
		databasePath:                   userPath,
		premigrationBackupDir:          filepath.Join(filepath.Dir(userPath), "backups"),
		adminNotificationRetentionDays: 30,
		hotTokenUses:                   make(map[string]pendingTokenUse),
		hotSessionUses:                 make(map[string]time.Time),
	}
	if backupDir != "" {
		if err := store.SetPremigrationBackupDir(backupDir); err != nil {
			return nil, errors.Join(err, store.closeDatabases())
		}
	}
	if err := store.migrate(); err != nil {
		return nil, errors.Join(fmt.Errorf("migrating database: %w", err), store.closeDatabases())
	}
	return store, nil
}
