package server

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	_ "modernc.org/sqlite"
)

func migrateLegacySpeedtestDatabase(dbDir, target string) (resultErr error) {
	legacy := filepath.Join(dbDir, "speedtest.db")
	if _, err := os.Stat(legacy); err != nil {
		if os.IsNotExist(err) || errors.Is(err, syscall.ENOTDIR) {
			return nil
		}
		return err
	}
	if _, err := os.Stat(target); err == nil {
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := os.MkdirAll(dbDir, 0700); err != nil {
		return fmt.Errorf("create database directory: %w", err)
	}
	temp, err := os.CreateTemp(dbDir, ".users-migration-*.db")
	if err != nil {
		return fmt.Errorf("create migration destination: %w", err)
	}
	tempPath := temp.Name()
	if err := temp.Close(); err != nil {
		_ = os.Remove(tempPath)
		return err
	}
	if err := os.Remove(tempPath); err != nil {
		return err
	}
	defer func() { _ = os.Remove(tempPath) }()
	quoted := strings.ReplaceAll(tempPath, "'", "''")
	database, err := sql.Open("sqlite", legacy)
	if err != nil {
		return fmt.Errorf("open legacy database: %w", err)
	}
	defer func() { resultErr = errors.Join(resultErr, database.Close()) }()
	if _, err := database.Exec("VACUUM INTO '" + quoted + "'"); err != nil {
		return fmt.Errorf("copy legacy database: %w", err)
	}
	if err := os.Chmod(tempPath, 0600); err != nil {
		return fmt.Errorf("secure migrated database: %w", err)
	}
	if err := os.Rename(tempPath, target); err != nil {
		return fmt.Errorf("install migrated database: %w", err)
	}
	return nil
}
