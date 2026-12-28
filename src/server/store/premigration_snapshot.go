package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const premigrationSnapshotRetention = 7 * 24 * time.Hour

var (
	premigrationTableName  = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*$`)
	premigrationLibSQLName = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9_]*)_premigration_([0-9]{8}T[0-9]{6}Z)$`)
)

type deferredSQLiteIndex struct {
	database  *instrumentedDB
	statement string
}

func (s *SQLiteStore) queueSchemaIndex(database *instrumentedDB, statement string) {
	s.schemaIndexQueue = append(s.schemaIndexQueue, deferredSQLiteIndex{database: database, statement: statement})
}

func (s *SQLiteStore) createSchemaIndex(database *instrumentedDB, statement string) error {
	if s.deferSchemaIndexes {
		s.queueSchemaIndex(database, statement)
		return nil
	}
	if _, err := writeStoreExecWithTimeout(context.Background(), database, 5*time.Minute, statement); err != nil && !isMySQLIndexExistsError(err) {
		return err
	}
	return nil
}

func (s *SQLiteStore) flushDeferredSchemaIndexes() error {
	for _, index := range s.schemaIndexQueue {
		if _, err := writeStoreExecWithTimeout(context.Background(), index.database, 5*time.Minute, index.statement); err != nil {
			return fmt.Errorf("creating deferred schema index with %q: %w", index.statement, err)
		}
	}
	s.schemaIndexQueue = nil
	return nil
}

func (s *SQLiteStore) SetPremigrationBackupDir(directory string) error {
	if s == nil || strings.TrimSpace(directory) == "" {
		return errors.New("premigration backup directory is unavailable")
	}
	absolute, err := filepath.Abs(directory)
	if err != nil {
		return fmt.Errorf("resolving premigration backup directory: %w", err)
	}
	s.premigrationBackupDir = absolute
	return nil
}

func (s *SQLiteStore) snapshotTableBeforeRebuild(table string) error {
	if s == nil || s.db == nil || !premigrationTableName.MatchString(table) {
		return fmt.Errorf("premigration snapshot table %q is invalid", table)
	}
	if _, remote := s.dialect.(libSQLQueryDialect); remote {
		return s.snapshotLibSQLTable(table)
	}
	if s.databasePath == "" || s.databasePath == ":memory:" {
		return nil
	}
	return s.snapshotSQLiteFile(table)
}

func (s *SQLiteStore) snapshotSQLiteFile(table string) error {
	if s.databasePath == "" || s.databasePath == ":memory:" {
		return errors.New("local database path is unavailable")
	}
	directory := filepath.Join(s.premigrationBackupDir, "premigration")
	if err := ensurePrivateSnapshotDirectory(directory); err != nil {
		return err
	}
	rowCount, err := tableRowCount(s.db, table)
	if err != nil {
		return fmt.Errorf("read source row count: %w", err)
	}
	createdAt := time.Now().UTC()
	var snapshotPath string
	for sequence := int64(0); sequence < 10; sequence++ {
		timestamp := createdAt.Add(time.Duration(sequence) * time.Nanosecond).Format("20060102T150405.000000000Z")
		candidate := filepath.Join(directory, filepath.Base(s.databasePath)+"."+timestamp+".db")
		if _, err := os.Lstat(candidate); errors.Is(err, os.ErrNotExist) {
			snapshotPath = candidate
			break
		} else if err != nil {
			return fmt.Errorf("inspect snapshot destination: %w", err)
		}
	}
	if snapshotPath == "" {
		return errors.New("could not allocate a unique snapshot filename")
	}
	quotedPath := strings.ReplaceAll(snapshotPath, "'", "''")
	if _, err := s.db.ExecContext(context.Background(), `VACUUM INTO '`+quotedPath+`'`); err != nil {
		return fmt.Errorf("create database snapshot: %w", err)
	}
	if err := os.Chmod(snapshotPath, 0600); err != nil {
		_ = os.Remove(snapshotPath)
		return fmt.Errorf("set snapshot permissions: %w", err)
	}
	if err := verifySQLiteSnapshot(snapshotPath, table, rowCount); err != nil {
		_ = os.Remove(snapshotPath)
		return fmt.Errorf("verify database snapshot: %w", err)
	}
	return nil
}

func (s *SQLiteStore) snapshotLibSQLTable(table string) error {
	rowCount, err := tableRowCount(s.db, table)
	if err != nil {
		return fmt.Errorf("read source row count: %w", err)
	}
	createdAt := time.Now().UTC().Truncate(time.Second)
	var snapshot string
	for sequence := int64(0); sequence < 3600; sequence++ {
		candidate := table + "_premigration_" + createdAt.Add(time.Duration(sequence)*time.Second).Format("20060102T150405Z")
		var exists int
		if err := s.db.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, candidate).Scan(&exists); err != nil {
			return fmt.Errorf("check snapshot table name: %w", err)
		}
		if exists == 0 {
			snapshot = candidate
			break
		}
	}
	if snapshot == "" {
		return errors.New("could not allocate a unique snapshot table name")
	}
	columns, err := premigrationSQLiteTableColumns(s.db, table)
	if err != nil {
		return fmt.Errorf("read source table columns: %w", err)
	}
	quotedColumns := make([]string, len(columns))
	for index, column := range columns {
		quotedColumns[index] = `"` + strings.ReplaceAll(column, `"`, `""`) + `"`
	}
	if _, err := s.db.ExecContext(context.Background(), `CREATE TABLE "`+snapshot+`" AS SELECT `+strings.Join(quotedColumns, ", ")+` FROM "`+table+`"`); err != nil {
		return fmt.Errorf("copy table: %w", err)
	}
	count, err := tableRowCount(s.db, snapshot)
	if err != nil || count != rowCount {
		_, _ = s.db.ExecContext(context.Background(), `DROP TABLE "`+snapshot+`"`)
		if err != nil {
			return fmt.Errorf("verify snapshot row count: %w", err)
		}
		return fmt.Errorf("verify snapshot row count: copied %d rows, source has %d", count, rowCount)
	}
	return nil
}

func premigrationSQLiteTableColumns(database *instrumentedDB, table string) ([]string, error) {
	if database == nil || !premigrationTableName.MatchString(table) {
		return nil, errors.New("invalid database table")
	}
	rows, err := database.QueryContext(context.Background(), `PRAGMA table_info("`+table+`")`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	columns := make([]string, 0)
	for rows.Next() {
		var sequence, notNull, primaryKey int
		var name, dataType string
		var defaultValue any
		if err := rows.Scan(&sequence, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
			return nil, err
		}
		columns = append(columns, name)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(columns) == 0 {
		return nil, fmt.Errorf("table %s has no columns", table)
	}
	return columns, nil
}

func tableRowCount(database *instrumentedDB, table string) (int64, error) {
	if database == nil || !premigrationTableName.MatchString(table) {
		return 0, errors.New("invalid database table")
	}
	var count int64
	err := database.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM "`+table+`"`).Scan(&count)
	return count, err
}

func verifySQLiteSnapshot(path, table string, expectedRows int64) error {
	database, err := sql.Open("sqlite", path)
	if err != nil {
		return err
	}
	defer func() { _ = database.Close() }()
	var integrity string
	if err := database.QueryRow(`PRAGMA integrity_check`).Scan(&integrity); err != nil {
		return err
	}
	if integrity != "ok" {
		return fmt.Errorf("integrity_check returned %q", integrity)
	}
	var rows int64
	if err := database.QueryRow(`SELECT COUNT(*) FROM "` + table + `"`).Scan(&rows); err != nil {
		return err
	}
	if rows != expectedRows {
		return fmt.Errorf("copied %d rows, source has %d", rows, expectedRows)
	}
	return nil
}

func ensurePrivateSnapshotDirectory(directory string) error {
	if err := os.MkdirAll(directory, 0700); err != nil {
		return fmt.Errorf("create snapshot directory: %w", err)
	}
	info, err := os.Lstat(directory)
	if err != nil {
		return fmt.Errorf("inspect snapshot directory: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("snapshot directory is not a real directory")
	}
	if err := os.Chmod(directory, 0700); err != nil {
		return fmt.Errorf("set snapshot directory permissions: %w", err)
	}
	return nil
}

// CleanupPremigrationSnapshots removes only identified snapshots older than seven days.
func (s *SQLiteStore) CleanupPremigrationSnapshots(ctx context.Context, now time.Time) error {
	if s == nil || s.db == nil {
		return errors.New("database is unavailable")
	}
	if _, remote := s.dialect.(libSQLQueryDialect); remote {
		return s.cleanupLibSQLSnapshots(ctx, now.UTC())
	}
	return s.cleanupSQLiteSnapshots(ctx, now.UTC())
}

func (s *SQLiteStore) cleanupSQLiteSnapshots(ctx context.Context, now time.Time) error {
	if s.premigrationBackupDir == "" || s.databasePath == "" {
		return nil
	}
	directory := filepath.Join(s.premigrationBackupDir, "premigration")
	entries, err := os.ReadDir(directory)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("list premigration snapshots: %w", err)
	}
	prefix := filepath.Base(s.databasePath) + "."
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 || !strings.HasPrefix(entry.Name(), prefix) || !strings.HasSuffix(entry.Name(), ".db") {
			continue
		}
		timestamp := strings.TrimSuffix(strings.TrimPrefix(entry.Name(), prefix), ".db")
		createdAt, err := time.Parse("20060102T150405.000000000Z", timestamp)
		if err != nil || !createdAt.Before(now.Add(-premigrationSnapshotRetention)) {
			continue
		}
		if err := os.Remove(filepath.Join(directory, entry.Name())); err != nil {
			return fmt.Errorf("remove expired premigration snapshot %s: %w", entry.Name(), err)
		}
	}
	return nil
}

func (s *SQLiteStore) cleanupLibSQLSnapshots(ctx context.Context, now time.Time) error {
	rows, err := s.db.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type='table'`)
	if err != nil {
		return fmt.Errorf("list libSQL snapshot tables: %w", err)
	}
	var expired []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return errors.Join(err, rows.Close())
		}
		matches := premigrationLibSQLName.FindStringSubmatch(name)
		if matches == nil || !premigrationTableName.MatchString(matches[1]) {
			continue
		}
		createdAt, err := time.Parse("20060102T150405Z", matches[2])
		if err == nil && createdAt.Before(now.Add(-premigrationSnapshotRetention)) {
			expired = append(expired, name)
		}
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	for _, name := range expired {
		if _, err := s.db.ExecContext(ctx, `DROP TABLE "`+name+`"`); err != nil {
			return fmt.Errorf("remove expired libSQL snapshot %s: %w", name, err)
		}
	}
	return nil
}
