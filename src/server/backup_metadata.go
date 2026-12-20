package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/casapps/casspeed/src/server/store"
)

func (s *Server) saveBackupMetadata(filename, backupType string) error {
	if s.SchedulerStore == nil {
		return fmt.Errorf("backup metadata store is unavailable")
	}
	if !validAdminBackupID(filename) {
		return fmt.Errorf("backup filename is invalid")
	}
	path := filepath.Join(s.adminBackupDirectory(), filename)
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect backup file: %w", err)
	}
	if !info.Mode().IsRegular() || info.Size() < 0 {
		return fmt.Errorf("backup path is not a regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open backup file: %w", err)
	}
	openedInfo, err := file.Stat()
	if err != nil || !openedInfo.Mode().IsRegular() || !os.SameFile(info, openedInfo) {
		_ = file.Close()
		return fmt.Errorf("backup file changed while being inspected")
	}
	hash := sha256.New()
	_, copyErr := io.Copy(hash, file)
	closeErr := file.Close()
	if err := errors.Join(copyErr, closeErr); err != nil {
		return fmt.Errorf("hash backup file: %w", err)
	}
	return s.SchedulerStore.SaveBackupMetadata(context.Background(), store.BackupMetadata{
		Filename: filename, Filepath: path, SizeBytes: info.Size(), Type: backupType,
		CreatedAt: info.ModTime().UTC(), Checksum: hex.EncodeToString(hash.Sum(nil)),
	})
}

func (s *Server) removeBackupMetadata(filename string) error {
	if s.SchedulerStore == nil {
		return fmt.Errorf("backup metadata store is unavailable")
	}
	return s.SchedulerStore.DeleteBackupMetadata(context.Background(), filename)
}

func (s *Server) reconcileBackupMetadata() error {
	if s.SchedulerStore == nil {
		return fmt.Errorf("backup metadata store is unavailable")
	}
	existing, err := s.SchedulerStore.ListBackupMetadata(context.Background(), 10000)
	if err != nil {
		return err
	}
	known := make(map[string]store.BackupMetadata, len(existing))
	for _, metadata := range existing {
		known[metadata.Filename] = metadata
	}
	directory := s.adminBackupDirectory()
	entries, err := os.ReadDir(directory)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read backup directory: %w", err)
	}
	if err == nil {
		for _, entry := range entries {
			if entry.IsDir() || !validAdminBackupID(entry.Name()) {
				continue
			}
			backupType := known[entry.Name()].Type
			if backupType == "" {
				backupType = "auto"
			}
			if err := s.saveBackupMetadata(entry.Name(), backupType); err != nil {
				return fmt.Errorf("reconcile backup %s: %w", entry.Name(), err)
			}
			delete(known, entry.Name())
		}
	}
	for filename := range known {
		if err := s.removeBackupMetadata(filename); err != nil {
			return fmt.Errorf("remove stale backup metadata for %s: %w", filename, err)
		}
	}
	return nil
}
