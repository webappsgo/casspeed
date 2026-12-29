package server

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const maintenanceCleanupInterval = time.Hour
const maintenanceTempFilePrefix = "casspeed-"

func (s *Server) runMaintenanceCleanup(now time.Time) error {
	if s == nil || s.Config == nil {
		return nil
	}
	s.maintenanceMu.Lock()
	if !s.maintenanceCleanupAt.IsZero() && now.Sub(s.maintenanceCleanupAt) < maintenanceCleanupInterval {
		s.maintenanceMu.Unlock()
		return nil
	}
	s.maintenanceCleanupAt = now
	s.maintenanceMu.Unlock()

	retentionDays := s.Config.Server.Maintenance.Cleanup.LogRetentionDays
	if retentionDays < 1 {
		retentionDays = 7
	}
	var failures []error
	freed := int64(0)
	if s.LogDir != "" {
		freedFromLogs, err := removeExpiredRotatedLogs(s.LogDir, now.Add(-time.Duration(retentionDays)*24*time.Hour))
		freed += freedFromLogs
		if err != nil {
			failures = append(failures, fmt.Errorf("clean rotated logs: %w", err))
		}
	}
	if s.Config.Runtime.CacheDir != "" {
		freedFromTemp, err := removeExpiredFiles(filepath.Join(s.Config.Runtime.CacheDir, "tmp"), now.Add(-24*time.Hour))
		freed += freedFromTemp
		if err != nil {
			failures = append(failures, fmt.Errorf("clean temporary files: %w", err))
		}
	}
	backupDir := s.adminBackupDirectory()
	if backupDir != "" {
		backupRoot, err := openMaintenanceDirectory(backupDir)
		if err == nil {
			if closeErr := backupRoot.Close(); closeErr != nil {
				failures = append(failures, fmt.Errorf("close backup directory: %w", closeErr))
			}
			before := directorySize(backupDir)
			if err := s.adminBackupService().PruneBackups(); err != nil {
				failures = append(failures, fmt.Errorf("prune backups by configured retention: %w", err))
			} else {
				if s.SchedulerStore != nil {
					if err := s.reconcileBackupMetadata(); err != nil {
						failures = append(failures, fmt.Errorf("reconcile backup metadata after retention: %w", err))
					}
				}
				after := directorySize(backupDir)
				if before > after {
					freed += before - after
				}
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			failures = append(failures, fmt.Errorf("inspect backup directory: %w", err))
		}
	}
	if freed > 0 && s.Logger != nil && s.Logger.Server != nil {
		s.Logger.Server.Printf("Maintenance disk cleanup freed %d bytes", freed)
	}
	cleanupErr := errors.Join(failures...)
	if cleanupErr != nil {
		s.maintenanceMu.Lock()
		if s.maintenanceCleanupAt.Equal(now) {
			s.maintenanceCleanupAt = time.Time{}
		}
		s.maintenanceMu.Unlock()
	}
	return cleanupErr
}

func removeExpiredRotatedLogs(directory string, cutoff time.Time) (int64, error) {
	root, err := openMaintenanceDirectory(directory)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer func() { _ = root.Close() }()
	entries, err := maintenanceRootReadDir(root)
	if err != nil {
		return 0, err
	}
	var freed int64
	var failures []error
	for _, entry := range entries {
		name := entry.Name()
		if entry.Type()&os.ModeSymlink != 0 || entry.IsDir() || !isRotatedLogName(name) {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			failures = append(failures, fmt.Errorf("inspect %s: %w", name, err))
			continue
		}
		if !info.Mode().IsRegular() || !info.ModTime().Before(cutoff) {
			continue
		}
		if err := root.Remove(name); err != nil {
			failures = append(failures, fmt.Errorf("remove %s: %w", name, err))
			continue
		}
		freed += info.Size()
	}
	return freed, errors.Join(failures...)
}

func isRotatedLogName(name string) bool {
	if strings.HasSuffix(name, ".log") {
		return false
	}
	return strings.Contains(name, ".log.") || strings.HasSuffix(name, ".log.gz")
}

func removeExpiredFiles(directory string, cutoff time.Time) (int64, error) {
	root, err := openMaintenanceDirectory(directory)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, fmt.Errorf("temporary path: %w", err)
	}
	defer func() { _ = root.Close() }()
	return removeExpiredPrefixedFiles(root, maintenanceTempFilePrefix, cutoff)
}

func removeExpiredPrefixedFiles(root *os.Root, prefix string, cutoff time.Time) (int64, error) {
	entries, err := maintenanceRootReadDir(root)
	if err != nil {
		return 0, err
	}
	var freed int64
	var failures []error
	for _, entry := range entries {
		name := entry.Name()
		if entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		if entry.IsDir() {
			child, err := root.OpenRoot(name)
			if err != nil {
				failures = append(failures, fmt.Errorf("open temporary directory %s: %w", name, err))
				continue
			}
			childFreed, childErr := removeExpiredPrefixedFiles(child, prefix, cutoff)
			closeErr := child.Close()
			freed += childFreed
			if childErr != nil {
				failures = append(failures, fmt.Errorf("clean temporary directory %s: %w", name, childErr))
			}
			if closeErr != nil {
				failures = append(failures, fmt.Errorf("close temporary directory %s: %w", name, closeErr))
			}
			continue
		}
		if !strings.HasPrefix(name, prefix) {
			continue
		}
		fileInfo, err := entry.Info()
		if err != nil {
			failures = append(failures, fmt.Errorf("inspect %s: %w", name, err))
			continue
		}
		if !fileInfo.Mode().IsRegular() || !fileInfo.ModTime().Before(cutoff) {
			continue
		}
		if err := root.Remove(name); err != nil {
			failures = append(failures, fmt.Errorf("remove %s: %w", name, err))
			continue
		}
		freed += fileInfo.Size()
	}
	return freed, errors.Join(failures...)
}

func maintenanceRootReadDir(root *os.Root) ([]os.DirEntry, error) {
	directory, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	entries, readErr := directory.ReadDir(-1)
	if closeErr := directory.Close(); closeErr != nil {
		return nil, errors.Join(readErr, closeErr)
	}
	return entries, readErr
}

func openMaintenanceDirectory(directory string) (*os.Root, error) {
	info, err := os.Lstat(directory)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("path is not a real directory")
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, err
	}
	openedInfo, err := root.Stat(".")
	if err != nil || !os.SameFile(info, openedInfo) {
		_ = root.Close()
		return nil, errors.New("directory changed during cleanup")
	}
	return root, nil
}

func (s *Server) checkRequiredFilesystemWrites() error {
	if s == nil {
		return nil
	}
	directories := make([]string, 0, 3)
	if s.ConfigPath != "" {
		directories = append(directories, filepath.Dir(s.ConfigPath))
	}
	if s.DataDir != "" {
		directories = append(directories, s.DataDir)
	}
	if s.LogDir != "" {
		directories = append(directories, s.LogDir)
	}
	for _, directory := range directories {
		if err := os.MkdirAll(directory, 0700); err != nil {
			return fmt.Errorf("required filesystem directory is unavailable: %w", err)
		}
		info, err := os.Lstat(directory)
		if err != nil || !info.IsDir() {
			return fmt.Errorf("required filesystem path is not a directory: %s", filepath.Base(directory))
		}
		file, err := os.CreateTemp(directory, ".casspeed-health-write-*")
		if err != nil {
			return fmt.Errorf("required filesystem write check failed in %s: %w", filepath.Base(directory), err)
		}
		name := file.Name()
		_, writeErr := file.Write([]byte("ok"))
		syncErr := file.Sync()
		closeErr := file.Close()
		removeErr := os.Remove(name)
		if err := errors.Join(writeErr, syncErr, closeErr, removeErr); err != nil {
			return fmt.Errorf("required filesystem cleanup check failed in %s: %w", filepath.Base(directory), err)
		}
	}
	return nil
}

func directorySize(directory string) int64 {
	var size int64
	_ = filepath.WalkDir(directory, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil || entry == nil || entry.Type()&os.ModeSymlink != 0 || entry.IsDir() {
			return nil
		}
		info, err := entry.Info()
		if err == nil && info.Mode().IsRegular() {
			size += info.Size()
		}
		return nil
	})
	return size
}
