package server

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

func (s *Server) runScheduledDailyBackup(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.backupProbeFailure(); err != nil {
		return err
	}
	service := s.adminBackupService()
	directory := s.adminBackupDirectory()
	if err := os.MkdirAll(directory, 0700); err != nil {
		return s.backupFailure("create backup directory", err)
	}
	probe, err := os.CreateTemp(directory, ".casspeed-backup-write-probe-")
	if err != nil {
		return s.backupFailure("write backup directory", err)
	}
	probePath := probe.Name()
	if err := errors.Join(probe.Close(), os.Remove(probePath)); err != nil {
		return s.backupFailure("remove backup write probe", err)
	}
	if err := service.CheckDiskSpace(); err != nil {
		if s.Logger != nil && s.Logger.Error != nil {
			s.Logger.Error.Printf("backup.skipped_disk_full path=%q error=%q", directory, err.Error())
		}
		return err
	}
	if s.Config.Server.Backup.Encryption.PasswordUnreadable {
		return s.backupFailure("read backup encryption password", fmt.Errorf("configured password is unreadable"))
	}
	now := time.Now().UTC()
	extension := ".tar.gz"
	if s.Config.Server.Backup.Encryption.Password != "" {
		extension += ".enc"
	}
	fullPath := filepath.Join(directory, "casspeed_backup_"+now.Format("2006-01-02")+extension)
	if _, err := os.Stat(fullPath); err == nil {
		if err := service.VerifyBackup(fullPath, s.Config.Server.Backup.Encryption.Password); err == nil {
			if metadataErr := s.saveBackupMetadata(filepath.Base(fullPath), "auto"); metadataErr != nil && s.Logger != nil && s.Logger.Error != nil {
				s.Logger.Error.Printf("backup.metadata_save_failed filename=%q error=%q", filepath.Base(fullPath), metadataErr.Error())
			}
			return nil
		}
		if err := os.Remove(fullPath); err != nil {
			return s.backupFailure("remove invalid same-day backup", err)
		}
	} else if !os.IsNotExist(err) {
		return s.backupFailure("inspect same-day backup", err)
	}
	base, baseErr := service.NewestFullBackup()
	basePath := ""
	if baseErr == nil {
		basePath = base
	} else if !os.IsNotExist(baseErr) {
		return s.backupFailure("select full backup base", baseErr)
	}
	incremental := filepath.Join(directory, "casspeed-daily"+extension)
	fullBackup, incrementalCreated, skipReason, err := service.CreateDailySnapshot(s.adminBackupSources(), basePath, incremental, now)
	if err != nil {
		return s.backupFailure("create daily backup pair", err)
	}
	if err := s.saveBackupMetadata(filepath.Base(fullBackup), "auto"); err != nil && s.Logger != nil && s.Logger.Error != nil {
		s.Logger.Error.Printf("backup.metadata_save_failed filename=%q error=%q", filepath.Base(fullBackup), err.Error())
	}
	if incrementalCreated {
		if err := s.saveBackupMetadata(filepath.Base(incremental), "auto"); err != nil && s.Logger != nil && s.Logger.Error != nil {
			s.Logger.Error.Printf("backup.metadata_save_failed filename=%q error=%q", filepath.Base(incremental), err.Error())
		}
	}
	if skipReason != "" && s.Logger != nil && s.Logger.Scheduler != nil {
		level := "WARN"
		if skipReason == "password_changed" {
			level = "INFO"
		}
		s.Logger.Scheduler.Printf("%s: backup.daily_incremental_skipped reason=%q base=%q", level, skipReason, filepath.Base(basePath))
	}
	if incrementalCreated && s.Logger != nil && s.Logger.Audit != nil {
		s.Logger.Audit.Printf("backup.daily_updated filename=%q base=%q snapshot_at=%q\n", filepath.Base(incremental), filepath.Base(basePath), now.Format(time.RFC3339Nano))
	}
	return nil
}

func (s *Server) runScheduledHourlyBackup(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.backupProbeFailure(); err != nil {
		return err
	}
	service := s.adminBackupService()
	base, err := service.NewestFullBackup()
	if err != nil {
		return fmt.Errorf("select full backup base for hourly incremental: %w", err)
	}
	if err := service.CheckDiskSpace(); err != nil {
		return err
	}
	extension := ".tar.gz"
	if s.Config.Server.Backup.Encryption.Password != "" {
		extension += ".enc"
	}
	path := filepath.Join(s.adminBackupDirectory(), "casspeed-hourly"+extension)
	if err := service.CreateIncrementalSnapshot(s.adminBackupSources(), base, path, time.Now().UTC()); err != nil {
		return s.backupFailure("create hourly incremental", err)
	}
	if err := s.saveBackupMetadata(filepath.Base(path), "auto"); err != nil && s.Logger != nil && s.Logger.Error != nil {
		s.Logger.Error.Printf("backup.metadata_save_failed filename=%q error=%q", filepath.Base(path), err.Error())
	}
	return nil
}

func (s *Server) backupProbeFailure() error {
	if s.Config == nil || s.Config.Runtime.BackupProbeError == "" {
		return nil
	}
	return s.backupFailure("verify backup directory", errors.New(s.Config.Runtime.BackupProbeError))
}

func (s *Server) backupFailure(action string, err error) error {
	if s.Logger != nil && s.Logger.Error != nil {
		s.Logger.Error.Printf("backup.failed action=%q error=%q", action, err.Error())
	}
	_ = s.NotifyAdminEvent(context.Background(), "backup_failed", "error", "Backup failed", "A scheduled backup could not be completed. Review the server logs for details.", "/server/"+configuredAdminPath(s.Config)+"/backup")
	return fmt.Errorf("%s: %w", action, err)
}
