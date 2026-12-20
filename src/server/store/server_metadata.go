package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"
)

type AuditMirrorEntry struct {
	AuditID    string
	Timestamp  time.Time
	Level      string
	Category   string
	Action     string
	ActorType  string
	ActorID    string
	ActorIP    string
	TargetType string
	TargetID   string
	Details    map[string]any
	Success    bool
}

type BackupMetadata struct {
	Filename  string
	Filepath  string
	SizeBytes int64
	Type      string
	CreatedAt time.Time
	Checksum  string
	Notes     string
}

func (s *SchedulerSQLiteStore) InsertAuditMirror(ctx context.Context, entry AuditMirrorEntry) error {
	if s == nil || s.db == nil {
		return errors.New("server metadata store is unavailable")
	}
	if strings.TrimSpace(entry.AuditID) == "" || strings.TrimSpace(entry.Category) == "" || strings.TrimSpace(entry.Action) == "" {
		return errors.New("audit mirror requires an ID, category, and action")
	}
	if entry.Timestamp.IsZero() {
		entry.Timestamp = time.Now().UTC()
	}
	if entry.Level == "" {
		entry.Level = "info"
	}
	if entry.Details == nil {
		entry.Details = make(map[string]any)
	}
	entry.Details["audit_id"] = entry.AuditID
	details, err := json.Marshal(entry.Details)
	if err != nil {
		return fmt.Errorf("encoding audit mirror details: %w", err)
	}
	success := 0
	if entry.Success {
		success = 1
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO audit_log(timestamp, level, category, action, actor_type, actor_id, actor_ip, target_type, target_id, details, success) VALUES(?, ?, ?, ?, NULLIF(?, ''), NULLIF(?, ''), NULLIF(?, ''), NULLIF(?, ''), NULLIF(?, ''), ?, ?)`, entry.Timestamp.Unix(), entry.Level, entry.Category, entry.Action, entry.ActorType, entry.ActorID, entry.ActorIP, entry.TargetType, entry.TargetID, string(details), success)
	if err != nil {
		return fmt.Errorf("inserting audit mirror: %w", err)
	}
	return nil
}

func (s *SchedulerSQLiteStore) SaveBackupMetadata(ctx context.Context, metadata BackupMetadata) error {
	if s == nil || s.db == nil {
		return errors.New("server metadata store is unavailable")
	}
	if metadata.Filename == "" || filepath.Base(metadata.Filename) != metadata.Filename || metadata.Filepath == "" || !filepath.IsAbs(metadata.Filepath) || filepath.Base(metadata.Filepath) != metadata.Filename || metadata.SizeBytes < 0 {
		return errors.New("backup metadata has an invalid file identity or size")
	}
	if metadata.Type == "" {
		metadata.Type = "auto"
	}
	if metadata.Type != "auto" && metadata.Type != "manual" && metadata.Type != "pre_update" {
		return errors.New("backup metadata has an invalid type")
	}
	if metadata.Checksum != "" && (len(metadata.Checksum) != 64 || strings.Trim(metadata.Checksum, "0123456789abcdef") != "") {
		return errors.New("backup metadata has an invalid SHA-256 checksum")
	}
	if metadata.CreatedAt.IsZero() {
		metadata.CreatedAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO backups(filename, filepath, size_bytes, type, created_at, checksum, notes) VALUES(?, ?, ?, ?, ?, NULLIF(?, ''), NULLIF(?, '')) ON CONFLICT(filename) DO UPDATE SET filepath=excluded.filepath, size_bytes=excluded.size_bytes, type=excluded.type, checksum=excluded.checksum, notes=excluded.notes`, metadata.Filename, metadata.Filepath, metadata.SizeBytes, metadata.Type, metadata.CreatedAt.UTC().Unix(), metadata.Checksum, metadata.Notes)
	if err != nil {
		return fmt.Errorf("saving backup metadata: %w", err)
	}
	return nil
}

func (s *SchedulerSQLiteStore) DeleteBackupMetadata(ctx context.Context, filename string) error {
	if s == nil || s.db == nil {
		return errors.New("server metadata store is unavailable")
	}
	if filename == "" || filepath.Base(filename) != filename {
		return errors.New("backup metadata filename is invalid")
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM backups WHERE filename=?`, filename)
	if err != nil {
		return fmt.Errorf("deleting backup metadata: %w", err)
	}
	return nil
}

func (s *SchedulerSQLiteStore) ListBackupMetadata(ctx context.Context, limit int) ([]BackupMetadata, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("server metadata store is unavailable")
	}
	if limit < 1 || limit > 10000 {
		return nil, errors.New("backup metadata limit is outside its valid range")
	}
	rows, err := s.db.QueryContext(ctx, `SELECT filename, filepath, size_bytes, type, created_at, COALESCE(checksum, ''), COALESCE(notes, '') FROM backups ORDER BY created_at DESC, id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("listing backup metadata: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var records []BackupMetadata
	for rows.Next() {
		var record BackupMetadata
		var createdAt int64
		if err := rows.Scan(&record.Filename, &record.Filepath, &record.SizeBytes, &record.Type, &createdAt, &record.Checksum, &record.Notes); err != nil {
			return nil, fmt.Errorf("reading backup metadata: %w", err)
		}
		record.CreatedAt = time.Unix(createdAt, 0).UTC()
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterating backup metadata: %w", err)
	}
	return records, nil
}
