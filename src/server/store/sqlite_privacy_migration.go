package store

import (
	"context"
	"fmt"
	"log"
	"strings"
	"time"
)

func (s *SQLiteStore) migratePrivacyRequestStorage() error {
	if err := s.migratePrivacySubjects(); err != nil {
		return err
	}
	if err := s.migrateLegacyPrivacyRequests(); err != nil {
		return err
	}
	if err := s.migratePrivacyCleanupOutbox(); err != nil {
		return err
	}
	return s.createPrivacyCompatibilityViews()
}

func (s *SQLiteStore) migratePrivacySubjects() error {
	columns, err := sqliteTableColumns(s.db, "main", "privacy_subjects")
	if err != nil {
		return err
	}
	if !containsColumn(columns, "subject_ref") {
		if _, err := s.db.Exec(`ALTER TABLE privacy_subjects ADD COLUMN subject_ref TEXT`); err != nil {
			return fmt.Errorf("adding privacy_subjects.subject_ref: %w", err)
		}
	}
	if !containsColumn(columns, "created_at") {
		if _, err := s.db.Exec(`ALTER TABLE privacy_subjects ADD COLUMN created_at INTEGER NOT NULL DEFAULT 0`); err != nil {
			return fmt.Errorf("adding privacy_subjects.created_at: %w", err)
		}
	}
	if containsColumn(columns, "subject_id") {
		if _, err := s.db.Exec(`UPDATE privacy_subjects SET subject_ref=subject_id WHERE (subject_ref IS NULL OR subject_ref='') AND subject_id<>''`); err != nil {
			return fmt.Errorf("copying legacy privacy_subjects.subject_id values: %w", err)
		}
	}
	legacyExists, err := s.sqliteTableExists("user_audit_subjects")
	if err != nil {
		return err
	}
	if legacyExists {
		legacyColumns, err := sqliteTableColumns(s.db, "main", "user_audit_subjects")
		if err != nil {
			return err
		}
		if !containsAllColumns(legacyColumns, []string{"user_id", "subject_id"}) {
			log.Printf("ERROR: privacy subject migration left user_audit_subjects untouched: expected user_id and subject_id columns")
			return nil
		}
		if _, err := s.db.Exec(`UPDATE privacy_subjects SET subject_ref=(SELECT subject_id FROM user_audit_subjects WHERE user_audit_subjects.user_id=privacy_subjects.user_id),created_at=CASE WHEN created_at=0 THEN CAST(strftime('%s','now') AS INTEGER) ELSE created_at END WHERE (subject_ref IS NULL OR subject_ref='') AND EXISTS(SELECT 1 FROM user_audit_subjects WHERE user_audit_subjects.user_id=privacy_subjects.user_id AND subject_id<>'')`); err != nil {
			return fmt.Errorf("updating legacy privacy subject references: %w", err)
		}
		if _, err := s.db.Exec(`INSERT OR IGNORE INTO privacy_subjects(subject_ref,user_id,created_at) SELECT subject_id,user_id,CAST(strftime('%s','now') AS INTEGER) FROM user_audit_subjects WHERE subject_id<>''`); err != nil {
			return fmt.Errorf("copying legacy privacy subject mappings: %w", err)
		}
		legacyArchiveExists, err := s.sqliteTableExists("user_audit_subjects_legacy")
		if err != nil {
			return err
		}
		if !legacyArchiveExists {
			if _, err := s.db.Exec(`ALTER TABLE user_audit_subjects RENAME TO user_audit_subjects_legacy`); err != nil {
				return fmt.Errorf("preserving legacy privacy subject mappings: %w", err)
			}
		}
	}
	if _, err := s.db.Exec(`UPDATE privacy_subjects SET subject_ref=lower(hex(randomblob(32))) WHERE subject_ref IS NULL OR subject_ref=''`); err != nil {
		return fmt.Errorf("filling privacy subject references: %w", err)
	}
	if _, err := s.db.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_privacy_subjects_ref ON privacy_subjects(subject_ref)`); err != nil {
		return fmt.Errorf("indexing privacy subject references: %w", err)
	}
	return nil
}

func (s *SQLiteStore) migrateLegacyPrivacyRequests() error {
	legacyName := "user_data_requests"
	legacyExists, err := s.sqliteTableExists(legacyName)
	if err != nil {
		return err
	}
	if !legacyExists {
		legacyName = "user_data_requests_legacy"
		legacyExists, err = s.sqliteTableExists(legacyName)
		if err != nil || !legacyExists {
			return err
		}
	}
	columns, err := sqliteTableColumns(s.db, "main", legacyName)
	if err != nil {
		return err
	}
	if !containsAllColumns(columns, []string{"id", "user_id", "kind", "status", "created_at", "updated_at"}) {
		log.Printf("ERROR: privacy request migration left %s untouched: missing a declared id/user_id/kind/status/created_at/updated_at source column", legacyName)
		return nil
	}
	if !containsAllColumns(columns, []string{"subject_id", "error_code", "due_at", "file_size", "expires_at", "claimed_at", "claimed_by", "attempts"}) {
		log.Printf("ERROR: privacy request migration left %s untouched: source shape is not a declared historical schema", legacyName)
		return nil
	}
	capabilityTable := "user_data_status_capabilities"
	capabilityExists, err := s.sqliteTableExists(capabilityTable)
	if err != nil {
		return err
	}
	if capabilityExists {
		capColumns, err := sqliteTableColumns(s.db, "main", capabilityTable)
		if err != nil {
			return err
		}
		if !containsAllColumns(capColumns, []string{"request_id", "token_hash", "expires_at", "consumed_at"}) {
			log.Printf("ERROR: privacy request migration left user_data_status_capabilities untouched: expected request_id/token_hash/expires_at/consumed_at columns")
			return nil
		}
	}
	var unmappableRows bool
	if err := s.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM ` + legacyName + ` WHERE (user_id IS NULL AND COALESCE(subject_id,'')='') OR kind IS NULL OR kind NOT IN ('export','deletion') OR status IS NULL OR status NOT IN ('queued','processing','ready','completed','failed','cancelled','expired'))`).Scan(&unmappableRows); err != nil {
		return err
	}
	if unmappableRows && legacyName == "user_data_requests" {
		log.Printf("ERROR: privacy request migration left unmappable rows in %s untouched: missing opaque subject reference or unsupported kind/status", legacyName)
	}
	if legacyName == "user_data_requests" {
		archiveExists, err := s.sqliteTableExists("user_data_requests_legacy")
		if err != nil {
			return err
		}
		if archiveExists && legacyName == "user_data_requests" {
			log.Printf("ERROR: privacy request migration left user_data_requests untouched: user_data_requests_legacy already exists")
			return nil
		}
	}
	if capabilityExists {
		archiveExists, err := s.sqliteTableExists("user_data_status_capabilities_legacy")
		if err != nil {
			return err
		}
		if archiveExists && capabilityTable == "user_data_status_capabilities" {
			log.Printf("ERROR: privacy request migration left user_data_status_capabilities untouched: legacy archive already exists")
			return nil
		}
	}
	rows, err := s.db.Query(`SELECT DISTINCT user_id FROM ` + legacyName + ` WHERE user_id IS NOT NULL`)
	if err != nil {
		return err
	}
	var userIDs []string
	for rows.Next() {
		var userID string
		if err := rows.Scan(&userID); err != nil {
			_ = rows.Close()
			return err
		}
		userIDs = append(userIDs, userID)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, userID := range userIDs {
		if _, err := s.GetOrCreateUserDataSubjectID(context.Background(), userID); err != nil {
			return err
		}
	}
	err = writeStoreTransactionWithTimeout(context.Background(), s.db, 5*time.Minute, func(tx sqlTransaction) error {
		if legacyName == "user_data_requests" {
			if _, err := tx.Exec(`ALTER TABLE user_data_requests RENAME TO user_data_requests_legacy`); err != nil {
				return err
			}
			legacyName = "user_data_requests_legacy"
		}
		if capabilityExists {
			if capabilityTable == "user_data_status_capabilities" {
				if _, err := tx.Exec(`ALTER TABLE user_data_status_capabilities RENAME TO user_data_status_capabilities_legacy`); err != nil {
					return err
				}
				capabilityTable = "user_data_status_capabilities_legacy"
			}
		}
		capabilityJoin := `LEFT JOIN ` + capabilityTable + ` c ON c.request_id=r.id`
		capabilityHash, capabilityExpires, capabilityUsed := `NULL`, `NULL`, `NULL`
		if !capabilityExists {
			capabilityJoin = ``
		} else {
			capabilityHash = `c.token_hash`
			capabilityExpires = `CAST(strftime('%s',c.expires_at) AS INTEGER)`
			capabilityUsed = `CAST(strftime('%s',c.consumed_at) AS INTEGER)`
		}
		query := `INSERT OR IGNORE INTO privacy_requests(id,kind,user_id,subject_ref,status,active_key,attempts,claimed_at,claimed_by,error_code,file_path,file_size,run_after,status_hash,status_expires_at,status_used_at,created_at,updated_at,finished_at)
SELECT r.id,CASE r.kind WHEN 'deletion' THEN 'delete' ELSE r.kind END,r.user_id,
CASE WHEN r.user_id IS NOT NULL THEN (SELECT p.subject_ref FROM privacy_subjects p WHERE p.user_id=r.user_id) ELSE NULLIF(r.subject_id,'') END,
r.status,
CASE WHEN r.status IN ('queued','processing') THEN COALESCE((SELECT p.subject_ref FROM privacy_subjects p WHERE p.user_id=r.user_id),NULLIF(r.subject_id,''))||':'||(CASE r.kind WHEN 'deletion' THEN 'delete' ELSE r.kind END)
ELSE COALESCE((SELECT p.subject_ref FROM privacy_subjects p WHERE p.user_id=r.user_id),NULLIF(r.subject_id,''))||':'||(CASE r.kind WHEN 'deletion' THEN 'delete' ELSE r.kind END)||':'||r.id END,
COALESCE(r.attempts,0),CAST(strftime('%s',r.claimed_at) AS INTEGER),NULLIF(r.claimed_by,''),NULLIF(r.error_code,''),NULL,COALESCE(r.file_size,0),COALESCE(CAST(strftime('%s',r.due_at) AS INTEGER),CAST(strftime('%s',r.created_at) AS INTEGER)),` + capabilityHash + `,` + capabilityExpires + `,` + capabilityUsed + `,
CAST(strftime('%s',r.created_at) AS INTEGER),CAST(strftime('%s',r.updated_at) AS INTEGER),
CASE WHEN r.status IN ('ready','completed','failed','cancelled','expired') THEN CAST(strftime('%s',r.updated_at) AS INTEGER) ELSE NULL END
FROM ` + legacyName + ` r ` + capabilityJoin + `
WHERE r.kind IN ('export','deletion') AND r.status IN ('queued','processing','ready','completed','failed','cancelled','expired')
AND (r.status<>'completed' OR r.kind<>'deletion' OR (r.user_id IS NULL AND NOT EXISTS(SELECT 1 FROM privacy_cleanup_outbox o WHERE o.request_id=r.id)))
AND ((r.user_id IS NOT NULL AND COALESCE((SELECT p.subject_ref FROM privacy_subjects p WHERE p.user_id=r.user_id),'')<>'') OR (r.user_id IS NULL AND COALESCE(r.subject_id,'')<>''))`
		if _, err := tx.Exec(query); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("migrating legacy privacy requests: %w", err)
	}
	return nil
}

func (s *SQLiteStore) migratePrivacyCleanupOutbox() error {
	columns, err := sqliteTableColumns(s.db, "main", "privacy_cleanup_outbox")
	if err != nil {
		return err
	}
	if containsAllColumns(columns, []string{"target_kind", "target", "action", "last_error_code", "updated_at"}) && !containsColumn(columns, "registry_entry") {
		return nil
	}
	if !containsAllColumns(columns, []string{"id", "request_id", "subject_ref", "registry_entry", "cleanup_action", "reference_enc", "attempts", "next_attempt_at", "created_at"}) {
		log.Printf("ERROR: privacy cleanup outbox migration left privacy_cleanup_outbox untouched: missing declared legacy outbox columns")
		return nil
	}
	for _, column := range []struct{ name, definition string }{
		{"target_kind", `TEXT`}, {"target", `TEXT`}, {"action", `TEXT`},
		{"last_error_code", `TEXT`}, {"updated_at", `INTEGER`},
	} {
		if !containsColumn(columns, column.name) {
			if _, err := s.db.Exec(`ALTER TABLE privacy_cleanup_outbox ADD COLUMN ` + column.name + ` ` + column.definition); err != nil {
				return err
			}
		}
	}
	if _, err := s.db.Exec(`UPDATE privacy_cleanup_outbox SET target=registry_entry,action=cleanup_action,last_error_code=NULLIF(error_code,''),target_kind=CASE cleanup_action WHEN 'server_db_delete' THEN 'database' WHEN 'avatar_file' THEN 'file' ELSE 'provider' END,next_attempt_at=CASE WHEN typeof(next_attempt_at)='text' THEN CAST(strftime('%s',next_attempt_at) AS INTEGER) ELSE next_attempt_at END,created_at=CASE WHEN typeof(created_at)='text' THEN CAST(strftime('%s',created_at) AS INTEGER) ELSE created_at END,updated_at=CASE WHEN updated_at IS NULL OR updated_at=0 THEN CASE WHEN typeof(created_at)='text' THEN CAST(strftime('%s',created_at) AS INTEGER) ELSE created_at END ELSE updated_at END WHERE target IS NULL OR action IS NULL OR updated_at IS NULL OR updated_at=0 OR typeof(next_attempt_at)='text' OR typeof(created_at)='text'`); err != nil {
		return err
	}
	return nil
}

func (s *SQLiteStore) createPrivacyCompatibilityViews() error {
	statements := []string{
		`CREATE VIEW IF NOT EXISTS user_audit_subjects AS SELECT user_id,subject_ref AS subject_id FROM privacy_subjects`,
		`CREATE TRIGGER IF NOT EXISTS user_audit_subjects_insert INSTEAD OF INSERT ON user_audit_subjects BEGIN INSERT OR IGNORE INTO privacy_subjects(subject_ref,user_id,created_at) VALUES(NEW.subject_id,NEW.user_id,CAST(strftime('%s','now') AS INTEGER)); END`,
		`CREATE TRIGGER IF NOT EXISTS user_audit_subjects_delete INSTEAD OF DELETE ON user_audit_subjects BEGIN DELETE FROM privacy_subjects WHERE user_id=OLD.user_id; END`,
		`CREATE VIEW IF NOT EXISTS user_data_requests AS SELECT id,user_id,subject_ref AS subject_id,CASE kind WHEN 'delete' THEN 'deletion' ELSE kind END AS kind,status,COALESCE(error_code,'') AS error_code,strftime('%Y-%m-%dT%H:%M:%SZ',created_at,'unixepoch') AS created_at,CASE WHEN run_after=0 THEN NULL ELSE strftime('%Y-%m-%dT%H:%M:%SZ',run_after,'unixepoch') END AS due_at,strftime('%Y-%m-%dT%H:%M:%SZ',updated_at,'unixepoch') AS updated_at,COALESCE(file_size,0) AS file_size,CASE WHEN kind='delete' THEN strftime('%Y-%m-%dT%H:%M:%SZ',status_expires_at,'unixepoch') WHEN status='ready' THEN strftime('%Y-%m-%dT%H:%M:%SZ',finished_at+604800,'unixepoch') ELSE NULL END AS expires_at,strftime('%Y-%m-%dT%H:%M:%SZ',claimed_at,'unixepoch') AS claimed_at,COALESCE(claimed_by,'') AS claimed_by,attempts FROM privacy_requests`,
		`CREATE TRIGGER IF NOT EXISTS user_data_requests_insert INSTEAD OF INSERT ON user_data_requests BEGIN INSERT OR IGNORE INTO privacy_requests(id,kind,user_id,subject_ref,status,active_key,attempts,claimed_at,claimed_by,error_code,file_size,run_after,created_at,updated_at,finished_at) VALUES(NEW.id,CASE NEW.kind WHEN 'deletion' THEN 'delete' ELSE NEW.kind END,NEW.user_id,NEW.subject_id,NEW.status,NEW.subject_id||':'||(CASE NEW.kind WHEN 'deletion' THEN 'delete' ELSE NEW.kind END)||CASE WHEN NEW.status IN ('queued','processing') THEN '' ELSE ':'||NEW.id END,COALESCE(NEW.attempts,0),CAST(strftime('%s',NEW.claimed_at) AS INTEGER),NULLIF(NEW.claimed_by,''),NULLIF(NEW.error_code,''),NEW.file_size,COALESCE(CAST(strftime('%s',NEW.due_at) AS INTEGER),CAST(strftime('%s',NEW.created_at) AS INTEGER)),CAST(strftime('%s',NEW.created_at) AS INTEGER),CAST(strftime('%s',NEW.updated_at) AS INTEGER),CASE WHEN NEW.status IN ('ready','completed','failed','cancelled','expired') THEN CAST(strftime('%s',NEW.updated_at) AS INTEGER) ELSE NULL END); END`,
		`CREATE TRIGGER IF NOT EXISTS user_data_requests_update INSTEAD OF UPDATE ON user_data_requests BEGIN UPDATE privacy_requests SET kind=CASE NEW.kind WHEN 'deletion' THEN 'delete' ELSE NEW.kind END,user_id=NEW.user_id,subject_ref=NEW.subject_id,status=NEW.status,active_key=COALESCE(NEW.subject_id,'')||':'||(CASE NEW.kind WHEN 'deletion' THEN 'delete' ELSE NEW.kind END)||CASE WHEN NEW.status IN ('queued','processing') THEN '' ELSE ':'||NEW.id END,attempts=COALESCE(NEW.attempts,0),claimed_at=CAST(strftime('%s',NEW.claimed_at) AS INTEGER),claimed_by=NULLIF(NEW.claimed_by,''),error_code=NULLIF(NEW.error_code,''),file_size=NEW.file_size,run_after=COALESCE(CAST(strftime('%s',NEW.due_at) AS INTEGER),run_after),status_expires_at=CASE WHEN NEW.kind='deletion' THEN CAST(strftime('%s',NEW.expires_at) AS INTEGER) ELSE status_expires_at END,created_at=CAST(strftime('%s',NEW.created_at) AS INTEGER),updated_at=CAST(strftime('%s',NEW.updated_at) AS INTEGER),finished_at=CASE WHEN NEW.status IN ('ready','completed','failed','cancelled','expired') THEN CAST(strftime('%s',NEW.updated_at) AS INTEGER) ELSE NULL END WHERE id=OLD.id; END`,
		`CREATE TRIGGER IF NOT EXISTS user_data_requests_delete INSTEAD OF DELETE ON user_data_requests BEGIN DELETE FROM privacy_requests WHERE id=OLD.id; END`,
		`CREATE VIEW IF NOT EXISTS user_data_status_capabilities AS SELECT id AS request_id,status_hash AS token_hash,strftime('%Y-%m-%dT%H:%M:%SZ',status_expires_at,'unixepoch') AS expires_at,strftime('%Y-%m-%dT%H:%M:%SZ',status_used_at,'unixepoch') AS consumed_at FROM privacy_requests WHERE status_hash IS NOT NULL`,
		`CREATE TRIGGER IF NOT EXISTS user_data_status_capabilities_insert INSTEAD OF INSERT ON user_data_status_capabilities BEGIN UPDATE privacy_requests SET status_hash=NEW.token_hash,status_expires_at=CAST(strftime('%s',NEW.expires_at) AS INTEGER),status_used_at=CAST(strftime('%s',NEW.consumed_at) AS INTEGER) WHERE id=NEW.request_id; END`,
		`CREATE TRIGGER IF NOT EXISTS user_data_status_capabilities_update INSTEAD OF UPDATE ON user_data_status_capabilities BEGIN UPDATE privacy_requests SET status_hash=NEW.token_hash,status_expires_at=CAST(strftime('%s',NEW.expires_at) AS INTEGER),status_used_at=CAST(strftime('%s',NEW.consumed_at) AS INTEGER) WHERE id=OLD.request_id; END`,
		`CREATE TRIGGER IF NOT EXISTS user_data_status_capabilities_delete INSTEAD OF DELETE ON user_data_status_capabilities BEGIN UPDATE privacy_requests SET status_hash=NULL,status_expires_at=NULL,status_used_at=NULL WHERE id=OLD.request_id; END`,
	}
	for _, legacyTable := range []string{"user_audit_subjects", "user_data_requests", "user_data_status_capabilities"} {
		exists, err := s.sqliteTableExists(legacyTable)
		if err != nil {
			return err
		}
		if !exists {
			continue
		}
		filtered := statements[:0]
		for _, statement := range statements {
			if strings.Contains(statement, legacyTable) {
				continue
			}
			filtered = append(filtered, statement)
		}
		statements = filtered
	}
	for _, statement := range statements {
		if _, err := s.db.Exec(statement); err != nil {
			return fmt.Errorf("creating privacy compatibility view: %w", err)
		}
	}
	return nil
}

func containsColumn(columns []string, name string) bool {
	for _, column := range columns {
		if strings.EqualFold(column, name) {
			return true
		}
	}
	return false
}

