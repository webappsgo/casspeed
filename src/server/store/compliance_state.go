package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

var ErrComplianceStateConflict = errors.New("compliance state changed concurrently")

type ComplianceDatabaseEvent struct {
	At      time.Time
	Actor   string
	Action  string
	Details string
}

type ComplianceDatabaseBreach struct {
	ID               string
	Status           string
	Severity         string
	Type             string
	Summary          string
	Description      string
	OccurredAt       time.Time
	DiscoveredAt     time.Time
	DetectedBy       string
	DetectionMethod  string
	AffectedDataJSON string
	AffectedCount    int
	Containment      string
	RootCause        string
	Remediation      string
	ContainedAt      *time.Time
	NotifiedAt       *time.Time
	ResolvedAt       *time.Time
	ComplianceJSON   string
	NotifyDeadline   time.Time
	MetadataJSON     json.RawMessage
	Events           []ComplianceDatabaseEvent
	ExpectedStatus   *string
	ExpectedUpdated  int64
	ExpectedEvents   int
	CreatedAt        int64
	UpdatedAt        int64
}

type ComplianceDatabaseReport struct {
	ID              string
	Standard        string
	State           string
	RequestedBy     string
	CreatedAt       time.Time
	StartedAt       *time.Time
	ReadyAt         *time.Time
	ExpiresAt       *time.Time
	Snapshot        json.RawMessage
	SHA256          string
	Error           string
	ExpectedState   *string
	ExpectedUpdated int64
	UpdatedAt       int64
}

type ComplianceDatabaseState struct {
	Revision       int64
	LegacyMigrated bool
	Breaches       []ComplianceDatabaseBreach
	Reports        []ComplianceDatabaseReport
}

type ComplianceDatabaseStore interface {
	LoadComplianceDatabaseState(context.Context) (ComplianceDatabaseState, error)
	SaveComplianceDatabaseState(context.Context, ComplianceDatabaseState) (int64, error)
}

func (s *SQLiteStore) LoadComplianceDatabaseState(ctx context.Context) (ComplianceDatabaseState, error) {
	state := ComplianceDatabaseState{Breaches: []ComplianceDatabaseBreach{}, Reports: []ComplianceDatabaseReport{}}
	database := s.server()
	if database == nil {
		return state, errors.New("SQLite server database is unavailable")
	}
	if err := writeStoreTransaction(ctx, database, func(tx sqlTransaction) error {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO compliance_state_meta(id,revision,legacy_migrated) VALUES(1,0,0)`); err != nil {
			return err
		}
		return tx.QueryRowContext(ctx, `SELECT revision,legacy_migrated FROM compliance_state_meta WHERE id=1`).Scan(&state.Revision, &state.LegacyMigrated)
	}); err != nil {
		return state, err
	}
	rows, err := database.QueryContext(ctx, `SELECT id,status,severity,type,summary,description,occurred_at,discovered_at,detected_by,detection_method,affected_data,affected_count,containment,root_cause,remediation,contained_at,notified_at,resolved_at,compliance,notify_deadline,metadata_json,created_at,updated_at FROM compliance_breaches ORDER BY discovered_at DESC,id`)
	if err != nil {
		return state, err
	}
	byID := make(map[string]int)
	for rows.Next() {
		var breach ComplianceDatabaseBreach
		var occurredAt, discoveredAt, deadline int64
		var containedAt, notifiedAt, resolvedAt sql.NullInt64
		if err := rows.Scan(&breach.ID, &breach.Status, &breach.Severity, &breach.Type, &breach.Summary, &breach.Description, &occurredAt, &discoveredAt, &breach.DetectedBy, &breach.DetectionMethod, &breach.AffectedDataJSON, &breach.AffectedCount, &breach.Containment, &breach.RootCause, &breach.Remediation, &containedAt, &notifiedAt, &resolvedAt, &breach.ComplianceJSON, &deadline, &breach.MetadataJSON, &breach.CreatedAt, &breach.UpdatedAt); err != nil {
			_ = rows.Close()
			return state, err
		}
		breach.OccurredAt = time.Unix(occurredAt, 0).UTC()
		breach.DiscoveredAt = time.Unix(discoveredAt, 0).UTC()
		breach.NotifyDeadline = time.Unix(deadline, 0).UTC()
		breach.ExpectedStatus = stringPointer(breach.Status)
		breach.ExpectedUpdated = breach.UpdatedAt
		if containedAt.Valid {
			value := time.Unix(containedAt.Int64, 0).UTC()
			breach.ContainedAt = &value
		}
		if notifiedAt.Valid {
			value := time.Unix(notifiedAt.Int64, 0).UTC()
			breach.NotifiedAt = &value
		}
		if resolvedAt.Valid {
			value := time.Unix(resolvedAt.Int64, 0).UTC()
			breach.ResolvedAt = &value
		}
		byID[breach.ID] = len(state.Breaches)
		state.Breaches = append(state.Breaches, breach)
	}
	if err := rows.Close(); err != nil {
		return state, err
	}
	if err := rows.Err(); err != nil {
		return state, err
	}
	events, err := database.QueryContext(ctx, `SELECT breach_id,at,actor,event,details FROM compliance_breach_events ORDER BY at,id`)
	if err != nil {
		return state, err
	}
	for events.Next() {
		var id string
		var at int64
		var event ComplianceDatabaseEvent
		if err := events.Scan(&id, &at, &event.Actor, &event.Action, &event.Details); err != nil {
			_ = events.Close()
			return state, err
		}
		if index, exists := byID[id]; exists {
			event.At = time.Unix(at, 0).UTC()
			state.Breaches[index].Events = append(state.Breaches[index].Events, event)
		}
	}
	if err := events.Close(); err != nil {
		return state, err
	}
	if err := events.Err(); err != nil {
		return state, err
	}
	for index := range state.Breaches {
		state.Breaches[index].ExpectedEvents = len(state.Breaches[index].Events)
	}
	reports, err := database.QueryContext(ctx, `SELECT id,COALESCE(standard,''),state,requested_by,created_at,started_at,ready_at,expires_at,snapshot,COALESCE(sha256,''),COALESCE(error,''),updated_at FROM compliance_reports ORDER BY created_at,id`)
	if err != nil {
		return state, err
	}
	for reports.Next() {
		var report ComplianceDatabaseReport
		var createdAt, updatedAt int64
		var startedAt, readyAt, expiresAt sql.NullInt64
		if err := reports.Scan(&report.ID, &report.Standard, &report.State, &report.RequestedBy, &createdAt, &startedAt, &readyAt, &expiresAt, &report.Snapshot, &report.SHA256, &report.Error, &updatedAt); err != nil {
			_ = reports.Close()
			return state, err
		}
		report.CreatedAt = time.Unix(createdAt, 0).UTC()
		report.ExpectedState = stringPointer(report.State)
		report.ExpectedUpdated = updatedAt
		report.UpdatedAt = updatedAt
		if startedAt.Valid {
			value := time.Unix(startedAt.Int64, 0).UTC()
			report.StartedAt = &value
		}
		if readyAt.Valid {
			value := time.Unix(readyAt.Int64, 0).UTC()
			report.ReadyAt = &value
		}
		if expiresAt.Valid {
			value := time.Unix(expiresAt.Int64, 0).UTC()
			report.ExpiresAt = &value
		}
		state.Reports = append(state.Reports, report)
	}
	if err := reports.Close(); err != nil {
		return state, err
	}
	if err := reports.Err(); err != nil {
		return state, err
	}
	return state, nil
}

func (s *SQLiteStore) SaveComplianceDatabaseState(ctx context.Context, state ComplianceDatabaseState) (int64, error) {
	database := s.server()
	if database == nil {
		return state.Revision, errors.New("SQLite server database is unavailable")
	}
	nextRevision := state.Revision + 1
	err := writeStoreTransaction(ctx, database, func(tx sqlTransaction) error {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO compliance_state_meta(id,revision,legacy_migrated) VALUES(1,0,0)`); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, `UPDATE compliance_state_meta SET revision=?,legacy_migrated=1 WHERE id=1 AND revision=?`, nextRevision, state.Revision)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if changed != 1 {
			return ErrComplianceStateConflict
		}
		now := time.Now().UTC().UnixNano()
		for index := range state.Breaches {
			breach := state.Breaches[index]
			updated := breach.UpdatedAt
			if updated == 0 {
				updated = now
			}
			state.Breaches[index].UpdatedAt = updated
			state.Breaches[index].ExpectedStatus = stringPointer(breach.Status)
			state.Breaches[index].ExpectedUpdated = updated
			if breach.ExpectedStatus == nil {
				created := breach.CreatedAt
				if created == 0 {
					created = time.Now().UTC().Unix()
				}
				_, err := tx.ExecContext(ctx, `INSERT INTO compliance_breaches(id,status,severity,type,summary,description,occurred_at,discovered_at,detected_by,detection_method,affected_data,affected_count,containment,root_cause,remediation,contained_at,notified_at,resolved_at,compliance,notify_deadline,created_at,updated_at,metadata_json) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, breach.ID, breach.Status, breach.Severity, breach.Type, breach.Summary, breach.Description, breach.OccurredAt.UTC().Unix(), breach.DiscoveredAt.UTC().Unix(), breach.DetectedBy, breach.DetectionMethod, breach.AffectedDataJSON, breach.AffectedCount, breach.Containment, breach.RootCause, breach.Remediation, complianceNullableTime(breach.ContainedAt), complianceNullableTime(breach.NotifiedAt), complianceNullableTime(breach.ResolvedAt), breach.ComplianceJSON, breach.NotifyDeadline.UTC().Unix(), created, updated, breach.MetadataJSON)
				if err != nil {
					return fmt.Errorf("insert compliance breach %q: %w", breach.ID, err)
				}
				state.Breaches[index].ExpectedStatus = stringPointer(breach.Status)
				state.Breaches[index].ExpectedUpdated = updated
				state.Breaches[index].CreatedAt = created
			} else {
				if breach.ExpectedUpdated == 0 {
					return fmt.Errorf("compliance breach %q has no update version", breach.ID)
				}
				if updated <= breach.ExpectedUpdated {
					updated = breach.ExpectedUpdated + 1
				}
				state.Breaches[index].UpdatedAt = updated
				state.Breaches[index].ExpectedUpdated = updated
				result, err := tx.ExecContext(ctx, `UPDATE compliance_breaches SET status=?,severity=?,type=?,summary=?,description=?,occurred_at=?,discovered_at=?,detected_by=?,detection_method=?,affected_data=?,affected_count=?,containment=?,root_cause=?,remediation=?,contained_at=?,notified_at=?,resolved_at=?,compliance=?,notify_deadline=?,updated_at=?,metadata_json=? WHERE id=? AND status=? AND updated_at=?`, breach.Status, breach.Severity, breach.Type, breach.Summary, breach.Description, breach.OccurredAt.UTC().Unix(), breach.DiscoveredAt.UTC().Unix(), breach.DetectedBy, breach.DetectionMethod, breach.AffectedDataJSON, breach.AffectedCount, breach.Containment, breach.RootCause, breach.Remediation, complianceNullableTime(breach.ContainedAt), complianceNullableTime(breach.NotifiedAt), complianceNullableTime(breach.ResolvedAt), breach.ComplianceJSON, breach.NotifyDeadline.UTC().Unix(), updated, breach.MetadataJSON, breach.ID, *breach.ExpectedStatus, breach.ExpectedUpdated)
				if err != nil {
					return fmt.Errorf("update compliance breach %q: %w", breach.ID, err)
				}
				changed, err := result.RowsAffected()
				if err != nil {
					return err
				}
				if changed != 1 {
					return ErrComplianceStateConflict
				}
			}
			if len(breach.Events) < breach.ExpectedEvents {
				return fmt.Errorf("compliance breach %q timeline cannot shrink", breach.ID)
			}
			for _, event := range breach.Events[breach.ExpectedEvents:] {
				if _, err := tx.ExecContext(ctx, `INSERT INTO compliance_breach_events(breach_id,at,event,actor,details) VALUES(?,?,?,?,?)`, breach.ID, event.At.UTC().Unix(), event.Action, event.Actor, event.Details); err != nil {
					return fmt.Errorf("append compliance breach event %q: %w", breach.ID, err)
				}
			}
		}
		for index := range state.Reports {
			report := state.Reports[index]
			created := report.CreatedAt.UTC().Unix()
			updated := report.UpdatedAt
			if updated == 0 {
				updated = now
			}
			if report.ExpectedState == nil {
				if created == 0 {
					created = time.Now().UTC().Unix()
				}
				_, err := tx.ExecContext(ctx, `INSERT INTO compliance_reports(id,standard,state,requested_by,created_at,started_at,ready_at,expires_at,snapshot,sha256,error,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`, report.ID, report.Standard, report.State, report.RequestedBy, created, complianceNullableTime(report.StartedAt), complianceNullableTime(report.ReadyAt), complianceNullableTime(report.ExpiresAt), report.Snapshot, report.SHA256, report.Error, updated)
				if err != nil {
					return fmt.Errorf("insert compliance report %q: %w", report.ID, err)
				}
				state.Reports[index].ExpectedState = stringPointer(report.State)
				state.Reports[index].ExpectedUpdated = updated
				state.Reports[index].UpdatedAt = updated
				state.Reports[index].CreatedAt = time.Unix(created, 0).UTC()
				continue
			}
			if report.ExpectedUpdated == 0 {
				return fmt.Errorf("compliance report %q has no update version", report.ID)
			}
			if updated <= report.ExpectedUpdated {
				updated = report.ExpectedUpdated + 1
			}
			state.Reports[index].UpdatedAt = updated
			state.Reports[index].ExpectedState = stringPointer(report.State)
			state.Reports[index].ExpectedUpdated = updated
			result, err := tx.ExecContext(ctx, `UPDATE compliance_reports SET standard=?,state=?,requested_by=?,created_at=?,started_at=?,ready_at=?,expires_at=?,snapshot=?,sha256=?,error=?,updated_at=? WHERE id=? AND state=? AND updated_at=?`, report.Standard, report.State, report.RequestedBy, created, complianceNullableTime(report.StartedAt), complianceNullableTime(report.ReadyAt), complianceNullableTime(report.ExpiresAt), report.Snapshot, report.SHA256, report.Error, updated, report.ID, *report.ExpectedState, report.ExpectedUpdated)
			if err != nil {
				return fmt.Errorf("update compliance report %q: %w", report.ID, err)
			}
			changed, err := result.RowsAffected()
			if err != nil {
				return err
			}
			if changed != 1 {
				return ErrComplianceStateConflict
			}
		}
		return nil
	})
	if err != nil {
		return state.Revision, err
	}
	return nextRevision, nil
}

func (s *SQLiteStore) CleanupExpiredComplianceReports(ctx context.Context, now time.Time) (int64, error) {
	database := s.server()
	if database == nil {
		return 0, errors.New("SQLite server database is unavailable")
	}
	var removed int64
	err := writeStoreTransaction(ctx, database, func(tx sqlTransaction) error {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO compliance_state_meta(id,revision,legacy_migrated) VALUES(1,0,0)`); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, `DELETE FROM compliance_reports WHERE expires_at IS NOT NULL AND expires_at<=?`, now.UTC().Unix())
		if err != nil {
			return err
		}
		removed, err = result.RowsAffected()
		if err != nil || removed == 0 {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE compliance_state_meta SET revision=revision+1 WHERE id=1`)
		return err
	})
	return removed, err
}

func stringPointer(value string) *string {
	return &value
}

func complianceNullableTime(value *time.Time) any {
	if value == nil {
		return nil
	}
	return value.UTC().Unix()
}

var _ ComplianceDatabaseStore = (*SQLiteStore)(nil)
