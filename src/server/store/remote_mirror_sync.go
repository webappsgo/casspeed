package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"
)

// RemoteMirrorAdapter provides schema-aware operations against the remote
// primary. Implementations must use parameterized statements and transactions.
type RemoteMirrorAdapter interface {
	// Snapshot reads a complete table in one consistent remote read transaction.
	Snapshot(context.Context, MirrorTable, time.Time) (MirrorSnapshot, error)
	// ReplayJournal applies one journal entry in its own remote transaction.
	// applied=false means the remote row changed and remains authoritative.
	ReplayJournal(context.Context, MirrorTable, MirrorJournalEntry) (applied bool, remoteUpdatedAt sql.NullString, err error)
}

// MirrorSyncHooks connect sync lifecycle to server state and audit/alert paths.
type MirrorSyncHooks struct {
	// BeginFullSync blocks writes with the database_sync maintenance response.
	// The returned function must release that gate.
	BeginFullSync func() (release func(), err error)
	Conflict      func(MirrorConflict)
}

// MirrorConflict contains only identifiers and timestamps, never row contents.
type MirrorConflict struct {
	TableName       string
	RowKey          json.RawMessage
	LocalUpdatedAt  sql.NullString
	RemoteUpdatedAt sql.NullString
}

// MirrorSyncEngine coordinates remote replay and full snapshots. Dirty tables
// are bypassed for reads until a committed snapshot replaces them.
type MirrorSyncEngine struct {
	Mirror    *RemoteMirror
	Remote    RemoteMirrorAdapter
	Hooks     MirrorSyncHooks
	Now       func() time.Time
	BatchSize int

	mu    sync.RWMutex
	dirty map[string]struct{}
}

func (e *MirrorSyncEngine) now() time.Time {
	if e.Now != nil {
		return e.Now().UTC()
	}
	return time.Now().UTC()
}

// MarkDirty makes a table ineligible for mirror reads until its next complete
// snapshot commits. It is safe to call after a failed best-effort local write.
func (e *MirrorSyncEngine) MarkDirty(table string) error {
	if _, ok := mirrorTable(table); !ok {
		return fmt.Errorf("table %q is not in mirror catalog", table)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.dirty == nil {
		e.dirty = make(map[string]struct{})
	}
	e.dirty[table] = struct{}{}
	return nil
}

func (e *MirrorSyncEngine) IsDirty(table string) bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	_, ok := e.dirty[table]
	return ok
}

// CanServe reports whether a table has completed an initial sync, is within
// maxAge, and has no unresolved local mirror write failure.
func (e *MirrorSyncEngine) CanServe(ctx context.Context, table string, now time.Time, maxAge time.Duration) (bool, error) {
	if _, ok := mirrorTable(table); !ok {
		return false, fmt.Errorf("table %q is not in mirror catalog", table)
	}
	if e.IsDirty(table) {
		return false, nil
	}
	return e.Mirror.Fresh(ctx, table, now, maxAge)
}

// Sync replays journal entries in sequence, acknowledging each only after the
// adapter confirms its remote transaction committed. It then replaces every
// catalog table from a complete snapshot under the write gate.
func (e *MirrorSyncEngine) Sync(ctx context.Context) error {
	if e == nil || e.Mirror == nil || e.Remote == nil {
		return errors.New("mirror sync engine requires mirror and remote adapter")
	}
	if err := e.replay(ctx); err != nil {
		return err
	}
	if e.Hooks.BeginFullSync == nil {
		return errors.New("full sync write gate is required")
	}
	release, err := e.Hooks.BeginFullSync()
	if err != nil {
		return fmt.Errorf("enter database sync maintenance: %w", err)
	}
	if release == nil {
		return errors.New("full sync write gate returned no release function")
	}
	defer release()
	// Close the race where a degraded write appended after the first empty
	// journal read but before the write gate was established.
	if err := e.replay(ctx); err != nil {
		return err
	}

	for _, table := range MirrorTableCatalog() {
		snapshot, err := e.Remote.Snapshot(ctx, table, e.now())
		if err != nil {
			return fmt.Errorf("snapshot remote table %s: %w", table.Name, err)
		}
		snapshot.TableName = table.Name
		if snapshot.SyncedAt.IsZero() {
			snapshot.SyncedAt = e.now()
		}
		if err := e.Mirror.ReplaceSnapshot(ctx, snapshot); err != nil {
			return fmt.Errorf("replace mirror table %s: %w", table.Name, err)
		}
		e.mu.Lock()
		delete(e.dirty, table.Name)
		e.mu.Unlock()
	}
	return nil
}

func (e *MirrorSyncEngine) replay(ctx context.Context) error {
	limit := e.BatchSize
	if limit < 1 {
		limit = 100
	}
	for {
		entries, err := e.Mirror.Journal(ctx, limit)
		if err != nil {
			return fmt.Errorf("read mirror journal: %w", err)
		}
		if len(entries) == 0 {
			return nil
		}
		for _, entry := range entries {
			table, ok := mirrorTable(entry.TableName)
			if !ok {
				return fmt.Errorf("journal entry %d references unknown table %q", entry.Seq, entry.TableName)
			}
			applied, remoteUpdatedAt, err := e.Remote.ReplayJournal(ctx, table, entry)
			if err != nil {
				return fmt.Errorf("replay mirror journal entry %d: %w", entry.Seq, err)
			}
			if !applied && e.Hooks.Conflict != nil {
				e.Hooks.Conflict(MirrorConflict{TableName: table.Name, RowKey: safeMirrorRowKey(table, entry.RowKey), LocalUpdatedAt: journalUpdatedAt(table, entry), RemoteUpdatedAt: remoteUpdatedAt})
			}
			if err := e.Mirror.AckJournal(ctx, entry.Seq); err != nil {
				return fmt.Errorf("acknowledge committed journal entry %d: %w", entry.Seq, err)
			}
		}
	}
}

func journalUpdatedAt(table MirrorTable, entry MirrorJournalEntry) sql.NullString {
	if table.UpdatedAt == "" || len(entry.RowData) == 0 {
		return sql.NullString{}
	}
	var row map[string]json.RawMessage
	if json.Unmarshal(entry.RowData, &row) != nil {
		return sql.NullString{}
	}
	value, ok := row[table.UpdatedAt]
	if !ok || string(value) == "null" {
		return sql.NullString{}
	}
	var text string
	if json.Unmarshal(value, &text) == nil {
		return sql.NullString{String: text, Valid: true}
	}
	return sql.NullString{String: string(value), Valid: true}
}

// Keys that are themselves sensitive are omitted from audit metadata. Other
// composite keys remain useful for identifying a conflict without row values.
func safeMirrorRowKey(table MirrorTable, raw json.RawMessage) json.RawMessage {
	for _, key := range table.PrimaryKey {
		for _, sensitive := range table.SensitiveColumns {
			if key == sensitive {
				return json.RawMessage(`"[redacted]"`)
			}
		}
	}
	if !json.Valid(raw) {
		return json.RawMessage(`null`)
	}
	return append(json.RawMessage(nil), raw...)
}
