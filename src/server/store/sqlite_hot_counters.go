package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

func (s *SQLiteStore) queueTokenLastUsed(ownerType, column, value string, lastUsed *time.Time) time.Time {
	now := time.Now().UTC()
	if s == nil || value == "" || ownerType == "" || column != "id" && column != "token_hash" {
		return now
	}
	key := ownerType + ":" + column + ":" + value
	s.hotTokenUseMu.Lock()
	defer s.hotTokenUseMu.Unlock()
	if pending, ok := s.hotTokenUses[key]; ok && now.Sub(pending.usedAt) < time.Minute {
		return pending.usedAt
	}
	if lastUsed != nil && now.Sub(*lastUsed) < time.Minute {
		return *lastUsed
	}
	if s.hotTokenUses == nil {
		s.hotTokenUses = make(map[string]pendingTokenUse)
	}
	s.hotTokenUses[key] = pendingTokenUse{ownerType: ownerType, column: column, value: value, usedAt: now}
	return now
}

func (s *SQLiteStore) FlushHotCounters(ctx context.Context) error {
	if s == nil || s.db == nil {
		return errors.New("database is unavailable")
	}
	s.hotTokenUseMu.Lock()
	pending := make(map[string]pendingTokenUse, len(s.hotTokenUses))
	for key, usage := range s.hotTokenUses {
		pending[key] = usage
	}
	s.hotTokenUseMu.Unlock()
	s.hotSessionUseMu.Lock()
	sessions := make(map[string]time.Time, len(s.hotSessionUses))
	for id, usedAt := range s.hotSessionUses {
		sessions[id] = usedAt
	}
	s.hotSessionUseMu.Unlock()
	if len(pending) == 0 && len(sessions) == 0 {
		return nil
	}
	type batch struct {
		database *instrumentedDB
		usages   []pendingTokenUse
		sessions map[string]time.Time
	}
	batches := map[*instrumentedDB]*batch{}
	addBatch := func(database *instrumentedDB) *batch {
		if batches[database] == nil {
			batches[database] = &batch{database: database, sessions: make(map[string]time.Time)}
		}
		return batches[database]
	}
	for _, usage := range pending {
		current := addBatch(s.db)
		current.usages = append(current.usages, usage)
	}
	for id, usedAt := range sessions {
		addBatch(s.server()).sessions[id] = usedAt
	}
	var flushErrors []error
	for _, current := range batches {
		if err := flushHotCounterBatch(ctx, current.database, current.usages, current.sessions); err != nil {
			flushErrors = append(flushErrors, err)
			continue
		}
		s.hotTokenUseMu.Lock()
		for _, usage := range current.usages {
			key := usage.ownerType + ":" + usage.column + ":" + usage.value
			if queued, exists := s.hotTokenUses[key]; exists && queued.usedAt.Equal(usage.usedAt) {
				delete(s.hotTokenUses, key)
			}
		}
		s.hotTokenUseMu.Unlock()
		s.hotSessionUseMu.Lock()
		for id, usedAt := range current.sessions {
			if queued, exists := s.hotSessionUses[id]; exists && queued.Equal(usedAt) {
				delete(s.hotSessionUses, id)
			}
		}
		s.hotSessionUseMu.Unlock()
	}
	return errors.Join(flushErrors...)
}

type hotCounterExecer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func flushHotCounterBatch(ctx context.Context, database *instrumentedDB, usages []pendingTokenUse, sessions map[string]time.Time) error {
	write := func(ctx context.Context, execer hotCounterExecer) error {
		for _, usage := range usages {
			query := `UPDATE tokens SET last_used_at=? WHERE owner_type=? AND ` + usage.column + `=? AND (last_used_at IS NULL OR last_used_at<=?)`
			query, args, err := database.prepare(query, []any{usage.usedAt, usage.ownerType, usage.value, usage.usedAt.Add(-time.Minute)})
			if err != nil {
				return err
			}
			if _, err := execer.ExecContext(ctx, query, args...); err != nil {
				return err
			}
		}
		for id, usedAt := range sessions {
			query, args, err := database.prepare(`UPDATE admin_sessions SET last_active=? WHERE id=? AND last_active<=?`, []any{usedAt.Unix(), id, usedAt.Add(-time.Minute).Unix()})
			if err != nil {
				return err
			}
			if _, err := execer.ExecContext(ctx, query, args...); err != nil {
				return err
			}
		}
		return nil
	}
	if database.dialect == nil {
		err := sqliteWrite(ctx, database.DB, func(tx *sql.Tx) error { return write(ctx, tx) })
		if err != nil {
			database.reportCriticalWriteFailure(err)
			return fmt.Errorf("flush SQLite hot counters: %w", err)
		}
		return nil
	}
	transactionContext, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	tx, err := database.BeginTx(transactionContext, nil)
	if err != nil {
		return err
	}
	if err := write(transactionContext, tx); err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("flush database hot counters: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit database hot counters: %w", err)
	}
	return nil
}
