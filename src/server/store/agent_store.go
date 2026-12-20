package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"
)

// ManagedAgent is a scoped remote agent and its most recent status.
type ManagedAgent struct {
	ID, Name, Scope, OwnerID, TokenID             string
	Hostname, OS, Arch, Version, Tags             string
	Status                                        string
	UptimeSeconds                                 int64
	IntervalSeconds                               int
	IPAddress                                     string
	ConnectedAt, LastSeenAt, CreatedAt, UpdatedAt time.Time
	RegistrationExpiresAt                         *time.Time
}

// AgentMetricSample stores one collection cycle, including validated custom metrics.
type AgentMetricSample struct {
	RecordedAt       time.Time       `json:"recorded_at"`
	CPUPercent       *float64        `json:"cpu_percent,omitempty"`
	MemoryPercent    *float64        `json:"memory_percent,omitempty"`
	MemoryUsedBytes  *int64          `json:"memory_used_bytes,omitempty"`
	MemoryTotalBytes *int64          `json:"memory_total_bytes,omitempty"`
	DiskPercent      *float64        `json:"disk_percent,omitempty"`
	DiskUsedBytes    *int64          `json:"disk_used_bytes,omitempty"`
	DiskTotalBytes   *int64          `json:"disk_total_bytes,omitempty"`
	NetworkRXBytes   *int64          `json:"network_rx_bytes,omitempty"`
	NetworkTXBytes   *int64          `json:"network_tx_bytes,omitempty"`
	Load1            *float64        `json:"load_1,omitempty"`
	Load5            *float64        `json:"load_5,omitempty"`
	Load15           *float64        `json:"load_15,omitempty"`
	CustomMetrics    json.RawMessage `json:"custom_metrics,omitempty"`
}

type AgentStore interface {
	CreateManagedAgent(context.Context, ManagedAgent) error
	ListManagedAgents(context.Context, string, string, time.Time) ([]ManagedAgent, error)
	GetManagedAgent(context.Context, string, string, string, time.Time) (*ManagedAgent, error)
	UpdateManagedAgent(context.Context, ManagedAgent) error
	RegisterManagedAgent(context.Context, ManagedAgent, string, time.Time) (bool, error)
	RollbackManagedAgentRegistration(context.Context, string) error
	ActivateAgentCredential(context.Context, string, string) error
	HeartbeatManagedAgent(context.Context, string, string, time.Time, string, int64, int, string) (bool, error)
	MarkStaleManagedAgentsOffline(context.Context, time.Time) ([]ManagedAgent, error)
	InsertAgentMetrics(context.Context, string, string, []AgentMetricSample) error
	ListAgentMetrics(context.Context, string, string, string, time.Time, time.Time, int, int) ([]AgentMetricSample, int, error)
	DeleteManagedAgent(context.Context, string, string, string) (bool, error)
	CleanupOrphanedManagedAgents(context.Context) (int, error)
}

func (s *SQLiteStore) migrateManagedAgents() error {
	fk := ` REFERENCES tokens(id) ON DELETE NO ACTION`
	if s.ownsServerDatabase {
		fk = ""
	}
	queries := []string{
		`CREATE TABLE IF NOT EXISTS agents (id VARCHAR(191) PRIMARY KEY, name VARCHAR(191) NOT NULL, scope VARCHAR(32) NOT NULL, owner_id VARCHAR(191), token_id BIGINT NOT NULL UNIQUE` + fk + `, hostname VARCHAR(255) NOT NULL DEFAULT '', os VARCHAR(32) NOT NULL DEFAULT '', arch VARCHAR(32) NOT NULL DEFAULT '', version VARCHAR(64) NOT NULL DEFAULT '', tags VARCHAR(4096) NOT NULL DEFAULT '[]', status VARCHAR(16) NOT NULL DEFAULT 'pending', uptime_seconds BIGINT NOT NULL DEFAULT 0, interval_seconds INTEGER NOT NULL DEFAULT 30, ip_address VARCHAR(255) NOT NULL DEFAULT '', connected_at TIMESTAMP, last_seen_at TIMESTAMP, created_at TIMESTAMP NOT NULL, updated_at TIMESTAMP NOT NULL, registration_expires_at TIMESTAMP, registered_at TIMESTAMP, UNIQUE(scope, owner_id, name))`,
		`CREATE INDEX IF NOT EXISTS idx_agents_scope_owner ON agents(scope, owner_id)`,
		`CREATE TABLE IF NOT EXISTS agent_metrics (id INTEGER PRIMARY KEY AUTOINCREMENT, agent_id VARCHAR(191) NOT NULL, cpu_percent REAL, memory_percent REAL, memory_used_bytes BIGINT, memory_total_bytes BIGINT, disk_percent REAL, disk_used_bytes BIGINT, disk_total_bytes BIGINT, network_rx_bytes BIGINT, network_tx_bytes BIGINT, load_1 REAL, load_5 REAL, load_15 REAL, custom_metrics TEXT, recorded_at TIMESTAMP NOT NULL, FOREIGN KEY(agent_id) REFERENCES agents(id) ON DELETE NO ACTION)`,
		`CREATE INDEX IF NOT EXISTS idx_agent_metrics_agent_time ON agent_metrics(agent_id, recorded_at)`,
	}
	for _, query := range queries {
		if strings.HasPrefix(strings.ToUpper(query), "CREATE INDEX") {
			if err := s.createSchemaIndex(s.server(), query); err != nil {
				return err
			}
			continue
		}
		if _, err := writeStoreExecWithTimeout(context.Background(), s.server(), 5*time.Minute, query); err != nil {
			return err
		}
	}
	return nil
}

func (s *SQLiteStore) CreateManagedAgent(ctx context.Context, a ManagedAgent) error {
	if a.ID == "" || a.Name == "" || a.TokenID == "" {
		return errors.New("agent identity is incomplete")
	}
	tokenID, err := strconv.ParseInt(a.TokenID, 10, 64)
	if err != nil || tokenID < 1 {
		return errors.New("invalid agent token reference")
	}
	var owner any
	if a.Scope != "admin" {
		owner = a.OwnerID
	}
	_, err = s.server().ExecContext(ctx, `INSERT INTO agents(id,name,scope,owner_id,token_id,hostname,os,arch,version,tags,status,uptime_seconds,interval_seconds,ip_address,connected_at,last_seen_at,created_at,updated_at,registration_expires_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,0,?,'',NULL,NULL,?,?,?)`, a.ID, a.Name, a.Scope, owner, tokenID, a.Hostname, a.OS, a.Arch, a.Version, a.Tags, "pending", a.IntervalSeconds, a.CreatedAt.UTC(), a.UpdatedAt.UTC(), a.RegistrationExpiresAt)
	return err
}

const managedAgentColumns = `id,name,scope,owner_id,token_id,hostname,os,arch,version,tags,status,uptime_seconds,interval_seconds,ip_address,connected_at,last_seen_at,created_at,updated_at,registration_expires_at`

func managedAgentOwnerID(scope, ownerID string) string {
	if scope == "admin" {
		return ""
	}
	return ownerID
}

func scanManagedAgent(row interface{ Scan(...any) error }) (*ManagedAgent, error) {
	a := &ManagedAgent{}
	var connected, lastSeen, registration sql.NullTime
	var owner sql.NullString
	err := row.Scan(&a.ID, &a.Name, &a.Scope, &owner, &a.TokenID, &a.Hostname, &a.OS, &a.Arch, &a.Version, &a.Tags, &a.Status, &a.UptimeSeconds, &a.IntervalSeconds, &a.IPAddress, &connected, &lastSeen, &a.CreatedAt, &a.UpdatedAt, &registration)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	a.OwnerID = owner.String
	if connected.Valid {
		a.ConnectedAt = connected.Time.UTC()
	}
	if lastSeen.Valid {
		a.LastSeenAt = lastSeen.Time.UTC()
	}
	if registration.Valid {
		v := registration.Time.UTC()
		a.RegistrationExpiresAt = &v
	}
	a.CreatedAt = a.CreatedAt.UTC()
	a.UpdatedAt = a.UpdatedAt.UTC()
	return a, nil
}

func (s *SQLiteStore) GetManagedAgent(ctx context.Context, scope, ownerID, id string, now time.Time) (*ManagedAgent, error) {
	ownerID = managedAgentOwnerID(scope, ownerID)
	a, err := scanManagedAgent(s.server().QueryRowContext(ctx, `SELECT `+managedAgentColumns+` FROM agents WHERE scope=? AND COALESCE(owner_id,'')=? AND (id=? OR name=?)`, scope, ownerID, id, id))
	if err == nil && a != nil {
		if a.Status != "pending" {
			if a.LastSeenAt.IsZero() || now.Sub(a.LastSeenAt) > 90*time.Second {
				a.Status = "offline"
			} else {
				a.Status = "online"
			}
		}
	}
	return a, err
}

func (s *SQLiteStore) ListManagedAgents(ctx context.Context, scope, ownerID string, now time.Time) ([]ManagedAgent, error) {
	ownerID = managedAgentOwnerID(scope, ownerID)
	rows, err := s.server().QueryContext(ctx, `SELECT `+managedAgentColumns+` FROM agents WHERE scope=? AND COALESCE(owner_id,'')=? ORDER BY name`, scope, ownerID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []ManagedAgent{}
	for rows.Next() {
		a, scanErr := scanManagedAgent(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		if a.Status != "pending" {
			if a.LastSeenAt.IsZero() || now.Sub(a.LastSeenAt) > 90*time.Second {
				a.Status = "offline"
			} else {
				a.Status = "online"
			}
		}
		out = append(out, *a)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) UpdateManagedAgent(ctx context.Context, a ManagedAgent) error {
	a.OwnerID = managedAgentOwnerID(a.Scope, a.OwnerID)
	_, err := s.server().ExecContext(ctx, `UPDATE agents SET name=?,tags=?,updated_at=? WHERE id=? AND scope=? AND COALESCE(owner_id,'')=?`, a.Name, a.Tags, time.Now().UTC(), a.ID, a.Scope, a.OwnerID)
	return err
}

// RegisterManagedAgent atomically claims a pre-issued token exactly once.
func (s *SQLiteStore) RegisterManagedAgent(ctx context.Context, a ManagedAgent, tokenID string, now time.Time) (bool, error) {
	a.OwnerID = managedAgentOwnerID(a.Scope, a.OwnerID)
	claimed := false
	err := s.WriteServer(ctx, func(tx sqlTransaction) error {
		var expires sql.NullTime
		err := tx.QueryRowContext(ctx, `SELECT registration_expires_at FROM agents WHERE id=? AND scope=? AND COALESCE(owner_id,'')=? AND token_id=? AND registered_at IS NULL`, a.ID, a.Scope, a.OwnerID, tokenID).Scan(&expires)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if expires.Valid && !expires.Time.After(now) {
			return nil
		}
		name := a.Name
		baseName := name
		for suffix := 2; ; suffix++ {
			var conflicts int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM agents WHERE scope=? AND COALESCE(owner_id,'')=? AND name=? AND id<>?`, a.Scope, a.OwnerID, name, a.ID).Scan(&conflicts); err != nil {
				return err
			}
			if conflicts == 0 {
				break
			}
			name = baseName + "-" + strconv.Itoa(suffix)
		}
		res, err := tx.ExecContext(ctx, `UPDATE agents SET name=?,hostname=?,os=?,arch=?,version=?,tags=?,status='online',ip_address=?,connected_at=?,last_seen_at=?,updated_at=?,uptime_seconds=?,interval_seconds=?,registered_at=? WHERE id=? AND token_id=? AND registered_at IS NULL`, name, a.Hostname, a.OS, a.Arch, a.Version, a.Tags, a.IPAddress, now.UTC(), now.UTC(), now.UTC(), a.UptimeSeconds, a.IntervalSeconds, now.UTC(), a.ID, tokenID)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		claimed = n == 1
		return err
	})
	return claimed, err
}

func (s *SQLiteStore) HeartbeatManagedAgent(ctx context.Context, scope, agentID string, now time.Time, ip string, uptime int64, interval int, version string) (bool, error) {
	res, err := s.server().ExecContext(ctx, `UPDATE agents SET status='online',last_seen_at=?,ip_address=?,uptime_seconds=?,interval_seconds=?,version=CASE WHEN ?='' THEN version ELSE ? END,updated_at=? WHERE id=? AND scope=? AND registered_at IS NOT NULL`, now.UTC(), ip, uptime, interval, version, version, now.UTC(), agentID, scope)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

func (s *SQLiteStore) MarkStaleManagedAgentsOffline(ctx context.Context, now time.Time) ([]ManagedAgent, error) {
	cutoff := now.UTC().Add(-90 * time.Second)
	changed := make([]ManagedAgent, 0)
	err := s.WriteServer(ctx, func(tx sqlTransaction) error {
		rows, err := tx.QueryContext(ctx, `SELECT `+managedAgentColumns+` FROM agents WHERE status='online' AND registered_at IS NOT NULL AND last_seen_at<=?`, cutoff)
		if err != nil {
			return err
		}
		candidates := make([]ManagedAgent, 0)
		for rows.Next() {
			agent, scanErr := scanManagedAgent(rows)
			if scanErr != nil {
				_ = rows.Close()
				return scanErr
			}
			if agent != nil {
				candidates = append(candidates, *agent)
			}
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, agent := range candidates {
			result, err := tx.ExecContext(ctx, `UPDATE agents SET status='offline',updated_at=? WHERE id=? AND status='online' AND registered_at IS NOT NULL AND last_seen_at<=?`, now.UTC(), agent.ID, cutoff)
			if err != nil {
				return err
			}
			count, err := result.RowsAffected()
			if err != nil {
				return err
			}
			if count == 1 {
				agent.Status = "offline"
				changed = append(changed, agent)
			}
		}
		return nil
	})
	return changed, err
}

func (s *SQLiteStore) ActivateAgentCredential(ctx context.Context, tokenID, agentID string) error {
	result, err := s.db.ExecContext(ctx, `UPDATE tokens SET expires_at=NULL,agent_id=? WHERE id=? AND scope='agent' AND agent_id=?`, agentID, tokenID, agentID)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count != 1 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *SQLiteStore) markManagedAgentOffline(ctx context.Context, tokenID string) error {
	_, err := s.server().ExecContext(ctx, `UPDATE agents SET status='offline',updated_at=? WHERE token_id=?`, time.Now().UTC(), tokenID)
	return err
}

func (s *SQLiteStore) RollbackManagedAgentRegistration(ctx context.Context, agentID string) error {
	_, err := s.server().ExecContext(ctx, `UPDATE agents SET status='pending',hostname='',os='',arch='',version='',uptime_seconds=0,ip_address='',connected_at=NULL,last_seen_at=NULL,registered_at=NULL WHERE id=?`, agentID)
	return err
}

func (s *SQLiteStore) InsertAgentMetrics(ctx context.Context, scope, agentID string, samples []AgentMetricSample) error {
	return s.WriteServer(ctx, func(tx sqlTransaction) error {
		var registered int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM agents WHERE id=? AND scope=? AND registered_at IS NOT NULL`, agentID, scope).Scan(&registered); err != nil {
			return err
		}
		if registered != 1 {
			return sql.ErrNoRows
		}
		for _, m := range samples {
			custom := string(m.CustomMetrics)
			if len(custom) == 0 {
				custom = "{}"
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO agent_metrics(agent_id,cpu_percent,memory_percent,memory_used_bytes,memory_total_bytes,disk_percent,disk_used_bytes,disk_total_bytes,network_rx_bytes,network_tx_bytes,load_1,load_5,load_15,custom_metrics,recorded_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, agentID, m.CPUPercent, m.MemoryPercent, m.MemoryUsedBytes, m.MemoryTotalBytes, m.DiskPercent, m.DiskUsedBytes, m.DiskTotalBytes, m.NetworkRXBytes, m.NetworkTXBytes, m.Load1, m.Load5, m.Load15, custom, m.RecordedAt.UTC()); err != nil {
				return err
			}
		}
		if len(samples) > 0 {
			_, err := tx.ExecContext(ctx, `UPDATE agents SET last_seen_at=?,status='online',updated_at=? WHERE id=? AND scope=?`, time.Now().UTC(), time.Now().UTC(), agentID, scope)
			return err
		}
		return nil
	})
}

func (s *SQLiteStore) ListAgentMetrics(ctx context.Context, scope, ownerID, agentID string, from, to time.Time, limit, offset int) ([]AgentMetricSample, int, error) {
	ownerID = managedAgentOwnerID(scope, ownerID)
	var count int
	err := s.server().QueryRowContext(ctx, `SELECT COUNT(*) FROM agent_metrics m JOIN agents a ON a.id=m.agent_id WHERE a.scope=? AND COALESCE(a.owner_id,'')=? AND a.id=? AND (? IS NULL OR m.recorded_at>=?) AND (? IS NULL OR m.recorded_at<=?)`, scope, ownerID, agentID, nullableTimePtr(from), nullableTimePtr(from), nullableTimePtr(to), nullableTimePtr(to)).Scan(&count)
	if err != nil {
		return nil, 0, err
	}
	rows, err := s.server().QueryContext(ctx, `SELECT m.cpu_percent,m.memory_percent,m.memory_used_bytes,m.memory_total_bytes,m.disk_percent,m.disk_used_bytes,m.disk_total_bytes,m.network_rx_bytes,m.network_tx_bytes,m.load_1,m.load_5,m.load_15,m.custom_metrics,m.recorded_at FROM agent_metrics m JOIN agents a ON a.id=m.agent_id WHERE a.scope=? AND COALESCE(a.owner_id,'')=? AND a.id=? AND (? IS NULL OR m.recorded_at>=?) AND (? IS NULL OR m.recorded_at<=?) ORDER BY m.recorded_at DESC LIMIT ? OFFSET ?`, scope, ownerID, agentID, nullableTimePtr(from), nullableTimePtr(from), nullableTimePtr(to), nullableTimePtr(to), limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = rows.Close() }()
	out := []AgentMetricSample{}
	for rows.Next() {
		var m AgentMetricSample
		var custom string
		if err := rows.Scan(&m.CPUPercent, &m.MemoryPercent, &m.MemoryUsedBytes, &m.MemoryTotalBytes, &m.DiskPercent, &m.DiskUsedBytes, &m.DiskTotalBytes, &m.NetworkRXBytes, &m.NetworkTXBytes, &m.Load1, &m.Load5, &m.Load15, &custom, &m.RecordedAt); err != nil {
			return nil, 0, err
		}
		m.RecordedAt = m.RecordedAt.UTC()
		m.CustomMetrics = json.RawMessage(custom)
		out = append(out, m)
	}
	return out, count, rows.Err()
}

func (s *SQLiteStore) DeleteManagedAgent(ctx context.Context, scope, ownerID, id string) (bool, error) {
	ownerID = managedAgentOwnerID(scope, ownerID)
	if s.server() == s.db {
		deleted := false
		err := s.WriteServer(ctx, func(tx sqlTransaction) error {
			var agentID, tokenID string
			if err := tx.QueryRowContext(ctx, `SELECT id,token_id FROM agents WHERE scope=? AND COALESCE(owner_id,'')=? AND (id=? OR name=?)`, scope, ownerID, id, id).Scan(&agentID, &tokenID); errors.Is(err, sql.ErrNoRows) {
				return nil
			} else if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM agent_metrics WHERE agent_id=?`, agentID); err != nil {
				return err
			}
			res, err := tx.ExecContext(ctx, `DELETE FROM agents WHERE id=? AND scope=? AND COALESCE(owner_id,'')=?`, agentID, scope, ownerID)
			if err != nil {
				return err
			}
			n, err := res.RowsAffected()
			if err != nil {
				return err
			}
			deleted = n == 1
			if !deleted {
				return nil
			}
			res, err = tx.ExecContext(ctx, `DELETE FROM tokens WHERE id=? AND scope='agent'`, tokenID)
			if err != nil {
				return err
			}
			n, err = res.RowsAffected()
			if err != nil {
				return err
			}
			if n != 1 {
				return sql.ErrNoRows
			}
			return nil
		})
		return deleted, err
	}
	var agentID, tokenID string
	err := s.server().QueryRowContext(ctx, `SELECT id,token_id FROM agents WHERE scope=? AND COALESCE(owner_id,'')=? AND (id=? OR name=?)`, scope, ownerID, id, id).Scan(&agentID, &tokenID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	token, err := s.readAndDeleteAgentCredential(ctx, tokenID)
	if err != nil {
		return false, err
	}
	deleted := false
	err = s.WriteServer(ctx, func(tx sqlTransaction) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM agent_metrics WHERE agent_id=?`, agentID); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM agents WHERE id=? AND scope=? AND COALESCE(owner_id,'')=?`, agentID, scope, ownerID)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		deleted = n == 1
		return err
	})
	if err != nil {
		if token != nil {
			if restoreErr := s.restoreAgentCredential(ctx, *token); restoreErr != nil {
				return false, errors.Join(err, restoreErr)
			}
		}
		return false, err
	}
	if !deleted {
		return false, nil
	}
	return true, nil
}

func (s *SQLiteStore) CleanupOrphanedManagedAgents(ctx context.Context) (int, error) {
	rows, err := s.server().QueryContext(ctx, `SELECT id,token_id FROM agents ORDER BY id`)
	if err != nil {
		return 0, err
	}
	type tokenReference struct{ agentID, tokenID string }
	var references []tokenReference
	for rows.Next() {
		var reference tokenReference
		if err := rows.Scan(&reference.agentID, &reference.tokenID); err != nil {
			_ = rows.Close()
			return 0, err
		}
		references = append(references, reference)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return 0, err
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	removed := 0
	for _, reference := range references {
		var scope, agentID string
		err := s.db.QueryRowContext(ctx, `SELECT scope,agent_id FROM tokens WHERE id=?`, reference.tokenID).Scan(&scope, &agentID)
		if err == nil && scope == "agent" && agentID == reference.agentID {
			continue
		}
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return removed, err
		}
		err = s.WriteServer(ctx, func(tx sqlTransaction) error {
			if _, err := tx.ExecContext(ctx, `DELETE FROM agent_metrics WHERE agent_id=?`, reference.agentID); err != nil {
				return err
			}
			result, err := tx.ExecContext(ctx, `DELETE FROM agents WHERE id=? AND token_id=?`, reference.agentID, reference.tokenID)
			if err != nil {
				return err
			}
			count, err := result.RowsAffected()
			if err == nil {
				removed += int(count)
			}
			return err
		})
		if err != nil {
			return removed, err
		}
	}
	return removed, nil
}

type agentCredentialSnapshot struct {
	ID                                        int64
	OwnerType                                 string
	OwnerID                                   int64
	Name, Hash, Prefix, Last4, Scope, AgentID string
	ExpiresAt, LastUsed                       sql.NullTime
	CreatedAt                                 time.Time
}

func (s *SQLiteStore) readAndDeleteAgentCredential(ctx context.Context, tokenID string) (*agentCredentialSnapshot, error) {
	token := &agentCredentialSnapshot{}
	found := false
	err := s.WriteUser(ctx, func(tx sqlTransaction) error {
		var agent sql.NullString
		err := tx.QueryRowContext(ctx, `SELECT id,owner_type,owner_id,name,token_hash,token_prefix,token_last4,scope,agent_id,expires_at,last_used_at,created_at FROM tokens WHERE id=? AND scope='agent'`, tokenID).Scan(&token.ID, &token.OwnerType, &token.OwnerID, &token.Name, &token.Hash, &token.Prefix, &token.Last4, &token.Scope, &agent, &token.ExpiresAt, &token.LastUsed, &token.CreatedAt)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		token.AgentID = agent.String
		result, err := tx.ExecContext(ctx, `DELETE FROM tokens WHERE id=? AND scope='agent'`, tokenID)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count != 1 {
			return sql.ErrNoRows
		}
		found = true
		return nil
	})
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, nil
	}
	return token, nil
}

func (s *SQLiteStore) restoreAgentCredential(ctx context.Context, token agentCredentialSnapshot) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO tokens(id,owner_type,owner_id,name,token_hash,token_prefix,token_last4,scope,agent_id,expires_at,last_used_at,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`, token.ID, token.OwnerType, token.OwnerID, token.Name, token.Hash, token.Prefix, token.Last4, token.Scope, nullableUserString(token.AgentID), token.ExpiresAt, token.LastUsed, token.CreatedAt)
	return err
}

func nullableTimePtr(value time.Time) any {
	if value.IsZero() {
		return nil
	}
	return value.UTC()
}
