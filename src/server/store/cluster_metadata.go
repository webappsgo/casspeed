package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

// ClusterMetadataStore reads version metadata used by node heartbeats.
type ClusterMetadataStore interface {
	AppSecretVersion(context.Context, string) (int, error)
}

// LearnedOriginStore persists trusted-proxy origins and their observed version.
type LearnedOriginStore interface {
	ObserveLearnedOrigin(context.Context, string, time.Time) error
	ListLearnedOrigins(context.Context) ([]string, error)
	LatestLearnedOriginsVersion(context.Context) (time.Time, error)
	DeleteExpiredLearnedOrigins(context.Context, time.Time) error
}

// LearnedOriginSchemeStore persists the scheme observed on trusted proxies.
type LearnedOriginSchemeStore interface {
	ObserveLearnedOriginScheme(context.Context, string, string, time.Time) error
	ListLearnedOriginRecords(context.Context) ([]LearnedOriginRecord, error)
}

// LearnedOriginRecord is a trusted-proxy host and its most recently observed scheme.
type LearnedOriginRecord struct {
	Host       string
	Scheme     string
	ObservedAt time.Time
}

const learnedOriginsSchema = `CREATE TABLE IF NOT EXISTS learned_origins (
	host TEXT PRIMARY KEY,
	first_seen BIGINT NOT NULL,
	observed_at BIGINT NOT NULL,
	source TEXT NOT NULL DEFAULT 'trusted_proxy'
)`

// AppSecretVersion returns the stored monotonic version for a shared secret.
func (s *SQLiteStore) AppSecretVersion(ctx context.Context, name string) (int, error) {
	if name != "installation_secret" && name != "cookie_signing_key" && name != "csrf_token_secret" {
		return 0, errors.New("unsupported cluster secret name")
	}
	var version int
	err := s.server().QueryRowContext(ctx, `SELECT version FROM app_secrets WHERE name=?`, name).Scan(&version)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return version, err
}

func (s *SQLiteStore) ObserveLearnedOrigin(ctx context.Context, host string, observedAt time.Time) error {
	return s.ObserveLearnedOriginScheme(ctx, host, "https", observedAt)
}

func (s *SQLiteStore) ObserveLearnedOriginScheme(ctx context.Context, host, scheme string, observedAt time.Time) error {
	if scheme != "http" && scheme != "https" {
		return errors.New("invalid learned origin scheme")
	}
	if _, err := s.server().ExecContext(ctx, learnedOriginsSchema); err != nil {
		return err
	}
	now := observedAt.UTC().Unix()
	source := "trusted_proxy_" + scheme
	_, err := s.server().ExecContext(ctx, `INSERT INTO learned_origins(host,first_seen,observed_at,source) VALUES(?,?,?,?) ON CONFLICT(host) DO UPDATE SET observed_at=excluded.observed_at,source=excluded.source WHERE learned_origins.observed_at < excluded.observed_at - 60 OR learned_origins.source='trusted_proxy' OR learned_origins.source<>excluded.source`, host, now, now, source)
	return err
}

func (s *SQLiteStore) ListLearnedOriginRecords(ctx context.Context) ([]LearnedOriginRecord, error) {
	if _, err := s.server().ExecContext(ctx, learnedOriginsSchema); err != nil {
		return nil, err
	}
	rows, err := s.server().QueryContext(ctx, `SELECT host,source,observed_at FROM learned_origins WHERE source IN ('trusted_proxy','trusted_proxy_http','trusted_proxy_https') ORDER BY host`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var records []LearnedOriginRecord
	for rows.Next() {
		var record LearnedOriginRecord
		var source string
		var observed int64
		if err := rows.Scan(&record.Host, &source, &observed); err != nil {
			return nil, err
		}
		record.Scheme = strings.TrimPrefix(source, "trusted_proxy_")
		if source == "trusted_proxy" || record.Scheme != "http" && record.Scheme != "https" {
			record.Scheme = "https"
		}
		record.ObservedAt = time.Unix(observed, 0).UTC()
		records = append(records, record)
	}
	return records, rows.Err()
}

func (s *SQLiteStore) ListLearnedOrigins(ctx context.Context) ([]string, error) {
	if _, err := s.server().ExecContext(ctx, learnedOriginsSchema); err != nil {
		return nil, err
	}
	rows, err := s.server().QueryContext(ctx, `SELECT host FROM learned_origins WHERE source IN ('trusted_proxy','trusted_proxy_http','trusted_proxy_https') ORDER BY host`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	origins := make([]string, 0)
	for rows.Next() {
		var host string
		if err := rows.Scan(&host); err != nil {
			return nil, err
		}
		origins = append(origins, host)
	}
	return origins, rows.Err()
}

func (s *SQLiteStore) LatestLearnedOriginsVersion(ctx context.Context) (time.Time, error) {
	if _, err := s.server().ExecContext(ctx, learnedOriginsSchema); err != nil {
		return time.Time{}, err
	}
	var observed sql.NullInt64
	err := s.server().QueryRowContext(ctx, `SELECT MAX(observed_at) FROM learned_origins WHERE source IN ('trusted_proxy','trusted_proxy_http','trusted_proxy_https')`).Scan(&observed)
	if err != nil || !observed.Valid {
		return time.Time{}, err
	}
	return time.Unix(observed.Int64, 0).UTC(), nil
}

func (s *SQLiteStore) DeleteExpiredLearnedOrigins(ctx context.Context, now time.Time) error {
	if _, err := s.server().ExecContext(ctx, learnedOriginsSchema); err != nil {
		return err
	}
	if err := deleteSQLiteRowsInBatches(ctx, s.server(), "learned_origins", `observed_at < ?`, now.UTC().AddDate(0, 0, -30).Unix()); err != nil {
		return err
	}
	return deleteSQLiteRowsInBatches(ctx, s.server(), "learned_origins", `host IN (SELECT host FROM learned_origins ORDER BY observed_at DESC LIMIT -1 OFFSET 1000)`)
}
