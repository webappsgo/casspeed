package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

var ErrSharedConfigConflict = errors.New("shared configuration revision conflict")

type SharedConfigEntry struct {
	Key       string
	Value     string
	UpdatedBy string
	Revision  int64
}

type SharedConfigStore interface {
	ListSharedConfig(context.Context) ([]SharedConfigEntry, int64, error)
	SeedSharedConfig(context.Context, map[string]string, string) (bool, error)
	CompareAndSwapSharedConfig(context.Context, string, string, int64, string) (int64, error)
}

type ClusterStateStore interface {
	GetClusterState(context.Context, string) (string, error)
	SetClusterState(context.Context, string, string, *string) error
	CompareAndSwapClusterState(context.Context, string, string, string, *string) (bool, error)
	EnsureClusterID(context.Context) (string, error)
}

type ClusterStateDeleter interface {
	DeleteClusterState(context.Context, string, string, *string) (bool, error)
}

type ClusterInitializerStore interface {
	InitializeCluster(context.Context, string, string) (string, bool, error)
}

func (s *SQLiteStore) InitializeCluster(ctx context.Context, nodeID, apiKeyHash string) (string, bool, error) {
	if strings.TrimSpace(nodeID) == "" || nodeID != strings.TrimSpace(nodeID) || len(nodeID) > 63 {
		return "", false, errors.New("cluster initializer node ID is invalid")
	}
	decodedHash, err := hex.DecodeString(apiKeyHash)
	if err != nil || len(decodedHash) != 32 || len(apiKeyHash) != 64 {
		return "", false, errors.New("cluster API key hash is invalid")
	}
	switch s.dialect.(type) {
	case postgresQueryDialect, mysqlQueryDialect, mssqlQueryDialect:
	default:
		return "", false, errors.New("atomic cluster initialization requires a shared remote database")
	}
	var randomID [12]byte
	if _, err := rand.Read(randomID[:]); err != nil {
		return "", false, fmt.Errorf("generate cluster ID: %w", err)
	}
	clusterID := "cluster_" + hex.EncodeToString(randomID[:])
	encodedID, err := json.Marshal(clusterID)
	if err != nil {
		return "", false, err
	}
	encodedPrimary, err := json.Marshal(struct {
		NodeID string `json:"node_id"`
		Epoch  int64  `json:"epoch"`
	}{NodeID: nodeID, Epoch: 1})
	if err != nil {
		return "", false, err
	}
	initialized := false
	err = writeStoreTransaction(ctx, s.server(), func(tx sqlTransaction) error {
		initialized = false
		if _, err := tx.ExecContext(ctx, `UPDATE config_meta SET version=version WHERE id=1`); err != nil {
			return err
		}
		keyColumn := sharedConfigKeyColumn(s.dialect)
		var storedID string
		err := tx.QueryRowContext(ctx, `SELECT value FROM cluster_state WHERE `+keyColumn+`=? AND node_id=''`, "cluster.id").Scan(&storedID)
		if err == nil {
			var existing string
			if err := json.Unmarshal([]byte(storedID), &existing); err != nil || !strings.HasPrefix(existing, "cluster_") {
				return errors.New("stored cluster ID is invalid")
			}
			var primary, storedHash, initializedValue string
			if err := tx.QueryRowContext(ctx, `SELECT value FROM cluster_state WHERE `+keyColumn+`=? AND node_id=''`, "cluster.primary").Scan(&primary); err != nil {
				return errors.New("stored cluster initialization is incomplete")
			}
			var primaryRecord struct {
				NodeID string `json:"node_id"`
				Epoch  int64  `json:"epoch"`
			}
			if err := json.Unmarshal([]byte(primary), &primaryRecord); err != nil || primaryRecord.NodeID == "" || primaryRecord.Epoch < 1 {
				return errors.New("stored cluster primary is invalid")
			}
			if err := tx.QueryRowContext(ctx, `SELECT value FROM cluster_state WHERE `+keyColumn+`=? AND node_id=''`, "cluster.api_key_hash").Scan(&storedHash); err != nil {
				return errors.New("stored cluster initialization is incomplete")
			}
			if err := tx.QueryRowContext(ctx, `SELECT value FROM cluster_state WHERE `+keyColumn+`=? AND node_id=''`, "cluster.api_key_initialized").Scan(&initializedValue); err != nil || initializedValue != "1" {
				return errors.New("stored cluster initialization is incomplete")
			}
			clusterID = existing
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		var partial int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM cluster_state WHERE node_id='' AND `+keyColumn+` IN (?,?,?)`, "cluster.primary", "cluster.api_key_hash", "cluster.api_key_initialized").Scan(&partial); err != nil {
			return err
		}
		if partial != 0 {
			return errors.New("stored cluster initialization is incomplete")
		}
		for _, item := range []struct{ key, value string }{
			{"cluster.id", string(encodedID)},
			{"cluster.primary", string(encodedPrimary)},
			{"cluster.api_key_hash", apiKeyHash},
			{"cluster.api_key_initialized", "1"},
		} {
			if _, err := tx.ExecContext(ctx, `INSERT INTO cluster_state(`+keyColumn+`,value,node_id,updated_at) VALUES(?,?,'',CURRENT_TIMESTAMP)`, item.key, item.value); err != nil {
				return err
			}
		}
		initialized = true
		return nil
	})
	if err != nil {
		return "", false, err
	}
	return clusterID, initialized, nil
}

func (s *SQLiteStore) migrateRemoteConfigSchema(driver string) error {
	var statements []string
	switch driver {
	case "sqlite":
		return nil
	case "postgres":
		statements = []string{
			`CREATE TABLE IF NOT EXISTS srv_cluster_nodes (id VARCHAR(255) PRIMARY KEY, hostname VARCHAR(255) NOT NULL UNIQUE, ip_address VARCHAR(255) NOT NULL DEFAULT '', public_url TEXT NOT NULL DEFAULT '', display_name VARCHAR(255) NOT NULL DEFAULT '', version VARCHAR(255) NOT NULL DEFAULT '', commit_hash VARCHAR(255) NOT NULL DEFAULT '', status VARCHAR(32) NOT NULL DEFAULT 'healthy', last_heartbeat TIMESTAMPTZ NOT NULL, joined_at TIMESTAMPTZ NOT NULL, system_info TEXT NOT NULL DEFAULT '{}', installation_secret_version BIGINT NOT NULL DEFAULT 0, server_security_encryption_key_version BIGINT NOT NULL DEFAULT 0, cookie_signing_key_version BIGINT NOT NULL DEFAULT 0, csrf_token_secret_version BIGINT NOT NULL DEFAULT 0, learned_origins_version TIMESTAMPTZ)`,
			`CREATE TABLE IF NOT EXISTS srv_cluster_join_tokens (id VARCHAR(255) PRIMARY KEY, token_hash VARCHAR(255) NOT NULL UNIQUE, created_by VARCHAR(255) NOT NULL, hostname VARCHAR(255) NOT NULL DEFAULT '', label VARCHAR(255) NOT NULL DEFAULT '', created_at TIMESTAMPTZ NOT NULL, expires_at TIMESTAMPTZ NOT NULL, used_at TIMESTAMPTZ, used_by VARCHAR(255), lockout_until TIMESTAMPTZ)`,
			`CREATE TABLE IF NOT EXISTS srv_secrets ("key" VARCHAR(255) PRIMARY KEY, value_enc TEXT NOT NULL, version BIGINT NOT NULL, updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_by VARCHAR(255) NOT NULL)`,
			`CREATE TABLE IF NOT EXISTS srv_secrets_meta (id INTEGER PRIMARY KEY CHECK (id = 1), version BIGINT NOT NULL DEFAULT 0, updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
			`INSERT INTO srv_secrets_meta(id,version) VALUES(1,0) ON CONFLICT(id) DO NOTHING`,
			`CREATE TABLE IF NOT EXISTS srv_config ("key" VARCHAR(255) PRIMARY KEY, value TEXT NOT NULL, updated_by VARCHAR(255) NOT NULL DEFAULT 'admin', updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP, revision BIGINT NOT NULL DEFAULT 1)`,
			`CREATE TABLE IF NOT EXISTS srv_config_meta (id INTEGER PRIMARY KEY CHECK (id = 1), version BIGINT NOT NULL DEFAULT 0, updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
			`CREATE TABLE IF NOT EXISTS srv_cluster_state ("key" VARCHAR(255) NOT NULL, value TEXT NOT NULL, node_id VARCHAR(255) NOT NULL DEFAULT '', updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY ("key",node_id))`,
			`UPDATE srv_cluster_state SET node_id='' WHERE node_id IS NULL`,
			`ALTER TABLE srv_cluster_state ALTER COLUMN node_id SET DEFAULT ''`,
			`ALTER TABLE srv_cluster_state ALTER COLUMN node_id SET NOT NULL`,
			`ALTER TABLE srv_config ADD COLUMN IF NOT EXISTS revision BIGINT NOT NULL DEFAULT 1`,
			`INSERT INTO srv_config_meta(id,version) VALUES(1,0) ON CONFLICT(id) DO NOTHING`,
		}
	case "mysql":
		statements = []string{
			"CREATE TABLE IF NOT EXISTS srv_cluster_nodes (id VARCHAR(255) NOT NULL PRIMARY KEY, hostname VARCHAR(255) NOT NULL UNIQUE, ip_address VARCHAR(255) NOT NULL DEFAULT '', public_url TEXT NOT NULL, display_name VARCHAR(255) NOT NULL DEFAULT '', version VARCHAR(255) NOT NULL DEFAULT '', commit_hash VARCHAR(255) NOT NULL DEFAULT '', status VARCHAR(32) NOT NULL DEFAULT 'healthy', last_heartbeat TIMESTAMP NOT NULL, joined_at TIMESTAMP NOT NULL, system_info LONGTEXT NOT NULL, installation_secret_version BIGINT NOT NULL DEFAULT 0, server_security_encryption_key_version BIGINT NOT NULL DEFAULT 0, cookie_signing_key_version BIGINT NOT NULL DEFAULT 0, csrf_token_secret_version BIGINT NOT NULL DEFAULT 0, learned_origins_version TIMESTAMP NULL)",
			"CREATE TABLE IF NOT EXISTS srv_cluster_join_tokens (id VARCHAR(255) NOT NULL PRIMARY KEY, token_hash VARCHAR(255) NOT NULL UNIQUE, created_by VARCHAR(255) NOT NULL, hostname VARCHAR(255) NOT NULL DEFAULT '', label VARCHAR(255) NOT NULL DEFAULT '', created_at TIMESTAMP NOT NULL, expires_at TIMESTAMP NOT NULL, used_at TIMESTAMP NULL, used_by VARCHAR(255) NULL, lockout_until TIMESTAMP NULL)",
			"CREATE TABLE IF NOT EXISTS srv_secrets (`key` VARCHAR(255) NOT NULL PRIMARY KEY, value_enc LONGTEXT NOT NULL, version BIGINT NOT NULL, updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6), updated_by VARCHAR(255) NOT NULL)",
			`CREATE TABLE IF NOT EXISTS srv_secrets_meta (id INTEGER NOT NULL PRIMARY KEY, version BIGINT NOT NULL DEFAULT 0, updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6), CHECK (id = 1))`,
			"CREATE TABLE IF NOT EXISTS srv_config (`key` VARCHAR(255) NOT NULL PRIMARY KEY, value LONGTEXT NOT NULL, updated_by VARCHAR(255) NOT NULL DEFAULT 'admin', updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6), revision BIGINT NOT NULL DEFAULT 1)",
			`CREATE TABLE IF NOT EXISTS srv_config_meta (id INTEGER NOT NULL PRIMARY KEY, version BIGINT NOT NULL DEFAULT 0, updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6), CHECK (id = 1))`,
			"CREATE TABLE IF NOT EXISTS srv_cluster_state (`key` VARCHAR(255) NOT NULL, value LONGTEXT NOT NULL, node_id VARCHAR(255) NOT NULL DEFAULT '', updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6), PRIMARY KEY (`key`,node_id))",
		}
	case "mssql":
		statements = []string{
			`IF OBJECT_ID(N'dbo.srv_cluster_nodes',N'U') IS NULL CREATE TABLE dbo.srv_cluster_nodes (id NVARCHAR(255) NOT NULL PRIMARY KEY, hostname NVARCHAR(255) NOT NULL UNIQUE, ip_address NVARCHAR(255) NOT NULL CONSTRAINT df_srv_cluster_nodes_ip DEFAULT N'', public_url NVARCHAR(MAX) NOT NULL, display_name NVARCHAR(255) NOT NULL CONSTRAINT df_srv_cluster_nodes_name DEFAULT N'', version NVARCHAR(255) NOT NULL CONSTRAINT df_srv_cluster_nodes_version DEFAULT N'', commit_hash NVARCHAR(255) NOT NULL CONSTRAINT df_srv_cluster_nodes_commit DEFAULT N'', status NVARCHAR(32) NOT NULL CONSTRAINT df_srv_cluster_nodes_status DEFAULT N'healthy', last_heartbeat DATETIME2 NOT NULL, joined_at DATETIME2 NOT NULL, system_info NVARCHAR(MAX) NOT NULL, installation_secret_version BIGINT NOT NULL CONSTRAINT df_srv_cluster_nodes_install DEFAULT 0, server_security_encryption_key_version BIGINT NOT NULL CONSTRAINT df_srv_cluster_nodes_encryption DEFAULT 0, cookie_signing_key_version BIGINT NOT NULL CONSTRAINT df_srv_cluster_nodes_cookie DEFAULT 0, csrf_token_secret_version BIGINT NOT NULL CONSTRAINT df_srv_cluster_nodes_csrf DEFAULT 0, learned_origins_version DATETIME2 NULL)`,
			`IF OBJECT_ID(N'dbo.srv_cluster_join_tokens',N'U') IS NULL CREATE TABLE dbo.srv_cluster_join_tokens (id NVARCHAR(255) NOT NULL PRIMARY KEY, token_hash NVARCHAR(255) NOT NULL UNIQUE, created_by NVARCHAR(255) NOT NULL, hostname NVARCHAR(255) NOT NULL CONSTRAINT df_srv_cluster_join_hostname DEFAULT N'', label NVARCHAR(255) NOT NULL CONSTRAINT df_srv_cluster_join_label DEFAULT N'', created_at DATETIME2 NOT NULL, expires_at DATETIME2 NOT NULL, used_at DATETIME2 NULL, used_by NVARCHAR(255) NULL, lockout_until DATETIME2 NULL)`,
			`IF OBJECT_ID(N'dbo.srv_secrets',N'U') IS NULL CREATE TABLE dbo.srv_secrets ([key] NVARCHAR(255) NOT NULL PRIMARY KEY, value_enc NVARCHAR(MAX) NOT NULL, version BIGINT NOT NULL, updated_at DATETIME2 NOT NULL CONSTRAINT df_srv_secrets_updated_at DEFAULT SYSUTCDATETIME(), updated_by NVARCHAR(255) NOT NULL)`,
			`IF OBJECT_ID(N'dbo.srv_secrets_meta',N'U') IS NULL CREATE TABLE dbo.srv_secrets_meta (id INT NOT NULL PRIMARY KEY CONSTRAINT ck_srv_secrets_meta_id CHECK (id = 1), version BIGINT NOT NULL CONSTRAINT df_srv_secrets_meta_version DEFAULT 0, updated_at DATETIME2 NOT NULL CONSTRAINT df_srv_secrets_meta_updated_at DEFAULT SYSUTCDATETIME())`,
			`IF NOT EXISTS (SELECT 1 FROM dbo.srv_secrets_meta WHERE id=1) INSERT INTO dbo.srv_secrets_meta(id,version) VALUES(1,0)`,
			`IF OBJECT_ID(N'dbo.srv_config',N'U') IS NULL CREATE TABLE dbo.srv_config ([key] NVARCHAR(255) NOT NULL PRIMARY KEY, value NVARCHAR(MAX) NOT NULL, updated_by NVARCHAR(255) NOT NULL CONSTRAINT df_srv_config_updated_by DEFAULT N'admin', updated_at DATETIME2 NOT NULL CONSTRAINT df_srv_config_updated_at DEFAULT SYSUTCDATETIME(), revision BIGINT NOT NULL CONSTRAINT df_srv_config_revision DEFAULT 1)`,
			`IF OBJECT_ID(N'dbo.srv_config_meta',N'U') IS NULL CREATE TABLE dbo.srv_config_meta (id INT NOT NULL PRIMARY KEY CONSTRAINT ck_srv_config_meta_id CHECK (id = 1), version BIGINT NOT NULL CONSTRAINT df_srv_config_meta_version DEFAULT 0, updated_at DATETIME2 NOT NULL CONSTRAINT df_srv_config_meta_updated_at DEFAULT SYSUTCDATETIME())`,
			`IF OBJECT_ID(N'dbo.srv_cluster_state',N'U') IS NULL CREATE TABLE dbo.srv_cluster_state ([key] NVARCHAR(255) NOT NULL, value NVARCHAR(MAX) NOT NULL, node_id NVARCHAR(255) NOT NULL CONSTRAINT df_srv_cluster_state_node DEFAULT N'', updated_at DATETIME2 NOT NULL CONSTRAINT df_srv_cluster_state_updated_at DEFAULT SYSUTCDATETIME(), CONSTRAINT pk_srv_cluster_state PRIMARY KEY ([key],node_id))`,
		}
	default:
		return fmt.Errorf("unsupported shared config database driver %q", driver)
	}
	for _, statement := range statements {
		database := s.db
		if driver == "sqlite" {
			database = s.server()
		}
		if _, err := database.Exec(statement); err != nil {
			prepared, _, prepareErr := database.prepare(statement, nil)
			if prepareErr != nil {
				return fmt.Errorf("prepare shared configuration schema statement %q: %w", statement, prepareErr)
			}
			return fmt.Errorf("migrate shared configuration schema statement %q (prepared %q): %w", statement, prepared, err)
		}
	}
	if driver == "mysql" {
		if _, err := s.db.Exec(`INSERT IGNORE INTO srv_secrets_meta(id,version) VALUES(1,0)`); err != nil {
			return fmt.Errorf("initialize cluster secrets metadata: %w", err)
		}
	}
	if driver == "mssql" {
		if _, err := s.db.Exec(`IF NOT EXISTS (SELECT 1 FROM dbo.srv_secrets_meta WHERE id=1) INSERT INTO dbo.srv_secrets_meta(id,version) VALUES(1,0)`); err != nil {
			return fmt.Errorf("initialize cluster secrets metadata: %w", err)
		}
	}
	if driver == "mysql" {
		var exists int
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name='srv_config' AND column_name='revision'`).Scan(&exists); err != nil {
			return fmt.Errorf("inspect shared config revision column: %w", err)
		}
		if exists == 0 {
			if _, err := s.db.Exec(`ALTER TABLE srv_config ADD COLUMN revision BIGINT NOT NULL DEFAULT 1`); err != nil {
				return fmt.Errorf("add shared config revision column: %w", err)
			}
		}
		if _, err := s.db.Exec(`INSERT IGNORE INTO srv_config_meta(id,version) VALUES(1,0)`); err != nil {
			return fmt.Errorf("initialize shared config metadata: %w", err)
		}
	}
	if driver == "mssql" {
		if _, err := s.db.Exec(`IF COL_LENGTH(N'dbo.srv_config',N'revision') IS NULL ALTER TABLE dbo.srv_config ADD revision BIGINT NOT NULL CONSTRAINT df_srv_config_revision_migration DEFAULT 1`); err != nil {
			return fmt.Errorf("add shared config revision column: %w", err)
		}
		if _, err := s.db.Exec(`IF NOT EXISTS (SELECT 1 FROM dbo.srv_config_meta WHERE id=1) INSERT INTO dbo.srv_config_meta(id,version) VALUES(1,0)`); err != nil {
			return fmt.Errorf("initialize shared config metadata: %w", err)
		}
	}
	if driver != "sqlite" {
		if err := s.migrateClusterStatePrimaryKey(driver); err != nil {
			return err
		}
	}
	return nil
}

func (s *SQLiteStore) migrateClusterStatePrimaryKey(driver string) error {
	if driver == "postgres" {
		var constraintName, columns string
		err := s.db.QueryRow(`SELECT c.conname, COALESCE((SELECT string_agg(a.attname, ',' ORDER BY k.ordinality) FROM unnest(c.conkey) WITH ORDINALITY AS k(attnum,ordinality) JOIN pg_attribute a ON a.attrelid=c.conrelid AND a.attnum=k.attnum),'') FROM pg_constraint c WHERE c.conrelid='srv_cluster_state'::regclass AND c.contype='p'`).Scan(&constraintName, &columns)
		if errors.Is(err, sql.ErrNoRows) {
			constraintName = ""
		} else if err != nil {
			return fmt.Errorf("inspect PostgreSQL cluster state primary key: %w", err)
		}
		if columns == "key,node_id" {
			return nil
		}
		if constraintName != "" {
			quoted := `"` + strings.ReplaceAll(constraintName, `"`, `""`) + `"`
			if _, err := s.db.Exec(`ALTER TABLE srv_cluster_state DROP CONSTRAINT ` + quoted); err != nil {
				return fmt.Errorf("replace PostgreSQL cluster state primary key: %w", err)
			}
		}
		if _, err := s.db.Exec(`ALTER TABLE srv_cluster_state ADD CONSTRAINT pk_srv_cluster_state PRIMARY KEY ("key",node_id)`); err != nil {
			return fmt.Errorf("create PostgreSQL cluster state primary key: %w", err)
		}
		return nil
	}
	if driver == "mysql" {
		var columns sql.NullString
		if err := s.db.QueryRow(`SELECT GROUP_CONCAT(COLUMN_NAME ORDER BY ORDINAL_POSITION SEPARATOR ',') FROM information_schema.KEY_COLUMN_USAGE WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='srv_cluster_state' AND CONSTRAINT_NAME='PRIMARY'`).Scan(&columns); err != nil {
			return fmt.Errorf("inspect MySQL cluster state primary key: %w", err)
		}
		if columns.Valid && columns.String == "key,node_id" {
			return nil
		}
		if columns.Valid && columns.String != "" {
			if _, err := s.db.Exec("ALTER TABLE srv_cluster_state DROP PRIMARY KEY"); err != nil {
				return fmt.Errorf("replace MySQL cluster state primary key: %w", err)
			}
		}
		if _, err := s.db.Exec("UPDATE srv_cluster_state SET node_id='' WHERE node_id IS NULL"); err != nil {
			return fmt.Errorf("normalize MySQL cluster state node IDs: %w", err)
		}
		if _, err := s.db.Exec("ALTER TABLE srv_cluster_state MODIFY node_id VARCHAR(255) NOT NULL DEFAULT ''"); err != nil {
			return fmt.Errorf("require MySQL cluster state node ID: %w", err)
		}
		if _, err := s.db.Exec("ALTER TABLE srv_cluster_state ADD PRIMARY KEY (`key`,node_id)"); err != nil {
			return fmt.Errorf("create MySQL cluster state primary key: %w", err)
		}
		return nil
	}
	if driver == "mssql" {
		if _, err := s.db.Exec(`UPDATE dbo.srv_cluster_state SET node_id=N'' WHERE node_id IS NULL`); err != nil {
			return fmt.Errorf("normalize MSSQL cluster state node IDs: %w", err)
		}
		if _, err := s.db.Exec(`IF NOT EXISTS (SELECT 1 FROM sys.default_constraints dc JOIN sys.columns c ON c.default_object_id=dc.object_id JOIN sys.tables t ON t.object_id=c.object_id JOIN sys.schemas sc ON sc.schema_id=t.schema_id WHERE sc.name=N'dbo' AND t.name=N'srv_cluster_state' AND c.name=N'node_id') ALTER TABLE dbo.srv_cluster_state ADD CONSTRAINT df_srv_cluster_state_node DEFAULT N'' FOR node_id`); err != nil {
			return fmt.Errorf("set MSSQL cluster state node ID default: %w", err)
		}
		if _, err := s.db.Exec(`ALTER TABLE dbo.srv_cluster_state ALTER COLUMN node_id NVARCHAR(255) NOT NULL`); err != nil {
			return fmt.Errorf("require MSSQL cluster state node ID: %w", err)
		}
		var constraintName, columns string
		err := s.db.QueryRow(`SELECT kc.name, COALESCE((SELECT STRING_AGG(c.name, ',') WITHIN GROUP (ORDER BY ic.key_ordinal) FROM sys.index_columns ic JOIN sys.columns c ON c.object_id=ic.object_id AND c.column_id=ic.column_id WHERE ic.object_id=kc.parent_object_id AND ic.index_id=kc.unique_index_id AND ic.key_ordinal>0),'') FROM sys.key_constraints kc JOIN sys.tables t ON t.object_id=kc.parent_object_id JOIN sys.schemas sc ON sc.schema_id=t.schema_id WHERE kc.type='PK' AND sc.name=N'dbo' AND t.name=N'srv_cluster_state'`).Scan(&constraintName, &columns)
		if errors.Is(err, sql.ErrNoRows) {
			constraintName = ""
		} else if err != nil {
			return fmt.Errorf("inspect MSSQL cluster state primary key: %w", err)
		}
		if columns == "key,node_id" {
			return nil
		}
		if constraintName != "" {
			quoted := `[` + strings.ReplaceAll(constraintName, `]`, `]]`) + `]`
			if _, err := s.db.Exec(`ALTER TABLE dbo.srv_cluster_state DROP CONSTRAINT ` + quoted); err != nil {
				return fmt.Errorf("replace MSSQL cluster state primary key: %w", err)
			}
		}
		if _, err := s.db.Exec(`ALTER TABLE dbo.srv_cluster_state ADD CONSTRAINT pk_srv_cluster_state PRIMARY KEY ([key],node_id)`); err != nil {
			return fmt.Errorf("create MSSQL cluster state primary key: %w", err)
		}
		return nil
	}
	return fmt.Errorf("unsupported shared config database driver %q", driver)
}

func (s *SQLiteStore) ListSharedConfig(ctx context.Context) ([]SharedConfigEntry, int64, error) {
	keyColumn := sharedConfigKeyColumn(s.dialect)
	entries := make([]SharedConfigEntry, 0)
	var version int64
	err := s.ReadServer(ctx, func(reader ReadQuerier) error {
		rows, err := reader.QueryContext(ctx, `SELECT `+keyColumn+`,value,updated_by,revision FROM config ORDER BY `+keyColumn)
		if err != nil {
			return err
		}
		for rows.Next() {
			var entry SharedConfigEntry
			if err := rows.Scan(&entry.Key, &entry.Value, &entry.UpdatedBy, &entry.Revision); err != nil {
				_ = rows.Close()
				return err
			}
			entries = append(entries, entry)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		return reader.QueryRowContext(ctx, `SELECT version FROM config_meta WHERE id=1`).Scan(&version)
	})
	if err != nil {
		return nil, 0, err
	}
	return entries, version, nil
}

func (s *SQLiteStore) SeedSharedConfig(ctx context.Context, values map[string]string, updatedBy string) (bool, error) {
	if s.db.isMSSQL() {
		return s.seedSharedConfigMSSQL(ctx, values, updatedBy)
	}
	if s.db.isMySQL() {
		return s.seedSharedConfigMySQL(ctx, values, updatedBy)
	}
	keyColumn := sharedConfigKeyColumn(s.dialect)
	seeded := false
	err := writeStoreTransaction(ctx, s.server(), func(tx sqlTransaction) error {
		if s.db.isPostgres() {
			if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext('casspeed:srv_config:init'))`); err != nil {
				return fmt.Errorf("acquire PostgreSQL shared config initialization lock: %w", err)
			}
		}
		var err error
		seeded, err = seedSharedConfigTransaction(ctx, tx, keyColumn, values, updatedBy)
		return err
	})
	return seeded, err
}

func seedSharedConfigTransaction(ctx context.Context, tx sqlTransaction, keyColumn string, values map[string]string, updatedBy string) (bool, error) {
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM config`).Scan(&count); err != nil {
		return false, err
	}
	var version int64
	if err := tx.QueryRowContext(ctx, `SELECT version FROM config_meta WHERE id=1`).Scan(&version); err != nil {
		return false, err
	}
	if count != 0 || version != 0 {
		return false, nil
	}
	for key, value := range values {
		if _, err := tx.ExecContext(ctx, `INSERT INTO config(`+keyColumn+`,value,updated_by,revision) VALUES(?,?,?,1)`, key, value, updatedBy); err != nil {
			return false, err
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE config_meta SET version=version+1,updated_at=CURRENT_TIMESTAMP WHERE id=1`); err != nil {
		return false, err
	}
	return true, nil
}

func (s *SQLiteStore) seedSharedConfigMySQL(ctx context.Context, values map[string]string, updatedBy string) (bool, error) {
	connection, err := s.db.Conn(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = connection.Close() }()
	var acquired sql.NullInt64
	if err := connection.QueryRowContext(ctx, `SELECT GET_LOCK(?, 30)`, `casspeed:srv_config:init`).Scan(&acquired); err != nil {
		return false, fmt.Errorf("acquire MySQL shared config initialization lock: %w", err)
	}
	if !acquired.Valid || acquired.Int64 != 1 {
		return false, errors.New("acquire MySQL shared config initialization lock: GET_LOCK timed out")
	}
	defer func() {
		_, _ = connection.ExecContext(context.Background(), `SELECT RELEASE_LOCK(?)`, `casspeed:srv_config:init`)
	}()
	tx, err := connection.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	wrapped := &instrumentedTx{Tx: tx, database: s.db}
	seeded, err := seedSharedConfigTransaction(ctx, wrapped, sharedConfigKeyColumn(s.dialect), values, updatedBy)
	if err != nil {
		return false, errors.Join(err, wrapped.Rollback())
	}
	if err := wrapped.Commit(); err != nil {
		return false, err
	}
	return seeded, nil
}

func (s *SQLiteStore) seedSharedConfigMSSQL(ctx context.Context, values map[string]string, updatedBy string) (bool, error) {
	connection, err := s.db.Conn(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = connection.Close() }()
	var lockResult int
	if err := connection.QueryRowContext(ctx, `DECLARE @result INT; EXEC @result = sys.sp_getapplock @Resource = N'casspeed:srv_config:init', @LockMode = N'Exclusive', @LockOwner = N'Session', @LockTimeout = 30000; SELECT @result`).Scan(&lockResult); err != nil {
		return false, fmt.Errorf("acquire MSSQL shared config initialization lock: %w", err)
	}
	if lockResult < 0 {
		return false, fmt.Errorf("acquire MSSQL shared config initialization lock: sp_getapplock returned %d", lockResult)
	}
	defer func() {
		_, _ = connection.ExecContext(context.Background(), `EXEC sys.sp_releaseapplock @Resource = N'casspeed:srv_config:init', @LockOwner = N'Session'`)
	}()
	tx, err := connection.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	wrapped := &instrumentedTx{Tx: tx, database: s.db}
	rollback := func(err error) (bool, error) {
		_ = wrapped.Rollback()
		return false, err
	}
	if _, err := wrapped.ExecContext(ctx, `UPDATE srv_config_meta SET version=version WHERE id=1`); err != nil {
		return rollback(err)
	}
	var count int
	if err := wrapped.QueryRowContext(ctx, `SELECT COUNT(*) FROM srv_config`).Scan(&count); err != nil {
		return rollback(err)
	}
	var version int64
	if err := wrapped.QueryRowContext(ctx, `SELECT version FROM srv_config_meta WHERE id=1`).Scan(&version); err != nil {
		return rollback(err)
	}
	if count != 0 || version != 0 {
		if err := wrapped.Commit(); err != nil {
			return false, err
		}
		return false, nil
	}
	for key, value := range values {
		if _, err := wrapped.ExecContext(ctx, `INSERT INTO srv_config([key],value,updated_by,revision) VALUES(?,?,?,1)`, key, value, updatedBy); err != nil {
			return rollback(err)
		}
	}
	if _, err := wrapped.ExecContext(ctx, `UPDATE srv_config_meta SET version=version+1,updated_at=SYSUTCDATETIME() WHERE id=1`); err != nil {
		return rollback(err)
	}
	if err := wrapped.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

func (s *SQLiteStore) CompareAndSwapSharedConfig(ctx context.Context, key, value string, expectedRevision int64, updatedBy string) (int64, error) {
	keyColumn := sharedConfigKeyColumn(s.dialect)
	var revision int64
	err := writeStoreTransaction(ctx, s.server(), func(tx sqlTransaction) error {
		revision = 0
		if expectedRevision == 0 {
			result, err := tx.ExecContext(ctx, `INSERT INTO config(`+keyColumn+`,value,updated_by,revision) SELECT ?,?,?,1 WHERE NOT EXISTS (SELECT 1 FROM config WHERE `+keyColumn+`=?)`, key, value, updatedBy, key)
			if err != nil {
				return err
			}
			changed, err := result.RowsAffected()
			if err != nil || changed != 1 {
				return ErrSharedConfigConflict
			}
			revision = 1
		} else {
			result, err := tx.ExecContext(ctx, `UPDATE config SET value=?,updated_by=?,updated_at=CURRENT_TIMESTAMP,revision=revision+1 WHERE `+keyColumn+`=? AND revision=?`, value, updatedBy, key, expectedRevision)
			if err != nil {
				return err
			}
			changed, err := result.RowsAffected()
			if err != nil || changed != 1 {
				return ErrSharedConfigConflict
			}
			revision = expectedRevision + 1
		}
		if _, err := tx.ExecContext(ctx, `UPDATE config_meta SET version=version+1,updated_at=CURRENT_TIMESTAMP WHERE id=1`); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return revision, nil
}

var _ SharedConfigStore = (*SQLiteStore)(nil)

func sharedConfigKeyColumn(dialect queryDialect) string {
	switch dialect.(type) {
	case mysqlQueryDialect:
		return "`key`"
	case mssqlQueryDialect:
		return "[key]"
	default:
		return `"key"`
	}
}

func (s *SQLiteStore) GetClusterState(ctx context.Context, key string) (string, error) {
	return s.getClusterState(ctx, key, "")
}

func (s *SQLiteStore) getClusterState(ctx context.Context, key, nodeID string) (string, error) {
	var value string
	err := s.server().QueryRowContext(ctx, `SELECT value FROM cluster_state WHERE `+sharedConfigKeyColumn(s.dialect)+`=? AND node_id=?`, key, nodeID).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return value, err
}

func (s *SQLiteStore) SetClusterState(ctx context.Context, key, value string, nodeID *string) error {
	existingNode := ""
	if nodeID != nil {
		existingNode = *nodeID
	}
	keyColumn := sharedConfigKeyColumn(s.dialect)
	return writeStoreTransaction(ctx, s.server(), func(tx sqlTransaction) error {
		updated, err := tx.ExecContext(ctx, `UPDATE cluster_state SET value=?,updated_at=CURRENT_TIMESTAMP WHERE `+keyColumn+`=? AND node_id=?`, value, key, existingNode)
		if err != nil {
			return err
		}
		count, err := updated.RowsAffected()
		if err != nil {
			return err
		}
		if count == 0 {
			_, err = tx.ExecContext(ctx, `INSERT INTO cluster_state(`+keyColumn+`,value,node_id,updated_at) VALUES(?,?,?,CURRENT_TIMESTAMP)`, key, value, existingNode)
		}
		return err
	})
}

// CompareAndSwapClusterState atomically replaces a shared state value only
// when its current value matches expected. An empty expected value means the
// key must not exist yet.
func (s *SQLiteStore) CompareAndSwapClusterState(ctx context.Context, key, expected, value string, nodeID *string) (bool, error) {
	if strings.TrimSpace(key) == "" {
		return false, errors.New("cluster state key is required")
	}
	existingNode := ""
	if nodeID != nil {
		existingNode = *nodeID
	}
	keyColumn := sharedConfigKeyColumn(s.dialect)
	updatedState := false
	err := writeStoreTransaction(ctx, s.server(), func(tx sqlTransaction) error {
		updatedState = false
		updated, err := tx.ExecContext(ctx, `UPDATE cluster_state SET value=?,updated_at=CURRENT_TIMESTAMP WHERE `+keyColumn+`=? AND node_id=? AND value=?`, value, key, existingNode, expected)
		if err != nil {
			return err
		}
		count, err := updated.RowsAffected()
		if err != nil {
			return err
		}
		if count == 0 && expected == "" {
			if _, err := tx.ExecContext(ctx, `INSERT INTO cluster_state(`+keyColumn+`,value,node_id,updated_at) VALUES(?,?,?,CURRENT_TIMESTAMP)`, key, value, existingNode); err != nil {
				return err
			}
			count = 1
		}
		updatedState = count != 0
		return nil
	})
	if err != nil {
		if current, readErr := s.getClusterState(ctx, key, existingNode); readErr == nil && current == value {
			return true, nil
		}
		if expected == "" {
			if current, readErr := s.getClusterState(ctx, key, existingNode); readErr == nil && current != expected {
				return false, nil
			}
		}
		return false, err
	}
	return updatedState, nil
}

// DeleteClusterState removes one global or node-scoped state value conditionally.
func (s *SQLiteStore) DeleteClusterState(ctx context.Context, key, expected string, nodeID *string) (bool, error) {
	if strings.TrimSpace(key) == "" {
		return false, errors.New("cluster state key is required")
	}
	existingNode := ""
	if nodeID != nil {
		existingNode = *nodeID
	}
	deleted := false
	keyColumn := sharedConfigKeyColumn(s.dialect)
	err := writeStoreTransaction(ctx, s.server(), func(tx sqlTransaction) error {
		result, err := tx.ExecContext(ctx, `DELETE FROM cluster_state WHERE `+keyColumn+`=? AND node_id=? AND value=?`, key, existingNode, expected)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		deleted = count == 1
		return err
	})
	return deleted, err
}

func (s *SQLiteStore) EnsureClusterID(ctx context.Context) (string, error) {
	keyColumn := sharedConfigKeyColumn(s.dialect)
	var randomID [12]byte
	if _, err := rand.Read(randomID[:]); err != nil {
		return "", fmt.Errorf("generate cluster ID: %w", err)
	}
	clusterID := "cluster_" + hex.EncodeToString(randomID[:])
	encodedID, err := json.Marshal(clusterID)
	if err != nil {
		return "", err
	}
	result := clusterID
	err = writeStoreTransaction(ctx, s.server(), func(tx sqlTransaction) error {
		result = ""
		if _, err := tx.ExecContext(ctx, `UPDATE config_meta SET version=version WHERE id=1`); err != nil {
			return err
		}
		var encoded string
		err := tx.QueryRowContext(ctx, `SELECT value FROM cluster_state WHERE `+keyColumn+`=? AND node_id=''`, "cluster.id").Scan(&encoded)
		if err == nil {
			if err := json.Unmarshal([]byte(encoded), &result); err != nil || result == "" {
				return errors.New("stored cluster ID is invalid")
			}
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		result = clusterID
		_, err = tx.ExecContext(ctx, `INSERT INTO cluster_state(`+keyColumn+`,value,node_id,updated_at) VALUES(?,?,'',CURRENT_TIMESTAMP)`, "cluster.id", string(encodedID))
		return err
	})
	return result, err
}

var _ ClusterStateStore = (*SQLiteStore)(nil)
