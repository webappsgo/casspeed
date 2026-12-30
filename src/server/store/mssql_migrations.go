package store

import (
	"context"
	"fmt"
	"regexp"
	"strings"
)

var (
	mssqlTableExistsPattern      = regexp.MustCompile(`(?i)^\s*IF\s+OBJECT_ID\(N'dbo\.([a-z_][a-z0-9_]*)',\s*N'U'\)\s+IS\s+NULL\s+CREATE\s+TABLE\s+dbo\.`)
	mssqlIndexExistsPattern      = regexp.MustCompile(`(?i)^\s*IF\s+NOT\s+EXISTS\s+\(SELECT\s+1\s+FROM\s+sys\.indexes\s+WHERE\s+name\s*=\s*N'([a-z_][a-z0-9_]*)'\s+AND\s+object_id\s*=\s*OBJECT_ID\(N'dbo\.([a-z_][a-z0-9_]*)'\)\)\s+CREATE\s+(?:UNIQUE\s+)?INDEX`)
	mssqlColumnTablePattern      = regexp.MustCompile(`(?i)CREATE\s+TABLE\s+dbo\.([a-z_][a-z0-9_]*)\s*\(`)
	mssqlColumnDefinitionPattern = regexp.MustCompile(`(?i)\bTEXT\s+NOT\s+NULL\s+DEFAULT\s+`)
)

func mssqlStatementLabel(statement string) string {
	fields := strings.Fields(statement)
	if len(fields) > 5 {
		return strings.Join(fields[:5], " ")
	}
	return strings.Join(fields, " ")
}

func (s *SQLiteStore) migrateMSSQL(schema string) error {
	var tables, indexes, others []string
	for _, statement := range strings.Split(schema, ";") {
		statement = strings.TrimSpace(statement)
		if statement == "" {
			continue
		}
		prepared, _, err := (mssqlQueryDialect{}).prepare(statement, nil)
		if err != nil {
			return err
		}
		switch {
		case mssqlTableExistsPattern.MatchString(prepared):
			tables = append(tables, mssqlSchemaTypes(prepared))
		case mssqlIndexExistsPattern.MatchString(prepared):
			indexes = append(indexes, prepared)
		default:
			others = append(others, prepared)
		}
	}
	if err := migrateMSSQLTableNames(s.db); err != nil {
		return err
	}
	for _, statement := range tables {
		if _, err := s.db.ExecContext(context.Background(), statement); err != nil {
			return fmt.Errorf("create SQL Server table from %q: %w", mssqlStatementLabel(statement), err)
		}
	}
	for _, statement := range tables {
		if err := ensureMSSQLColumns(s.db, statement); err != nil {
			return err
		}
	}
	if err := migrateMSSQLAppSecretTimestamps(context.Background(), s.db); err != nil {
		return err
	}
	for _, role := range builtInUserRoles {
		permissions, err := marshalRolePermissions(role.Permissions)
		if err != nil {
			return err
		}
		query := `SET IDENTITY_INSERT dbo.usr_server_roles ON;
BEGIN TRY
  IF NOT EXISTS (SELECT 1 FROM dbo.usr_server_roles WHERE id=?) INSERT INTO dbo.usr_server_roles(id,name,permissions_json,builtin) VALUES(?,?,?,1);
  SET IDENTITY_INSERT dbo.usr_server_roles OFF;
END TRY
BEGIN CATCH
  SET IDENTITY_INSERT dbo.usr_server_roles OFF;
  THROW;
END CATCH`
		if _, err := s.db.ExecContext(context.Background(), query, role.ID, role.ID, role.Name, permissions); err != nil {
			return fmt.Errorf("seed SQL Server built-in role %q: %w", role.Name, err)
		}
	}
	if _, err := s.db.ExecContext(context.Background(), `UPDATE dbo.usr_users SET role_id=(SELECT id FROM dbo.usr_server_roles WHERE name=usr_users.role) WHERE role_id IS NULL`); err != nil {
		return fmt.Errorf("backfill SQL Server user role identifiers: %w", err)
	}
	if _, err := s.db.ExecContext(context.Background(), `ALTER TABLE dbo.usr_users ALTER COLUMN role_id BIGINT NOT NULL`); err != nil {
		return fmt.Errorf("require SQL Server user role identifiers: %w", err)
	}
	if err := migrateRemoteSessionTokenHashesAtomically(s.db); err != nil {
		return fmt.Errorf("migrate SQL Server session token identifiers: %w", err)
	}
	if err := migrateRemoteHistoricalCredentials(s.db, mssqlQueryDialect{}); err != nil {
		return fmt.Errorf("migrate SQL Server historical credentials: %w", err)
	}
	if err := migrateRemoteLegacyTokens(s.db, mssqlQueryDialect{}); err != nil {
		return fmt.Errorf("migrate SQL Server historical API tokens: %w", err)
	}
	if err := s.migrateMSSQLRecoveryKeys(); err != nil {
		return fmt.Errorf("migrate SQL Server shared recovery keys: %w", err)
	}
	for _, statement := range indexes {
		if _, err := s.db.ExecContext(context.Background(), statement); err != nil {
			return fmt.Errorf("create SQL Server index from %q: %w", mssqlStatementLabel(statement), err)
		}
	}
	pendingHostnameIndex, _, err := (mssqlQueryDialect{}).prepare(`CREATE UNIQUE INDEX IF NOT EXISTS idx_cluster_join_tokens_hostname_active ON cluster_join_tokens(hostname) WHERE used_at IS NULL`, nil)
	if err != nil {
		return err
	}
	if _, err := s.db.ExecContext(context.Background(), pendingHostnameIndex); err != nil {
		return fmt.Errorf("create SQL Server pending join-host index: %w", err)
	}
	for _, statement := range others {
		if strings.Contains(strings.ToUpper(statement), "CREATE TRIGGER") {
			continue
		}
		if _, err := s.db.ExecContext(context.Background(), statement); err != nil {
			return fmt.Errorf("apply SQL Server schema statement %q: %w", mssqlStatementLabel(statement), err)
		}
	}
	return nil
}

func mssqlSchemaTypes(statement string) string {
	statement = regexp.MustCompile(`(?i)\bINTEGER\b`).ReplaceAllString(statement, "BIGINT")
	statement = regexp.MustCompile(`(?i)\b(owner_type|user_type|breach_id|preference_key|name|node_id|provider_kind|provider_name|status|set_id|fingerprint|request_id|occurred_at|account_kind|account_id|kind)\s+TEXT\b`).ReplaceAllString(statement, "$1 NVARCHAR(191)")
	statement = mssqlColumnDefinitionPattern.ReplaceAllString(statement, "NVARCHAR(255) NOT NULL DEFAULT ")
	statement = regexp.MustCompile(`(?i)\bTEXT\s+DEFAULT\s+`).ReplaceAllString(statement, "NVARCHAR(255) DEFAULT ")
	return regexp.MustCompile(`(?i)\bTEXT\b`).ReplaceAllString(statement, "NVARCHAR(MAX)")
}

func ensureMSSQLColumns(database mysqlMigrationExecutor, statement string) error {
	match := mssqlColumnTablePattern.FindStringSubmatch(statement)
	if len(match) != 2 {
		return nil
	}
	table := match[1]
	declaration := mssqlColumnTablePattern.FindStringIndex(statement)
	if declaration == nil {
		return fmt.Errorf("parse SQL Server table declaration for %s", table)
	}
	open := declaration[1] - 1
	close := strings.LastIndexByte(statement, ')')
	if open < 0 || close <= open {
		return fmt.Errorf("parse SQL Server table declaration for %s", table)
	}
	for _, definition := range splitSQLDefinitions(statement[open+1 : close]) {
		definition = strings.TrimSpace(definition)
		if definition == "" || mysqlPrimaryKeyPattern.MatchString(definition) || mysqlTableConstraintPattern.MatchString(definition) {
			continue
		}
		fields := strings.Fields(definition)
		if len(fields) < 2 {
			continue
		}
		column := strings.Trim(fields[0], "`\"[]")
		var exists int
		query := `SELECT CASE WHEN COL_LENGTH(N'dbo.` + table + `',N'` + column + `') IS NULL THEN 0 ELSE 1 END`
		if err := database.QueryRowContext(context.Background(), query).Scan(&exists); err != nil {
			return fmt.Errorf("inspect SQL Server column %s.%s: %w", table, column, err)
		}
		if exists != 0 {
			continue
		}
		columnDefinition := "IF COL_LENGTH(N'dbo." + table + "',N'" + column + "') IS NULL ALTER TABLE dbo." + table + " ADD " + definition
		if _, err := database.ExecContext(context.Background(), columnDefinition); err != nil {
			return fmt.Errorf("add SQL Server column %s.%s: %w", table, column, err)
		}
	}
	return ensureMSSQLJSONConstraints(database, table, statement[open+1:close])
}

func ensureMSSQLJSONConstraints(database mysqlMigrationExecutor, table, columns string) error {
	for _, definition := range splitSQLDefinitions(columns) {
		fields := strings.Fields(strings.TrimSpace(definition))
		if len(fields) < 2 {
			continue
		}
		column := strings.Trim(fields[0], "`\"[]")
		if !strings.HasSuffix(strings.ToLower(column), "_json") {
			continue
		}
		constraint := "ck_" + table + "_" + column + "_json"
		query := `IF NOT EXISTS (SELECT 1 FROM sys.check_constraints WHERE name=N'` + constraint + `' AND parent_object_id=OBJECT_ID(N'dbo.` + table + `')) ALTER TABLE dbo.` + table + ` ADD CONSTRAINT ` + constraint + ` CHECK (` + column + ` IS NULL OR ISJSON(` + column + `)=1)`
		if _, err := database.ExecContext(context.Background(), query); err != nil {
			return fmt.Errorf("add SQL Server JSON constraint %s.%s: %w", table, column, err)
		}
	}
	return nil
}

func migrateMSSQLTableNames(database mysqlMigrationExecutor) error {
	for table, prefix := range postgresTablePrefixes {
		var legacy, prefixed int
		if err := database.QueryRowContext(context.Background(), `SELECT CASE WHEN OBJECT_ID(N'dbo.`+table+`',N'U') IS NULL THEN 0 ELSE 1 END`).Scan(&legacy); err != nil {
			return err
		}
		remote := prefix + table
		if err := database.QueryRowContext(context.Background(), `SELECT CASE WHEN OBJECT_ID(N'dbo.`+remote+`',N'U') IS NULL THEN 0 ELSE 1 END`).Scan(&prefixed); err != nil {
			return err
		}
		if legacy != 0 && prefixed != 0 {
			return fmt.Errorf("both legacy SQL Server table %s and prefixed table %s exist; refusing to choose a data source", table, remote)
		}
		if legacy != 0 {
			if _, err := database.ExecContext(context.Background(), `EXEC sp_rename N'dbo.`+table+`', N'`+remote+`'`); err != nil {
				return fmt.Errorf("rename legacy SQL Server table %s: %w", table, err)
			}
		}
	}
	var legacyTokens, prefixedTokens int
	if err := database.QueryRowContext(context.Background(), `SELECT CASE WHEN OBJECT_ID(N'dbo.admin_api_tokens',N'U') IS NULL THEN 0 ELSE 1 END`).Scan(&legacyTokens); err != nil {
		return err
	}
	if err := database.QueryRowContext(context.Background(), `SELECT CASE WHEN OBJECT_ID(N'dbo.usr_admin_api_tokens',N'U') IS NULL THEN 0 ELSE 1 END`).Scan(&prefixedTokens); err != nil {
		return err
	}
	if legacyTokens != 0 && prefixedTokens != 0 {
		return fmt.Errorf("both legacy SQL Server table admin_api_tokens and prefixed table usr_admin_api_tokens exist; refusing to choose a data source")
	}
	if legacyTokens != 0 {
		if _, err := database.ExecContext(context.Background(), `EXEC sp_rename N'dbo.admin_api_tokens', N'usr_admin_api_tokens'`); err != nil {
			return fmt.Errorf("rename legacy SQL Server administrator token table: %w", err)
		}
	}
	return nil
}

func migrateMSSQLScheduler(database mysqlMigrationExecutor, statements []string) error {
	if err := migrateMSSQLTableNames(database); err != nil {
		return err
	}
	var tables, indexes, others []string
	for _, statement := range statements {
		prepared, _, err := (mssqlQueryDialect{}).prepare(statement, nil)
		if err != nil {
			return err
		}
		prepared = mssqlSchemaTypes(prepared)
		switch {
		case mssqlTableExistsPattern.MatchString(prepared):
			tables = append(tables, prepared)
		case mssqlIndexExistsPattern.MatchString(prepared):
			indexes = append(indexes, prepared)
		default:
			others = append(others, prepared)
		}
	}
	for _, statement := range tables {
		if _, err := database.ExecContext(context.Background(), statement); err != nil {
			return fmt.Errorf("create SQL Server scheduler table: %w", err)
		}
	}
	for _, rename := range []struct{ table, old, current string }{
		{"scheduler_tasks", "task_id", "id"},
		{"scheduler_tasks", "task_name", "name"},
		{"scheduler_history", "ran_at", "started_at"},
	} {
		table := postgresRemoteTableName(rename.table)
		oldExists, err := mssqlColumnExists(database, table, rename.old)
		if err != nil {
			return err
		}
		currentExists, err := mssqlColumnExists(database, table, rename.current)
		if err != nil {
			return err
		}
		if oldExists && !currentExists {
			statement := `EXEC sp_rename N'dbo.` + table + `.` + rename.old + `', N'` + rename.current + `', 'COLUMN'`
			if _, err := database.ExecContext(context.Background(), statement); err != nil {
				return fmt.Errorf("rename SQL Server scheduler column %s.%s: %w", table, rename.old, err)
			}
		}
	}
	for _, statement := range tables {
		if err := ensureMSSQLColumns(database, statement); err != nil {
			return err
		}
	}
	for _, statement := range indexes {
		if _, err := database.ExecContext(context.Background(), statement); err != nil {
			return fmt.Errorf("create SQL Server scheduler index: %w", err)
		}
	}
	for _, statement := range others {
		if _, err := database.ExecContext(context.Background(), statement); err != nil {
			return fmt.Errorf("apply SQL Server scheduler schema: %w", err)
		}
	}
	return nil
}

func mssqlColumnExists(database mysqlMigrationExecutor, table, column string) (bool, error) {
	var exists int
	query := `SELECT CASE WHEN COL_LENGTH(N'dbo.` + table + `',N'` + column + `') IS NULL THEN 0 ELSE 1 END`
	err := database.QueryRowContext(context.Background(), query).Scan(&exists)
	return exists != 0, err
}
