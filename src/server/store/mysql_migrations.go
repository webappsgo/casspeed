package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/go-sql-driver/mysql"
)

var (
	mysqlTableNamePattern       = regexp.MustCompile(`(?i)^\s*CREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\s+([a-z_][a-z0-9_]*)\s*\(`)
	mysqlIndexNamePattern       = regexp.MustCompile(`(?i)^\s*CREATE\s+(?:UNIQUE\s+)?INDEX\s+([a-z_][a-z0-9_]*)\s+ON\s+([a-z_][a-z0-9_]*)`)
	mysqlPrimaryKeyPattern      = regexp.MustCompile(`(?i)^\s*PRIMARY\s+KEY\b`)
	mysqlTableConstraintPattern = regexp.MustCompile(`(?i)^\s*(?:UNIQUE|FOREIGN\s+KEY|CHECK|CONSTRAINT|KEY)\b`)
)

func (s *SQLiteStore) migrateMySQL(schema string) error {
	statements := strings.Split(schema, ";")
	var tableStatements, indexStatements, otherStatements []string
	for _, statement := range statements {
		statement = strings.TrimSpace(statement)
		if statement == "" {
			continue
		}
		switch {
		case mysqlTableNamePattern.MatchString(mysqlPrepareSchema(statement)):
			tableStatements = append(tableStatements, statement)
		case mysqlIndexNamePattern.MatchString(mysqlPrepareSchema(statement)):
			indexStatements = append(indexStatements, statement)
		default:
			otherStatements = append(otherStatements, statement)
		}
	}
	if err := migrateMySQLTableNames(s.db); err != nil {
		return err
	}
	for _, statement := range tableStatements {
		prepared := mysqlPrepareSchema(statement)
		if _, err := s.db.Exec(prepared); err != nil {
			return fmt.Errorf("create MySQL table from %q: %w", mysqlStatementLabel(prepared), err)
		}
	}
	for _, statement := range tableStatements {
		if err := ensureMySQLColumns(s.db, mysqlPrepareSchema(statement)); err != nil {
			return err
		}
	}
	if err := migrateMySQLAppSecretTimestamps(context.Background(), s.db); err != nil {
		return err
	}
	for _, role := range builtInUserRoles {
		permissions, err := marshalRolePermissions(role.Permissions)
		if err != nil {
			return err
		}
		if _, err := s.db.Exec(`INSERT IGNORE INTO usr_server_roles(id,name,permissions_json,builtin) VALUES(?,?,?,1)`, role.ID, role.Name, permissions); err != nil {
			return fmt.Errorf("seed MySQL built-in role %q: %w", role.Name, err)
		}
	}
	if _, err := s.db.Exec(`UPDATE usr_users SET role_id=(SELECT id FROM usr_server_roles WHERE name=usr_users.role) WHERE role_id IS NULL`); err != nil {
		return fmt.Errorf("backfill MySQL user role identifiers: %w", err)
	}
	if _, err := s.db.Exec(`ALTER TABLE usr_users MODIFY COLUMN role_id INTEGER NOT NULL`); err != nil {
		return fmt.Errorf("require MySQL user role identifiers: %w", err)
	}
	if err := migrateRemoteSessionTokenHashesAtomically(s.db); err != nil {
		return fmt.Errorf("migrate MySQL session token identifiers: %w", err)
	}
	if err := migrateRemoteHistoricalCredentials(s.db, mysqlQueryDialect{}); err != nil {
		return fmt.Errorf("migrate MySQL historical credentials: %w", err)
	}
	if err := migrateRemoteLegacyTokens(s.db, mysqlQueryDialect{}); err != nil {
		return fmt.Errorf("migrate MySQL historical API tokens: %w", err)
	}
	if err := s.migrateMySQLRecoveryKeys(); err != nil {
		return fmt.Errorf("migrate MySQL shared recovery keys: %w", err)
	}
	for _, statement := range indexStatements {
		prepared := mysqlPrepareSchema(statement)
		if err := ensureMySQLIndexColumns(s.db, prepared); err != nil {
			return err
		}
		if _, err := s.db.Exec(prepared); err != nil && !isMySQLIndexExistsError(err) {
			return fmt.Errorf("create MySQL index from %q: %w", mysqlStatementLabel(prepared), err)
		}
	}
	pendingHostnameIndex := mysqlPrepareSchema(`CREATE UNIQUE INDEX IF NOT EXISTS idx_cluster_join_tokens_hostname_active ON cluster_join_tokens(hostname) WHERE used_at IS NULL`)
	if err := ensureMySQLIndexColumns(s.db, pendingHostnameIndex); err != nil {
		return err
	}
	if _, err := s.db.Exec(pendingHostnameIndex); err != nil && !isMySQLIndexExistsError(err) {
		return fmt.Errorf("create MySQL pending join-host index: %w", err)
	}
	for _, statement := range otherStatements {
		if strings.Contains(strings.ToUpper(statement), "CREATE TRIGGER") {
			continue
		}
		prepared := mysqlPrepareSchema(statement)
		if _, err := s.db.Exec(prepared); err != nil {
			return fmt.Errorf("apply MySQL schema statement %q: %w", mysqlStatementLabel(prepared), err)
		}
	}
	return nil
}

func mysqlPrepareSchema(statement string) string {
	prepared, _, err := (mysqlQueryDialect{}).prepare(statement, nil)
	if err != nil {
		return statement
	}
	return mysqlSchemaTypes(mysqlRewritePartialIndex(prepared))
}

func mysqlRewritePartialIndex(statement string) string {
	match := mysqlIndexNamePattern.FindStringSubmatch(statement)
	if len(match) != 3 {
		return statement
	}
	index, table := strings.ToLower(match[1]), strings.ToLower(match[2])
	switch index {
	case "idx_admins_email_ci":
		return "CREATE UNIQUE INDEX " + index + " ON " + table + " (email_ci_value)"
	case "idx_users_source_external_id", "idx_admins_source_external_id":
		return "CREATE UNIQUE INDEX " + index + " ON " + table + " (external_identity_hash)"
	case "idx_cluster_join_tokens_hostname_active":
		return "CREATE UNIQUE INDEX " + index + " ON " + table + " (active_hostname)"
	default:
		return statement
	}
}

func mysqlSchemaTypes(statement string) string {
	statement = regexp.MustCompile(`(?i)\bINTEGER\b`).ReplaceAllString(statement, "BIGINT")
	statement = regexp.MustCompile(`(?i)\bdevice_id\s+TEXT\b`).ReplaceAllString(statement, "device_id VARCHAR(191)")
	statement = regexp.MustCompile(`(?i)\b(owner_type|user_type|breach_id|preference_key|name|node_id|provider_kind|provider_name|status|set_id|fingerprint|request_id|occurred_at|account_kind|account_id|kind)\s+TEXT\b`).ReplaceAllString(statement, "$1 VARCHAR(191)")
	statement = regexp.MustCompile(`(?i)\b(user_id|ip_hash|device_hash|activity_date)\s+TEXT\b`).ReplaceAllString(statement, "$1 VARCHAR(255)")
	statement = regexp.MustCompile(`(?i)\b([a-z_][a-z0-9_]*)\s+TEXT\s+(NOT\s+NULL\s+)?UNIQUE`).ReplaceAllString(statement, "$1 VARCHAR(191) $2UNIQUE")
	statement = regexp.MustCompile(`(?i)\b([a-z_][a-z0-9_]*)\s+TEXT\s+UNIQUE\s+(NOT\s+NULL)`).ReplaceAllString(statement, "$1 VARCHAR(191) $2 UNIQUE")
	statement = regexp.MustCompile(`(?i)\bTEXT\s+NOT\s+NULL\s+DEFAULT\s+`).ReplaceAllString(statement, "VARCHAR(255) NOT NULL DEFAULT ")
	statement = regexp.MustCompile(`(?i)\bTEXT\s+DEFAULT\s+`).ReplaceAllString(statement, "VARCHAR(255) DEFAULT ")
	statement = regexp.MustCompile(`(?i)\bTEXT\b`).ReplaceAllString(statement, "LONGTEXT")
	return statement
}

type mysqlMigrationExecutor interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func ensureMySQLColumns(database mysqlMigrationExecutor, statement string) error {
	match := mysqlTableNamePattern.FindStringSubmatch(statement)
	if len(match) != 2 {
		return nil
	}
	table := match[1]
	definitions, err := mysqlColumnDefinitions(statement)
	if err != nil {
		return fmt.Errorf("parse MySQL schema for %s: %w", table, err)
	}
	for name, definition := range definitions {
		var count int
		if err := database.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name=? AND column_name=?`, table, name).Scan(&count); err != nil {
			return fmt.Errorf("inspect MySQL column %s.%s: %w", table, name, err)
		}
		if count != 0 {
			continue
		}
		if _, err := database.ExecContext(context.Background(), `ALTER TABLE `+mysqlQuoteName(table)+` ADD COLUMN `+definition); err != nil {
			return fmt.Errorf("add MySQL column %s.%s: %w", table, name, err)
		}
	}
	return nil
}

func ensureMySQLIndexColumns(database mysqlMigrationExecutor, statement string) error {
	match := mysqlIndexNamePattern.FindStringSubmatch(statement)
	if len(match) != 3 {
		return nil
	}
	index, table := strings.ToLower(match[1]), strings.ToLower(match[2])
	var name, definition string
	switch index {
	case "idx_admins_email_ci":
		name = "email_ci_value"
		definition = "VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci GENERATED ALWAYS AS (NULLIF(email,'')) STORED"
	case "idx_users_source_external_id", "idx_admins_source_external_id":
		name = "external_identity_hash"
		definition = "BINARY(32) GENERATED ALWAYS AS (CASE WHEN source <> 'local' AND external_id IS NOT NULL AND external_id <> '' THEN UNHEX(SHA2(CONCAT(source,CHAR(0),external_id),256)) ELSE NULL END) STORED"
	case "idx_cluster_join_tokens_hostname_active":
		name = "active_hostname"
		definition = "VARCHAR(253) CHARACTER SET ascii COLLATE ascii_bin GENERATED ALWAYS AS (CASE WHEN used_at IS NULL THEN hostname ELSE NULL END) STORED"
	default:
		return nil
	}
	var count int
	if err := database.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name=? AND column_name=?`, table, name).Scan(&count); err != nil {
		return fmt.Errorf("inspect MySQL generated column %s.%s: %w", table, name, err)
	}
	if count != 0 {
		return nil
	}
	if _, err := database.ExecContext(context.Background(), `ALTER TABLE `+mysqlQuoteName(table)+` ADD COLUMN `+mysqlQuoteName(name)+` `+definition); err != nil {
		return fmt.Errorf("create MySQL generated column %s.%s: %w", table, name, err)
	}
	return nil
}

func mysqlColumnDefinitions(statement string) (map[string]string, error) {
	open := strings.IndexByte(statement, '(')
	close := strings.LastIndexByte(statement, ')')
	if open < 0 || close <= open {
		return nil, errors.New("table declaration has no column list")
	}
	columns := splitSQLDefinitions(statement[open+1 : close])
	definitions := make(map[string]string, len(columns))
	for _, definition := range columns {
		definition = strings.TrimSpace(definition)
		if definition == "" || mysqlPrimaryKeyPattern.MatchString(definition) || mysqlTableConstraintPattern.MatchString(definition) {
			continue
		}
		fields := strings.Fields(definition)
		if len(fields) < 2 {
			continue
		}
		name := strings.Trim(fields[0], "`\"[]")
		definitions[name] = mysqlQuoteName(name) + " " + strings.TrimSpace(definition[len(fields[0]):])
	}
	return definitions, nil
}

func splitSQLDefinitions(value string) []string {
	var definitions []string
	start, depth := 0, 0
	var quote byte
	for index := 0; index < len(value); index++ {
		character := value[index]
		if quote != 0 {
			if character == quote {
				quote = 0
			}
			continue
		}
		if character == '\'' || character == '"' || character == '`' {
			quote = character
			continue
		}
		switch character {
		case '(':
			depth++
		case ')':
			depth--
		case ',':
			if depth == 0 {
				definitions = append(definitions, value[start:index])
				start = index + 1
			}
		}
	}
	return append(definitions, value[start:])
}

func mysqlQuoteName(name string) string {
	return "`" + strings.ReplaceAll(name, "`", "``") + "`"
}

func mysqlStatementLabel(statement string) string {
	fields := strings.Fields(statement)
	if len(fields) > 5 {
		return strings.Join(fields[:5], " ")
	}
	return strings.Join(fields, " ")
}

func isMySQLIndexExistsError(err error) bool {
	var mysqlError *mysql.MySQLError
	return errors.As(err, &mysqlError) && mysqlError.Number == 1061
}

func migrateMySQLTableNames(database mysqlMigrationExecutor) error {
	for table, prefix := range postgresTablePrefixes {
		var legacyCount, prefixedCount int
		if err := database.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name=?`, table).Scan(&legacyCount); err != nil {
			return err
		}
		remoteName := prefix + table
		if err := database.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name=?`, remoteName).Scan(&prefixedCount); err != nil {
			return err
		}
		if legacyCount != 0 && prefixedCount != 0 {
			return fmt.Errorf("both legacy MySQL table %s and prefixed table %s exist; refusing to choose a data source", table, remoteName)
		}
		if legacyCount == 0 {
			continue
		}
		if _, err := database.ExecContext(context.Background(), `RENAME TABLE `+mysqlQuoteName(table)+` TO `+mysqlQuoteName(remoteName)); err != nil {
			return fmt.Errorf("prefix legacy MySQL table %s: %w", table, err)
		}
	}
	var legacyAdminTokens, prefixedAdminTokens int
	if err := database.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name='admin_api_tokens'`).Scan(&legacyAdminTokens); err != nil {
		return err
	}
	if err := database.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name='usr_admin_api_tokens'`).Scan(&prefixedAdminTokens); err != nil {
		return err
	}
	if legacyAdminTokens != 0 && prefixedAdminTokens != 0 {
		return errors.New("both legacy MySQL table admin_api_tokens and prefixed table usr_admin_api_tokens exist; refusing to choose a data source")
	}
	if legacyAdminTokens != 0 {
		if _, err := database.ExecContext(context.Background(), `RENAME TABLE admin_api_tokens TO usr_admin_api_tokens`); err != nil {
			return fmt.Errorf("rename legacy MySQL administrator token table: %w", err)
		}
	}
	return nil
}

func migrateMySQLScheduler(tx mysqlMigrationExecutor, statements []string) error {
	if err := migrateMySQLTableNames(tx); err != nil {
		return err
	}
	var tableStatements, indexStatements, otherStatements []string
	for _, statement := range statements {
		prepared := mysqlPrepareSchema(statement)
		switch {
		case mysqlTableNamePattern.MatchString(prepared):
			tableStatements = append(tableStatements, prepared)
		case mysqlIndexNamePattern.MatchString(prepared):
			indexStatements = append(indexStatements, prepared)
		default:
			otherStatements = append(otherStatements, prepared)
		}
	}
	for _, statement := range tableStatements {
		if _, err := tx.ExecContext(context.Background(), statement); err != nil {
			return fmt.Errorf("create MySQL scheduler schema: %w", err)
		}
	}
	for _, rename := range []struct{ table, old, current string }{
		{"scheduler_tasks", "task_id", "id"},
		{"scheduler_tasks", "task_name", "name"},
		{"scheduler_history", "ran_at", "started_at"},
	} {
		table := postgresRemoteTableName(rename.table)
		oldExists, err := mysqlColumnExists(tx, table, rename.old)
		if err != nil {
			return err
		}
		currentExists, err := mysqlColumnExists(tx, table, rename.current)
		if err != nil {
			return err
		}
		if oldExists && !currentExists {
			if _, err := tx.ExecContext(context.Background(), `ALTER TABLE `+mysqlQuoteName(table)+` RENAME COLUMN `+mysqlQuoteName(rename.old)+` TO `+mysqlQuoteName(rename.current)); err != nil {
				return fmt.Errorf("rename MySQL scheduler column %s.%s: %w", table, rename.old, err)
			}
		}
	}
	for _, statement := range tableStatements {
		if err := ensureMySQLColumns(tx, statement); err != nil {
			return err
		}
	}
	for _, statement := range indexStatements {
		if _, err := tx.ExecContext(context.Background(), statement); err != nil && !isMySQLIndexExistsError(err) {
			return fmt.Errorf("create MySQL scheduler index: %w", err)
		}
	}
	for _, statement := range otherStatements {
		if _, err := tx.ExecContext(context.Background(), statement); err != nil {
			return fmt.Errorf("apply MySQL scheduler schema: %w", err)
		}
	}
	return nil
}

func mysqlColumnExists(database mysqlMigrationExecutor, table, column string) (bool, error) {
	var count int
	err := database.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name=? AND column_name=?`, table, column).Scan(&count)
	return count != 0, err
}
