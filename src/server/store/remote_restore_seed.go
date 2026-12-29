package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/paths"
)

var restoreSeedIdentifier = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)

type restoreSeedSource struct {
	path       string
	name       string
	createSQL  string
	columns    []string
	dependents []string
}

// SeedFromSQLiteSnapshots imports split SQLite snapshots into an empty remote
// database. It resolves each snapshot path through all symlinks before reading.
// The caller invokes it only for archives known to contain SQLite snapshots.
func (s *SQLiteStore) SeedFromSQLiteSnapshots(ctx context.Context, serverPath, userPath string) (bool, error) {
	if s == nil || s.db == nil || s.dialect == nil {
		return false, nil
	}
	s.remoteRestoreSeedMu.Lock()
	defer s.remoteRestoreSeedMu.Unlock()
	if !s.remoteRestoreSeedEligible {
		return false, nil
	}

	sources := make(map[string]restoreSeedSource)
	for _, source := range []struct {
		path  string
		owner string
	}{{serverPath, "srv_"}, {userPath, "usr_"}} {
		if strings.TrimSpace(source.path) == "" {
			continue
		}
		if err := readRestoreSeedSources(ctx, source.path, source.owner, sources); err != nil {
			return false, err
		}
	}
	if len(sources) == 0 {
		return false, nil
	}
	ordered, err := orderRestoreSeedSources(sources)
	if err != nil {
		return false, err
	}

	options := &sql.TxOptions{Isolation: sql.LevelSerializable}
	if _, isLibSQL := s.dialect.(libSQLQueryDialect); isLibSQL {
		options = nil
	}
	tx, err := s.server().BeginTx(ctx, options)
	if err != nil {
		return false, fmt.Errorf("begin remote restore seed: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	current, err := restoreSeedRemoteRowCounts(ctx, tx.Tx, s.dialect)
	if err != nil {
		return false, fmt.Errorf("check remote database before restore seed: %w", err)
	}
	if !sameRestoreSeedCounts(current, s.remoteRestoreSeedBaseline) {
		s.remoteRestoreSeedEligible = false
		return false, nil
	}
	populated, err := restoreSeedCountsHaveApplicationRows(ctx, tx.Tx, s.dialect, current)
	if err != nil {
		return false, fmt.Errorf("verify remote database is empty before restore seed: %w", err)
	}
	if populated {
		s.remoteRestoreSeedEligible = false
		return false, nil
	}

	for _, source := range ordered {
		if err := copyRestoreSeedTable(ctx, tx, source, s.dialect); err != nil {
			return false, err
		}
	}
	if _, isPostgres := s.dialect.(postgresQueryDialect); isPostgres {
		if err := advanceRestoreSeedSequences(ctx, tx, ordered); err != nil {
			return false, err
		}
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("commit remote restore seed: %w", err)
	}
	s.remoteRestoreSeedEligible = false
	return true, nil
}

func readRestoreSeedSources(ctx context.Context, path, owner string, output map[string]restoreSeedSource) error {
	if _, err := os.Lstat(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("inspect SQLite restore snapshot: %w", err)
	}
	resolvedPath, err := paths.ResolvePath(path)
	if err != nil {
		return fmt.Errorf("resolve SQLite restore snapshot path: %w", err)
	}
	if info, err := os.Stat(resolvedPath); err != nil {
		return fmt.Errorf("inspect resolved SQLite restore snapshot: %w", err)
	} else if !info.Mode().IsRegular() {
		return errors.New("SQLite restore snapshot must be a regular file")
	}
	database, err := sql.Open("sqlite", resolvedPath)
	if err != nil {
		return fmt.Errorf("open SQLite restore snapshot: %w", err)
	}
	defer func() { _ = database.Close() }()
	rows, err := database.QueryContext(ctx, `SELECT name,sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
	if err != nil {
		return fmt.Errorf("list SQLite restore snapshot tables: %w", err)
	}
	tables := make([]restoreSeedSource, 0)
	for rows.Next() {
		var name string
		var createSQL sql.NullString
		if err := rows.Scan(&name, &createSQL); err != nil {
			_ = rows.Close()
			return err
		}
		prefix, known := postgresTablePrefixes[name]
		if !known || prefix != owner || name == "app_secrets" || !restoreSeedIdentifier.MatchString(name) {
			continue
		}
		table := restoreSeedSource{path: resolvedPath, name: name, createSQL: createSQL.String}
		if err := loadRestoreSeedTableMetadata(ctx, database, &table); err != nil {
			_ = rows.Close()
			return err
		}
		tables = append(tables, table)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, table := range tables {
		output[table.name] = table
	}
	return nil
}

func loadRestoreSeedTableMetadata(ctx context.Context, database *sql.DB, table *restoreSeedSource) error {
	columns, err := database.QueryContext(ctx, `PRAGMA table_info("`+table.name+`")`)
	if err != nil {
		return fmt.Errorf("read SQLite restore table %s columns: %w", table.name, err)
	}
	for columns.Next() {
		var ordinal, notNull, primaryKey int
		var name, columnType string
		var defaultValue any
		if err := columns.Scan(&ordinal, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			_ = columns.Close()
			return err
		}
		if !restoreSeedIdentifier.MatchString(name) {
			_ = columns.Close()
			return fmt.Errorf("SQLite restore table %s has an invalid column name", table.name)
		}
		table.columns = append(table.columns, name)
	}
	if err := columns.Err(); err != nil {
		_ = columns.Close()
		return err
	}
	if err := columns.Close(); err != nil {
		return err
	}
	if len(table.columns) == 0 {
		return fmt.Errorf("SQLite restore table %s has no columns", table.name)
	}
	foreignKeys, err := database.QueryContext(ctx, `PRAGMA foreign_key_list("`+table.name+`")`)
	if err != nil {
		return fmt.Errorf("read SQLite restore table %s references: %w", table.name, err)
	}
	for foreignKeys.Next() {
		var id, sequence int
		var referencedTable string
		var fromColumn, toColumn, onUpdate, onDelete, match sql.NullString
		if err := foreignKeys.Scan(&id, &sequence, &referencedTable, &fromColumn, &toColumn, &onUpdate, &onDelete, &match); err != nil {
			_ = foreignKeys.Close()
			return err
		}
		if restoreSeedIdentifier.MatchString(referencedTable) {
			table.dependents = append(table.dependents, referencedTable)
		}
	}
	if err := foreignKeys.Err(); err != nil {
		_ = foreignKeys.Close()
		return err
	}
	return foreignKeys.Close()
}

func orderRestoreSeedSources(sources map[string]restoreSeedSource) ([]restoreSeedSource, error) {
	names := make([]string, 0, len(sources))
	for name := range sources {
		names = append(names, name)
	}
	sort.Strings(names)
	state := make(map[string]uint8, len(names))
	ordered := make([]restoreSeedSource, 0, len(names))
	var visit func(string) error
	visit = func(name string) error {
		switch state[name] {
		case 1:
			return fmt.Errorf("SQLite restore snapshot has a foreign-key cycle at %s", name)
		case 2:
			return nil
		}
		state[name] = 1
		dependencies := append([]string(nil), sources[name].dependents...)
		sort.Strings(dependencies)
		for _, dependency := range dependencies {
			if _, exists := sources[dependency]; exists {
				if err := visit(dependency); err != nil {
					return err
				}
			}
		}
		state[name] = 2
		ordered = append(ordered, sources[name])
		return nil
	}
	for _, name := range names {
		if err := visit(name); err != nil {
			return nil, err
		}
	}
	return ordered, nil
}

type restoreSeedQuerier interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func (s *SQLiteStore) captureRemoteRestoreSeedBaseline() error {
	if s == nil || !s.remoteRestoreSeedEligible || s.db == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	baseline, err := restoreSeedRemoteRowCounts(ctx, s.db.DB, s.dialect)
	if err != nil {
		return fmt.Errorf("verify remote restore seed eligibility after migration: %w", err)
	}
	populated, err := restoreSeedCountsHaveApplicationRows(ctx, s.db.DB, s.dialect, baseline)
	if err != nil {
		return fmt.Errorf("verify remote restore seed migration rows: %w", err)
	}
	if populated {
		s.remoteRestoreSeedEligible = false
		return nil
	}
	s.remoteRestoreSeedBaseline = baseline
	return nil
}

func restoreSeedRemoteHasApplicationRows(ctx context.Context, database restoreSeedQuerier, dialect queryDialect) (bool, error) {
	counts, err := restoreSeedRemoteRowCounts(ctx, database, dialect)
	if err != nil {
		return false, err
	}
	return restoreSeedCountsHaveApplicationRows(ctx, database, dialect, counts)
}

func restoreSeedCountsHaveApplicationRows(ctx context.Context, database restoreSeedQuerier, dialect queryDialect, counts map[string]int64) (bool, error) {
	allowedBuiltInRoles := int64(len(builtInUserRoles))
	needsBuiltInRoleCheck := false
	for name, count := range counts {
		if count == 0 || name == "schema_migrations" || name == "remote:schema_migrations" {
			continue
		}
		if name == "server_roles" && count == allowedBuiltInRoles {
			needsBuiltInRoleCheck = true
			continue
		}
		return true, nil
	}
	if !needsBuiltInRoleCheck {
		return false, nil
	}
	return !restoreSeedRemoteBuiltInRolesMatch(ctx, database, dialect), nil
}

func restoreSeedRemoteBuiltInRolesMatch(ctx context.Context, database restoreSeedQuerier, dialect queryDialect) bool {
	driver := restoreSeedDriver(dialect)
	table := "server_roles"
	if driver != "libsql" {
		table = postgresRemoteTableName(table)
	}
	rows, err := database.QueryContext(ctx, `SELECT id,name,builtin FROM `+restoreSeedQuoteTable(driver, table))
	if err != nil {
		return false
	}
	expected := make(map[int64]string, len(builtInUserRoles))
	for _, role := range builtInUserRoles {
		expected[role.ID] = role.Name
	}
	seen := make(map[int64]bool, len(expected))
	valid := true
	for rows.Next() {
		var id int64
		var name string
		var builtin bool
		if err := rows.Scan(&id, &name, &builtin); err != nil {
			valid = false
			break
		}
		if expected[id] != name || !builtin || seen[id] {
			valid = false
			break
		}
		seen[id] = true
	}
	rowsErr := rows.Err()
	closeErr := rows.Close()
	if rowsErr != nil || closeErr != nil || len(seen) != len(expected) {
		return false
	}
	return valid
}

func restoreSeedRemoteHasRows(ctx context.Context, database restoreSeedQuerier, dialect queryDialect) (bool, error) {
	counts, err := restoreSeedRemoteRowCounts(ctx, database, dialect)
	if err != nil {
		return false, err
	}
	for _, count := range counts {
		if count > 0 {
			return true, nil
		}
	}
	return false, nil
}

func restoreSeedRemoteRowCounts(ctx context.Context, database restoreSeedQuerier, dialect queryDialect) (map[string]int64, error) {
	driver := restoreSeedDriver(dialect)
	var rows *sql.Rows
	var err error
	switch driver {
	case "postgres":
		rows, err = database.QueryContext(ctx, `SELECT table_name FROM information_schema.tables WHERE table_schema=current_schema()`)
	case "mysql":
		rows, err = database.QueryContext(ctx, `SELECT table_name FROM information_schema.tables WHERE table_schema=DATABASE()`)
	case "mssql":
		rows, err = database.QueryContext(ctx, `SELECT table_name FROM information_schema.tables WHERE table_schema='dbo'`)
	case "libsql":
		rows, err = database.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'`)
	default:
		return nil, fmt.Errorf("unsupported remote restore seed dialect %T", dialect)
	}
	if err != nil {
		return nil, err
	}
	known := make(map[string]bool)
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			_ = rows.Close()
			return nil, err
		}
		known[strings.ToLower(name)] = true
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	names := make([]string, 0, len(postgresTablePrefixes))
	for name := range postgresTablePrefixes {
		if name == "app_secrets" {
			continue
		}
		names = append(names, name)
	}
	sort.Strings(names)
	counts := make(map[string]int64, len(names))
	for _, name := range names {
		counts[name] = 0
		remoteName := name
		if driver != "libsql" {
			remoteName = postgresRemoteTableName(name)
		}
		candidates := []string{remoteName}
		if driver != "libsql" && remoteName != name {
			candidates = append(candidates, name)
		}
		for _, candidate := range candidates {
			if !known[strings.ToLower(candidate)] {
				continue
			}
			query := `SELECT COUNT(*) FROM ` + restoreSeedQuoteTable(driver, candidate)
			var count int64
			if err := database.QueryRowContext(ctx, query).Scan(&count); err != nil {
				return nil, err
			}
			counts[name] += count
		}
	}
	for name := range known {
		if restoreSeedIsSecretTable(name) || restoreSeedIsMappedTable(name) {
			continue
		}
		query := `SELECT COUNT(*) FROM ` + restoreSeedQuoteCatalogTable(driver, name)
		var count int64
		if err := database.QueryRowContext(ctx, query).Scan(&count); err != nil {
			return nil, err
		}
		counts["remote:"+name] = count
	}
	return counts, nil
}

func restoreSeedIsSecretTable(name string) bool {
	return name == "app_secrets" || name == "srv_app_secrets"
}

func restoreSeedIsMappedTable(name string) bool {
	if _, ok := postgresTablePrefixes[name]; ok {
		return true
	}
	for _, prefix := range []string{"usr_", "srv_"} {
		if strings.HasPrefix(name, prefix) {
			_, ok := postgresTablePrefixes[strings.TrimPrefix(name, prefix)]
			return ok
		}
	}
	return false
}

func restoreSeedQuoteCatalogTable(driver, table string) string {
	switch driver {
	case "mysql":
		return "`" + strings.ReplaceAll(table, "`", "``") + "`"
	case "mssql":
		return "[dbo].[" + strings.ReplaceAll(table, "]", "]]") + "]"
	default:
		return `"` + strings.ReplaceAll(table, `"`, `""`) + `"`
	}
}

func restoreSeedQuoteTable(driver, table string) string {
	if !restoreSeedIdentifier.MatchString(table) {
		return ""
	}
	switch driver {
	case "mysql":
		return "`" + table + "`"
	case "mssql":
		return "[dbo].[" + table + "]"
	default:
		return `"` + table + `"`
	}
}

func sameRestoreSeedCounts(current, baseline map[string]int64) bool {
	if len(current) != len(baseline) {
		return false
	}
	for table, count := range current {
		if baseline[table] != count {
			return false
		}
	}
	return true
}

func copyRestoreSeedTable(ctx context.Context, tx *instrumentedTx, source restoreSeedSource, dialect queryDialect) error {
	database, err := sql.Open("sqlite", source.path)
	if err != nil {
		return fmt.Errorf("open SQLite restore table %s: %w", source.name, err)
	}
	defer func() { _ = database.Close() }()
	driver := restoreSeedDriver(dialect)
	columns := make([]string, len(source.columns))
	for i, column := range source.columns {
		columns[i] = restoreSeedQuoteColumn(driver, column)
	}
	columnList := strings.Join(columns, ",")
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(source.columns)), ",")
	rows, err := database.QueryContext(ctx, `SELECT `+strings.Join(source.columns, ",")+` FROM "`+source.name+`"`)
	if err != nil {
		return fmt.Errorf("read SQLite restore table %s: %w", source.name, err)
	}
	defer func() { _ = rows.Close() }()
	table := postgresRemoteTableName(source.name)
	if driver == "libsql" {
		table = source.name
	}
	insert := `INSERT INTO ` + restoreSeedQuoteTable(driver, table) + ` (` + columnList + `) VALUES (` + placeholders + `)`
	identityInsert := driver == "mssql" && strings.Contains(strings.ToUpper(source.createSQL), "AUTOINCREMENT")
	if identityInsert {
		if _, err := tx.ExecContext(ctx, `SET IDENTITY_INSERT `+restoreSeedQuoteTable(driver, table)+` ON`); err != nil {
			return fmt.Errorf("enable identity import for %s: %w", source.name, err)
		}
		defer func() {
			if identityInsert {
				_, _ = tx.ExecContext(context.Background(), `SET IDENTITY_INSERT `+restoreSeedQuoteTable(driver, table)+` OFF`)
			}
		}()
	}
	values := make([]any, len(source.columns))
	destinations := make([]any, len(values))
	for i := range values {
		destinations[i] = &values[i]
	}
	for rows.Next() {
		if err := rows.Scan(destinations...); err != nil {
			return fmt.Errorf("scan SQLite restore table %s: %w", source.name, err)
		}
		if _, err := tx.ExecContext(ctx, insert, values...); err != nil {
			return fmt.Errorf("write restored table %s to remote database: %w", source.name, err)
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("read SQLite restore table %s: %w", source.name, err)
	}
	if identityInsert {
		if _, err := tx.ExecContext(ctx, `SET IDENTITY_INSERT `+restoreSeedQuoteTable(driver, table)+` OFF`); err != nil {
			return fmt.Errorf("disable identity import for %s: %w", source.name, err)
		}
		identityInsert = false
	}
	return nil
}

func restoreSeedQuoteColumn(driver, column string) string {
	if !restoreSeedIdentifier.MatchString(column) {
		return ""
	}
	switch driver {
	case "mysql":
		return "`" + column + "`"
	case "mssql":
		return "[" + column + "]"
	default:
		return `"` + column + `"`
	}
}

func advanceRestoreSeedSequences(ctx context.Context, tx *instrumentedTx, sources []restoreSeedSource) error {
	for _, source := range sources {
		if !strings.Contains(strings.ToUpper(source.createSQL), "AUTOINCREMENT") {
			continue
		}
		hasID := false
		for _, column := range source.columns {
			if column == "id" {
				hasID = true
				break
			}
		}
		if !hasID {
			continue
		}
		var sequence any
		remoteTable := postgresRemoteTableName(source.name)
		query := `SELECT setval(pg_get_serial_sequence(?, 'id'), COALESCE(MAX(id),1), MAX(id) IS NOT NULL) FROM ` + restoreSeedQuoteTable("postgres", remoteTable)
		if err := tx.QueryRowContext(ctx, query, remoteTable).Scan(&sequence); err != nil {
			return fmt.Errorf("advance restored sequence for %s: %w", source.name, err)
		}
	}
	return nil
}

func restoreSeedDriver(dialect queryDialect) string {
	switch dialect.(type) {
	case postgresQueryDialect:
		return "postgres"
	case mysqlQueryDialect:
		return "mysql"
	case mssqlQueryDialect:
		return "mssql"
	case libSQLQueryDialect:
		return "libsql"
	default:
		return "sqlite"
	}
}

// RemoteRestoreSeeder is implemented by stores that can import a SQLite backup.
type RemoteRestoreSeeder interface {
	SeedFromSQLiteSnapshots(context.Context, string, string) (bool, error)
}
