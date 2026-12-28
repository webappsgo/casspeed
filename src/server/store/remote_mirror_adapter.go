package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"
)

// SQLRemoteMirrorAdapter implements the mirror contract for supported remote
// SQL stores. Table names and keys come only from MirrorTableCatalog.
type SQLRemoteMirrorAdapter struct {
	db     *sql.DB
	driver string
}

func NewSQLRemoteMirrorAdapter(driver string, db *sql.DB) (*SQLRemoteMirrorAdapter, error) {
	driver = strings.ToLower(strings.TrimSpace(driver))
	if driver == "turso" {
		driver = "libsql"
	}
	if driver != "postgres" && driver != "mysql" && driver != "mssql" && driver != "libsql" {
		return nil, fmt.Errorf("unsupported remote mirror driver %q", driver)
	}
	if db == nil {
		return nil, errors.New("remote mirror database is required")
	}
	return &SQLRemoteMirrorAdapter{db: db, driver: driver}, nil
}

func (a *SQLRemoteMirrorAdapter) Snapshot(ctx context.Context, table MirrorTable, syncedAt time.Time) (MirrorSnapshot, error) {
	if err := validateMirrorTable(table); err != nil {
		return MirrorSnapshot{}, err
	}
	options := &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead}
	if a.driver == "libsql" {
		// libsql-client-go supports transactions but rejects both ReadOnly and
		// non-default isolation options; SQLite transactions still provide a
		// consistent snapshot for the table scan.
		options = nil
	}
	tx, err := a.db.BeginTx(ctx, options)
	if err != nil {
		return MirrorSnapshot{}, err
	}
	defer func() { _ = tx.Rollback() }()
	name, err := a.tableName(table)
	if err != nil {
		return MirrorSnapshot{}, err
	}
	columns, err := a.tableColumns(ctx, tx, table)
	if err != nil {
		return MirrorSnapshot{}, err
	}
	rows, err := tx.QueryContext(ctx, "SELECT "+a.columnList(columns)+" FROM "+name)
	if err != nil {
		return MirrorSnapshot{}, fmt.Errorf("read remote mirror table %s: %w", table.Name, err)
	}
	defer func() { _ = rows.Close() }()
	if err := validateMirrorColumns(table, columns); err != nil {
		return MirrorSnapshot{}, err
	}
	snapshot := MirrorSnapshot{TableName: table.Name, SyncedAt: syncedAt.UTC()}
	var watermark sql.NullString
	for rows.Next() {
		values := make([]any, len(columns))
		dest := make([]any, len(columns))
		for i := range values {
			dest[i] = &values[i]
		}
		if err := rows.Scan(dest...); err != nil {
			return MirrorSnapshot{}, err
		}
		for i, value := range values {
			values[i] = normalizeSQLValue(value)
		}
		snapshot.Rows = append(snapshot.Rows, MirrorRow{Columns: append([]string(nil), columns...), Values: values})
		if table.UpdatedAt != "" {
			index := indexOf(columns, table.UpdatedAt)
			candidate := mirrorTimestamp(values[index])
			if candidate.Valid && (!watermark.Valid || compareMirrorTimestamps(candidate.String, watermark.String) > 0) {
				watermark = candidate
			}
		}
	}
	if err := rows.Err(); err != nil {
		return MirrorSnapshot{}, err
	}
	if err := rows.Close(); err != nil {
		return MirrorSnapshot{}, err
	}
	snapshot.Watermark = watermark
	if err := tx.Commit(); err != nil {
		return MirrorSnapshot{}, err
	}
	return snapshot, nil
}

func (a *SQLRemoteMirrorAdapter) ReplayJournal(ctx context.Context, table MirrorTable, entry MirrorJournalEntry) (bool, sql.NullString, error) {
	if err := validateMirrorTable(table); err != nil {
		return false, sql.NullString{}, err
	}
	if table.Name != entry.TableName {
		return false, sql.NullString{}, errors.New("journal table does not match catalog table")
	}
	key, err := decodeMirrorObject(entry.RowKey)
	if err != nil {
		return false, sql.NullString{}, fmt.Errorf("decode journal key: %w", err)
	}
	row, err := decodeMirrorObject(entry.RowData)
	if err != nil {
		return false, sql.NullString{}, fmt.Errorf("decode journal row: %w", err)
	}
	for _, column := range table.PrimaryKey {
		if _, ok := key[column]; !ok {
			return false, sql.NullString{}, fmt.Errorf("journal key for %s omits %s", table.Name, column)
		}
	}
	if entry.Operation != "insert" && entry.Operation != "update" && entry.Operation != "delete" {
		return false, sql.NullString{}, fmt.Errorf("invalid journal operation %q", entry.Operation)
	}
	if entry.Operation != "delete" {
		for _, column := range table.PrimaryKey {
			if _, ok := row[column]; !ok {
				return false, sql.NullString{}, fmt.Errorf("journal row for %s omits primary key %s", table.Name, column)
			}
		}
	}
	if entry.Operation == "insert" {
		return a.replayInsert(ctx, table, key, row)
	}
	if table.UpdatedAt == "" {
		return a.replayUnversioned(ctx, table, entry, key, row)
	}
	if !entry.BaseUpdatedAt.Valid {
		return false, sql.NullString{}, fmt.Errorf("cannot conditionally replay %s on %s: base_updated_at is absent", entry.Operation, table.Name)
	}
	return a.replayVersioned(ctx, table, entry, key, row)
}

func (a *SQLRemoteMirrorAdapter) replayUnversioned(ctx context.Context, table MirrorTable, entry MirrorJournalEntry, key, row map[string]any) (bool, sql.NullString, error) {
	base, err := decodeMirrorObject(entry.BaseRow)
	if err != nil {
		return false, sql.NullString{}, fmt.Errorf("decode base row for %s: %w", table.Name, err)
	}
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return false, sql.NullString{}, err
	}
	defer func() { _ = tx.Rollback() }()
	name, err := a.tableName(table)
	if err != nil {
		return false, sql.NullString{}, err
	}
	where, args, err := a.whereKey(key, 1)
	if err != nil {
		return false, sql.NullString{}, err
	}
	columns, err := a.tableColumns(ctx, tx, table)
	if err != nil {
		return false, sql.NullString{}, err
	}
	query := "SELECT " + a.columnList(columns) + " FROM " + name + " WHERE " + where
	switch a.driver {
	case "postgres", "mysql":
		query += " FOR UPDATE"
	case "mssql":
		query = "SELECT " + a.columnList(columns) + " FROM " + name + " WITH (UPDLOCK, ROWLOCK) WHERE " + where
	}
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return false, sql.NullString{}, err
	}
	actualColumns, err := rows.Columns()
	if err != nil {
		_ = rows.Close()
		return false, sql.NullString{}, err
	}
	if !sameStrings(actualColumns, columns) {
		_ = rows.Close()
		return false, sql.NullString{}, fmt.Errorf("remote table %s columns changed during query", table.Name)
	}
	if err := validateMirrorColumns(table, actualColumns); err != nil {
		_ = rows.Close()
		return false, sql.NullString{}, err
	}
	values := make([]any, len(columns))
	dest := make([]any, len(columns))
	for i := range dest {
		dest[i] = &values[i]
	}
	if !rows.Next() {
		rowsErr := rows.Err()
		_ = rows.Close()
		if rowsErr != nil {
			return false, sql.NullString{}, rowsErr
		}
		return false, sql.NullString{}, tx.Commit()
	}
	if err := rows.Scan(dest...); err != nil {
		_ = rows.Close()
		return false, sql.NullString{}, err
	}
	if rows.Next() {
		_ = rows.Close()
		return false, sql.NullString{}, errors.New("primary key selected multiple remote rows")
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return false, sql.NullString{}, err
	}
	if err := rows.Close(); err != nil {
		return false, sql.NullString{}, err
	}
	if len(base) != len(columns) {
		return false, sql.NullString{}, tx.Commit()
	}
	for index, column := range columns {
		baseValue, ok := base[column]
		if !ok || !reflect.DeepEqual(normalizeSQLValue(values[index]), normalizeJournalValue(baseValue)) {
			return false, sql.NullString{}, tx.Commit()
		}
	}
	if entry.Operation == "delete" {
		result, err := tx.ExecContext(ctx, "DELETE FROM "+name+" WHERE "+where, args...)
		if err != nil {
			return false, sql.NullString{}, err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return false, sql.NullString{}, err
		}
		if count != 1 {
			return false, sql.NullString{}, tx.Commit()
		}
	} else {
		columns, values, err := orderedRowExcluding(row, table.PrimaryKey)
		if err != nil {
			return false, sql.NullString{}, err
		}
		assignments := make([]string, len(columns))
		for i, column := range columns {
			assignments[i] = a.quote(column) + " = " + a.placeholder(i+1)
		}
		where, keyArgs, err := a.whereKey(key, len(values)+1)
		if err != nil {
			return false, sql.NullString{}, err
		}
		values = append(values, keyArgs...)
		result, err := tx.ExecContext(ctx, "UPDATE "+name+" SET "+strings.Join(assignments, ",")+" WHERE "+where, values...)
		if err != nil {
			return false, sql.NullString{}, err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return false, sql.NullString{}, err
		}
		if count != 1 {
			return false, sql.NullString{}, tx.Commit()
		}
	}
	if err := tx.Commit(); err != nil {
		return false, sql.NullString{}, err
	}
	return true, sql.NullString{}, nil
}

func (a *SQLRemoteMirrorAdapter) replayInsert(ctx context.Context, table MirrorTable, key, row map[string]any) (bool, sql.NullString, error) {
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return false, sql.NullString{}, err
	}
	defer func() { _ = tx.Rollback() }()
	name, err := a.tableName(table)
	if err != nil {
		return false, sql.NullString{}, err
	}
	where, args, err := a.whereKey(key, 1)
	if err != nil {
		return false, sql.NullString{}, err
	}
	var exists any
	selected := "1"
	if table.UpdatedAt != "" {
		selected = a.quote(table.UpdatedAt)
	}
	err = tx.QueryRowContext(ctx, "SELECT "+selected+" FROM "+name+" WHERE "+where, args...).Scan(&exists)
	if err == nil {
		remoteUpdated := sql.NullString{}
		if table.UpdatedAt != "" {
			remoteUpdated = mirrorTimestamp(normalizeSQLValue(exists))
		}
		return false, remoteUpdated, tx.Commit()
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return false, sql.NullString{}, err
	}
	columns, values, err := orderedRow(row)
	if err != nil {
		return false, sql.NullString{}, err
	}
	query, args := a.insertSQL(name, columns, values)
	if _, err := tx.ExecContext(ctx, query, args...); err != nil {
		return false, sql.NullString{}, err
	}
	if err := tx.Commit(); err != nil {
		return false, sql.NullString{}, err
	}
	return true, mirrorTimestamp(row[table.UpdatedAt]), nil
}

func (a *SQLRemoteMirrorAdapter) replayVersioned(ctx context.Context, table MirrorTable, entry MirrorJournalEntry, key, row map[string]any) (bool, sql.NullString, error) {
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return false, sql.NullString{}, err
	}
	defer func() { _ = tx.Rollback() }()
	name, err := a.tableName(table)
	if err != nil {
		return false, sql.NullString{}, err
	}
	where, args, err := a.whereKey(key, 1)
	if err != nil {
		return false, sql.NullString{}, err
	}
	var raw any
	err = tx.QueryRowContext(ctx, "SELECT "+a.quote(table.UpdatedAt)+" FROM "+name+" WHERE "+where, args...).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return false, sql.NullString{}, tx.Commit()
	}
	if err != nil {
		return false, sql.NullString{}, err
	}
	remoteUpdated := mirrorTimestamp(normalizeSQLValue(raw))
	if !sameNullableString(remoteUpdated, entry.BaseUpdatedAt) {
		return false, remoteUpdated, tx.Commit()
	}
	var affected int64
	var rowsErr error
	if entry.Operation == "delete" {
		where, args, err = a.whereKey(key, 1)
		if err != nil {
			return false, sql.NullString{}, err
		}
		args = append(args, entry.BaseUpdatedAt.String)
		query := "DELETE FROM " + name + " WHERE " + where + " AND " + a.quote(table.UpdatedAt) + " = " + a.placeholder(len(args))
		result, execErr := tx.ExecContext(ctx, query, args...)
		if execErr != nil {
			return false, sql.NullString{}, execErr
		}
		affected, rowsErr = result.RowsAffected()
		if rowsErr != nil {
			return false, sql.NullString{}, rowsErr
		}
	} else {
		columns, values, orderErr := orderedRowExcluding(row, table.PrimaryKey)
		if orderErr != nil {
			return false, sql.NullString{}, orderErr
		}
		assignments := make([]string, len(columns))
		for i, column := range columns {
			assignments[i] = a.quote(column) + " = " + a.placeholder(i+1)
		}
		where, keyArgs, err := a.whereKey(key, len(values)+1)
		if err != nil {
			return false, sql.NullString{}, err
		}
		args = append(values, keyArgs...)
		args = append(args, entry.BaseUpdatedAt.String)
		query := "UPDATE " + name + " SET " + strings.Join(assignments, ",") + " WHERE " + where + " AND " + a.quote(table.UpdatedAt) + " = " + a.placeholder(len(args))
		result, execErr := tx.ExecContext(ctx, query, args...)
		if execErr != nil {
			return false, sql.NullString{}, execErr
		}
		affected, rowsErr = result.RowsAffected()
		if rowsErr != nil {
			return false, sql.NullString{}, rowsErr
		}
	}
	if affected != 1 {
		var current any
		keyWhere, keyArgs, keyErr := a.whereKey(key, 1)
		if keyErr != nil {
			return false, sql.NullString{}, keyErr
		}
		readErr := tx.QueryRowContext(ctx, "SELECT "+a.quote(table.UpdatedAt)+" FROM "+name+" WHERE "+keyWhere, keyArgs...).Scan(&current)
		if errors.Is(readErr, sql.ErrNoRows) {
			return false, sql.NullString{}, tx.Commit()
		}
		if readErr != nil {
			return false, sql.NullString{}, readErr
		}
		latest := mirrorTimestamp(normalizeSQLValue(current))
		if entry.Operation == "update" && sameNullableString(latest, entry.BaseUpdatedAt) {
			if err := tx.Commit(); err != nil {
				return false, latest, err
			}
			return true, mirrorTimestamp(row[table.UpdatedAt]), nil
		}
		return false, latest, tx.Commit()
	}
	if err := tx.Commit(); err != nil {
		return false, sql.NullString{}, err
	}
	if entry.Operation == "delete" {
		return true, sql.NullString{}, nil
	}
	return true, mirrorTimestamp(row[table.UpdatedAt]), nil
}

func (a *SQLRemoteMirrorAdapter) tableName(table MirrorTable) (string, error) {
	if err := validateMirrorTable(table); err != nil {
		return "", err
	}
	name := postgresRemoteTableName(table.Name)
	if a.driver == "libsql" {
		name = table.Name
	}
	if !validMirrorIdent(name) {
		return "", fmt.Errorf("invalid catalog table name %q", name)
	}
	quoted := a.quote(name)
	if a.driver == "mssql" {
		return "dbo." + quoted, nil
	}
	return quoted, nil
}

func (a *SQLRemoteMirrorAdapter) tableColumns(ctx context.Context, tx *sql.Tx, table MirrorTable) ([]string, error) {
	var query string
	var args []any
	switch a.driver {
	case "postgres":
		query = `SELECT column_name FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = $1 ORDER BY ordinal_position`
		args = []any{postgresRemoteTableName(table.Name)}
	case "mysql":
		query = `SELECT column_name FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = ? ORDER BY ordinal_position`
		args = []any{postgresRemoteTableName(table.Name)}
	case "mssql":
		query = `SELECT column_name FROM information_schema.columns WHERE table_schema = 'dbo' AND table_name = @p1 ORDER BY ordinal_position`
		args = []any{postgresRemoteTableName(table.Name)}
	case "libsql":
		query = `PRAGMA table_info("` + table.Name + `")`
	default:
		return nil, fmt.Errorf("unsupported remote mirror driver %q", a.driver)
	}
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("inspect remote mirror table %s: %w", table.Name, err)
	}
	defer func() { _ = rows.Close() }()
	columns := make([]string, 0)
	for rows.Next() {
		var column string
		if a.driver == "libsql" {
			var sequence, notNull, primaryKey int
			var dataType string
			var defaultValue any
			if err := rows.Scan(&sequence, &column, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
				return nil, err
			}
		} else if err := rows.Scan(&column); err != nil {
			return nil, err
		}
		columns = append(columns, column)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(columns) == 0 {
		return nil, fmt.Errorf("remote mirror table %s has no columns", table.Name)
	}
	if err := validateMirrorColumns(table, columns); err != nil {
		return nil, err
	}
	return columns, nil
}

func (a *SQLRemoteMirrorAdapter) columnList(columns []string) string {
	quoted := make([]string, len(columns))
	for i, column := range columns {
		quoted[i] = a.quote(column)
	}
	return strings.Join(quoted, ", ")
}

func validateMirrorTable(table MirrorTable) error {
	catalog, ok := mirrorTable(table.Name)
	if !ok {
		return fmt.Errorf("table %q is not in mirror catalog", table.Name)
	}
	if !sameStrings(catalog.PrimaryKey, table.PrimaryKey) || catalog.UpdatedAt != table.UpdatedAt {
		return fmt.Errorf("table metadata for %s differs from mirror catalog", table.Name)
	}
	return nil
}

func validateMirrorColumns(table MirrorTable, columns []string) error {
	for _, key := range table.PrimaryKey {
		if !contains(columns, key) {
			return fmt.Errorf("remote table %s omits catalog primary key %s", table.Name, key)
		}
	}
	if table.UpdatedAt != "" && !contains(columns, table.UpdatedAt) {
		return fmt.Errorf("remote table %s omits catalog updated_at column %s", table.Name, table.UpdatedAt)
	}
	for _, column := range columns {
		if !validMirrorIdent(column) {
			return fmt.Errorf("remote table %s has unsupported column name %q", table.Name, column)
		}
	}
	return nil
}

func decodeMirrorObject(raw json.RawMessage) (map[string]any, error) {
	var value map[string]any
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.UseNumber()
	if err := decoder.Decode(&value); err != nil {
		return nil, err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return nil, errors.New("trailing data after journal JSON object")
	}
	if value == nil {
		return nil, errors.New("expected JSON object")
	}
	return value, nil
}

func orderedRow(row map[string]any) ([]string, []any, error) {
	columns := make([]string, 0, len(row))
	for column := range row {
		if !validMirrorIdent(column) {
			return nil, nil, fmt.Errorf("invalid journal column %q", column)
		}
		columns = append(columns, column)
	}
	// Sorting makes SQL and argument order stable across process restarts.
	sortStrings(columns)
	values := make([]any, len(columns))
	for i, column := range columns {
		values[i] = normalizeJournalValue(row[column])
	}
	return columns, values, nil
}

func orderedRowExcluding(row map[string]any, excluded []string) ([]string, []any, error) {
	columns, values, err := orderedRow(row)
	if err != nil {
		return nil, nil, err
	}
	outColumns, outValues := make([]string, 0, len(columns)), make([]any, 0, len(values))
	for i, column := range columns {
		if !contains(excluded, column) {
			outColumns = append(outColumns, column)
			outValues = append(outValues, values[i])
		}
	}
	if len(outColumns) == 0 {
		return nil, nil, errors.New("journal update has no mutable columns")
	}
	return outColumns, outValues, nil
}

func (a *SQLRemoteMirrorAdapter) whereKey(key map[string]any, first int) (string, []any, error) {
	columns := make([]string, 0, len(key))
	for column := range key {
		if !validMirrorIdent(column) {
			return "", nil, fmt.Errorf("invalid journal key column %q", column)
		}
		columns = append(columns, column)
	}
	sortStrings(columns)
	conditions, args := make([]string, len(columns)), make([]any, len(columns))
	for i, column := range columns {
		conditions[i] = a.quote(column) + " = " + a.placeholder(first+i)
		args[i] = key[column]
	}
	return strings.Join(conditions, " AND "), args, nil
}

func (a *SQLRemoteMirrorAdapter) insertSQL(table string, columns []string, values []any) (string, []any) {
	quoted, marks := make([]string, len(columns)), make([]string, len(columns))
	for i, column := range columns {
		quoted[i], marks[i] = a.quote(column), a.placeholder(i+1)
	}
	return "INSERT INTO " + table + " (" + strings.Join(quoted, ",") + ") VALUES (" + strings.Join(marks, ",") + ")", values
}

func (a *SQLRemoteMirrorAdapter) placeholder(index int) string {
	switch a.driver {
	case "postgres":
		return fmt.Sprintf("$%d", index)
	case "mssql":
		return fmt.Sprintf("@p%d", index)
	default:
		return "?"
	}
}

func (a *SQLRemoteMirrorAdapter) quote(identifier string) string {
	switch a.driver {
	case "mysql":
		return "`" + identifier + "`"
	default:
		return `"` + identifier + `"`
	}
}

func normalizeSQLValue(value any) any {
	switch typed := value.(type) {
	case []byte:
		return string(typed)
	case time.Time:
		return typed.UTC().Format(time.RFC3339Nano)
	default:
		return value
	}
}

func mirrorTimestamp(value any) sql.NullString {
	if value == nil {
		return sql.NullString{}
	}
	if typed, ok := value.(string); ok {
		return sql.NullString{String: typed, Valid: true}
	}
	return sql.NullString{String: fmt.Sprint(value), Valid: true}
}

func sameNullableString(left, right sql.NullString) bool {
	return left.Valid == right.Valid && (!left.Valid || compareMirrorTimestamps(left.String, right.String) == 0)
}

func compareMirrorTimestamps(left, right string) int {
	if leftTime, err := time.Parse(time.RFC3339Nano, left); err == nil {
		if rightTime, rightErr := time.Parse(time.RFC3339Nano, right); rightErr == nil {
			if leftTime.Before(rightTime) {
				return -1
			}
			if leftTime.After(rightTime) {
				return 1
			}
			return 0
		}
	}
	if leftNumber, err := strconv.ParseFloat(left, 64); err == nil {
		if rightNumber, rightErr := strconv.ParseFloat(right, 64); rightErr == nil {
			if leftNumber < rightNumber {
				return -1
			}
			if leftNumber > rightNumber {
				return 1
			}
			return 0
		}
	}
	return strings.Compare(left, right)
}
func indexOf(values []string, target string) int {
	for i, value := range values {
		if value == target {
			return i
		}
	}
	return -1
}
func normalizeJournalValue(value any) any {
	switch typed := value.(type) {
	case json.Number:
		if integer, err := typed.Int64(); err == nil {
			return integer
		}
		if decimal, err := typed.Float64(); err == nil {
			return decimal
		}
		return typed.String()
	case map[string]any, []any:
		encoded, err := json.Marshal(typed)
		if err != nil {
			return nil
		}
		return string(encoded)
	default:
		return value
	}
}

func sortStrings(values []string) { sort.Strings(values) }
