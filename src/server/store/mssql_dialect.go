package store

import (
	"fmt"
	"regexp"
	"strings"
)

type mssqlQueryDialect struct{}

type mssqlResult struct {
	lastID       int64
	rowsAffected int64
}

func (result mssqlResult) LastInsertId() (int64, error) { return result.lastID, nil }
func (result mssqlResult) RowsAffected() (int64, error) { return result.rowsAffected, nil }

var (
	mssqlCreateTablePattern         = regexp.MustCompile(`(?i)^\s*CREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\s+([a-z_][a-z0-9_]*)\s*\(`)
	mssqlCreateIndexPattern         = regexp.MustCompile(`(?i)^\s*CREATE\s+(UNIQUE\s+)?INDEX\s+IF\s+NOT\s+EXISTS\s+([a-z_][a-z0-9_]*)\s+ON\s+([a-z_][a-z0-9_]*)`)
	mssqlAutoincrementPattern       = regexp.MustCompile(`(?i)INTEGER\s+PRIMARY\s+KEY\s+AUTOINCREMENT`)
	mssqlTextPrimaryKeyPattern      = regexp.MustCompile(`(?i)\b([a-z_][a-z0-9_]*)\s+TEXT\s+PRIMARY\s+KEY`)
	mssqlTextUniquePattern          = regexp.MustCompile(`(?i)\b([a-z_][a-z0-9_]*)\s+TEXT\s+NOT\s+NULL\s+UNIQUE`)
	mssqlTextUniqueReorderedPattern = regexp.MustCompile(`(?i)\b([a-z_][a-z0-9_]*)\s+TEXT\s+UNIQUE\s+NOT\s+NULL`)
	mssqlTextNullableUniquePattern  = regexp.MustCompile(`(?i)\b([a-z_][a-z0-9_]*)\s+TEXT\s+UNIQUE\b`)
	mssqlIndexableTextPattern       = regexp.MustCompile(`(?i)\b(email|username|user_id|device_id|ip_hash|device_hash|activity_date)\s+TEXT\b`)
	mssqlDeviceIDTextPattern        = regexp.MustCompile(`(?i)\bdevice_id\s+TEXT\b`)
	mssqlDeviceDeleteSetNullPattern = regexp.MustCompile(`(?i)(FOREIGN\s+KEY\s*\(\s*device_id\s*\)\s+REFERENCES\s+(?:usr_)?devices\s*\(\s*id\s*\))\s+ON\s+DELETE\s+SET\s+NULL`)
	mssqlIndexableTextTypePattern   = regexp.MustCompile(`(?i)\b(email|username)\s+NVARCHAR\(255\)`)
	mssqlJSONPattern                = regexp.MustCompile(`(?i)\b([a-z_][a-z0-9_]*_json)\s+TEXT\b`)
	mssqlTimestampPattern           = regexp.MustCompile(`(?i)(\s+)TIMESTAMP(\s+(?:NOT\s+NULL|NULL|DEFAULT)|\s*[,)]|$)`)
	mssqlNoCasePattern              = regexp.MustCompile(`(?i)\s+COLLATE\s+NOCASE\b`)
	mssqlDefaultTruePattern         = regexp.MustCompile(`(?i)\bDEFAULT\s+TRUE\b`)
	mssqlDefaultFalsePattern        = regexp.MustCompile(`(?i)\bDEFAULT\s+FALSE\b`)
	mssqlStrftimeNowPattern         = regexp.MustCompile(`(?i)strftime\s*\(\s*'%s'\s*,\s*'now'\s*\)`)
	mssqlEpochColumnPattern         = regexp.MustCompile(`(?i)strftime\s*\(\s*'%Y-%m-%dT%H:%M:%fZ'\s*,\s*([a-z_][a-z0-9_.]*)\s*,\s*'unixepoch'\s*\)`)
	mssqlContainsPattern            = regexp.MustCompile(`(?i)instr\s*\(\s*lower\(([^()]+)\)\s*,\s*lower\(([^()]+)\)\s*\)`)
	mssqlSQLiteMaxPattern           = regexp.MustCompile(`(?i)MAX\s*\(\s*0\s*,\s*\(\s*\?\s*-\s*([a-z_][a-z0-9_.]*)\s*\)\s*\*\s*1000\s*\)`)
	mssqlUnlimitedLimitPattern      = regexp.MustCompile(`(?i)\s+LIMIT\s+-1\s+OFFSET\s+(\?|[0-9]+)`)
	mssqlLimitOffsetPattern         = regexp.MustCompile(`(?i)\s+LIMIT\s+(@p[0-9]+|[0-9]+)\s+OFFSET\s+(@p[0-9]+|[0-9]+)\s*$`)
	mssqlLimitPattern               = regexp.MustCompile(`(?i)\s+LIMIT\s+(@p[0-9]+|[0-9]+)\s*$`)
	mssqlQualifyTablePattern        = regexp.MustCompile(`(?i)\b(FROM|JOIN|UPDATE|INTO|REFERENCES)\s+([a-z_][a-z0-9_]*)`)
	mssqlIgnorePattern              = regexp.MustCompile(`(?is)^\s*INSERT\s+OR\s+IGNORE\s+INTO\s+`)
	mssqlReplacePattern             = regexp.MustCompile(`(?is)^\s*INSERT\s+OR\s+REPLACE\s+INTO\s+([a-z_][a-z0-9_]*)\s*\(([^)]+)\)\s*VALUES\s*\((.*)\)\s*$`)
	mssqlConflictPattern            = regexp.MustCompile(`(?is)^\s*INSERT\s+(?:OR\s+IGNORE\s+)?INTO\s+([a-z_][a-z0-9_]*)\s*\(([^)]+)\)\s*VALUES\s*\(([^)]+)\)\s+ON\s+CONFLICT\s*\(([^)]+)\)\s+DO\s+(NOTHING|UPDATE\s+SET\s+(.+))\s*$`)
	mssqlInsertPattern              = regexp.MustCompile(`(?i)^\s*INSERT\s+INTO\s+(?:dbo\.)?([a-z_][a-z0-9_]*)`)
	mssqlMergeTargetPattern         = regexp.MustCompile(`(?i)^\s*MERGE\s+(?:dbo\.)?([a-z_][a-z0-9_]*)`)
)

var mssqlReturningTables = map[string]struct{}{
	"usr_server_roles": {}, "usr_users": {}, "usr_user_login_failures": {}, "usr_user_activity": {},
	"usr_user_preferences": {}, "usr_admins": {}, "usr_invites": {}, "usr_admin_invites": {}, "usr_user_invites": {}, "usr_tokens": {},
	"srv_scheduler_history": {},
}

func (mssqlQueryDialect) prepare(query string, args []any) (string, []any, error) {
	query = postgresPrefixTableNames(query)
	query = strings.ReplaceAll(query, "`", "")
	query = mssqlAutoincrementPattern.ReplaceAllString(query, "BIGINT IDENTITY(1,1) PRIMARY KEY")
	query = mssqlDeviceDeleteSetNullPattern.ReplaceAllString(query, "$1")
	query = mssqlTextPrimaryKeyPattern.ReplaceAllString(query, "$1 NVARCHAR(255) PRIMARY KEY")
	query = mssqlTextUniquePattern.ReplaceAllString(query, "$1 NVARCHAR(255) NOT NULL UNIQUE")
	query = mssqlTextUniqueReorderedPattern.ReplaceAllString(query, "$1 NVARCHAR(255) NOT NULL UNIQUE")
	query = mssqlTextNullableUniquePattern.ReplaceAllString(query, "$1 NVARCHAR(255) UNIQUE")
	query = mssqlDeviceIDTextPattern.ReplaceAllString(query, "device_id NVARCHAR(255)")
	query = mssqlIndexableTextPattern.ReplaceAllString(query, "$1 NVARCHAR(255) COLLATE Latin1_General_100_CI_AS")
	query = mssqlAddIndexableTextCollation(query)
	query = mssqlJSONPattern.ReplaceAllString(query, "$1 NVARCHAR(MAX)")
	query = strings.ReplaceAll(query, "BLOB", "VARBINARY(MAX)")
	query = regexp.MustCompile(`(?i)\bBOOLEAN\b`).ReplaceAllString(query, "BIT")
	query = mssqlDefaultTruePattern.ReplaceAllString(query, "DEFAULT 1")
	query = mssqlDefaultFalsePattern.ReplaceAllString(query, "DEFAULT 0")
	query = mssqlTimestampPattern.ReplaceAllString(query, "${1}DATETIME2${2}")
	if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(query)), "CREATE ") {
		query = mssqlNoCasePattern.ReplaceAllString(query, "")
	} else {
		query = mssqlNoCasePattern.ReplaceAllString(query, " COLLATE Latin1_General_100_CI_AS")
	}
	query = mssqlStrftimeNowPattern.ReplaceAllString(query, `DATEDIFF_BIG(SECOND, '1970-01-01', SYSUTCDATETIME())`)
	query = mssqlEpochColumnPattern.ReplaceAllString(query, `CONVERT(VARCHAR(23), DATEADD(MILLISECOND, ($1 % 1) * 1000, DATEADD(SECOND, $1, '1970-01-01')), 126) + 'Z'`)
	query = mssqlContainsPattern.ReplaceAllString(query, `CHARINDEX(LOWER($2), LOWER($1))`)
	query, args = mssqlTranslateSQLiteMax(query, args)
	query = mssqlUnlimitedLimitPattern.ReplaceAllString(query, " OFFSET $1 ROWS")
	query = mssqlGuardDDL(query)
	if mssqlReplacePattern.MatchString(query) {
		var err error
		query, err = mssqlReplaceStatement(query)
		if err != nil {
			return "", nil, err
		}
	}
	ignoredDuplicate := mssqlIgnorePattern.MatchString(query)
	query = mssqlIgnorePattern.ReplaceAllString(query, "INSERT INTO ")
	query, args, err := mssqlPlaceholders(query, args)
	if err != nil {
		return "", nil, err
	}
	if mssqlConflictPattern.MatchString(query) {
		query, err = mssqlMergeStatement(query)
		if err != nil {
			return "", nil, err
		}
	} else if strings.Contains(strings.ToUpper(query), "ON CONFLICT") || strings.Contains(strings.ToUpper(query), "INSERT OR IGNORE") {
		return "", nil, fmt.Errorf("SQL Server query uses an unsupported SQLite conflict form")
	}
	query = mssqlApplyLimit(query)
	query = mssqlQualifyTableNames(query)
	query = mssqlQuoteReservedKey(query)
	if ignoredDuplicate {
		query = "BEGIN TRY " + query + " END TRY BEGIN CATCH IF ERROR_NUMBER() NOT IN (2601,2627) THROW; END CATCH"
	}
	return query, args, nil
}

func mssqlAddIndexableTextCollation(query string) string {
	matches := mssqlIndexableTextTypePattern.FindAllStringSubmatchIndex(query, -1)
	for index := len(matches) - 1; index >= 0; index-- {
		match := matches[index]
		end := match[1]
		suffix := strings.TrimLeft(query[end:], " \t\r\n")
		if strings.HasPrefix(strings.ToUpper(suffix), "COLLATE") {
			continue
		}
		query = query[:end] + " COLLATE Latin1_General_100_CI_AS" + query[end:]
	}
	return query
}

func mssqlQualifyTableNames(query string) string {
	matches := mssqlQualifyTablePattern.FindAllStringSubmatchIndex(query, -1)
	for index := len(matches) - 1; index >= 0; index-- {
		match := matches[index]
		name := strings.ToLower(query[match[4]:match[5]])
		if name == "dbo" || name == "sys" || name == "information_schema" || match[5] < len(query) && query[match[5]] == '.' {
			continue
		}
		query = query[:match[4]] + "dbo." + query[match[4]:]
	}
	return query
}

func mssqlTranslateSQLiteMax(query string, args []any) (string, []any) {
	match := mssqlSQLiteMaxPattern.FindStringSubmatchIndex(query)
	if match == nil {
		return query, args
	}
	argumentIndex := mssqlQuestionCount(query[:match[0]])
	if argumentIndex >= len(args) {
		return query, args
	}
	column := query[match[2]:match[3]]
	translated := "CASE WHEN (? - " + column + ") < 0 THEN 0 ELSE (? - " + column + ") END * 1000"
	query = query[:match[0]] + translated + query[match[1]:]
	args = append(args, nil)
	copy(args[argumentIndex+2:], args[argumentIndex+1:len(args)-1])
	args[argumentIndex+1] = args[argumentIndex]
	return query, args
}

func mssqlQuestionCount(query string) int {
	var count int
	var quote byte
	for index := 0; index < len(query); index++ {
		character := query[index]
		if quote != 0 {
			if character == quote {
				if index+1 < len(query) && query[index+1] == quote {
					index++
				} else {
					quote = 0
				}
			}
			continue
		}
		if character == '\'' || character == '"' {
			quote = character
			continue
		}
		if character == '?' {
			count++
		}
	}
	return count
}

func mssqlReplaceStatement(query string) (string, error) {
	matches := mssqlReplacePattern.FindStringSubmatch(query)
	if len(matches) != 4 {
		return "", fmt.Errorf("unsupported SQL Server replace statement")
	}
	table := strings.ToLower(matches[1])
	columns := splitSQLDefinitions(matches[2])
	values := splitSQLDefinitions(matches[3])
	if len(columns) != len(values) || len(columns) == 0 || !strings.EqualFold(strings.TrimSpace(columns[0]), "key") {
		return "", fmt.Errorf("SQL Server replace statement requires key as the first column")
	}
	for index := range columns {
		columns[index] = strings.TrimSpace(columns[index])
		values[index] = strings.TrimSpace(values[index])
		if strings.EqualFold(columns[index], "key") {
			columns[index] = "[key]"
		}
	}
	updates := make([]string, 0, len(columns)-1)
	for _, column := range columns[1:] {
		updates = append(updates, "target."+column+"=source."+column)
	}
	if len(updates) == 0 {
		return "", fmt.Errorf("SQL Server replace statement has no update columns")
	}
	var output strings.Builder
	output.WriteString("MERGE dbo.")
	output.WriteString(table)
	output.WriteString(" WITH (HOLDLOCK) AS target USING (VALUES (")
	output.WriteString(strings.Join(values, ","))
	output.WriteString(")) AS source (")
	output.WriteString(strings.Join(columns, ","))
	output.WriteString(") ON target.[key]=source.[key] WHEN MATCHED THEN UPDATE SET ")
	output.WriteString(strings.Join(updates, ","))
	output.WriteString(" WHEN NOT MATCHED THEN INSERT (")
	output.WriteString(strings.Join(columns, ","))
	output.WriteString(") VALUES (")
	for index, column := range columns {
		columns[index] = "source." + column
	}
	output.WriteString(strings.Join(columns, ","))
	output.WriteString(");")
	return output.String(), nil
}

func mssqlApplyLimit(query string) string {
	if matches := mssqlLimitOffsetPattern.FindStringSubmatch(query); len(matches) == 3 {
		return mssqlLimitOffsetPattern.ReplaceAllString(query, " OFFSET $2 ROWS FETCH NEXT $1 ROWS ONLY")
	}
	matches := mssqlLimitPattern.FindStringSubmatch(query)
	if len(matches) != 2 {
		return query
	}
	query = mssqlLimitPattern.ReplaceAllString(query, "")
	selectPattern := regexp.MustCompile(`(?i)^(\s*SELECT\s+(?:DISTINCT\s+)?)`)
	return selectPattern.ReplaceAllString(query, "${1}TOP ("+matches[1]+") ")
}

func mssqlQuoteReservedKey(query string) string {
	var output strings.Builder
	output.Grow(len(query) + 8)
	state := byte(0)
	for index := 0; index < len(query); {
		character := query[index]
		next := byte(0)
		if index+1 < len(query) {
			next = query[index+1]
		}
		if state != 0 {
			output.WriteByte(character)
			index++
			if character == state {
				if next == state {
					output.WriteByte(next)
					index++
				} else {
					state = 0
				}
			}
			continue
		}
		if character == '\'' || character == '"' || character == '[' {
			state = character
			if character == '[' {
				state = ']'
			}
			output.WriteByte(character)
			index++
			continue
		}
		if isSQLIdentifierStart(character) {
			end := index + 1
			for end < len(query) && isSQLIdentifierPart(query[end]) {
				end++
			}
			identifier := query[index:end]
			if strings.EqualFold(identifier, "key") {
				preceding := strings.ToUpper(output.String())
				if strings.HasSuffix(preceding, "PRIMARY ") || strings.HasSuffix(preceding, "FOREIGN ") {
					output.WriteString("KEY")
				} else {
					output.WriteString("[key]")
				}
			} else {
				output.WriteString(identifier)
			}
			index = end
			continue
		}
		output.WriteByte(character)
		index++
	}
	return output.String()
}

func mssqlGuardDDL(query string) string {
	if matches := mssqlCreateTablePattern.FindStringSubmatch(query); len(matches) == 2 {
		table := matches[1]
		return mssqlCreateTablePattern.ReplaceAllString(query, "IF OBJECT_ID(N'dbo."+table+"', N'U') IS NULL CREATE TABLE dbo."+table+" (")
	}
	if matches := mssqlCreateIndexPattern.FindStringSubmatch(query); len(matches) == 4 {
		unique, index, table := matches[1], matches[2], matches[3]
		create := regexp.MustCompile(`(?i)^\s*CREATE\s+(?:UNIQUE\s+)?INDEX\s+IF\s+NOT\s+EXISTS\s+`)
		query = create.ReplaceAllString(query, "IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'"+index+"' AND object_id = OBJECT_ID(N'dbo."+table+"')) CREATE "+unique+"INDEX ")
		return regexp.MustCompile(`(?i)(\bON\s+)(?:dbo\.)?`+regexp.QuoteMeta(table)+`\b`).ReplaceAllString(query, "${1}dbo."+table)
	}
	return query
}

func mssqlPlaceholders(query string, args []any) (string, []any, error) {
	var output strings.Builder
	output.Grow(len(query) + len(args)*3)
	state := byte(0)
	count := 0
	for index := 0; index < len(query); index++ {
		character := query[index]
		next := byte(0)
		if index+1 < len(query) {
			next = query[index+1]
		}
		if state != 0 {
			output.WriteByte(character)
			if character == state {
				if next == state {
					output.WriteByte(next)
					index++
				} else {
					state = 0
				}
			}
			continue
		}
		if character == '\'' || character == '"' {
			state = character
			output.WriteByte(character)
			continue
		}
		if character == '?' {
			count++
			fmt.Fprintf(&output, "@p%d", count)
			continue
		}
		output.WriteByte(character)
	}
	if count != len(args) {
		return "", nil, fmt.Errorf("SQL Server query has %d placeholders for %d arguments", count, len(args))
	}
	converted := output.String()
	for index := range args {
		if value, ok := args[index].(bool); ok {
			if value {
				args[index] = int64(1)
			} else {
				args[index] = int64(0)
			}
		}
	}
	return converted, args, nil
}

func mssqlMergeStatement(query string) (string, error) {
	matches := mssqlConflictPattern.FindStringSubmatch(query)
	if len(matches) < 6 {
		return "", fmt.Errorf("unsupported SQL Server upsert form")
	}
	table := matches[1]
	columns := splitSQLDefinitions(matches[2])
	values := splitSQLDefinitions(matches[3])
	keys := splitSQLDefinitions(matches[4])
	if len(columns) != len(values) || len(keys) == 0 {
		return "", fmt.Errorf("SQL Server upsert has an invalid column/value mapping")
	}
	for index := range columns {
		columns[index] = strings.TrimSpace(columns[index])
		values[index] = strings.TrimSpace(values[index])
	}
	for index := range keys {
		keys[index] = strings.TrimSpace(keys[index])
	}
	var output strings.Builder
	output.WriteString("MERGE dbo.")
	output.WriteString(table)
	output.WriteString(" WITH (HOLDLOCK) AS target USING (VALUES (")
	output.WriteString(strings.Join(values, ","))
	output.WriteString(")) AS source (")
	output.WriteString(strings.Join(columns, ","))
	output.WriteString(") ON ")
	conditions := make([]string, len(keys))
	for index, key := range keys {
		conditions[index] = "target." + key + "=source." + key
	}
	output.WriteString(strings.Join(conditions, " AND "))
	if strings.EqualFold(strings.TrimSpace(matches[5]), "NOTHING") {
		output.WriteString(" WHEN NOT MATCHED THEN INSERT (")
		output.WriteString(strings.Join(columns, ","))
		output.WriteString(") VALUES (")
		for index, column := range columns {
			columns[index] = "source." + column
		}
		output.WriteString(strings.Join(columns, ","))
		output.WriteString(");")
		return output.String(), nil
	}
	updates := mysqlSplitSQLAssignments(strings.TrimSpace(strings.TrimPrefix(matches[6], "UPDATE SET")))
	if len(updates) == 0 {
		return "", fmt.Errorf("SQL Server upsert has no update assignments")
	}
	output.WriteString(" WHEN MATCHED THEN UPDATE SET ")
	for index, assignment := range updates {
		column, value, ok := strings.Cut(assignment, "=")
		if !ok {
			return "", fmt.Errorf("SQL Server upsert contains an invalid assignment")
		}
		value = mysqlExcludedPattern.ReplaceAllStringFunc(value, func(item string) string {
			return "source." + strings.TrimPrefix(strings.ToLower(item), "excluded.")
		})
		updates[index] = "target." + strings.TrimSpace(column) + "=" + strings.TrimSpace(value)
	}
	output.WriteString(strings.Join(updates, ","))
	output.WriteString(";")
	return output.String(), nil
}

func mssqlInsertReturnsID(query string) bool {
	match := mssqlInsertPattern.FindStringSubmatch(query)
	if len(match) != 2 {
		match = mssqlMergeTargetPattern.FindStringSubmatch(query)
	}
	if len(match) != 2 {
		return false
	}
	_, ok := mssqlReturningTables[strings.ToLower(match[1])]
	return ok
}

func mssqlInsertOutputID(query string) string {
	if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(query)), "MERGE ") {
		trimmed := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(query), ";"))
		return trimmed + " OUTPUT INSERTED.id;"
	}
	for _, marker := range []string{" VALUES ", " SELECT "} {
		if index := strings.Index(strings.ToUpper(query), marker); index >= 0 {
			return query[:index] + " OUTPUT INSERTED.id" + query[index:]
		}
	}
	return query
}
