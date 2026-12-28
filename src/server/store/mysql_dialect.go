package store

import (
	"fmt"
	"regexp"
	"strings"
)

type mysqlQueryDialect struct{}

var (
	mysqlCreateIndexPattern      = regexp.MustCompile(`(?i)CREATE\s+(UNIQUE\s+)?INDEX\s+IF\s+NOT\s+EXISTS\s+`)
	mysqlAutoincrementPattern    = regexp.MustCompile(`(?i)INTEGER\s+PRIMARY\s+KEY\s+AUTOINCREMENT`)
	mysqlTextPrimaryKeyPattern   = regexp.MustCompile(`(?i)\b([a-z_][a-z0-9_]*)\s+TEXT\s+PRIMARY\s+KEY`)
	mysqlIndexableTextPattern    = regexp.MustCompile(`(?i)\b(email|username)\s+TEXT\b`)
	mysqlJSONColumnPattern       = regexp.MustCompile(`(?i)\b([a-z_][a-z0-9_]*_json)\s+TEXT\b`)
	mysqlJSONDefaultPattern      = regexp.MustCompile(`(?i)\bJSON\s+NOT\s+NULL\s+DEFAULT\s+('(?:''|[^'])*')`)
	mysqlTimestampPattern        = regexp.MustCompile(`(?i)(\s+)(TIMESTAMP)(\s+(?:NOT\s+NULL|NULL|DEFAULT)|\s*[,)]|$)`)
	mysqlBlobPattern             = regexp.MustCompile(`(?i)\bBLOB\b`)
	mysqlCurrentTimestampPattern = regexp.MustCompile(`(?i)\bCURRENT_TIMESTAMP\b(?:\s*\(\s*\d*\s*\))?`)
	mysqlNoCasePattern           = regexp.MustCompile(`(?i)\s+COLLATE\s+NOCASE\b`)
	mysqlStrftimePattern         = regexp.MustCompile(`(?i)strftime\s*\(\s*'%s'\s*,\s*'now'\s*\)`)
	mysqlEpochColumnPattern      = regexp.MustCompile(`(?i)strftime\s*\(\s*'%Y-%m-%dT%H:%M:%fZ'\s*,\s*([a-z_][a-z0-9_.]*)\s*,\s*'unixepoch'\s*\)`)
	mysqlIgnorePattern           = regexp.MustCompile(`(?i)^\s*INSERT\s+OR\s+IGNORE\s+INTO\s+`)
	mysqlReplacePattern          = regexp.MustCompile(`(?i)^\s*INSERT\s+OR\s+REPLACE\s+INTO\s+(?:srv_)?system_settings\s*\(key,\s*value,\s*updated_at\)`)
	mysqlConflictPattern         = regexp.MustCompile(`(?is)\s+ON\s+CONFLICT\s*(?:\([^)]*\))?\s+DO\s+(NOTHING|UPDATE\s+SET\s+.+?)(?:\s+WHERE\s+(.+))?$`)
	mysqlExcludedPattern         = regexp.MustCompile(`(?i)excluded\.([a-z_][a-z0-9_]*)`)
	mysqlContainsPattern         = regexp.MustCompile(`(?i)instr\s*\(\s*lower\(([^()]+)\)\s*,\s*lower\(([^()]+)\)\s*\)`)
	mysqlMaxPattern              = regexp.MustCompile(`(?i)MAX\s*\(\s*0\s*,\s*\(([^()]+)\)\s*(\*\s*[0-9]+)?\s*\)`)
	mysqlUnlimitedLimitPattern   = regexp.MustCompile(`(?i)LIMIT\s+-1`)
	mysqlCreateTableIfNotPattern = regexp.MustCompile(`(?i)CREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\s+`)
)

func (mysqlQueryDialect) prepare(query string, args []any) (string, []any, error) {
	query = postgresPrefixTableNames(query)
	query = mysqlQuoteReservedGroups(query)
	query = mysqlBlobPattern.ReplaceAllString(query, "LONGBLOB")
	query = mysqlAutoincrementPattern.ReplaceAllString(query, "BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY")
	query = mysqlTextPrimaryKeyPattern.ReplaceAllString(query, "$1 VARCHAR(191) PRIMARY KEY")
	query = mysqlIndexableTextPattern.ReplaceAllString(query, "$1 VARCHAR(191) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci")
	query = mysqlJSONColumnPattern.ReplaceAllString(query, "$1 JSON")
	query = mysqlJSONDefaultPattern.ReplaceAllString(query, "JSON NOT NULL DEFAULT ($1)")
	query = mysqlTimestampPattern.ReplaceAllString(query, "${1}DATETIME(6)${3}")
	query = mysqlCurrentTimestampPattern.ReplaceAllStringFunc(query, func(match string) string {
		if strings.Contains(match, "(") {
			return match
		}
		return match + "(6)"
	})
	if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(query)), "CREATE ") {
		query = mysqlNoCasePattern.ReplaceAllString(query, "")
	} else {
		query = mysqlNoCasePattern.ReplaceAllString(query, " COLLATE utf8mb4_general_ci")
	}
	query = mysqlStrftimePattern.ReplaceAllString(query, "UNIX_TIMESTAMP(UTC_TIMESTAMP())")
	query = mysqlEpochColumnPattern.ReplaceAllString(query, `DATE_FORMAT(FROM_UNIXTIME($1), '%Y-%m-%dT%H:%i:%s.%fZ')`)
	query = mysqlContainsPattern.ReplaceAllString(query, `LOCATE(LOWER($2), LOWER($1))`)
	query = mysqlMaxPattern.ReplaceAllString(query, `GREATEST(0, ($1)$2)`)
	query = mysqlUnlimitedLimitPattern.ReplaceAllString(query, "LIMIT 18446744073709551615")
	query = mysqlCreateIndexPattern.ReplaceAllString(query, "CREATE ${1}INDEX ")
	query = mysqlCreateTableIfNotPattern.ReplaceAllString(query, "CREATE TABLE IF NOT EXISTS ")
	query = mysqlIgnorePattern.ReplaceAllString(query, "INSERT IGNORE INTO ")
	if mysqlReplacePattern.MatchString(query) {
		query = mysqlReplacePattern.ReplaceAllString(query, "REPLACE INTO srv_system_settings (`key`, value, updated_at)")
	}
	query = mysqlQuoteReservedKey(query)
	if matches := mysqlConflictPattern.FindStringSubmatch(query); len(matches) > 0 {
		if strings.EqualFold(matches[1], "NOTHING") {
			query = mysqlConflictPattern.ReplaceAllString(query, "")
			query = regexp.MustCompile(`(?i)^\s*INSERT\s+INTO\s+`).ReplaceAllString(query, "INSERT IGNORE INTO ")
		} else {
			updates := strings.TrimSpace(matches[1][len("UPDATE SET"):])
			updates = mysqlExcludedPattern.ReplaceAllStringFunc(updates, func(value string) string {
				return "VALUES(" + strings.TrimPrefix(strings.ToLower(value), "excluded.") + ")"
			})
			if matches[2] != "" {
				updates = mysqlConditionalUpsert(updates, matches[2])
			}
			query = mysqlConflictPattern.ReplaceAllString(query, " ON DUPLICATE KEY UPDATE "+updates)
		}
	}
	if strings.Contains(strings.ToUpper(query), "ON CONFLICT") {
		return "", nil, fmt.Errorf("MySQL query contains an unsupported conflict clause")
	}
	return query, args, nil
}

func mysqlQuoteReservedGroups(query string) string {
	var output strings.Builder
	output.Grow(len(query) + 8)
	state := byte(0)
	for index := 0; index < len(query); {
		character := query[index]
		if state != 0 {
			output.WriteByte(character)
			index++
			if character == state {
				if index < len(query) && query[index] == state {
					output.WriteByte(query[index])
					index++
				} else {
					state = 0
				}
			}
			continue
		}
		if character == '\'' || character == '"' || character == '`' {
			state = character
			output.WriteByte(character)
			index++
			continue
		}
		if isSQLIdentifierStart(character) {
			end := index + 1
			for end < len(query) && isSQLIdentifierPart(query[end]) {
				end++
			}
			if strings.EqualFold(query[index:end], "groups") {
				output.WriteString("`groups`")
			} else {
				output.WriteString(query[index:end])
			}
			index = end
			continue
		}
		output.WriteByte(character)
		index++
	}
	return output.String()
}

func mysqlConditionalUpsert(assignments, condition string) string {
	condition = mysqlExcludedPattern.ReplaceAllStringFunc(condition, func(value string) string {
		return "VALUES(" + strings.TrimPrefix(strings.ToLower(value), "excluded.") + ")"
	})
	parts := mysqlSplitSQLAssignments(assignments)
	for index, assignment := range parts {
		column, value, ok := strings.Cut(assignment, "=")
		if !ok {
			continue
		}
		column = strings.TrimSpace(column)
		parts[index] = column + "=IF(" + condition + "," + strings.TrimSpace(value) + "," + column + ")"
	}
	return strings.Join(parts, ",")
}

func mysqlSplitSQLAssignments(value string) []string {
	parts := make([]string, 0, 4)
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
				parts = append(parts, strings.TrimSpace(value[start:index]))
				start = index + 1
			}
		}
	}
	return append(parts, strings.TrimSpace(value[start:]))
}

func mysqlQuoteReservedKey(query string) string {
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
		if character == '\'' || character == '"' || character == '`' {
			if character == '"' {
				end := index + 1
				for end < len(query) && query[end] != '"' {
					end++
				}
				if end < len(query) {
					output.WriteByte('`')
					output.WriteString(query[index+1 : end])
					output.WriteByte('`')
					index = end + 1
					continue
				}
			}
			state = character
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
			previous := strings.ToUpper(strings.TrimSpace(output.String()))
			if strings.EqualFold(identifier, "key") && !strings.HasSuffix(previous, "PRIMARY") && !strings.HasSuffix(previous, "FOREIGN") {
				output.WriteString("`key`")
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
