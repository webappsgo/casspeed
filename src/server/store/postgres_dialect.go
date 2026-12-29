package store

import (
	"fmt"
	"regexp"
	"strings"
)

type queryDialect interface {
	prepare(string, []any) (string, []any, error)
}

type sqliteQueryDialect struct{}

func (sqliteQueryDialect) prepare(query string, args []any) (string, []any, error) {
	return query, args, nil
}

type postgresQueryDialect struct{}

var postgresTablePrefixes = func() map[string]string {
	userTables := strings.Fields(`admins server_roles users user_audit_subjects user_login_failures api_login_fingerprints user_activity user_api_daily_activity user_account_lockouts devices speed_tests tokens sessions external_auth_transactions user_totp_secrets admin_totp_secrets partial_sessions passkeys passkey_recovery_codes recovery_keys recovery_acknowledgements webauthn_challenges user_reauthentication_proofs reauth_proofs user_notifications user_data_requests user_data_status_capabilities password_history invites admin_invites password_reset_tokens email_verifications user_activation_tokens user_activations user_invites schema_migrations user_preferences user_consents email_verification_tokens api_tokens oauth_tokens trusted_devices user_sessions totp_secrets`)
	serverTables := strings.Fields(`rate_limit_counters admin_notifications admin_notification_preferences breach_notifications compliance_breaches compliance_breach_events compliance_reports compliance_state_meta admin_preferences admin_sessions maintenance_probe system_settings app_secrets app_secret_revocations cluster_nodes cluster_join_tokens cluster_state learned_origins security_reports captcha_challenges security_thanks security_keypair_metadata audit_log backups scheduler_tasks scheduler_history update_check_state ssl_certificate_reminders webhook_outbox config config_meta agents agent_metrics`)
	prefixes := make(map[string]string, len(userTables)+len(serverTables))
	for _, table := range userTables {
		prefixes[table] = "usr_"
	}
	for _, table := range serverTables {
		prefixes[table] = "srv_"
	}
	return prefixes
}()

var postgresTableRenamePattern = regexp.MustCompile(`(?i)^\s*ALTER\s+TABLE\s+[a-z_][a-z0-9_]*\s+RENAME\s+TO\s+[a-z_][a-z0-9_]*\s*;?\s*$`)

func postgresPrefixTableNames(query string) string {
	trimmed := strings.TrimSpace(query)
	if strings.HasPrefix(strings.ToUpper(trimmed), "RENAME TABLE ") || postgresTableRenamePattern.MatchString(query) {
		return query
	}
	var out strings.Builder
	out.Grow(len(query) + 32)
	state := byte(0)
	for index := 0; index < len(query); {
		character := query[index]
		next := byte(0)
		if index+1 < len(query) {
			next = query[index+1]
		}
		if state == '\'' || state == '-' || state == '/' {
			out.WriteByte(character)
			index++
			if state == '\'' && character == '\'' {
				if next == '\'' {
					out.WriteByte(next)
					index++
				} else {
					state = 0
				}
			} else if state == '-' && character == '\n' {
				state = 0
			} else if state == '/' && character == '*' && next == '/' {
				out.WriteByte(next)
				index++
				state = 0
			}
			continue
		}
		if character == '\'' {
			state = '\''
			out.WriteByte(character)
			index++
			continue
		}
		if character == '-' && next == '-' {
			state = '-'
			out.WriteString("--")
			index += 2
			continue
		}
		if character == '/' && next == '*' {
			state = '/'
			out.WriteString("/*")
			index += 2
			continue
		}
		if character == '"' || character == '`' {
			end := index + 1
			for end < len(query) && query[end] != character {
				end++
			}
			if end < len(query) {
				identifier := query[index+1 : end]
				if prefix, ok := postgresTablePrefixes[strings.ToLower(identifier)]; ok && !strings.HasPrefix(strings.ToLower(identifier), "usr_") && !strings.HasPrefix(strings.ToLower(identifier), "srv_") {
					identifier = prefix + identifier
				}
				out.WriteByte('"')
				out.WriteString(identifier)
				out.WriteByte('"')
				index = end + 1
				continue
			}
		}
		if isSQLIdentifierStart(character) {
			end := index + 1
			for end < len(query) && isSQLIdentifierPart(query[end]) {
				end++
			}
			identifier := query[index:end]
			if prefix, ok := postgresTablePrefixes[strings.ToLower(identifier)]; ok && !strings.HasPrefix(strings.ToLower(identifier), "usr_") && !strings.HasPrefix(strings.ToLower(identifier), "srv_") {
				out.WriteString(prefix)
			}
			out.WriteString(identifier)
			index = end
			continue
		}
		out.WriteByte(character)
		index++
	}
	return out.String()
}

func isSQLIdentifierStart(character byte) bool {
	return character == '_' || character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z'
}

func isSQLIdentifierPart(character byte) bool {
	return isSQLIdentifierStart(character) || character >= '0' && character <= '9'
}

var (
	postgresInsertPattern          = regexp.MustCompile(`(?i)^\s*INSERT\s+INTO\s+([a-z_][a-z0-9_]*)`)
	postgresIgnorePattern          = regexp.MustCompile(`(?i)^\s*INSERT\s+OR\s+IGNORE\s+INTO\s+`)
	postgresReplacePattern         = regexp.MustCompile(`(?i)^\s*INSERT\s+OR\s+REPLACE\s+INTO\s+(?:srv_)?system_settings\s*\(key,\s*value,\s*updated_at\)`)
	postgresStrftimePattern        = regexp.MustCompile(`(?i)strftime\s*\(\s*'%s'\s*,\s*'now'\s*\)`)
	postgresEpochColumnPattern     = regexp.MustCompile(`(?i)strftime\s*\(\s*'%Y-%m-%dT%H:%M:%fZ'\s*,\s*([a-z_][a-z0-9_.]*)\s*,\s*'unixepoch'\s*\)`)
	postgresContainsPattern        = regexp.MustCompile(`(?i)instr\s*\(\s*lower\(([^()]+)\)\s*,\s*lower\((\$[0-9]+)\)\s*\)`)
	postgresAssignmentPattern      = regexp.MustCompile(`(?i)([a-z_][a-z0-9_]*)\s*=\s*\?`)
	postgresSQLiteMaxPattern       = regexp.MustCompile(`(?i)MAX\s*\(\s*0\s*,\s*\((\$[0-9]+)\s*-\s*started_at\)\s*\*\s*1000\s*\)`)
	postgresUnlimitedOffsetPattern = regexp.MustCompile(`(?i)\s+LIMIT\s+-1\s+(OFFSET)`)
	postgresNoCasePattern          = regexp.MustCompile(`(?i)([a-z_][a-z0-9_]*)\s+COLLATE\s+NOCASE`)
	postgresJSONColumnPattern      = regexp.MustCompile(`(?i)\b([a-z_][a-z0-9_]*_json)\s+TEXT\b`)
	postgresTimestampPattern       = regexp.MustCompile(`(?i)(\b[a-z_][a-z0-9_]*\s+)TIMESTAMP\b`)
)

var postgresReturningTables = map[string]struct{}{
	"usr_server_roles": {}, "usr_users": {}, "usr_user_login_failures": {}, "usr_user_activity": {},
	"usr_user_preferences": {}, "usr_admins": {}, "usr_invites": {}, "usr_tokens": {},
	"srv_scheduler_history": {},
}

func (postgresQueryDialect) prepare(query string, args []any) (string, []any, error) {
	query = postgresPrefixTableNames(query)
	converted, convertedArgs, err := postgresPlaceholders(query, args)
	if err != nil {
		return "", nil, err
	}
	converted = strings.ReplaceAll(converted, "`", `"`)
	converted = strings.ReplaceAll(converted, "BLOB", "BYTEA")
	converted = strings.ReplaceAll(converted, "INTEGER PRIMARY KEY AUTOINCREMENT", "BIGSERIAL PRIMARY KEY")
	converted = postgresJSONColumnPattern.ReplaceAllString(converted, "$1 JSONB")
	converted = postgresTimestampPattern.ReplaceAllString(converted, "${1}TIMESTAMPTZ")
	converted = postgresNoCasePattern.ReplaceAllString(converted, "LOWER($1)")
	converted = postgresStrftimePattern.ReplaceAllString(converted, "FLOOR(EXTRACT(EPOCH FROM CURRENT_TIMESTAMP))::BIGINT")
	converted = postgresEpochColumnPattern.ReplaceAllString(converted, `to_char(to_timestamp($1), 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')`)
	converted = postgresContainsPattern.ReplaceAllString(converted, `POSITION(LOWER($2) IN LOWER($1))`)
	converted = postgresSQLiteMaxPattern.ReplaceAllString(converted, `GREATEST(0, $1)`)
	converted = postgresUnlimitedOffsetPattern.ReplaceAllString(converted, " $1")
	converted = postgresIgnorePattern.ReplaceAllString(converted, "INSERT INTO ")
	if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(query)), "INSERT OR IGNORE ") && !strings.Contains(strings.ToUpper(converted), "ON CONFLICT") {
		converted = appendConflictDoNothing(converted)
	}
	if postgresReplacePattern.MatchString(query) {
		converted = postgresReplacePattern.ReplaceAllString(converted, "INSERT INTO srv_system_settings (key, value, updated_at)")
		converted = appendConflictUpdate(converted, "key", "value=EXCLUDED.value, updated_at=EXCLUDED.updated_at")
	}
	return converted, convertedArgs, nil
}

func appendConflictDoNothing(query string) string {
	trimmed := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(query), ";"))
	return trimmed + " ON CONFLICT DO NOTHING"
}

func appendConflictUpdate(query, key, updates string) string {
	trimmed := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(query), ";"))
	return trimmed + " ON CONFLICT (" + key + ") DO UPDATE SET " + updates
}

func postgresPlaceholders(query string, args []any) (string, []any, error) {
	var out strings.Builder
	out.Grow(len(query) + len(args)*2)
	state := byte(0)
	placeholders := make([]int, 0, len(args))
	for index := 0; index < len(query); index++ {
		character := query[index]
		next := byte(0)
		if index+1 < len(query) {
			next = query[index+1]
		}
		switch state {
		case '\'', '"', '`':
			out.WriteByte(character)
			if character == state {
				if next == state {
					out.WriteByte(next)
					index++
				} else {
					state = 0
				}
			}
		case '-':
			out.WriteByte(character)
			if character == '\n' {
				state = 0
			}
		case '/':
			out.WriteByte(character)
			if character == '*' && next == '/' {
				out.WriteByte(next)
				index++
				state = 0
			}
		default:
			switch {
			case character == '\'' || character == '"' || character == '`':
				state = character
				out.WriteByte(character)
			case character == '-' && next == '-':
				out.WriteString("--")
				index++
				state = '-'
			case character == '/' && next == '*':
				out.WriteString("/*")
				index++
				state = '/'
			case character == '?':
				placeholders = append(placeholders, len(placeholders)+1)
				fmt.Fprintf(&out, "$%d", len(placeholders))
			default:
				out.WriteByte(character)
			}
		}
	}
	if len(placeholders) != len(args) {
		return "", nil, fmt.Errorf("PostgreSQL query has %d placeholders for %d arguments", len(placeholders), len(args))
	}
	preparedArgs := append([]any(nil), args...)
	columns := postgresPlaceholderColumns(query)
	for index, argument := range preparedArgs {
		if _, ok := argument.(bool); !ok {
			continue
		}
		if index < len(columns) && columns[index] == "visible" {
			continue
		}
		if argument.(bool) {
			preparedArgs[index] = int64(1)
		} else {
			preparedArgs[index] = int64(0)
		}
	}
	return out.String(), preparedArgs, nil
}

func postgresPlaceholderColumns(query string) []string {
	query = postgresIgnorePattern.ReplaceAllString(query, "INSERT INTO ")
	query = postgresReplacePattern.ReplaceAllString(query, "INSERT INTO system_settings (key, value, updated_at)")
	upper := strings.ToUpper(query)
	insertAt := strings.Index(upper, "INSERT INTO ")
	if insertAt >= 0 {
		open := strings.Index(query[insertAt:], "(")
		close := strings.Index(query[insertAt:], ")")
		valuesAt := strings.Index(strings.ToUpper(query[insertAt:]), "VALUES")
		if open >= 0 && close > open && valuesAt > close {
			columnText := query[insertAt+open+1 : insertAt+close]
			valueOpen := strings.Index(query[insertAt+valuesAt:], "(")
			if valueOpen >= 0 {
				valueStart := insertAt + valuesAt + valueOpen + 1
				columns := strings.Split(columnText, ",")
				values := splitSQLValues(query[valueStart:])
				if len(columns) == len(values) {
					out := make([]string, len(values))
					for index, column := range columns {
						out[index] = strings.ToLower(strings.Trim(strings.TrimSpace(column), `"`))
					}
					return out
				}
			}
		}
	}
	assignments := postgresAssignmentPattern.FindAllStringSubmatch(query, -1)
	columns := make([]string, len(assignments))
	for index, assignment := range assignments {
		columns[index] = strings.ToLower(assignment[1])
	}
	return columns
}

func splitSQLValues(values string) []string {
	var parts []string
	start := 0
	depth := 0
	quoted := byte(0)
	for index := 0; index < len(values); index++ {
		character := values[index]
		if quoted != 0 {
			if character == quoted {
				if index+1 < len(values) && values[index+1] == quoted {
					index++
				} else {
					quoted = 0
				}
			}
			continue
		}
		switch character {
		case '\'', '"':
			quoted = character
		case '(':
			depth++
		case ')':
			if depth == 0 {
				parts = append(parts, strings.TrimSpace(values[start:index]))
				return parts
			}
			depth--
		case ',':
			if depth == 0 {
				parts = append(parts, strings.TrimSpace(values[start:index]))
				start = index + 1
			}
		}
	}
	return nil
}

type postgresResult struct {
	lastID       int64
	rowsAffected int64
}

func (result postgresResult) LastInsertId() (int64, error) { return result.lastID, nil }
func (result postgresResult) RowsAffected() (int64, error) { return result.rowsAffected, nil }

func postgresInsertReturnsID(query string) bool {
	match := postgresInsertPattern.FindStringSubmatch(query)
	if len(match) != 2 {
		return false
	}
	_, ok := postgresReturningTables[strings.ToLower(match[1])]
	return ok && !strings.Contains(strings.ToUpper(query), "RETURNING ")
}
