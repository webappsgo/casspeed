package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
)

type remoteTimestampExecutor interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func migratePostgresAppSecretTimestamps(ctx context.Context, database remoteTimestampExecutor) error {
	for _, column := range []string{"updated_at", "revoked_at"} {
		table := "srv_app_secrets"
		if column == "revoked_at" {
			table = "srv_app_secret_revocations"
		}
		var dataType string
		var defaultValue sql.NullString
		err := database.QueryRowContext(ctx, `SELECT data_type,column_default FROM information_schema.columns WHERE table_schema=current_schema() AND table_name=? AND column_name=?`, table, column).Scan(&dataType, &defaultValue)
		if err != nil {
			return fmt.Errorf("inspect PostgreSQL %s.%s: %w", table, column, err)
		}
		if dataType != "text" {
			statement := fmt.Sprintf(`ALTER TABLE %s ALTER COLUMN %s TYPE TEXT USING to_char(%s AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')`, table, column, column)
			if _, err := database.ExecContext(ctx, statement); err != nil {
				return fmt.Errorf("convert PostgreSQL %s.%s to UTC text: %w", table, column, err)
			}
		}
		if defaultValue.Valid {
			if _, err := database.ExecContext(ctx, fmt.Sprintf(`ALTER TABLE %s ALTER COLUMN %s DROP DEFAULT`, table, column)); err != nil {
				return fmt.Errorf("remove PostgreSQL %s.%s default: %w", table, column, err)
			}
		}
	}
	return nil
}

func migrateMySQLAppSecretTimestamps(ctx context.Context, database remoteTimestampExecutor) error {
	for _, entry := range []struct{ table, column string }{{"srv_app_secrets", "updated_at"}, {"srv_app_secret_revocations", "revoked_at"}} {
		var dataType string
		var defaultValue sql.NullString
		if err := database.QueryRowContext(ctx, `SELECT data_type,column_default FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name=? AND column_name=?`, entry.table, entry.column).Scan(&dataType, &defaultValue); err != nil {
			return fmt.Errorf("inspect MySQL %s.%s: %w", entry.table, entry.column, err)
		}
		needsFormatting := !strings.Contains(dataType, "text") && dataType != "varchar" && dataType != "char"
		if dataType != "longtext" || defaultValue.Valid {
			if _, err := database.ExecContext(ctx, fmt.Sprintf(`ALTER TABLE %s MODIFY COLUMN %s LONGTEXT NOT NULL`, entry.table, entry.column)); err != nil {
				return fmt.Errorf("convert MySQL %s.%s to text without a default: %w", entry.table, entry.column, err)
			}
		}
		if needsFormatting {
			if _, err := database.ExecContext(ctx, fmt.Sprintf(`UPDATE %s SET %s=DATE_FORMAT(%s,'%%Y-%%m-%%dT%%H:%%i:%%s.%%fZ')`, entry.table, entry.column, entry.column)); err != nil {
				return fmt.Errorf("format MySQL %s.%s as UTC text: %w", entry.table, entry.column, err)
			}
		}
	}
	return nil
}

func migrateMSSQLAppSecretTimestamps(ctx context.Context, database remoteTimestampExecutor) error {
	for _, entry := range []struct{ table, column string }{{"srv_app_secrets", "updated_at"}, {"srv_app_secret_revocations", "revoked_at"}} {
		var typeName string
		var maxLength int
		var defaultConstraint sql.NullString
		query := `SELECT types.name,columns.max_length,defaults.name FROM sys.columns columns JOIN sys.types types ON columns.user_type_id=types.user_type_id LEFT JOIN sys.default_constraints defaults ON columns.default_object_id=defaults.object_id WHERE columns.object_id=OBJECT_ID(?) AND columns.name=?`
		if err := database.QueryRowContext(ctx, query, "dbo."+entry.table, entry.column).Scan(&typeName, &maxLength, &defaultConstraint); err != nil {
			return fmt.Errorf("inspect SQL Server %s.%s: %w", entry.table, entry.column, err)
		}
		if defaultConstraint.Valid {
			constraint := strings.ReplaceAll(defaultConstraint.String, "]", "]]")
			if _, err := database.ExecContext(ctx, fmt.Sprintf(`ALTER TABLE dbo.%s DROP CONSTRAINT [%s]`, entry.table, constraint)); err != nil {
				return fmt.Errorf("remove SQL Server %s.%s default: %w", entry.table, entry.column, err)
			}
		}
		if typeName != "nvarchar" || maxLength != -1 {
			if _, err := database.ExecContext(ctx, fmt.Sprintf(`ALTER TABLE dbo.%s ALTER COLUMN %s NVARCHAR(MAX) NOT NULL`, entry.table, entry.column)); err != nil {
				return fmt.Errorf("convert SQL Server %s.%s to text: %w", entry.table, entry.column, err)
			}
			if typeName == "datetime" || typeName == "datetime2" || typeName == "smalldatetime" {
				statement := fmt.Sprintf(`UPDATE dbo.%s SET %s=FORMAT(TRY_CONVERT(DATETIME2(7),%s),'yyyy-MM-ddTHH:mm:ss.fffffffZ','en-US')`, entry.table, entry.column, entry.column)
				if _, err := database.ExecContext(ctx, statement); err != nil {
					return fmt.Errorf("format SQL Server %s.%s as UTC text: %w", entry.table, entry.column, err)
				}
			}
		}
	}
	return nil
}
