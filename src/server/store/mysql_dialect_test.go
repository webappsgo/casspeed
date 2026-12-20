package store

import (
	"strings"
	"testing"
)

func TestMySQLDialectPreparesCoreStatements(t *testing.T) {
	dialect := mysqlQueryDialect{}
	tests := []struct {
		name  string
		query string
		args  []any
		want  string
	}{
		{
			name:  "ignore and prefix",
			query: `INSERT OR IGNORE INTO users(username) VALUES(?)`,
			args:  []any{"alice"},
			want:  `INSERT IGNORE INTO usr_users(username) VALUES(?)`,
		},
		{
			name:  "simple conflict update",
			query: `INSERT INTO app_secrets(name,value) VALUES(?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value`,
			args:  []any{"installation_secret", "value"},
			want:  `INSERT INTO srv_app_secrets(name,value) VALUES(?,?) ON DUPLICATE KEY UPDATE value=VALUES(value)`,
		},
		{
			name:  "conditional update",
			query: `INSERT INTO learned_origins(host,observed_at) VALUES(?,?) ON CONFLICT(host) DO UPDATE SET observed_at=excluded.observed_at WHERE learned_origins.observed_at < excluded.observed_at - 60`,
			args:  []any{"proxy.example.test", int64(100)},
			want:  `INSERT INTO srv_learned_origins(host,observed_at) VALUES(?,?) ON DUPLICATE KEY UPDATE observed_at=IF(srv_learned_origins.observed_at < VALUES(observed_at) - 60,VALUES(observed_at),observed_at)`,
		},
		{
			name:  "do nothing",
			query: `INSERT INTO webhook_outbox(id) VALUES(?) ON CONFLICT(id) DO NOTHING`,
			args:  []any{"delivery"},
			want:  `INSERT IGNORE INTO srv_webhook_outbox(id) VALUES(?)`,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			query, args, err := dialect.prepare(test.query, test.args)
			if err != nil {
				t.Fatal(err)
			}
			if query != test.want {
				t.Fatalf("prepared query = %q, want %q", query, test.want)
			}
			if len(args) != len(test.args) {
				t.Fatalf("argument count = %d, want %d", len(args), len(test.args))
			}
		})
	}
}

func TestMySQLDialectConvertsSQLiteSchemaTypes(t *testing.T) {
	query, _, err := (mysqlQueryDialect{}).prepare(`CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, token TEXT PRIMARY KEY, secret BLOB, preferences_json TEXT, updated_at TIMESTAMP)`, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"AUTO_INCREMENT", "VARCHAR(191) PRIMARY KEY", "LONGBLOB", "preferences_json JSON", "DATETIME(6)"} {
		if !strings.Contains(query, value) {
			t.Errorf("prepared schema %q does not contain %q", query, value)
		}
	}
}

func TestMySQLSchemaTranslatesPartialUniqueIndexes(t *testing.T) {
	query := mysqlPrepareSchema(`CREATE UNIQUE INDEX IF NOT EXISTS idx_admins_email_ci ON admins(email COLLATE NOCASE) WHERE email IS NOT NULL AND email <> ''`)
	if query != "CREATE UNIQUE INDEX idx_admins_email_ci ON usr_admins (email_ci_value)" {
		t.Fatalf("prepared partial unique index = %q", query)
	}
	query = mysqlPrepareSchema(`CREATE UNIQUE INDEX IF NOT EXISTS idx_cluster_join_tokens_hostname_active ON cluster_join_tokens(hostname) WHERE used_at IS NULL`)
	if query != "CREATE UNIQUE INDEX idx_cluster_join_tokens_hostname_active ON srv_cluster_join_tokens (active_hostname)" {
		t.Fatalf("prepared pending join-host index = %q", query)
	}
}
