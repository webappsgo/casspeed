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
		{
			name:  "reserved groups column",
			query: `SELECT groups FROM users WHERE id=?`,
			args:  []any{int64(1)},
			want:  "SELECT `groups` FROM usr_users WHERE id=?",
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
	query, _, err := (mysqlQueryDialect{}).prepare(`CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, token TEXT PRIMARY KEY, secret BLOB, preferences_json TEXT, updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP)`, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"AUTO_INCREMENT", "VARCHAR(191) PRIMARY KEY", "LONGBLOB", "preferences_json JSON", "DATETIME(6)", "DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6)"} {
		if !strings.Contains(query, value) {
			t.Errorf("prepared schema %q does not contain %q", query, value)
		}
	}
}

func TestMySQLDialectConvertsTimestampColumnWithoutRenamingIt(t *testing.T) {
	query, _, err := (mysqlQueryDialect{}).prepare(`CREATE TABLE speed_tests (timestamp TIMESTAMP NOT NULL, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)`, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"timestamp DATETIME(6) NOT NULL", "created_at DATETIME(6) DEFAULT CURRENT_TIMESTAMP(6)"} {
		if !strings.Contains(query, value) {
			t.Errorf("prepared schema %q does not contain %q", query, value)
		}
	}
}

func TestMySQLDialectPreservesExistingLongBlobType(t *testing.T) {
	query, _, err := (mysqlQueryDialect{}).prepare(`CREATE TABLE blobs (small_value BLOB, large_value LONGBLOB)`, nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(query, "LONGLONGBLOB") || strings.Count(query, "LONGBLOB") != 2 {
		t.Fatalf("prepared blob schema = %q", query)
	}
}

func TestMySQLDialectDoesNotRenameTimestampIndexColumn(t *testing.T) {
	query, _, err := (mysqlQueryDialect{}).prepare(`CREATE INDEX idx_speed_tests_timestamp ON speed_tests(timestamp)`, nil)
	if err != nil {
		t.Fatal(err)
	}
	if query != "CREATE INDEX idx_speed_tests_timestamp ON usr_speed_tests(timestamp)" {
		t.Fatalf("prepared timestamp index = %q", query)
	}
}

func TestMySQLSchemaTypesUsesBoundedCompositeKeyColumns(t *testing.T) {
	query := mysqlPrepareSchema(`CREATE TABLE IF NOT EXISTS api_login_fingerprints (user_id TEXT NOT NULL, ip_hash TEXT NOT NULL, device_hash TEXT NOT NULL, PRIMARY KEY (user_id,ip_hash,device_hash))`)
	for _, value := range []string{"user_id VARCHAR(255)", "ip_hash VARCHAR(255)", "device_hash VARCHAR(255)"} {
		if !strings.Contains(query, value) {
			t.Errorf("prepared schema %q does not contain %q", query, value)
		}
	}
}

func TestMySQLSchemaTypesBoundsDailyActivityPrimaryKey(t *testing.T) {
	query := mysqlPrepareSchema(`CREATE TABLE IF NOT EXISTS user_api_daily_activity (user_id INTEGER NOT NULL, activity_date TEXT NOT NULL, request_count INTEGER NOT NULL, PRIMARY KEY (user_id,activity_date))`)
	if !strings.Contains(query, "activity_date VARCHAR(255) NOT NULL") {
		t.Fatalf("prepared daily activity schema = %q", query)
	}
}

func TestMySQLSchemaTypesBoundsTokenOwnerUniqueKey(t *testing.T) {
	query := mysqlPrepareSchema(`CREATE TABLE IF NOT EXISTS tokens (owner_type TEXT NOT NULL, owner_id INTEGER NOT NULL, name TEXT NOT NULL, UNIQUE(owner_type, owner_id, name))`)
	for _, value := range []string{"owner_type VARCHAR(191) NOT NULL", "name VARCHAR(191) NOT NULL"} {
		if !strings.Contains(query, value) {
			t.Errorf("prepared token schema %q does not contain %q", query, value)
		}
	}
}

func TestMySQLSchemaTypesBoundsUserTypeUniqueKey(t *testing.T) {
	query := mysqlPrepareSchema(`CREATE TABLE IF NOT EXISTS totp_secrets (user_type TEXT NOT NULL, user_id INTEGER NOT NULL, UNIQUE(user_type, user_id))`)
	if !strings.Contains(query, "user_type VARCHAR(191) NOT NULL") {
		t.Fatalf("prepared TOTP schema = %q", query)
	}
}

func TestMySQLSchemaTypesBoundsAdditionalTextPrimaryKeyColumns(t *testing.T) {
	query := mysqlPrepareSchema(`CREATE TABLE IF NOT EXISTS admin_preferences (admin_id INTEGER NOT NULL, preference_key TEXT NOT NULL, preference_value TEXT NOT NULL, PRIMARY KEY (admin_id, preference_key))`)
	if !strings.Contains(query, "preference_key VARCHAR(191) NOT NULL") {
		t.Fatalf("prepared preferences schema = %q", query)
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
