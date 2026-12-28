package store

import (
	"strings"
	"testing"

	"github.com/casapps/casspeed/src/config"
)

func TestMSSQLDialectPreparesQueries(t *testing.T) {
	dialect := mssqlQueryDialect{}
	tests := []struct {
		name  string
		query string
		args  []any
		want  []string
	}{
		{
			name:  "schema prefix and dbo qualification",
			query: `SELECT id FROM users WHERE id=?`,
			args:  []any{int64(7)},
			want:  []string{`FROM dbo.usr_users`, `id=@p1`},
		},
		{
			name:  "offset and fetch use original limit arguments",
			query: `SELECT id FROM users ORDER BY id LIMIT ? OFFSET ?`,
			args:  []any{int64(25), int64(50)},
			want:  []string{`FROM dbo.usr_users`, `OFFSET @p2 ROWS FETCH NEXT @p1 ROWS ONLY`},
		},
		{
			name:  "identity schema",
			query: `CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL)`,
			want:  []string{`OBJECT_ID(N'dbo.usr_users'`, `CREATE TABLE dbo.usr_users`, `IDENTITY(1,1)`, `NVARCHAR(255) COLLATE Latin1_General_100_CI_AS NOT NULL`},
		},
		{
			name:  "filtered case insensitive index guard",
			query: `CREATE UNIQUE INDEX IF NOT EXISTS idx_admins_email_ci ON admins(email COLLATE NOCASE) WHERE email IS NOT NULL AND email <> ''`,
			want:  []string{`sys.indexes`, `CREATE UNIQUE INDEX`, `ON dbo.usr_admins(email)`, `WHERE email IS NOT NULL`},
		},
		{
			name:  "reserved key identifier",
			query: `SELECT value FROM system_settings WHERE key=?`,
			args:  []any{"setup_complete"},
			want:  []string{`dbo.srv_system_settings`, `WHERE [key]=@p1`},
		},
		{
			name:  "primary key constraint and reserved key column",
			query: "CREATE TABLE sample (id INTEGER PRIMARY KEY, `key` TEXT NOT NULL)",
			want:  []string{"id INTEGER PRIMARY KEY", `"key" TEXT NOT NULL`},
		},
		{
			name:  "foreign key constraint",
			query: `CREATE TABLE child (id INTEGER PRIMARY KEY, parent_id INTEGER, FOREIGN KEY(parent_id) REFERENCES parent(id))`,
			want:  []string{"id INTEGER PRIMARY KEY", "FOREIGN KEY(parent_id) REFERENCES dbo.parent(id)"},
		},
		{
			name:  "bounded composite key text columns",
			query: `CREATE TABLE api_login_fingerprints (user_id TEXT NOT NULL, ip_hash TEXT NOT NULL, device_hash TEXT NOT NULL, PRIMARY KEY(user_id,ip_hash,device_hash))`,
			want:  []string{"user_id NVARCHAR(255) COLLATE Latin1_General_100_CI_AS NOT NULL", "ip_hash NVARCHAR(255) COLLATE Latin1_General_100_CI_AS NOT NULL", "device_hash NVARCHAR(255) COLLATE Latin1_General_100_CI_AS NOT NULL"},
		},
		{
			name:  "bounded daily activity primary key",
			query: `CREATE TABLE user_api_daily_activity (user_id INTEGER NOT NULL, activity_date TEXT NOT NULL, request_count INTEGER NOT NULL, PRIMARY KEY(user_id,activity_date))`,
			want:  []string{"activity_date NVARCHAR(255) COLLATE Latin1_General_100_CI_AS NOT NULL"},
		},
		{
			name:  "bounded device foreign key",
			query: `CREATE TABLE speed_tests (id TEXT PRIMARY KEY, device_id TEXT, FOREIGN KEY (device_id) REFERENCES devices(id))`,
			want:  []string{"device_id NVARCHAR(255)", "REFERENCES dbo.usr_devices(id)"},
		},
		{
			name:  "device foreign key avoids multiple cascade paths",
			query: `CREATE TABLE speed_tests (id TEXT PRIMARY KEY, device_id TEXT, FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE SET NULL)`,
			want:  []string{"FOREIGN KEY (device_id) REFERENCES dbo.usr_devices(id)"},
		},
		{
			name:  "timestamp index column remains an identifier",
			query: `CREATE INDEX idx_speed_tests_timestamp ON speed_tests(timestamp)`,
			want:  []string{"ON usr_speed_tests(timestamp)"},
		},
		{
			name:  "pending join hostname unique filter",
			query: `CREATE UNIQUE INDEX IF NOT EXISTS idx_cluster_join_tokens_hostname_active ON cluster_join_tokens(hostname) WHERE used_at IS NULL`,
			want:  []string{`sys.indexes`, `CREATE UNIQUE INDEX`, `ON dbo.srv_cluster_join_tokens(hostname)`, `WHERE used_at IS NULL`},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			query, _, err := dialect.prepare(test.query, test.args)
			if err != nil {
				t.Fatal(err)
			}
			for _, fragment := range test.want {
				if !strings.Contains(query, fragment) {
					t.Errorf("prepared query %q does not contain %q", query, fragment)
				}
			}
		})
	}
}

func TestMSSQLDSNFromConfigEncodesRemoteConnection(t *testing.T) {
	dsn, err := MSSQLDSNFromConfig(config.Database{
		Driver: "mssql", Host: "db.example.test", Port: 1433, Name: "casspeed",
		Username: "app user", Password: "secret", SSLMode: "skip-verify",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"sqlserver://app%20user:secret@db.example.test:1433", "database=casspeed", "encrypt=true", "TrustServerCertificate=true"} {
		if !strings.Contains(dsn, expected) {
			t.Errorf("DSN does not contain %q", expected)
		}
	}
}

func TestMSSQLDSNFromConfigSupportsConnectionURL(t *testing.T) {
	dsn, err := MSSQLDSNFromConfig(config.Database{Driver: "mssql", URL: "sqlserver://app:secret@db.example.test/casspeed?encrypt=true"})
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"sqlserver://app:secret@db.example.test:1433/casspeed", "connection+timeout=10", "encrypt=true"} {
		if !strings.Contains(dsn, expected) {
			t.Errorf("DSN does not contain %q", expected)
		}
	}
}

func TestMSSQLDSNFromConfigAppliesPrivateCAAndClientCertificate(t *testing.T) {
	dsn, err := MSSQLDSNFromConfig(config.Database{
		Driver: "mssql", Host: "db.example.test", Name: "casspeed", Username: "app", SSLCA: "/config/ssl/ca.pem",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(dsn, "certificate=%2Fconfig%2Fssl%2Fca.pem") {
		t.Fatalf("DSN %q does not include configured CA certificate", dsn)
	}
	dsn, err = MSSQLDSNFromConfig(config.Database{
		Driver: "mssql", Host: "db.example.test", Name: "casspeed", Username: "app", SSLCert: "client.pem", SSLKey: "client.key",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"casspeed_client_cert=client.pem", "casspeed_client_key=client.key", "encrypt=true"} {
		if !strings.Contains(dsn, expected) {
			t.Errorf("DSN %q does not contain %q", dsn, expected)
		}
	}
}

func TestMSSQLDSNFromConfigLeavesTLSDisabledWithoutRequest(t *testing.T) {
	dsn, err := MSSQLDSNFromConfig(config.Database{Driver: "mssql", Host: "db.example.test", Name: "casspeed", Username: "app"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(dsn, "encrypt=disable") {
		t.Fatalf("DSN = %q, want encryption disabled when no mode is configured", dsn)
	}
}

func TestMSSQLDSNFromConfigMergesURLTLSPaths(t *testing.T) {
	dsn, err := MSSQLDSNFromConfig(config.Database{
		Driver: "mssql",
		URL:    "sqlserver://db.example.test/casspeed?encrypt=true&ssl_ca=ca.pem&ssl_cert=client.pem&ssl_key=client.key",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"certificate=ca.pem", "casspeed_client_cert=client.pem", "casspeed_client_key=client.key"} {
		if !strings.Contains(dsn, expected) {
			t.Errorf("DSN %q does not contain %q", dsn, expected)
		}
	}
}

func TestMSSQLDialectPreservesDurationClampArguments(t *testing.T) {
	ended := int64(20)
	query, args, err := (mssqlQueryDialect{}).prepare(`UPDATE scheduler_history SET finished_at=?, duration_ms=MAX(0, (? - started_at) * 1000) WHERE status=?`, []any{ended, ended, "running"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(query, `CASE WHEN (@p2 - started_at) < 0 THEN 0 ELSE (@p3 - started_at) END * 1000`) {
		t.Fatalf("duration clamp was not translated: %q", query)
	}
	if len(args) != 4 || args[0] != ended || args[1] != ended || args[2] != ended || args[3] != "running" {
		t.Fatalf("translated arguments = %#v", args)
	}
}
