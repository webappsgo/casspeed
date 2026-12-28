package store

import (
	"strings"
	"testing"

	"github.com/casapps/casspeed/src/config"
)

func TestMySQLDSNFromConfigSupportsConnectionURLs(t *testing.T) {
	dsn, err := MySQLDSNFromConfig(config.Database{
		Driver: "mariadb",
		URL:    "mariadb://app:secret@db.example.test:3307/casspeed?tls=verify-full&parseTime=true",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"app:secret@tcp(db.example.test:3307)/casspeed", "parseTime=true", "tls=casspeed-"} {
		if !strings.Contains(dsn, expected) {
			t.Errorf("DSN does not contain %q", expected)
		}
	}
}

func TestMySQLDSNFromConfigRequiresConnectionDetails(t *testing.T) {
	if _, err := MySQLDSNFromConfig(config.Database{Driver: "mysql"}); err == nil {
		t.Fatal("expected missing connection details to be rejected")
	}
	if _, err := MySQLDSNFromConfig(config.Database{Driver: "mysql", URL: "mysql://db.example.test"}); err == nil {
		t.Fatal("expected missing database name to be rejected")
	}
}

func TestMySQLDSNFromConfigUsesSharedBooleanParser(t *testing.T) {
	for _, test := range []struct {
		value         string
		wantParseTime bool
	}{
		{value: "yes", wantParseTime: true},
		{value: "no", wantParseTime: false},
	} {
		t.Run(test.value, func(t *testing.T) {
			dsn, err := MySQLDSNFromConfig(config.Database{
				Driver: "mysql",
				URL:    "mysql://db.example.test/casspeed?parseTime=" + test.value,
			})
			if err != nil {
				t.Fatal(err)
			}
			if gotParseTime := strings.Contains(dsn, "parseTime=true"); gotParseTime != test.wantParseTime {
				t.Fatalf("DSN = %q, parseTime enabled = %t, want %t", dsn, gotParseTime, test.wantParseTime)
			}
		})
	}
	dsn, err := MySQLDSNFromConfig(config.Database{
		Driver: "mysql",
		URL:    "mysql://db.example.test/casspeed?parseTime=none",
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(dsn, "parseTime=true") {
		t.Fatalf("DSN = %q, parseTime should be disabled by none", dsn)
	}
}

func TestMySQLDSNFromConfigRejectsIncompleteTLSCertificatePair(t *testing.T) {
	if _, err := MySQLDSNFromConfig(config.Database{Driver: "mysql", Host: "db.example.test", Name: "casspeed", Username: "app", SSLCert: "client.pem"}); err == nil {
		t.Fatal("expected incomplete client certificate configuration to be rejected")
	}
}

func TestMySQLDSNFromConfigDoesNotEnableTLSWithoutRequest(t *testing.T) {
	dsn, err := MySQLDSNFromConfig(config.Database{Driver: "mysql", Host: "db.example.test", Name: "casspeed", Username: "app"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(dsn, "tls=false") {
		t.Fatalf("DSN = %q, want TLS disabled when no mode is configured", dsn)
	}
}
