package server

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"
)

func TestMigrateLegacySpeedtestDatabasePreservesData(t *testing.T) {
	directory := t.TempDir()
	legacy := filepath.Join(directory, "speedtest.db")
	database, err := sql.Open("sqlite", legacy)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.Exec("CREATE TABLE retained (value TEXT); INSERT INTO retained(value) VALUES ('kept')"); err != nil {
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(directory, "users.db")
	if err := migrateLegacySpeedtestDatabase(directory, target); err != nil {
		t.Fatalf("migrateLegacySpeedtestDatabase() error = %v", err)
	}
	if _, err := os.Stat(legacy); err != nil {
		t.Fatalf("legacy database was not preserved: %v", err)
	}
	migrated, err := sql.Open("sqlite", target)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := migrated.Close(); err != nil {
			t.Errorf("close migrated database: %v", err)
		}
	})
	var value string
	if err := migrated.QueryRow("SELECT value FROM retained").Scan(&value); err != nil || value != "kept" {
		t.Fatalf("migrated value = %q, error = %v", value, err)
	}
	if err := migrateLegacySpeedtestDatabase(directory, target); err != nil {
		t.Fatalf("repeat migration = %v", err)
	}
}
