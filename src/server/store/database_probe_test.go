package store

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/casapps/casspeed/src/config"
	_ "modernc.org/sqlite"
)

func TestTestDatabaseConnectionPingsSQLiteReadOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "probe.db")
	database, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.Exec(`CREATE TABLE probe (id INTEGER PRIMARY KEY)`); err != nil {
		t.Fatalf("create probe database: %v", err)
	}
	if err := database.Close(); err != nil {
		t.Fatalf("close probe database: %v", err)
	}
	infoBefore, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}

	settings := config.Database{Driver: "sqlite", URL: "file://" + path}
	if err := TestDatabaseConnection(context.Background(), settings); err != nil {
		t.Fatalf("probe SQLite connection: %v", err)
	}
	infoAfter, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if infoBefore.Size() != infoAfter.Size() {
		t.Fatalf("read-only connection probe changed database size from %d to %d", infoBefore.Size(), infoAfter.Size())
	}
}

func TestTestDatabaseConnectionDoesNotCreateSQLiteFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.db")
	err := TestDatabaseConnection(context.Background(), config.Database{Driver: "sqlite", URL: "file://" + path})
	if err == nil {
		t.Fatal("expected missing SQLite file to fail the connection probe")
	}
	if _, statErr := os.Stat(path); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("connection probe created or obscured the missing database file: %v", statErr)
	}
}

func TestTestDatabaseConnectionRejectsInvalidSettingsWithoutEchoingSecrets(t *testing.T) {
	secret := "credential-that-must-not-leak"
	settings := config.Database{Driver: "libsql", URL: "libsql://db.example.test", Token: ""}
	settings.Password = secret
	err := TestDatabaseConnection(context.Background(), settings)
	if err == nil {
		t.Fatal("expected invalid libSQL settings to fail")
	}
	if containsDatabaseProbeSecret(err.Error(), secret) {
		t.Fatalf("probe error exposed connection credentials: %v", err)
	}
}

func containsDatabaseProbeSecret(message, secret string) bool {
	return len(secret) > 0 && len(message) >= len(secret) &&
		messageContains(message, secret)
}

func messageContains(message, value string) bool {
	return strings.Contains(message, value)
}
