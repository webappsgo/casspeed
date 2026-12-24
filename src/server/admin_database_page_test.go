package server

import (
	"strings"
	"testing"
)

func TestAdminDatabasePageTemplateKeepsCredentialsWriteOnly(t *testing.T) {
	page := executeTemplate(adminDatabasePageTemplate, adminDatabasePageData{
		Path: "/server/administration/database", TestPath: "/server/administration/database/test", CSRF: "csrf-value",
		CurrentDriver: "postgres", Driver: "postgres", Port: "5432", Status: "", Error: "",
		Drivers:  []adminDatabasePageOption{{Value: "postgres", Label: "PostgreSQL"}},
		SSLModes: []adminDatabasePageOption{{Value: "", Label: "Default"}},
		Labels:   map[string]string{"title": "Database settings", "connection": "Connection", "description": "Save settings.", "current_driver": "Current driver:", "driver": "Driver", "url": "URL", "token": "Token", "clear_token": "Clear token", "host": "Host", "port": "Port", "name": "Name", "username": "Username", "password": "Password", "clear_password": "Clear password", "sslmode": "SSL mode", "test": "Test connection", "save": "Save"},
	})
	for _, expected := range []string{
		`action="/server/administration/database"`,
		`formaction="/server/administration/database/test"`,
		`name="password" type="password" value=""`,
		`name="token" type="password" value=""`,
		`name="clear_password"`,
		`name="clear_token"`,
	} {
		if !strings.Contains(page, expected) {
			t.Errorf("database settings page is missing %q: %s", expected, page)
		}
	}
	for _, secret := range []string{"saved-database-password", "saved-libsql-token"} {
		if strings.Contains(page, secret) {
			t.Errorf("database settings page exposed a saved credential %q", secret)
		}
	}
}

func TestSafeDatabaseURLRedactsEmbeddedCredentials(t *testing.T) {
	got := safeDatabaseURL("postgres://operator:top-secret@db.example.test/casspeed?token=private-token&sslmode=require") // trufflehog:ignore -- synthetic redaction fixture
	if strings.Contains(got, "top-secret") || strings.Contains(got, "private-token") {
		t.Fatalf("safe database URL contains credentials: %q", got)
	}
	if !strings.Contains(got, "operator@db.example.test/casspeed") || !strings.Contains(got, "sslmode=require") {
		t.Fatalf("safe database URL lost non-secret connection fields: %q", got)
	}
}
