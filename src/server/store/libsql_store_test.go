package store

import (
	"testing"

	"github.com/casapps/casspeed/src/config"
)

func TestLibSQLConnectionRejectsURLCredentialsAndTLSOptions(t *testing.T) {
	for _, key := range []string{"authToken", "auth_token", "jwt", "tls"} {
		t.Run(key, func(t *testing.T) {
			database := config.Database{Driver: "libsql", URL: "libsql://database.example.test?" + key + "=value", Token: "separate-token"}
			if _, _, err := libSQLConnection(database); err == nil {
				t.Fatalf("libSQL connection accepted %s query parameter", key)
			}
		})
	}
}

func TestLibSQLConnectionUsesSeparateTokenAndRequiresTLS(t *testing.T) {
	database := config.Database{Driver: "turso", URL: "https://database.example.test", Token: "separate-token"}
	connectionURL, token, err := libSQLConnection(database)
	if err != nil {
		t.Fatal(err)
	}
	if connectionURL != database.URL || token != database.Token {
		t.Fatalf("connection = (%q, %q), want URL and separate token", connectionURL, token)
	}
	database.URL = "libsql://database.example.test?tls=1"
	if _, _, err := libSQLConnection(database); err == nil {
		t.Fatal("libSQL connection accepted a TLS query parameter")
	}
}

func TestLibSQLConnectionRejectsPublicPlainHTTP(t *testing.T) {
	database := config.Database{Driver: "libsql", URL: "http://8.8.8.8:8080", Token: "token-value"}
	if _, _, err := libSQLConnection(database); err == nil {
		t.Fatal("libSQL connection accepted public plain HTTP")
	}
}
