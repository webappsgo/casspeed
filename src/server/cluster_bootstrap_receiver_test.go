package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/server/store"
)

type clusterBootstrapRoundTripper func(*http.Request) (*http.Response, error)

func (f clusterBootstrapRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

func TestClusterBootstrapSourceAcceptsTrailingSlash(t *testing.T) {
	client := &http.Client{Transport: clusterBootstrapRoundTripper(func(request *http.Request) (*http.Response, error) {
		if request.URL.String() != "https://source.example.com/api/nodes/join" {
			t.Fatalf("request URL = %q", request.URL)
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"ok":true,"data":{}}`))}, nil
	})}
	if _, err := requestClusterBootstrapWithClient(context.Background(), "https://source.example.com/", "/api/nodes/join", "node_0123456789abcdefghijklmnopqrstuv", "1.2.3", "node.example.com", client); err != nil {
		t.Fatalf("request with trailing-slash source origin: %v", err)
	}
}

func TestClusterBootstrapSourcePreservesUpstreamRefusalStatus(t *testing.T) {
	client := &http.Client{Transport: clusterBootstrapRoundTripper(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusConflict, Status: "409 Conflict", Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"ok":false}`))}, nil
	})}
	_, err := requestClusterBootstrapWithClient(context.Background(), "https://source.example.com", "/api/nodes/join", "node_0123456789abcdefghijklmnopqrstuv", "1.2.3", "node.example.com", client)
	status, messageKey := clusterJoinPageFailureDetails(err)
	if status != http.StatusConflict || messageKey != "admin.cluster.join_failed" {
		t.Fatalf("join refusal maps to status=%d message=%q, want %d and translated join failure", status, messageKey, http.StatusConflict)
	}
}

func TestClusterBootstrapTransportAndProtocolFailuresUseBadGateway(t *testing.T) {
	cases := []struct {
		name  string
		client *http.Client
	}{
		{
			name: "transport",
			client: &http.Client{Transport: clusterBootstrapRoundTripper(func(*http.Request) (*http.Response, error) {
				return nil, errors.New("connection failed")
			})},
		},
		{
			name: "invalid response JSON",
			client: &http.Client{Transport: clusterBootstrapRoundTripper(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusOK, Status: "200 OK", Header: make(http.Header), Body: io.NopCloser(strings.NewReader("not-json"))}, nil
			})},
		},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			_, err := requestClusterBootstrapWithClient(context.Background(), "https://source.example.com", "/api/nodes/join", "node_0123456789abcdefghijklmnopqrstuv", "1.2.3", "node.example.com", test.client)
			status, messageKey := clusterJoinPageFailureDetails(err)
			if status != http.StatusBadGateway || messageKey != "admin.cluster.join_failed" {
				t.Fatalf("join failure maps to status=%d message=%q, want %d and translated join failure", status, messageKey, http.StatusBadGateway)
			}
		})
	}
}

type clusterBootstrapOpenStore struct {
	*store.SQLiteStore
}

func (s clusterBootstrapOpenStore) Close() error {
	return nil
}

func TestClusterJoinReceiverInstallsConfigurationAndRegistersNode(t *testing.T) {
	server, remote, token, hostname, cleanup := newClusterBootstrapReceiverFixture(t)
	defer cleanup()
	response := makeClusterBootstrapTestResponse(t, token, hostname, "token-row")
	server.clusterBootstrapURLVerifier = func(context.Context, string) error { return nil }
	server.clusterBootstrapHTTPClient = func() *http.Client {
		return clusterBootstrapTestClient(t, response)
	}
	server.clusterBootstrapStoreFactory = func(config.Database) (store.Store, error) {
		return clusterBootstrapOpenStore{SQLiteStore: remote}, nil
	}
	if err := server.joinClusterFromSource(context.Background(), "https://source.example.com", token); err != nil {
		t.Fatalf("join cluster from source: %v", err)
	}
	node, err := remote.GetClusterNode(context.Background(), "node-local", time.Now().UTC())
	if err != nil || node == nil || node.Hostname != hostname || node.PublicURL != "https://node.example.com" {
		t.Fatalf("registered node = %#v, error = %v", node, err)
	}
	configData, err := os.ReadFile(server.ConfigPath)
	if err != nil || !bytes.Contains(configData, []byte("driver: postgres")) {
		t.Fatalf("saved cluster database config is missing: error=%v", err)
	}
	secretData, err := os.ReadFile(server.SecretsPath)
	if err != nil || !bytes.Contains(secretData, []byte("shared-server-token")) || !bytes.Contains(secretData, []byte("shared-db-password")) {
		t.Fatalf("saved shared secrets are incomplete: error=%v", err)
	}
	areaData, err := os.ReadFile(filepath.Join(filepath.Dir(server.ConfigPath), "server.d", "cluster.yml"))
	if err != nil || !bytes.Contains(areaData, []byte("cluster-value")) {
		t.Fatalf("generated shared cluster config is missing: error=%v", err)
	}
	tlsData, err := os.ReadFile(filepath.Join(filepath.Dir(server.ConfigPath), "ssl", "ca.pem"))
	if err != nil || string(tlsData) != "trusted-ca" {
		t.Fatalf("connection TLS file = %q, error=%v", tlsData, err)
	}
}

func TestClusterJoinReceiverRollsBackFilesAndNodeRegistration(t *testing.T) {
	server, remote, token, hostname, cleanup := newClusterBootstrapReceiverFixture(t)
	defer cleanup()
	response := makeClusterBootstrapTestResponse(t, token, hostname, "token-row")
	server.clusterBootstrapURLVerifier = func(context.Context, string) error { return nil }
	server.clusterBootstrapHTTPClient = func() *http.Client {
		return clusterBootstrapTestClient(t, response)
	}
	server.clusterBootstrapStoreFactory = func(config.Database) (store.Store, error) {
		return clusterBootstrapOpenStore{SQLiteStore: remote}, nil
	}
	server.clusterBootstrapFileWriter = func(path string, data []byte) error {
		if filepath.Base(path) == "ca.pem" {
			return os.ErrPermission
		}
		return writeClusterBootstrapPrivateFile(path, data)
	}
	if err := server.joinClusterFromSource(context.Background(), "https://source.example.com", token); err == nil {
		t.Fatal("join succeeded despite TLS file installation failure")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(server.ConfigPath), "server.d", "app.yml")); !os.IsNotExist(err) {
		t.Fatalf("partial shared configuration remains after rollback: %v", err)
	}
	node, err := remote.GetClusterNode(context.Background(), "node-local", time.Now().UTC())
	if err != nil || node != nil {
		t.Fatalf("node registration remains after rollback: node=%#v error=%v", node, err)
	}
	if err := remote.CompleteClusterJoin(context.Background(), "token-row", store.ClusterNode{ID: "node-retry", Hostname: "retry.example.com", DisplayName: "Retry", PublicURL: "https://retry.example.com", Version: "1.2.3", Status: "healthy"}); err != nil {
		t.Fatalf("rollback did not restore the token's pending used_by state: %v", err)
	}
}

func TestClusterJoinRequestsRestartOnlyOnce(t *testing.T) {
	server := &Server{}
	server.RequestUpdateRestart()
	server.RequestUpdateRestart()
	if !server.updateRestart.Load() {
		t.Fatal("cluster join did not request a restart")
	}
}

func newClusterBootstrapReceiverFixture(t *testing.T) (*Server, *store.SQLiteStore, string, string, func()) {
	t.Helper()
	remote := newSharedSQLiteTestStore(t, ":memory:")
	now := time.Now().UTC()
	token := "node_0123456789abcdefghijklmnopqrstuv"
	hostname, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	hostname, ok := normalizeClusterJoinHostname(hostname)
	if !ok {
		t.Fatal("test host name is invalid")
	}
	hash := sha256.Sum256([]byte(token))
	if err := remote.CreateClusterJoinToken(context.Background(), store.ClusterJoinToken{ID: "token-row", TokenHash: hex.EncodeToString(hash[:]), Hostname: hostname, CreatedAt: now, ExpiresAt: now.Add(15 * time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if status, err := remote.ConsumeClusterJoinToken(context.Background(), hex.EncodeToString(hash[:]), "", hostname, "1.2.3", "1.2.3", now); err != nil || status != "ok" {
		t.Fatalf("consume fixture token: status=%q error=%v", status, err)
	}
	if _, err := remote.SeedSharedConfig(context.Background(), map[string]string{"app.value": `"cluster-value"`}, "node:source"); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	configPath := filepath.Join(dir, "server.yml")
	cfg := config.Default()
	if err := config.Save(cfg, configPath); err != nil {
		t.Fatal(err)
	}
	cfg.Server.Cluster = config.ClusterIdentityConfig{NodeID: "node-local", DisplayName: "Local node", PublicURL: "https://node.example.com"}
	server := &Server{Config: cfg, ConfigPath: configPath, SecretsPath: filepath.Join(dir, "secrets.yml"), version: "1.2.3", commitID: "abcdef0"}
	return server, remote, token, hostname, func() { _ = remote.Close() }
}

func clusterBootstrapTestClient(t *testing.T, encoded []byte) *http.Client {
	t.Helper()
	return &http.Client{Transport: clusterBootstrapRoundTripper(func(request *http.Request) (*http.Response, error) {
		if request.Method != http.MethodPost || !strings.HasSuffix(request.URL.Path, "/nodes/join") {
			t.Fatalf("unexpected bootstrap request: %s %s", request.Method, request.URL.Path)
		}
		var input map[string]string
		if err := json.NewDecoder(request.Body).Decode(&input); err != nil || input["token"] == "" || input["version"] != "1.2.3" {
			t.Fatalf("bootstrap request body is invalid: %#v error=%v", input, err)
		}
		return &http.Response{StatusCode: http.StatusOK, Status: "200 OK", Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(encoded))}, nil
	})}
}

func makeClusterBootstrapTestResponse(t *testing.T, token, hostname, tokenID string) []byte {
	t.Helper()
	cipher, err := newClusterBootstrapCipher(token)
	if err != nil {
		t.Fatal(err)
	}
	clusterID := "cluster-test"
	fields := map[string]string{}
	for field, value := range map[string]string{
		"database.password_encrypted": "shared-db-password",
		"cache.password_encrypted":    "shared-cache-password",
		"encryption.key_encrypted":    strings.Repeat("k", 32),
	} {
		encoded, err := cipher.encrypt(clusterID, hostname, field, []byte(value))
		if err != nil {
			t.Fatal(err)
		}
		fields[field] = encoded
	}
	secrets, _ := json.Marshal(map[string]string{"server.token": "shared-server-token"})
	secretsEncrypted, err := cipher.encrypt(clusterID, hostname, "secrets.encrypted", secrets)
	if err != nil {
		t.Fatal(err)
	}
	tlsFiles, _ := json.Marshal(map[string]string{"ca.pem": "dHJ1c3RlZC1jYQ=="})
	tlsEncrypted, err := cipher.encrypt(clusterID, hostname, "tls_files.encrypted", tlsFiles)
	if err != nil {
		t.Fatal(err)
	}
	database := map[string]any{"driver": "postgres", "host": "db.example.com", "port": 5432, "name": "casspeed", "username": "casspeed", "password_encrypted": fields["database.password_encrypted"], "sslmode": "require", "ssl_ca": "ca.pem"}
	cache := map[string]any{"type": "valkey", "host": "cache.example.com", "port": 6379, "db": 0, "password_encrypted": fields["cache.password_encrypted"], "tls": true, "tls_ca": ""}
	response := map[string]any{"ok": true, "data": map[string]any{
		"join_token_id": tokenID,
		"cluster":       map[string]string{"id": clusterID, "name": "Test Cluster"},
		"database":      database,
		"cache":         cache,
		"encryption":    map[string]any{"key_encrypted": fields["encryption.key_encrypted"], "key_version": 1},
		"secrets":       map[string]string{"encrypted": secretsEncrypted},
		"tls_files":     map[string]string{"encrypted": tlsEncrypted},
	}}
	encoded, err := json.Marshal(response)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}
