package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/server/store"
)

type sharedClusterIdentityStore struct {
	*store.SQLiteStore
}

func (sharedClusterIdentityStore) IsSharedClusterStore() bool { return true }

func TestClusterIdentityRequiresClusterKeyAndReturnsPrimaryContract(t *testing.T) {
	database, err := store.NewSQLiteStore(filepath.Join(t.TempDir(), "users.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = database.Close() }()
	const key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	hash := sha256.Sum256([]byte(key))
	if err := database.SetClusterState(t.Context(), "cluster.api_key_hash", hex.EncodeToString(hash[:]), nil); err != nil {
		t.Fatal(err)
	}
	if err := database.SetClusterState(t.Context(), "cluster.id", `"cluster_test"`, nil); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := database.UpsertClusterNode(t.Context(), store.ClusterNode{ID: "primary", Hostname: "primary.test", PublicURL: "https://primary.test", DisplayName: "Primary", Status: "healthy", JoinedAt: now, LastHeartbeat: now}); err != nil {
		t.Fatal(err)
	}
	server := &Server{Config: config.Default(), Store: sharedClusterIdentityStore{SQLiteStore: database}, instanceID: "0123456789abcdef0123456789abcdef"}
	server.Config.Server.Cluster.NodeID = "primary"

	unauthorized := httptest.NewRecorder()
	server.handleClusterIdentityAPI(unauthorized, httptest.NewRequest(http.MethodGet, "/api/v1/server/cluster/identity", nil))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("identity without cluster key = %d, want 401", unauthorized.Code)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/cluster/identity", nil)
	request.Header.Set("Authorization", "Bearer "+key)
	response := httptest.NewRecorder()
	server.handleClusterIdentityAPI(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("identity with cluster key = %d: %s", response.Code, response.Body.String())
	}
	var result struct {
		OK   bool `json:"ok"`
		Data struct {
			InstanceID string `json:"instance_id"`
			NodeID     string `json:"node_id"`
			ClusterID  string `json:"cluster_id"`
			Role       string `json:"role"`
			PrimaryURL string `json:"primary_url"`
			JoinURL    string `json:"join_url"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if !result.OK || result.Data.InstanceID != server.instanceID || result.Data.NodeID != "primary" || result.Data.ClusterID != "cluster_test" || result.Data.Role != "primary" || result.Data.PrimaryURL != "https://primary.test" || result.Data.JoinURL != "https://primary.test/api/v1/server/administration/nodes/join" {
		t.Fatalf("identity response = %#v", result)
	}
}

func TestClusterNodeSettingsUsesValidatedPublicURLVerifier(t *testing.T) {
	database, err := store.NewSQLiteStore(filepath.Join(t.TempDir(), "users.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = database.Close() }()
	hostname, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := database.UpsertClusterNode(t.Context(), store.ClusterNode{ID: "node-a", Hostname: hostname, PublicURL: "https://old.example.com", DisplayName: "Node A", Status: "healthy", JoinedAt: now, LastHeartbeat: now}); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Server.Cluster.NodeID = "node-a"
	cfg.Server.Cluster.DisplayName = "Node A"
	cfg.Server.Cluster.PublicURL = "https://old.example.com"
	configPath := filepath.Join(t.TempDir(), "server.yml")
	if err := config.Save(cfg, configPath); err != nil {
		t.Fatal(err)
	}
	verified := false
	server := &Server{Config: cfg, ConfigPath: configPath, Store: sharedClusterIdentityStore{SQLiteStore: database}}
	server.clusterBootstrapURLVerifier = func(_ context.Context, raw string) error {
		verified = raw == "https://node.example.com"
		return nil
	}
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/nodes/settings", strings.NewReader(`{"node_id":"node-a","display_name":"Node A","public_url":"https://node.example.com"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	server.handleAdminNodesAPI(response, request)
	if response.Code != http.StatusOK || !verified {
		t.Fatalf("node settings status=%d verified=%t body=%s", response.Code, verified, response.Body.String())
	}
}

func TestClusterIdentityAcceptsInitKeyOnlyBeforeClusterExists(t *testing.T) {
	database, err := store.NewSQLiteStore(filepath.Join(t.TempDir(), "users.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = database.Close() }()
	const key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	t.Setenv("CLUSTER_API_KEY", key)
	server := &Server{Config: config.Default(), Store: database, instanceID: "0123456789abcdef0123456789abcdef"}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/cluster/identity", nil)
	request.Header.Set("Authorization", "Bearer "+key)
	response := httptest.NewRecorder()
	server.handleClusterIdentityAPI(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("init identity status = %d: %s", response.Code, response.Body.String())
	}
	if got, _ := database.GetClusterState(t.Context(), "cluster.api_key_hash"); got != "" {
		t.Fatal("identity lookup persisted the joining credential")
	}
}

func TestValidClusterAPIKeyFormat(t *testing.T) {
	for _, test := range []struct {
		value string
		valid bool
	}{
		{value: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", valid: true},
		{value: strings.Repeat("x", 63), valid: false},
		{value: strings.Repeat("x", 513), valid: false},
		{value: strings.Repeat("x", 63) + "\n", valid: false},
	} {
		if got := validClusterAPIKeyFormat(test.value); got != test.valid {
			t.Errorf("validClusterAPIKeyFormat(%q) = %t, want %t", test.value, got, test.valid)
		}
	}
}

func TestClusterAPIKeyLifecycleAndOperatorIdentity(t *testing.T) {
	database, err := store.NewSQLiteStore(filepath.Join(t.TempDir(), "users.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = database.Close() }()
	server := &Server{Store: database}
	const key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	request := httptest.NewRequest(http.MethodPut, "/api/v1/server/administration/nodes/api-key", strings.NewReader(`{"key":"`+key+`"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	server.handleClusterAPIKey(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("set key status = %d: %s", response.Code, response.Body.String())
	}
	want := sha256.Sum256([]byte(key))
	stored, err := database.GetClusterState(t.Context(), "cluster.api_key_hash")
	if err != nil || stored != hex.EncodeToString(want[:]) {
		t.Fatalf("stored key hash = %q, err=%v", stored, err)
	}
	_, identity, valid := server.validateBearerToken(t.Context(), key)
	if !valid || !identity.Admin || identity.Owner != "cluster_api_key" {
		t.Fatalf("cluster key identity = %#v, valid=%t", identity, valid)
	}
	bad := httptest.NewRecorder()
	badRequest := httptest.NewRequest(http.MethodPut, "/api/v1/server/administration/nodes/api-key", strings.NewReader(`{"key":"short"}`))
	server.handleClusterAPIKey(bad, badRequest)
	if bad.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid key status = %d, want 422", bad.Code)
	}
	remove := httptest.NewRecorder()
	server.handleClusterAPIKey(remove, httptest.NewRequest(http.MethodDelete, "/api/v1/server/administration/nodes/api-key", nil))
	if remove.Code != http.StatusOK {
		t.Fatalf("remove key status = %d", remove.Code)
	}
	if got, _ := database.GetClusterState(t.Context(), "cluster.api_key_hash"); got != "" {
		t.Fatalf("removed key hash remains stored")
	}
}

func TestClusterAPIURLAllowsHTTPOnlyForPrivateHosts(t *testing.T) {
	for _, test := range []struct {
		value string
		valid bool
	}{
		{"http://127.0.0.1:8080", true},
		{"http://10.0.0.4", true},
		{"http://primary", true},
		{"http://8.8.8.8", false},
		{"https://example.com", true},
		{"https://example.com/path", false},
	} {
		_, err := clusterAPIURLAllowed(test.value)
		if (err == nil) != test.valid {
			t.Errorf("clusterAPIURLAllowed(%q) error=%v, valid=%t", test.value, err, test.valid)
		}
	}
}

func TestClusterAPIURLAllowsPrivateHTTPDNSOnly(t *testing.T) {
	privateLookup := func(_ context.Context, _ string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("10.0.0.4")}}, nil
	}
	if _, err := clusterAPIURLAllowedWithLookup("http://primary.internal", privateLookup); err != nil {
		t.Fatalf("private HTTP hostname was rejected: %v", err)
	}
	publicLookup := func(_ context.Context, _ string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("8.8.8.8")}}, nil
	}
	if _, err := clusterAPIURLAllowedWithLookup("http://primary.example.com", publicLookup); err == nil {
		t.Fatal("public HTTP hostname was accepted")
	}
	mixedLookup := func(_ context.Context, _ string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("10.0.0.4")}, {IP: net.ParseIP("8.8.8.8")}}, nil
	}
	if _, err := clusterAPIURLAllowedWithLookup("http://primary.example.com", mixedLookup); err == nil {
		t.Fatal("HTTP hostname with a public DNS answer was accepted")
	}
}

func TestClusterAPITransportAllowsPrivateHTTP(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	client := &http.Client{Timeout: time.Second, Transport: clusterAPITransport(true)}
	defer client.CloseIdleConnections()
	response, err := client.Get(server.URL)
	if err != nil {
		t.Fatalf("private cluster API request failed: %v", err)
	}
	_, closeErr := io.Copy(io.Discard, response.Body)
	if closeErr != nil {
		t.Fatalf("read private cluster API response: %v", closeErr)
	}
	if err := response.Body.Close(); err != nil {
		t.Fatalf("close private cluster API response: %v", err)
	}
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("private cluster API status = %d, want 204", response.StatusCode)
	}
}
