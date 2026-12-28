package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/server/store"
	"gopkg.in/yaml.v3"
)

type clusterBootstrapResponse struct {
	OK   bool                 `json:"ok"`
	Data clusterBootstrapData `json:"data"`
}

type clusterBootstrapData struct {
	JoinTokenID string `json:"join_token_id"`
	Cluster     struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"cluster"`
	Database   clusterBootstrapConnection `json:"database"`
	Cache      clusterBootstrapCache      `json:"cache"`
	Encryption struct {
		KeyEncrypted string `json:"key_encrypted"`
		KeyVersion   int    `json:"key_version"`
	} `json:"encryption"`
	Secrets struct {
		Encrypted string `json:"encrypted"`
	} `json:"secrets"`
	TLSFiles struct {
		Encrypted string `json:"encrypted"`
	} `json:"tls_files"`
}

type clusterJoinPageFailure struct {
	status     int
	messageKey string
	err        error
}

func (failure *clusterJoinPageFailure) Error() string {
	if failure == nil || failure.err == nil {
		return "cluster join failed"
	}
	return failure.err.Error()
}

func (failure *clusterJoinPageFailure) Unwrap() error {
	if failure == nil {
		return nil
	}
	return failure.err
}

func newClusterJoinPageFailure(status int, messageKey string, err error) error {
	return &clusterJoinPageFailure{status: status, messageKey: messageKey, err: err}
}

func clusterJoinPageFailureDetails(err error) (int, string) {
	var failure *clusterJoinPageFailure
	if errors.As(err, &failure) && failure != nil && failure.status > 0 && failure.messageKey != "" {
		return failure.status, failure.messageKey
	}
	return http.StatusInternalServerError, "admin.cluster.join_failed"
}

type clusterBootstrapConnection struct {
	Driver            string `json:"driver"`
	Host              string `json:"host"`
	Port              int    `json:"port"`
	Name              string `json:"name"`
	Username          string `json:"username"`
	PasswordEncrypted string `json:"password_encrypted"`
	URLEncrypted      string `json:"url_encrypted"`
	SSLMode           string `json:"sslmode"`
	SSLCA             string `json:"ssl_ca"`
	SSLCert           string `json:"ssl_cert"`
	SSLKey            string `json:"ssl_key"`
}

type clusterBootstrapCache struct {
	Type              string `json:"type"`
	Host              string `json:"host"`
	Port              int    `json:"port"`
	DB                int    `json:"db"`
	Username          string `json:"username"`
	PasswordEncrypted string `json:"password_encrypted"`
	URLEncrypted      string `json:"url_encrypted"`
	TLS               bool   `json:"tls"`
	TLSSkipVerify     bool   `json:"tls_skip_verify"`
	TLSCA             string `json:"tls_ca"`
	TLSCert           string `json:"tls_cert"`
	TLSKey            string `json:"tls_key"`
}

type decryptedClusterBootstrap struct {
	Response         clusterBootstrapResponse
	DatabasePassword string
	DatabaseURL      string
	CachePassword    string
	CacheURL         string
	EncryptionKey    []byte
	Secrets          map[string]string
	TLSFiles         map[string][]byte
}

type clusterBootstrapFileState struct {
	exists bool
	mode   os.FileMode
	data   []byte
}

func decryptClusterBootstrap(response clusterBootstrapResponse, token, hostname string) (*decryptedClusterBootstrap, error) {
	if !response.OK || response.Data.JoinTokenID == "" || response.Data.Cluster.ID == "" || response.Data.Cluster.Name == "" {
		return nil, errors.New("cluster bootstrap response is incomplete")
	}
	cipher, err := newClusterBootstrapCipher(token)
	if err != nil {
		return nil, err
	}
	result := &decryptedClusterBootstrap{Response: response, Secrets: make(map[string]string), TLSFiles: make(map[string][]byte)}
	decrypt := func(field, encoded string) ([]byte, error) {
		if encoded == "" {
			return nil, nil
		}
		return cipher.decrypt(response.Data.Cluster.ID, hostname, field, encoded)
	}
	if response.Data.Database.URLEncrypted != "" {
		value, err := decrypt("database.url_encrypted", response.Data.Database.URLEncrypted)
		if err != nil {
			return nil, err
		}
		result.DatabaseURL = string(value)
	} else {
		value, err := decrypt("database.password_encrypted", response.Data.Database.PasswordEncrypted)
		if err != nil {
			return nil, err
		}
		result.DatabasePassword = string(value)
	}
	if response.Data.Cache.URLEncrypted != "" {
		value, err := decrypt("cache.url_encrypted", response.Data.Cache.URLEncrypted)
		if err != nil {
			return nil, err
		}
		result.CacheURL = string(value)
	} else {
		value, err := decrypt("cache.password_encrypted", response.Data.Cache.PasswordEncrypted)
		if err != nil {
			return nil, err
		}
		result.CachePassword = string(value)
	}
	key, err := decrypt("encryption.key_encrypted", response.Data.Encryption.KeyEncrypted)
	if err != nil || len(key) != 32 || response.Data.Encryption.KeyVersion < 1 {
		return nil, errors.New("cluster encryption key is invalid")
	}
	result.EncryptionKey = key
	secretsJSON, err := decrypt("secrets.encrypted", response.Data.Secrets.Encrypted)
	if err != nil || json.Unmarshal(secretsJSON, &result.Secrets) != nil {
		return nil, errors.New("cluster shared secrets are invalid")
	}
	tlsJSON, err := decrypt("tls_files.encrypted", response.Data.TLSFiles.Encrypted)
	if err != nil {
		return nil, errors.New("cluster connection TLS files are invalid")
	}
	var encodedFiles map[string]string
	if err := json.Unmarshal(tlsJSON, &encodedFiles); err != nil {
		return nil, errors.New("cluster connection TLS files are invalid")
	}
	for name, encoded := range encodedFiles {
		if name == "" || filepath.Base(name) != name || strings.ContainsAny(name, `/\\`) || name == "." || name == ".." {
			return nil, errors.New("cluster connection TLS file name is invalid")
		}
		data, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil || len(data) > 2<<20 {
			return nil, fmt.Errorf("cluster connection TLS file %q is invalid", name)
		}
		result.TLSFiles[name] = data
	}
	return result, nil
}

func (s *Server) joinClusterFromSource(ctx context.Context, sourceURL, token string) error {
	return s.joinClusterFromSourceAt(ctx, sourceURL, configuredAdminAPIPath(s.Config)+"/nodes/join", token)
}

func (s *Server) joinClusterFromSourceAt(ctx context.Context, sourceURL, joinPath, token string) error {
	apiKey := validClusterAPIKeyFormat(token)
	if s == nil || s.Config == nil {
		return newClusterJoinPageFailure(http.StatusInternalServerError, "admin.cluster.join_failed", errors.New("cluster configuration is unavailable"))
	}
	if !apiKey && (len(token) != 37 || !strings.HasPrefix(token, "node_")) {
		return newClusterJoinPageFailure(http.StatusUnprocessableEntity, "admin.cluster.request_invalid", errors.New("join token is invalid"))
	}
	if apiKey {
		var err error
		sourceURL, err = clusterAPIURLAllowed(sourceURL)
		if err != nil {
			return newClusterJoinPageFailure(http.StatusUnprocessableEntity, "admin.cluster.request_invalid", err)
		}
	} else if !validClusterPublicURL(sourceURL) {
		return newClusterJoinPageFailure(http.StatusUnprocessableEntity, "admin.cluster.request_invalid", errors.New("join source URL must be an HTTPS origin"))
	}
	hostname, err := os.Hostname()
	if err != nil {
		return newClusterJoinPageFailure(http.StatusInternalServerError, "admin.cluster.join_failed", err)
	}
	hostname, valid := normalizeClusterJoinHostname(hostname)
	if !valid {
		return newClusterJoinPageFailure(http.StatusInternalServerError, "admin.cluster.join_failed", errors.New("set a valid hostname before joining the cluster"))
	}
	identity := s.Config.Server.Cluster
	if !validClusterNodeID(identity.NodeID) {
		identity.NodeID, err = defaultClusterNodeID(hostname)
		if err != nil {
			return newClusterJoinPageFailure(http.StatusInternalServerError, "admin.cluster.join_failed", err)
		}
	}
	if strings.TrimSpace(identity.DisplayName) == "" {
		identity.DisplayName = hostname
	}
	identity.PublicURL = strings.TrimSpace(identity.PublicURL)
	if identity.PublicURL == "" && s.Config.Server.FQDN != "" {
		identity.PublicURL = "https://" + strings.TrimSpace(s.Config.Server.FQDN)
	}
	if !validClusterPublicURL(identity.PublicURL) {
		return newClusterJoinPageFailure(http.StatusUnprocessableEntity, "admin.cluster.request_invalid", errors.New("save a valid Public URL in Node Identity settings before joining"))
	}
	verifyURL := verifyClusterPublicURL
	if s.clusterBootstrapURLVerifier != nil {
		verifyURL = s.clusterBootstrapURLVerifier
	}
	if err := verifyURL(ctx, identity.PublicURL); err != nil {
		return newClusterJoinPageFailure(http.StatusBadGateway, "admin.cluster.join_failed", err)
	}
	response, err := s.requestClusterBootstrap(ctx, sourceURL, joinPath, token, s.version, hostname)
	if err != nil {
		var failure *clusterJoinPageFailure
		if errors.As(err, &failure) {
			return err
		}
		return newClusterJoinPageFailure(http.StatusBadGateway, "admin.cluster.join_failed", fmt.Errorf("unable to receive cluster bootstrap data: %w", err))
	}
	bootstrap, err := decryptClusterBootstrap(response, token, hostname)
	if err != nil {
		return newClusterJoinPageFailure(http.StatusBadGateway, "admin.cluster.join_failed", fmt.Errorf("cluster bootstrap data failed authentication or validation: %w", err))
	}
	if err := s.installClusterBootstrap(ctx, bootstrap, identity, hostname); err != nil {
		return newClusterJoinPageFailure(http.StatusInternalServerError, "admin.cluster.join_failed", fmt.Errorf("cluster bootstrap could not be installed: %w", err))
	}
	if s.Logger != nil {
		s.Logger.AuditLog("config.secret_replaced", map[string]interface{}{"keys": bootstrapSecretNames(bootstrap.Secrets)})
	}
	return nil
}

func (s *Server) requestClusterBootstrap(ctx context.Context, sourceURL, path, token, version, hostname string) (clusterBootstrapResponse, error) {
	parsed, err := url.Parse(sourceURL)
	if err != nil {
		return clusterBootstrapResponse{}, newClusterJoinPageFailure(http.StatusBadGateway, "admin.cluster.join_failed", err)
	}
	client := &http.Client{Timeout: 15 * time.Second, Transport: clusterAPITransport(parsed.Scheme == "http"), CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if s != nil && s.clusterBootstrapHTTPClient != nil {
		client = s.clusterBootstrapHTTPClient()
	}
	return requestClusterBootstrapWithClient(ctx, sourceURL, path, token, version, hostname, client)
}

func requestClusterBootstrapWithClient(ctx context.Context, sourceURL, path, token, version, hostname string, client *http.Client) (clusterBootstrapResponse, error) {
	sourceURL = strings.TrimRight(strings.TrimSpace(sourceURL), "/")
	parsed, err := url.Parse(sourceURL)
	apiKey := validClusterAPIKeyFormat(token)
	if err != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" || (!apiKey && !validClusterPublicURL(sourceURL)) {
		return clusterBootstrapResponse{}, newClusterJoinPageFailure(http.StatusBadGateway, "admin.cluster.join_failed", errors.New("join source URL must be an HTTPS origin"))
	}
	if apiKey {
		if _, err := clusterAPIURLAllowed(sourceURL); err != nil {
			return clusterBootstrapResponse{}, newClusterJoinPageFailure(http.StatusBadGateway, "admin.cluster.join_failed", err)
		}
	}
	requestBody := map[string]string{"version": version, "hostname": hostname}
	if !apiKey {
		requestBody["token"] = token
	}
	body, err := json.Marshal(requestBody)
	if err != nil {
		return clusterBootstrapResponse{}, newClusterJoinPageFailure(http.StatusInternalServerError, "admin.cluster.join_failed", err)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(sourceURL, "/")+path, strings.NewReader(string(body)))
	if err != nil {
		return clusterBootstrapResponse{}, newClusterJoinPageFailure(http.StatusBadGateway, "admin.cluster.join_failed", err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	if apiKey {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	if client == nil {
		return clusterBootstrapResponse{}, newClusterJoinPageFailure(http.StatusBadGateway, "admin.cluster.join_failed", errors.New("cluster bootstrap HTTP client is unavailable"))
	}
	defer client.CloseIdleConnections()
	response, err := client.Do(request)
	if err != nil {
		return clusterBootstrapResponse{}, newClusterJoinPageFailure(http.StatusBadGateway, "admin.cluster.join_failed", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return clusterBootstrapResponse{}, newClusterJoinPageFailure(response.StatusCode, "admin.cluster.join_failed", fmt.Errorf("join source returned %s", response.Status))
	}
	var result clusterBootstrapResponse
	if err := json.NewDecoder(io.LimitReader(response.Body, 16<<20)).Decode(&result); err != nil {
		return clusterBootstrapResponse{}, newClusterJoinPageFailure(http.StatusBadGateway, "admin.cluster.join_failed", err)
	}
	return result, nil
}

func verifyClusterPublicURL(ctx context.Context, raw string) error {
	client := &http.Client{Timeout: 5 * time.Second, Transport: keyserverTransport(), CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(raw, "/")+"/server/healthz", nil)
	if err != nil {
		return err
	}
	request.Header.Set("Accept", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("health endpoint returned %s", response.Status)
	}
	var health struct {
		Status string `json:"status"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&health); err != nil || health.Status != "healthy" {
		return errors.New("health endpoint did not report healthy")
	}
	return nil
}

func clusterAPITransport(privateOnly bool) *http.Transport {
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	return &http.Transport{DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		addresses, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, err
		}
		if len(addresses) == 0 {
			return nil, errors.New("cluster API host has no addresses")
		}
		for _, address := range addresses {
			ip, ok := netip.AddrFromSlice(address.IP)
			if !ok || !clusterAPIAddressAllowed(ip, privateOnly) {
				return nil, errors.New("cluster API host resolved to a disallowed address")
			}
		}
		var lastErr error
		for _, address := range addresses {
			connection, err := dialer.DialContext(ctx, network, net.JoinHostPort(address.IP.String(), port))
			if err == nil {
				return connection, nil
			}
			lastErr = err
		}
		return nil, lastErr
	}}
}

func clusterAPIAddressAllowed(ip netip.Addr, privateOnly bool) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() || ip.IsMulticast() {
		return false
	}
	if ip.IsPrivate() || ip.IsLoopback() {
		return true
	}
	if privateOnly {
		return false
	}
	return isPublicUnicastAddress(ip)
}

func (s *Server) installClusterBootstrap(ctx context.Context, bootstrap *decryptedClusterBootstrap, identity config.ClusterIdentityConfig, hostname string) error {
	if bootstrap == nil || s == nil || s.Config == nil {
		return errors.New("cluster bootstrap is unavailable")
	}
	database := bootstrap.Response.Data.Database
	databaseConfig := config.Database{Driver: database.Driver, Host: database.Host, Port: database.Port, Name: database.Name, Username: database.Username, Password: bootstrap.DatabasePassword, URL: bootstrap.DatabaseURL, SSLMode: database.SSLMode, SSLCA: database.SSLCA, SSLCert: database.SSLCert, SSLKey: database.SSLKey}
	openStore := openClusterBootstrapStore
	if s.clusterBootstrapStoreFactory != nil {
		openStore = s.clusterBootstrapStoreFactory
	}
	remote, err := openStore(databaseConfig)
	if err != nil {
		return fmt.Errorf("connect to cluster database: %w", err)
	}
	defer func() { _ = remote.Close() }()
	sharedConfig, ok := remote.(store.SharedConfigStore)
	if !ok {
		return errors.New("cluster database does not support shared configuration")
	}
	entries, _, err := sharedConfig.ListSharedConfig(ctx)
	if err != nil {
		return fmt.Errorf("read cluster configuration: %w", err)
	}
	sharedValues := make(map[string]string, len(entries))
	for _, entry := range entries {
		sharedValues[entry.Key] = entry.Value
	}
	configDir := filepath.Dir(s.ConfigPath)
	fileState, err := captureClusterBootstrapFiles(configDir, s.DataDir, sharedValues, bootstrap.TLSFiles)
	if err != nil {
		return fmt.Errorf("snapshot local configuration: %w", err)
	}
	clusterNodes, ok := remote.(store.ClusterNodeStore)
	if !ok {
		return errors.New("cluster database does not support node registration")
	}
	now := time.Now().UTC()
	if err := clusterNodes.CompleteClusterJoin(ctx, bootstrap.Response.Data.JoinTokenID, store.ClusterNode{ID: identity.NodeID, Hostname: hostname, PublicURL: identity.PublicURL, DisplayName: identity.DisplayName, Version: s.version, CommitHash: s.commitID, Status: "healthy", JoinedAt: now, LastHeartbeat: now, SystemInfo: "{}", EncryptionKeyVersion: bootstrap.Response.Data.Encryption.KeyVersion}); err != nil {
		return fmt.Errorf("register cluster node: %w", err)
	}
	rollback := func(cause error) error {
		rollbackErr := clusterNodes.RollbackClusterJoinRegistration(ctx, bootstrap.Response.Data.JoinTokenID, identity.NodeID)
		fileErr := restoreClusterBootstrapFiles(fileState)
		return errors.Join(cause, rollbackErr, fileErr)
	}
	if err := config.WriteSharedConfig(configDir, sharedValues, s.DataDir); err != nil {
		return rollback(fmt.Errorf("install shared configuration: %w", err))
	}
	for name, data := range bootstrap.TLSFiles {
		if err := s.writeClusterBootstrapFile(filepath.Join(configDir, "ssl", name), data); err != nil {
			return rollback(fmt.Errorf("install connection TLS file %s: %w", name, err))
		}
	}
	updated, err := config.Load(s.ConfigPath)
	if err != nil {
		return rollback(fmt.Errorf("load installed shared configuration: %w", err))
	}
	updated.Runtime = s.Config.Runtime
	updated.Server.Database = config.Database{Driver: database.Driver, Host: database.Host, Port: database.Port, Name: database.Name, Username: database.Username, SSLMode: database.SSLMode, SSLCA: database.SSLCA, SSLCert: database.SSLCert, SSLKey: database.SSLKey}
	cache := bootstrap.Response.Data.Cache
	updated.Server.Cache = config.CacheConfig{Type: cache.Type, Host: cache.Host, Port: cache.Port, DB: cache.DB, Username: cache.Username, TLS: cache.TLS, TLSSkipVerify: cache.TLSSkipVerify, TLSCA: cache.TLSCA, TLSCert: cache.TLSCert, TLSKey: cache.TLSKey}
	updated.Server.Cluster = identity
	if err := config.Save(updated, s.ConfigPath); err != nil {
		return rollback(fmt.Errorf("save cluster connection settings: %w", err))
	}
	if err := writeClusterBootstrapSecretsWithWriter(s.SecretsPath, bootstrap, s.writeClusterBootstrapFile); err != nil {
		return rollback(fmt.Errorf("save cluster secrets: %w", err))
	}
	removedMarker := filepath.Join(configDir, ".cluster-removed")
	if err := os.Remove(removedMarker); err != nil && !errors.Is(err, os.ErrNotExist) {
		return rollback(fmt.Errorf("clear cluster removal marker: %w", err))
	}
	s.encryptionKeyMu.Lock()
	s.encryptionKey = append([]byte(nil), bootstrap.EncryptionKey...)
	s.Config = updated
	s.encryptionKeyMu.Unlock()
	s.clusterRemoved.Store(false)
	return nil
}

func (s *Server) writeClusterBootstrapFile(path string, data []byte) error {
	if s != nil && s.clusterBootstrapFileWriter != nil {
		return s.clusterBootstrapFileWriter(path, data)
	}
	return writeClusterBootstrapPrivateFile(path, data)
}

func captureClusterBootstrapFiles(configDir, dataDir string, shared map[string]string, tlsFiles map[string][]byte) (map[string]clusterBootstrapFileState, error) {
	paths := map[string]struct{}{
		filepath.Join(configDir, "server.yml"):               {},
		filepath.Join(configDir, "secrets.yml"):              {},
		filepath.Join(configDir, "server.d", "branding.yml"): {},
		filepath.Join(configDir, "server.d", "pages.yml"):    {},
	}
	for _, directory := range []string{filepath.Join(configDir, "server.d"), filepath.Join(dataDir, "assets")} {
		entries, err := os.ReadDir(directory)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
				continue
			}
			name := entry.Name()
			if strings.HasSuffix(strings.ToLower(name), ".yml") || strings.HasSuffix(strings.ToLower(name), ".yaml") || directory == filepath.Join(dataDir, "assets") {
				paths[filepath.Join(directory, name)] = struct{}{}
			}
		}
	}
	for key := range shared {
		if strings.HasPrefix(key, "assets.") {
			name := strings.TrimPrefix(key, "assets.")
			if name == "" || filepath.Base(name) != name || strings.ContainsAny(name, `/\\`) {
				continue
			}
			paths[filepath.Join(dataDir, "assets", name)] = struct{}{}
			continue
		}
		paths[filepath.Join(configDir, "server.d", "cluster.yml")] = struct{}{}
	}
	for name := range tlsFiles {
		if name != "" && filepath.Base(name) == name && !strings.ContainsAny(name, `/\\`) {
			paths[filepath.Join(configDir, "ssl", name)] = struct{}{}
		}
	}
	state := make(map[string]clusterBootstrapFileState, len(paths))
	for path := range paths {
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			state[path] = clusterBootstrapFileState{}
			continue
		}
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("refusing non-regular configuration path %s", filepath.Base(path))
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		state[path] = clusterBootstrapFileState{exists: true, mode: info.Mode().Perm(), data: data}
	}
	return state, nil
}

func restoreClusterBootstrapFiles(state map[string]clusterBootstrapFileState) error {
	var failures []error
	for path, previous := range state {
		if !previous.exists {
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				failures = append(failures, fmt.Errorf("remove %s: %w", filepath.Base(path), err))
			}
			continue
		}
		if err := writeClusterBootstrapPrivateFile(path, previous.data); err != nil {
			failures = append(failures, fmt.Errorf("restore %s: %w", filepath.Base(path), err))
			continue
		}
		if err := os.Chmod(path, previous.mode); err != nil {
			failures = append(failures, fmt.Errorf("restore permissions on %s: %w", filepath.Base(path), err))
		}
	}
	return errors.Join(failures...)
}

func openClusterBootstrapStore(database config.Database) (store.Store, error) {
	switch strings.ToLower(strings.TrimSpace(database.Driver)) {
	case "postgres", "postgresql", "pgsql":
		database.Driver = "postgres"
		return store.NewPostgresStoreFromConfig(database)
	case "mysql", "mariadb":
		return store.NewMySQLStoreFromConfig(database)
	case "mssql", "sqlserver":
		database.Driver = "mssql"
		return store.NewMSSQLStoreFromConfig(database)
	default:
		return nil, fmt.Errorf("unsupported cluster database driver %q", database.Driver)
	}
}

func writeClusterBootstrapSecretsWithWriter(path string, bootstrap *decryptedClusterBootstrap, write func(string, []byte) error) error {
	values := make(map[string]any)
	if data, err := os.ReadFile(path); err == nil {
		if err := yaml.Unmarshal(data, &values); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	setClusterYAMLPath(values, base64.StdEncoding.EncodeToString(bootstrap.EncryptionKey), "server", "security", "encryption_key")
	setClusterYAMLPath(values, bootstrap.Response.Data.Encryption.KeyVersion, "server", "security", "encryption_key_version")
	setClusterYAMLPath(values, "", "server", "database", "password")
	setClusterYAMLPath(values, "", "server", "database", "url")
	setClusterYAMLPath(values, "", "server", "cache", "password")
	setClusterYAMLPath(values, "", "server", "cache", "url")
	if bootstrap.DatabaseURL != "" {
		setClusterYAMLPath(values, bootstrap.DatabaseURL, "server", "database", "url")
	} else {
		setClusterYAMLPath(values, bootstrap.DatabasePassword, "server", "database", "password")
	}
	if bootstrap.CacheURL != "" {
		setClusterYAMLPath(values, bootstrap.CacheURL, "server", "cache", "url")
	} else {
		setClusterYAMLPath(values, bootstrap.CachePassword, "server", "cache", "password")
	}
	for key, value := range bootstrap.Secrets {
		if strings.HasPrefix(key, "server.") {
			setClusterYAMLPath(values, value, strings.Split(key, ".")...)
		}
	}
	encoded, err := yaml.Marshal(values)
	if err != nil {
		return err
	}
	return write(path, encoded)
}

func setClusterYAMLPath(root map[string]any, value any, path ...string) {
	current := root
	for _, key := range path[:len(path)-1] {
		next, ok := current[key].(map[string]any)
		if !ok {
			next = make(map[string]any)
			current[key] = next
		}
		current = next
	}
	current[path[len(path)-1]] = value
}

func writeClusterBootstrapPrivateFile(path string, data []byte) error {
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0700); err != nil {
		return err
	}
	file, err := os.CreateTemp(directory, ".cluster-bootstrap-*")
	if err != nil {
		return err
	}
	temporaryPath := file.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return err
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(temporaryPath, path)
}

func bootstrapSecretNames(secrets map[string]string) []string {
	names := make([]string, 0, len(secrets)+5)
	for name := range secrets {
		names = append(names, name)
	}
	names = append(names, "server.database.password", "server.database.url", "server.cache.password", "server.cache.url", "server.security.encryption_key")
	sort.Strings(names)
	return names
}
