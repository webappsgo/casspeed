package app

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/paths"
	"github.com/casapps/casspeed/src/svcmgr"
)

type recordingPrivilegeLifecycle struct {
	prepared bool
	dropped  bool
	verified bool
	events   []string
}

func (lifecycle *recordingPrivilegeLifecycle) Prepare(*paths.Paths) (svcmgr.Identity, bool, error) {
	lifecycle.prepared = true
	lifecycle.events = append(lifecycle.events, "prepare")
	return svcmgr.Identity{Name: "casspeed", UID: 123, GID: 123}, true, nil
}

func (lifecycle *recordingPrivilegeLifecycle) Drop(_ svcmgr.Identity, appPaths *paths.Paths, _ *config.Config) error {
	if !lifecycle.prepared {
		return errors.New("privileges dropped before preparation")
	}
	if _, err := os.Stat(filepath.Join(appPaths.Data, "db", "server.db")); err == nil {
		return errors.New("server storage initialized before privilege drop")
	}
	lifecycle.dropped = true
	lifecycle.events = append(lifecycle.events, "drop")
	return nil
}

func (lifecycle *recordingPrivilegeLifecycle) Verify(_ svcmgr.Identity) error {
	if !lifecycle.dropped {
		return errors.New("privilege drop was not verified")
	}
	lifecycle.verified = true
	lifecycle.events = append(lifecycle.events, "verify")
	return nil
}

func TestRunServesRequestAndShutsDownOnCancellation(t *testing.T) {
	root := t.TempDir()
	cfg := *config.Default()
	cfg.Server.I2P.Enabled = false
	cfg.Runtime = config.RuntimeInfo{
		ConfigDir: filepath.Join(root, "config"),
		DataDir:   filepath.Join(root, "data"),
		DBDir:     filepath.Join(root, "database"),
		CacheDir:  filepath.Join(root, "cache"),
		LogDir:    filepath.Join(root, "logs"),
		BackupDir: filepath.Join(root, "backups"),
		PIDFile:   filepath.Join(root, "run", "server.pid"),
		Version:   "test-version",
		CommitID:  "test-commit",
	}
	if err := os.MkdirAll(cfg.Runtime.ConfigDir, 0700); err != nil {
		t.Fatal(err)
	}
	secrets := "server:\n  token: adm_" + strings.Repeat("a", 32) + "\nsecurity:\n  encryption_key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n  encryption_key_version: 1\n"
	if err := os.WriteFile(filepath.Join(cfg.Runtime.ConfigDir, "secrets.yml"), []byte(secrets), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfg.Runtime.ConfigDir, "setup_token.txt"), []byte(strings.Repeat("a", 64)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan struct{})
	done := make(chan error, 1)
	privileges := &recordingPrivilegeLifecycle{}
	startup := config.StartupSettings{Port: cfg.Server.Port, Address: "127.0.0.1", AuditFilename: cfg.Server.Logs.Audit.Filename, PIDFile: true}
	loader := func() (*config.Config, error) {
		if !privileges.dropped || !privileges.verified {
			return nil, errors.New("full configuration loaded before privilege drop verification")
		}
		privileges.events = append(privileges.events, "load-config")
		loaded := cfg
		return &loaded, nil
	}
	go func() { done <- runWithConfigLoader(ctx, cfg, startup, loader, listener, ready, privileges) }()
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("run exited before ready: %v", err)
	case <-time.After(30 * time.Second):
		t.Fatal("server did not become ready")
	}
	if _, err := os.Stat(filepath.Join(cfg.Runtime.DBDir, "server.db")); err != nil {
		t.Fatalf("server storage was not initialized after privilege drop: %v", err)
	}
	client := &http.Client{Timeout: 15 * time.Second}
	response, err := client.Get("http://" + listener.Addr().String() + "/server/healthz")
	if err != nil {
		t.Fatalf("health request: %v", err)
	}
	body, readErr := io.ReadAll(response.Body)
	closeErr := response.Body.Close()
	if readErr != nil || closeErr != nil || response.StatusCode != http.StatusOK {
		t.Fatalf("health response = %d body=%s read=%v close=%v", response.StatusCode, body, readErr, closeErr)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("run shutdown: %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("server did not stop after context cancellation")
	}
	if !privileges.prepared || !privileges.dropped || !privileges.verified {
		t.Fatalf("runtime privilege lifecycle prepared=%t dropped=%t verified=%t", privileges.prepared, privileges.dropped, privileges.verified)
	}
	if got := strings.Join(privileges.events, ","); got != "prepare,drop,verify,load-config" {
		t.Fatalf("startup privilege/configuration order = %q, want prepare,drop,verify,load-config", got)
	}
}

func TestSharedSetupStateUsesSharedTopology(t *testing.T) {
	cases := []struct {
		name   string
		update func(*config.Config)
		want   bool
	}{
		{name: "sqlite standalone", update: func(cfg *config.Config) { cfg.Server.Database.Driver = "sqlite" }, want: false},
		{name: "local node ID", update: func(cfg *config.Config) { cfg.Server.Cluster.NodeID = "node-a" }, want: false},
		{name: "shared cache with SQLite", update: func(cfg *config.Config) { cfg.Server.Cache.Cluster = true }, want: false},
		{name: "postgres shared database", update: func(cfg *config.Config) { cfg.Server.Database.Driver = "postgres" }, want: true},
		{name: "mysql shared database", update: func(cfg *config.Config) { cfg.Server.Database.Driver = "mysql" }, want: true},
		{name: "mssql shared database", update: func(cfg *config.Config) { cfg.Server.Database.Driver = "mssql" }, want: true},
		{name: "libsql shared database", update: func(cfg *config.Config) { cfg.Server.Database.Driver = "libsql" }, want: true},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			cfg := config.Default()
			test.update(cfg)
			if got := sharedSetupStateEnabled(cfg); got != test.want {
				t.Fatalf("sharedSetupStateEnabled() = %t, want %t", got, test.want)
			}
		})
	}
}

func TestConfiguredPortHandlesSupportedValues(t *testing.T) {
	for _, test := range []struct {
		value any
		want  int
	}{{8080, 8080}, {"9090", 9090}, {"invalid", 64580}, {nil, 64580}, {0, 64580}} {
		if got := configuredPort(test.value); got != test.want {
			t.Errorf("configuredPort(%v) = %d, want %d", test.value, got, test.want)
		}
	}
}

func TestRunWithConfigLoaderRequiresLoader(t *testing.T) {
	err := runWithConfigLoader(context.Background(), config.Config{}, config.StartupSettings{}, nil, nil, nil, testPrivilegeLifecycle{})
	if err == nil || !strings.Contains(err.Error(), "configuration loader is required") {
		t.Fatalf("runWithConfigLoader() error = %v, want missing-loader error", err)
	}
}

func TestRunWithConfigLoaderReturnsLoaderFailuresAndRejectsNilConfig(t *testing.T) {
	loadErr := errors.New("configuration unavailable")
	tests := []struct {
		name      string
		load      func() (*config.Config, error)
		want      string
		wantCause error
	}{
		{
			name:      "loader error",
			load:      func() (*config.Config, error) { return nil, loadErr },
			want:      "load configuration",
			wantCause: loadErr,
		},
		{
			name: "nil config",
			load: func() (*config.Config, error) { return nil, nil },
			want: "configuration loader returned no configuration",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := newAppAlignmentConfig(t)
			reservation, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			port := reservation.Addr().(*net.TCPAddr).Port
			if err := reservation.Close(); err != nil {
				t.Fatal(err)
			}

			err = runWithConfigLoader(context.Background(), cfg, config.StartupSettings{
				Port: port, Address: "127.0.0.1",
			}, test.load, nil, nil, testPrivilegeLifecycle{})
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("runWithConfigLoader() error = %v, want error containing %q", err, test.want)
			}
			if test.wantCause != nil && !errors.Is(err, test.wantCause) {
				t.Fatalf("runWithConfigLoader() error = %v, want cause %v", err, test.wantCause)
			}

			rebound, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
			if err != nil {
				t.Fatalf("startup failure left listener bound: %v", err)
			}
			if err := rebound.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestUpdateCandidateMustPassLocalHealthBeforeReadyMarker(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	parent, cancel := context.WithCancel(context.Background())
	defer cancel()
	externalReady := make(chan struct{})
	dataDir := t.TempDir()
	serve := func(ctx context.Context, ready chan<- struct{}) error {
		server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/healthz" {
				http.NotFound(w, r)
				return
			}
			w.WriteHeader(http.StatusOK)
		})}
		close(ready)
		go func() {
			<-ctx.Done()
			_ = server.Shutdown(context.Background())
		}()
		if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	}
	result := make(chan error, 1)
	go func() {
		result <- serveWithUpdateReadiness(parent, serve, externalReady, dataDir, "1.2.3", time.Now().Add(5*time.Second), listener, nil)
	}()
	select {
	case <-externalReady:
	case err := <-result:
		t.Fatalf("candidate exited before listener readiness: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("candidate listener was not reported ready")
	}
	marker := filepath.Join(dataDir, "update", "1.2.3.ready")
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, err := os.Stat(marker); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("candidate did not write its ready marker after local health succeeded")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("candidate readiness lifecycle failed: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("candidate readiness lifecycle did not stop after cancellation")
	}
}
