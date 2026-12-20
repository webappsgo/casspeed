package app

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/paths"
	"github.com/casapps/casspeed/src/svcmgr"
)

type testPrivilegeLifecycle struct{}

func (testPrivilegeLifecycle) Prepare(*paths.Paths) (svcmgr.Identity, bool, error) {
	return svcmgr.Identity{}, false, nil
}

func (testPrivilegeLifecycle) Drop(svcmgr.Identity, *paths.Paths, *config.Config) error { return nil }

func (testPrivilegeLifecycle) Verify(svcmgr.Identity) error { return nil }

func TestConfiguredPortsSelectsHTTPAndHTTPSListeners(t *testing.T) {
	tests := []struct {
		name       string
		value      any
		sslEnabled bool
		wantHTTP   int
		wantHTTPS  int
	}{
		{name: "default port", value: nil, wantHTTP: 64580},
		{name: "single HTTP port", value: "8080", wantHTTP: 8080},
		{name: "single 443 port is HTTPS", value: 443, wantHTTPS: 443},
		{name: "SSL moves one port to HTTPS", value: "8443", sslEnabled: true, wantHTTPS: 8443},
		{name: "explicit HTTP and HTTPS pair", value: "80, 443", wantHTTP: 80, wantHTTPS: 443},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			httpPort, httpsPort, err := configuredPorts(test.value, test.sslEnabled)
			if err != nil || httpPort != test.wantHTTP || httpsPort != test.wantHTTPS {
				t.Fatalf("configuredPorts(%v, %t) = %d, %d, %v; want %d, %d", test.value, test.sslEnabled, httpPort, httpsPort, err, test.wantHTTP, test.wantHTTPS)
			}
		})
	}
}

func TestConfiguredPortsRejectsInvalidListenerSpecifications(t *testing.T) {
	for _, value := range []any{"1,2,3", "0", "65536", "not-a-port", "8080,invalid"} {
		if httpPort, httpsPort, err := configuredPorts(value, false); err == nil {
			t.Errorf("configuredPorts(%v) = %d, %d, nil; want invalid-port error", value, httpPort, httpsPort)
		}
	}
}

func TestConfiguredPortsHandlesWhitespaceAndFallbackTypes(t *testing.T) {
	tests := []struct {
		name       string
		value      any
		sslEnabled bool
		wantHTTP   int
		wantHTTPS  int
	}{
		{name: "whitespace around single port", value: " 8081 ", wantHTTP: 8081},
		{name: "whitespace in pair", value: " 8082 , 8444 ", wantHTTP: 8082, wantHTTPS: 8444},
		{name: "empty string uses default", value: "  ", wantHTTP: 64580},
		{name: "integer-like type is formatted as a port", value: int64(8083), wantHTTP: 8083},
		{name: "TLS moves string port", value: "9443", sslEnabled: true, wantHTTPS: 9443},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			httpPort, httpsPort, err := configuredPorts(test.value, test.sslEnabled)
			if err != nil || httpPort != test.wantHTTP || httpsPort != test.wantHTTPS {
				t.Fatalf("configuredPorts(%v, %t) = %d, %d, %v; want %d, %d", test.value, test.sslEnabled, httpPort, httpsPort, err, test.wantHTTP, test.wantHTTPS)
			}
		})
	}
}

func TestRunReturnsSetupErrorsBeforeStartingServer(t *testing.T) {
	tests := []struct {
		name  string
		setup func(*config.Config)
		want  string
	}{
		{
			name:  "invalid configuration",
			setup: func(cfg *config.Config) { cfg.Server.APIVersion = "v9" },
			want:  "validate configuration",
		},
		{
			name: "directory creation failure",
			setup: func(cfg *config.Config) {
				blocked := filepath.Join(filepath.Dir(cfg.Runtime.DataDir), "not-a-directory")
				if err := os.WriteFile(blocked, []byte("file"), 0600); err != nil {
					t.Fatal(err)
				}
				cfg.Runtime.DataDir = filepath.Join(blocked, "data")
			},
			want: "create directories",
		},
		{
			name:  "invalid application mode",
			setup: func(cfg *config.Config) { cfg.Server.Mode = "invalid" },
			want:  "validate configuration",
		},
		{
			name: "PID path is a directory",
			setup: func(cfg *config.Config) {
				if err := os.MkdirAll(filepath.Dir(cfg.Runtime.PIDFile), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(cfg.Runtime.PIDFile, 0700); err != nil {
					t.Fatal(err)
				}
			},
			want: "write PID file",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := newAppAlignmentConfig(t)
			test.setup(&cfg)
			err := runWithPrivilegeLifecycle(context.Background(), cfg, nil, nil, testPrivilegeLifecycle{})
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("run() error = %v; want error containing %q", err, test.want)
			}
		})
	}
}

func TestRunListenFailureCleansPIDFile(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = occupied.Close() }()
	port := occupied.Addr().(*net.TCPAddr).Port

	cfg := newAppAlignmentConfig(t)
	cfg.Server.Address = "127.0.0.1"
	cfg.Server.Port = strconv.Itoa(port)
	pidPath := cfg.Runtime.PIDFile

	err = runWithPrivilegeLifecycle(context.Background(), cfg, nil, nil, testPrivilegeLifecycle{})
	if err == nil || !strings.Contains(err.Error(), "listen port") {
		t.Fatalf("run with occupied listener returned %v, want listen HTTP error", err)
	}
	if _, err := os.Stat(pidPath); !os.IsNotExist(err) {
		t.Fatalf("PID file survived failed startup: stat error = %v", err)
	}
}

func TestRunHTTPSListenFailureReleasesHTTPListenerAndPIDFile(t *testing.T) {
	occupiedHTTPS, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = occupiedHTTPS.Close() }()

	freeHTTP, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	httpPort := freeHTTP.Addr().(*net.TCPAddr).Port
	if err := freeHTTP.Close(); err != nil {
		t.Fatal(err)
	}

	cfg := newAppAlignmentConfig(t)
	cfg.Server.Address = "127.0.0.1"
	cfg.Server.Port = strconv.Itoa(httpPort) + "," + strconv.Itoa(occupiedHTTPS.Addr().(*net.TCPAddr).Port)
	err = runWithPrivilegeLifecycle(context.Background(), cfg, nil, nil, testPrivilegeLifecycle{})
	if err == nil || !strings.Contains(err.Error(), "listen port") {
		t.Fatalf("run with occupied HTTPS listener returned %v, want listen HTTPS error", err)
	}
	if _, err := os.Stat(cfg.Runtime.PIDFile); !os.IsNotExist(err) {
		t.Fatalf("PID file survived failed HTTPS startup: stat error = %v", err)
	}
	released, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(httpPort)))
	if err != nil {
		t.Fatalf("HTTP listener remained bound after HTTPS failure: %v", err)
	}
	if err := released.Close(); err != nil {
		t.Fatal(err)
	}
}

func newAppAlignmentConfig(t *testing.T) config.Config {
	t.Helper()
	root := t.TempDir()
	cfg := *config.Default()
	cfg.Server.I2P.Enabled = false
	cfg.Runtime = config.RuntimeInfo{
		ConfigDir: filepath.Join(root, "config"),
		DataDir:   filepath.Join(root, "data"),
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
	return cfg
}
