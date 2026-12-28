package tor

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cretz/bine/control"
)

// ---- NewService tests ----------------------------------------------------

func TestNewService_NotNil(t *testing.T) {
	cfg := &Config{
		Enabled:    false,
		HiddenPort: 80,
	}
	svc := NewService(cfg)
	if svc == nil {
		t.Fatal("NewService returned nil")
	}
}

func TestNewService_NotRunning(t *testing.T) {
	svc := NewService(&Config{})
	if svc.IsRunning() {
		t.Error("new service should not be running")
	}
}

func TestCircuitIDAndServiceAddressHelpers(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	defer func() {
		if err := serverConn.Close(); err != nil {
			t.Errorf("close server pipe: %v", err)
		}
	}()
	defer func() {
		if err := clientConn.Close(); err != nil {
			t.Errorf("close client pipe: %v", err)
		}
	}()
	if got := CircuitIDFromConn(serverConn); got != "" {
		t.Fatalf("ordinary connection circuit ID = %q", got)
	}
	if got := CircuitIDFromConn(&proxyConn{Conn: serverConn, CircuitID: "314"}); got != "314" {
		t.Fatalf("proxy connection circuit ID = %q", got)
	}
	service := NewService(&Config{})
	service.setOnionAddress("example.onion")
	if service.OnionAddress() != "example.onion" {
		t.Fatalf("service onion address = %q", service.OnionAddress())
	}
	if err := service.Restart(); err == nil {
		t.Fatal("legacy service restart unexpectedly succeeded")
	}
}

func TestServiceCloseCleansRunningResources(t *testing.T) {
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cancelled := false
	service := &Service{
		running: true, backend: backend, torTransport: &http.Transport{},
		cancel: func() { cancelled = true }, done: make(chan struct{}),
	}
	close(service.done)
	if err := service.Close(); err != nil {
		t.Fatalf("close Tor service: %v", err)
	}
	if service.IsRunning() || !cancelled {
		t.Fatalf("service remained running or context was not cancelled: %#v", service)
	}
	if _, err := backend.Accept(); err == nil {
		t.Fatal("Tor backend listener remained open")
	}
}

func TestResolveTorBinaryValidatesConfiguredExecutable(t *testing.T) {
	directory := t.TempDir()
	binary := filepath.Join(directory, "tor")
	if err := os.WriteFile(binary, []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if got, err := resolveTorBinary(binary); err != nil || got != binary {
		t.Fatalf("resolve executable Tor binary = %q, err=%v", got, err)
	}
	if err := os.Chmod(binary, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveTorBinary(binary); !errors.Is(err, errTorBinaryUnavailable) {
		t.Fatalf("non-executable Tor binary error = %v", err)
	}
	if _, err := resolveTorBinary(directory); !errors.Is(err, errTorBinaryUnavailable) {
		t.Fatalf("Tor binary directory error = %v", err)
	}
}

func TestResolveTorBinaryUsesPATHWhenUnconfigured(t *testing.T) {
	path := t.TempDir()
	t.Setenv("PATH", path)
	if _, err := resolveTorBinary(""); !errors.Is(err, errTorBinaryUnavailable) {
		t.Fatalf("unconfigured Tor resolution without PATH binary = %v", err)
	}
}

func TestManagerUpdatesServiceStateAndBootstrapsFiles(t *testing.T) {
	states := make(chan State, 4)
	manager := NewManager(context.Background(), Config{Enabled: true}, func(state State) { states <- state })
	started := time.Now().UTC().Add(-time.Minute)
	service := &Service{ctx: context.Background(), binary: "/usr/bin/tor", version: "0.4.8", circuitsActive: 2}
	manager.service = service
	manager.state = State{Enabled: true, Running: true, Status: "starting", StartedAt: started}
	manager.updateServiceState(service, true, "node.onion", nil, nil)
	if state := manager.State(); state.Status != "healthy" || state.Hostname != "node.onion" || state.CircuitsActive != 2 || !state.StartedAt.Equal(started) {
		t.Fatalf("healthy service state = %#v", state)
	}
	manager.updateServiceState(service, false, "node.onion", errors.New("private key diagnostic"), nil)
	if state := manager.State(); state.Status != "unavailable" || strings.Contains(state.Error, "private key") {
		t.Fatalf("failed service state exposed sensitive error: %#v", state)
	}
	manager.updateServiceState(&Service{}, true, "stale.onion", nil, nil)
	if state := manager.State(); state.Hostname != "node.onion" || state.Status != "unavailable" {
		t.Fatalf("stale service changed active state: %#v", state)
	}
	manager.closed = true
	manager.updateServiceState(service, true, "late.onion", nil, nil)
	if state := manager.State(); state.Hostname != "node.onion" {
		t.Fatalf("closed manager accepted late state: %#v", state)
	}

	dataDir := t.TempDir()
	siteDir := filepath.Join(dataDir, "tor", "site")
	if err := os.MkdirAll(siteDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(siteDir, "hostname"), []byte(strings.Repeat("a", 56)+".onion\n"), 0644); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"hs_ed25519_secret_key", "hs_ed25519_public_key"} {
		if err := os.WriteFile(filepath.Join(siteDir, name), []byte("key"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	bootstrapManager := NewManager(context.Background(), Config{Enabled: true}, nil)
	bootstrapCtx, cancelBootstrap := context.WithCancel(context.Background())
	defer cancelBootstrap()
	bootstrapService := &Service{ctx: bootstrapCtx, done: make(chan struct{}), bootstrapped: true}
	bootstrapManager.service = bootstrapService
	bootstrapManager.state = State{Enabled: true, Running: true, Status: "starting"}
	bootstrapManager.monitorBootstrap(bootstrapService, Config{DataDir: dataDir})
	if state := bootstrapManager.State(); state.Status != "healthy" || state.Hostname != strings.Repeat("a", 56)+".onion" {
		t.Fatalf("bootstrapped state = %#v", state)
	}
	for _, name := range []string{"hostname", "hs_ed25519_secret_key", "hs_ed25519_public_key"} {
		info, err := os.Stat(filepath.Join(siteDir, name))
		if err != nil || info.Mode().Perm() != 0600 {
			t.Errorf("Tor identity file %s permissions = %v, err=%v", name, info, err)
		}
	}
}

func TestManagerMonitoringStopsAfterServiceContextCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	manager := NewManager(context.Background(), Config{Enabled: true}, nil)
	manager.monitorService(&Service{ctx: ctx, done: make(chan struct{}), controlErr: make(chan error)}, Config{Enabled: true})
	if err := manager.ApplyVanityCandidate(nil, "candidate.onion"); err == nil {
		t.Fatal("manager accepted a missing vanity manager")
	}
	if err := manager.Close(); err != nil {
		t.Fatal(err)
	}
	if err := manager.ApplyVanityCandidate(NewVanityManager(t.TempDir()), "candidate.onion"); err == nil {
		t.Fatal("closed manager accepted a vanity candidate")
	}
}

func TestManagerLifecycleWithoutTor(t *testing.T) {
	manager := NewManager(context.Background(), Config{}, nil)
	if state := manager.State(); state.Status != "disabled" {
		t.Fatalf("initial state = %#v", state)
	}
	if err := manager.Start(); err != nil {
		t.Fatal(err)
	}
	if manager.Listener() != nil || manager.OnionAddress() != "" {
		t.Fatal("disabled manager exposed Tor resources")
	}
	if err := manager.Restart(); err != nil {
		t.Fatal(err)
	}
	if err := manager.UpdateConfig(Config{}); err != nil {
		t.Fatal(err)
	}
	if err := manager.Close(); err != nil {
		t.Fatal(err)
	}
	if err := manager.Start(); err == nil {
		t.Fatal("closed manager accepted Start")
	}
	if err := manager.Restart(); err == nil {
		t.Fatal("closed manager accepted Restart")
	}
	if _, err := manager.RegenerateAddress(); err == nil {
		t.Fatal("disabled manager regenerated an address")
	}
}

func TestManagerDisablesWhenTorBinaryIsMissing(t *testing.T) {
	states := make(chan State, 4)
	manager := NewManager(context.Background(), Config{Enabled: true, TorBinary: filepath.Join(t.TempDir(), "missing-tor")}, func(state State) {
		states <- state
	})
	if err := manager.Start(); err != nil {
		t.Fatal(err)
	}
	deadline := time.After(2 * time.Second)
	for {
		state := manager.State()
		if state.Status == "disabled" {
			if state.Enabled || state.Running || state.Error != "" {
				t.Fatalf("missing Tor binary state = %#v", state)
			}
			break
		}
		select {
		case <-states:
		case <-deadline:
			t.Fatalf("manager did not publish startup failure; state=%#v", state)
		}
	}
	if err := manager.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestTorConfigValidationAndBandwidth(t *testing.T) {
	valid := Config{
		ConfigDir: t.TempDir(), DataDir: t.TempDir(), LogDir: t.TempDir(),
		StartupTimeout: 30 * time.Second, BootstrapTimeout: 60 * time.Second,
		VirtualPort: 80, MaxCircuits: 8, CircuitTimeout: 60, MaxStreamsPerCircuit: 100,
		NumIntroPoints: 3, BandwidthRate: "1 MB", BandwidthBurst: "2 MB", MaxMonthlyBandwidth: "1 TB",
	}
	if err := ValidateConfig(valid); err != nil {
		t.Fatalf("valid Tor config rejected: %v", err)
	}
	tests := []struct {
		name string
		edit func(*Config)
	}{
		{"missing directories", func(cfg *Config) { cfg.DataDir = "" }},
		{"bad contact", func(cfg *Config) { cfg.ContactEmail = "not an email" }},
		{"bad startup timeout", func(cfg *Config) { cfg.StartupTimeout = time.Second }},
		{"bad bootstrap timeout", func(cfg *Config) { cfg.BootstrapTimeout = time.Second }},
		{"bad virtual port", func(cfg *Config) { cfg.VirtualPort = 0 }},
		{"bad circuits", func(cfg *Config) { cfg.MaxCircuits = 0 }},
		{"bad circuit timeout", func(cfg *Config) { cfg.CircuitTimeout = 0 }},
		{"bad streams", func(cfg *Config) { cfg.MaxStreamsPerCircuit = 0 }},
		{"bad intro points", func(cfg *Config) { cfg.NumIntroPoints = 2 }},
		{"bad rate", func(cfg *Config) { cfg.BandwidthRate = "fast" }},
		{"burst below rate", func(cfg *Config) { cfg.BandwidthBurst = "512 KB" }},
		{"bad monthly limit", func(cfg *Config) { cfg.MaxMonthlyBandwidth = "1 MB" }},
		{"missing binary", func(cfg *Config) { cfg.TorBinary = filepath.Join(t.TempDir(), "missing-tor") }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			candidate := valid
			test.edit(&candidate)
			if err := ValidateConfig(candidate); err == nil {
				t.Fatal("invalid Tor config was accepted")
			}
		})
	}
	if value, err := parseTorBandwidth("3 KB"); err != nil || value != 3072 {
		t.Fatalf("parseTorBandwidth = %d, %v", value, err)
	}
	if _, err := parseTorBandwidth("3 GB"); err == nil {
		t.Fatal("unsupported bandwidth unit was accepted")
	}
}

func TestTorConfigValidationBoundaries(t *testing.T) {
	base := Config{
		ConfigDir: t.TempDir(), DataDir: t.TempDir(), LogDir: t.TempDir(),
		StartupTimeout: 10 * time.Second, BootstrapTimeout: 30 * time.Second,
		VirtualPort: 1, MaxCircuits: 1, CircuitTimeout: 10, MaxStreamsPerCircuit: 10,
		NumIntroPoints: 3, BandwidthRate: "0 KB", BandwidthBurst: "0 KB", MaxMonthlyBandwidth: "unlimited",
	}
	if err := ValidateConfig(base); err != nil {
		t.Fatalf("minimum valid config rejected: %v", err)
	}
	base.StartupTimeout = 300 * time.Second
	base.BootstrapTimeout = 600 * time.Second
	base.VirtualPort = 65535
	base.MaxCircuits = 128
	base.CircuitTimeout = 300
	base.MaxStreamsPerCircuit = 500
	base.NumIntroPoints = 10
	if err := ValidateConfig(base); err != nil {
		t.Fatalf("maximum valid config rejected: %v", err)
	}

	for _, test := range []struct {
		name string
		edit func(*Config)
	}{
		{"startup timeout below minimum", func(c *Config) { c.StartupTimeout = 10*time.Second - 1 }},
		{"startup timeout above maximum", func(c *Config) { c.StartupTimeout = 300*time.Second + 1 }},
		{"virtual port above maximum", func(c *Config) { c.VirtualPort = 65536 }},
		{"monthly bandwidth unit", func(c *Config) { c.MaxMonthlyBandwidth = "10 MB" }},
		{"malformed email", func(c *Config) { c.ContactEmail = "not an address" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			candidate := base
			test.edit(&candidate)
			if err := ValidateConfig(candidate); err == nil {
				t.Fatal("invalid boundary config was accepted")
			}
		})
	}
}

func TestRenderTorConfigOptionsAndPathQuoting(t *testing.T) {
	cfg := Config{
		SafeLogging: true, MaxCircuits: 12, CircuitTimeout: 45,
		BandwidthRate: "3 MB", BandwidthBurst: "4 MB", MaxMonthlyBandwidth: "2 TB",
		NumIntroPoints: 4, MaxStreamsPerCircuit: 80, VirtualPort: 443,
		CloseCircuitOnStreamLimit: true, UseNetwork: true,
	}
	got := renderTorConfig(cfg, "/data dir/#1", "/hidden service", 8080, 42)
	for _, want := range []string{
		`DataDirectory "/data dir/#1"`,
		`HiddenServiceDir "/hidden service"`,
		"SocksPort 127.0.0.1:auto\n", "SafeLogging 1\n",
		"AccountingMax 2 TB\n", "HiddenServiceMaxStreamsCloseCircuit 1\n",
		"HiddenServicePort 443 127.0.0.1:8080\n", "__OwningControllerProcess 42\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("renderTorConfig missing %q", want)
		}
	}
	cfg.SafeLogging = false
	cfg.CloseCircuitOnStreamLimit = false
	cfg.UseNetwork = false
	cfg.AllowUserPreference = false
	cfg.MaxMonthlyBandwidth = "unlimited"
	got = renderTorConfig(cfg, "/data", "/hidden", 80, 7)
	for _, unwanted := range []string{"SocksPort 127.0.0.1:auto", "AccountingMax", "HiddenServiceMaxStreamsCloseCircuit 1"} {
		if strings.Contains(got, unwanted) {
			t.Errorf("renderTorConfig unexpectedly contains %q", unwanted)
		}
	}
	if !strings.Contains(got, "SocksPort 0\n") || !strings.Contains(got, "SafeLogging 0\n") {
		t.Fatal("renderTorConfig did not honor disabled network and safe logging options")
	}
}

func TestTorrcPathAndBandwidthFallback(t *testing.T) {
	for _, test := range []struct{ input, want string }{
		{"/var/lib/tor", "/var/lib/tor"},
		{"/var/lib/tor data", `"/var/lib/tor data"`},
		{`/var/lib/a"b`, `"/var/lib/a\"b"`},
	} {
		if got := torrcPath(test.input); got != test.want {
			t.Errorf("torrcPath(%q) = %q, want %q", test.input, got, test.want)
		}
	}
	for _, test := range []struct{ value, fallback, want string }{
		{" 2 MB ", "1 MB", "2 MB"}, {"", "1 MB", "1 MB"}, {"   ", "2 MB", "2 MB"},
	} {
		if got := torBandwidth(test.value, test.fallback); got != test.want {
			t.Errorf("torBandwidth(%q) = %q, want %q", test.value, got, test.want)
		}
	}
}

func TestSafeTorErrorRedactsSensitiveDetails(t *testing.T) {
	for _, test := range []struct{ input, want string }{
		{"cookie rejected", "Tor startup failed"},
		{"failed to read hs_ed25519_secret_key", "Tor startup failed"},
		{"private key is invalid", "Tor startup failed"},
		{"connection refused", "connection refused"},
	} {
		if got := safeTorError(errors.New(test.input)); got != test.want {
			t.Errorf("safeTorError(%q) = %q, want %q", test.input, got, test.want)
		}
	}
	if got := safeTorError(nil); got != "" {
		t.Errorf("safeTorError(nil) = %q, want empty", got)
	}
}

func TestShouldUseTorAndUnavailableClient(t *testing.T) {
	if ShouldUseTor(nil, nil) {
		t.Fatal("nil config selected Tor")
	}
	cfg := &Config{UseNetwork: true}
	if !ShouldUseTor(cfg, nil) {
		t.Fatal("configured Tor networking was ignored")
	}
	cfg.AllowUserPreference = true
	preference := false
	if ShouldUseTor(cfg, &preference) {
		t.Fatal("explicit false user preference was ignored")
	}
	preference = true
	if !ShouldUseTor(cfg, &preference) {
		t.Fatal("explicit true user preference was ignored")
	}
	client := NewManager(context.Background(), Config{}, nil).GetHTTPClient(true)
	request := httptest.NewRequest("GET", "https://example.com", nil)
	if _, err := client.Transport.RoundTrip(request); err == nil {
		t.Fatal("unavailable Tor client unexpectedly sent a request")
	}
}

func TestGetHTTPClientReusesTorTransport(t *testing.T) {
	svc := &Service{socksAddr: "127.0.0.1:9050"}
	first := svc.GetHTTPClient(true)
	second := svc.GetHTTPClient(true)
	if first != second || first.Transport != second.Transport {
		t.Fatal("Tor HTTP client or transport was recreated")
	}
}

// ---- Start when disabled ------------------------------------------------

func TestStart_WhenDisabled(t *testing.T) {
	svc := NewService(&Config{Enabled: false})
	if err := svc.Start(); err != nil {
		t.Errorf("Start with Enabled=false should return nil, got: %v", err)
	}
	if svc.IsRunning() {
		t.Error("should not be running when disabled")
	}
}

// ---- GetOnionAddress tests -----------------------------------------------

func TestGetOnionAddress_InitiallyEmpty(t *testing.T) {
	svc := NewService(&Config{})
	if got := svc.GetOnionAddress(); got != "" {
		t.Errorf("onion address should be empty initially, got %q", got)
	}
}

// ---- GetListener tests ---------------------------------------------------

func TestGetListener_InitiallyNil(t *testing.T) {
	svc := NewService(&Config{})
	if got := svc.GetListener(); got != nil {
		t.Errorf("listener should be nil initially, got %v", got)
	}
}

// ---- Status tests -------------------------------------------------------

func TestStatus_WhenNotRunning(t *testing.T) {
	svc := NewService(&Config{Enabled: true})
	status := svc.Status()

	if enabled, ok := status["enabled"].(bool); !ok || !enabled {
		t.Errorf("status[enabled] = %v, want true", status["enabled"])
	}
	if running, ok := status["running"].(bool); !ok || running {
		t.Errorf("status[running] = %v, want false", status["running"])
	}
}

// ---- GenerateVanityAddress tests ----------------------------------------

func TestGenerateVanityAddress_EmptyPrefix(t *testing.T) {
	svc := NewService(&Config{})
	err := svc.GenerateVanityAddress("")
	if err == nil {
		t.Error("expected error for empty prefix")
	}
}

func TestGenerateVanityAddress_InvalidChars(t *testing.T) {
	svc := NewService(&Config{})
	err := svc.GenerateVanityAddress("abc!123")
	if err == nil {
		t.Error("expected error for invalid characters in prefix")
	}
}

func TestGenerateVanityAddress_ValidPrefix(t *testing.T) {
	svc := NewService(&Config{})
	// Valid base32 input passes validation, then reports that the external
	// vanity-generation tool is not part of this service.
	err := svc.GenerateVanityAddress("TeSt27")
	if err == nil || !strings.Contains(err.Error(), "requires external tool mkp224o") {
		t.Fatalf("GenerateVanityAddress(valid prefix) error = %v, want external-tool guidance", err)
	}
}

func TestGenerateVanityAddressRejectsBase32Boundaries(t *testing.T) {
	svc := NewService(&Config{})
	for _, prefix := range []string{"a0", "z8", "-a"} {
		if err := svc.GenerateVanityAddress(prefix); err == nil || !strings.Contains(err.Error(), "invalid prefix character") {
			t.Errorf("GenerateVanityAddress(%q) error = %v, want invalid-character error", prefix, err)
		}
	}
}

func TestStopWhenNotRunning(t *testing.T) {
	svc := NewService(&Config{})
	if err := svc.Stop(); err != nil {
		t.Fatalf("Stop on a stopped service: %v", err)
	}
	if svc.IsRunning() {
		t.Error("Stop should leave a stopped service stopped")
	}
}

func TestParseHiddenServiceHostname(t *testing.T) {
	dir := t.TempDir()
	hostnamePath := filepath.Join(dir, "hidden_service", "hostname")
	if err := os.MkdirAll(filepath.Dir(hostnamePath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hostnamePath, []byte("exampleonionaddress.onion\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := ParseHiddenServiceHostname(dir)
	if err != nil {
		t.Fatalf("ParseHiddenServiceHostname: %v", err)
	}
	if got != "exampleonionaddress.onion" {
		t.Errorf("hostname = %q, want trimmed hostname", got)
	}
	if _, err := ParseHiddenServiceHostname(t.TempDir()); err == nil {
		t.Error("missing hostname file should return an error")
	}
}

func TestFindInPathRequiresExecutable(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	program := filepath.Join(dir, "tor")
	if err := os.WriteFile(program, []byte("fake tor"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := findInPath("tor"); err == nil {
		t.Fatal("findInPath should reject a non-executable file")
	}
	if err := os.Chmod(program, 0700); err != nil {
		t.Fatal(err)
	}
	got, err := findInPath("tor")
	if err != nil {
		t.Fatalf("findInPath executable: %v", err)
	}
	if got != program {
		t.Errorf("findInPath = %q, want %q", got, program)
	}
}

func TestTorRuntimeFileHelpers(t *testing.T) {
	dir := t.TempDir()
	portPath := filepath.Join(dir, "control-port")
	if err := os.WriteFile(portPath, []byte("PORT=127.0.0.1:9051\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if address, err := readTorPortFile(portPath); err != nil || address != "127.0.0.1:9051" {
		t.Fatalf("readTorPortFile() = %q, %v", address, err)
	}
	for _, invalid := range []string{"PORT=0\n", "PORT=127.0.0.1:70000\n", "SOCKS=127.0.0.1:9050\n"} {
		if err := os.WriteFile(portPath, []byte(invalid), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := readTorPortFile(portPath); err == nil {
			t.Errorf("readTorPortFile accepted %q", invalid)
		}
	}
	filePath := filepath.Join(dir, "torrc")
	if err := writePrivateFile(filePath, []byte("SocksPort 9050\n")); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filePath)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("private file permissions = %v, %v", info, err)
	}
	if err := os.Chmod(filePath, 0644); err != nil {
		t.Fatal(err)
	}
	if err := secureTorFile(filePath); err != nil {
		t.Fatal(err)
	}
	info, err = os.Stat(filePath)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("secured file permissions = %v, %v", info, err)
	}
	if err := secureTorFile(filepath.Join(dir, "missing")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("secureTorFile missing path error = %v", err)
	}
}

func TestParseTorSocksListeners(t *testing.T) {
	for _, test := range []struct {
		name    string
		value   string
		want    string
		wantErr bool
	}{
		{name: "single listener", value: `"127.0.0.1:9050"`, want: "127.0.0.1:9050"},
		{name: "Tor listener list", value: `["127.0.0.1:9050", "[::1]:9051"]`, want: "127.0.0.1:9050"},
		{name: "IPv6 loopback", value: `"[::1]:9051"`, want: "[::1]:9051"},
		{name: "reject non-loopback", value: `"0.0.0.0:9050"`, wantErr: true},
		{name: "reject invalid port", value: `"127.0.0.1:70000"`, wantErr: true},
		{name: "reject empty value", value: "", wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := parseTorSocksListeners(test.value)
			if (err != nil) != test.wantErr {
				t.Fatalf("parseTorSocksListeners(%q) error = %v, want error %t", test.value, err, test.wantErr)
			}
			if got != test.want {
				t.Errorf("parseTorSocksListeners(%q) = %q, want %q", test.value, got, test.want)
			}
		})
	}
}

func TestTorPortHostnameAndBootstrapWaiters(t *testing.T) {
	dir := t.TempDir()
	portPath := filepath.Join(dir, "tor-state")
	if err := os.WriteFile(portPath, []byte("PORT=127.0.0.1:9050\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if address, err := waitSocksPort(context.Background(), make(chan struct{}), portPath, time.Second); err != nil || address != "127.0.0.1:9050" {
		t.Fatalf("waitSocksPort() = %q, %v", address, err)
	}
	closed := make(chan struct{})
	close(closed)
	if _, err := waitSocksPort(context.Background(), closed, filepath.Join(dir, "missing"), time.Second); err == nil {
		t.Fatal("waitSocksPort should report an exited Tor process")
	}
	hostnamePath := filepath.Join(dir, "hostname")
	hostname := strings.Repeat("a", 56) + ".onion\n"
	if err := os.WriteFile(hostnamePath, []byte(hostname), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := readHostname(hostnamePath); err != nil || got != strings.TrimSpace(hostname) {
		t.Fatalf("readHostname() = %q, %v", got, err)
	}
	if got, err := waitHostname(context.Background(), make(chan struct{}), hostnamePath, time.Second); err != nil || got != strings.TrimSpace(hostname) {
		t.Fatalf("waitHostname() = %q, %v", got, err)
	}
	delayedHostnamePath := filepath.Join(dir, "delayed-hostname")
	delayedHostname := strings.Repeat("b", 56) + ".onion\n"
	go func() {
		time.Sleep(25 * time.Millisecond)
		_ = os.WriteFile(delayedHostnamePath, []byte(delayedHostname), 0600)
	}()
	if got, err := waitHostname(context.Background(), make(chan struct{}), delayedHostnamePath, time.Second); err != nil || got != strings.TrimSpace(delayedHostname) {
		t.Fatalf("waitHostname() delayed = %q, %v", got, err)
	}
	if _, err := waitHostname(context.Background(), closed, filepath.Join(dir, "missing"), time.Second); err == nil {
		t.Fatal("waitHostname should report an exited Tor process")
	}
	if err := bootstrapTor(context.Background(), nil, closed, time.Second); err == nil {
		t.Fatal("bootstrapTor should report an exited Tor process")
	}
	events := make(chan control.Event, 1)
	events <- &control.StatusEvent{Action: "BOOTSTRAP", Severity: "NOTICE", Arguments: map[string]string{"PROGRESS": "100"}}
	if err := bootstrapTor(context.Background(), events, make(chan struct{}), time.Second); err != nil {
		t.Fatalf("bootstrapTor successful event: %v", err)
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := bootstrapTor(canceled, nil, make(chan struct{}), time.Second); !errors.Is(err, context.Canceled) {
		t.Fatalf("bootstrapTor canceled error = %v", err)
	}
}
