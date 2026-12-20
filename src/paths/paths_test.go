package paths

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ---- Detect tests --------------------------------------------------------

func TestDetect_NoOverrides(t *testing.T) {
	// With all empty overrides the function should succeed and return non-nil
	// paths that are non-empty strings (exact values depend on OS/uid).
	p, err := Detect("", "", "", "", "")
	if err != nil {
		t.Fatalf("Detect error: %v", err)
	}
	if p == nil {
		t.Fatal("Detect returned nil")
	}
	if p.Config == "" {
		t.Error("Config path should not be empty")
	}
	if p.Data == "" {
		t.Error("Data path should not be empty")
	}
	if p.Log == "" {
		t.Error("Log path should not be empty")
	}
	if p.PID == "" {
		t.Error("PID path should not be empty")
	}
}

func TestDetect_ConfigOverride(t *testing.T) {
	p, err := Detect("/custom/config", "", "", "", "")
	if err != nil {
		t.Fatalf("Detect error: %v", err)
	}
	if p.Config != "/custom/config" {
		t.Errorf("Config = %q, want /custom/config", p.Config)
	}
	// SSL follows the configuration override while security data stays with the data directory.
	if !strings.HasPrefix(p.SSL, "/custom/config") {
		t.Errorf("SSL = %q, expected prefix /custom/config", p.SSL)
	}
	if strings.HasPrefix(p.Security, "/custom/config") {
		t.Errorf("Security = %q, should remain under the data directory", p.Security)
	}
}

func TestDetect_DataOverride(t *testing.T) {
	p, err := Detect("", "/custom/data", "", "", "")
	if err != nil {
		t.Fatalf("Detect error: %v", err)
	}
	if p.Data != "/custom/data" {
		t.Errorf("Data = %q, want /custom/data", p.Data)
	}
	if !strings.HasPrefix(p.DB, "/custom/data") {
		t.Errorf("DB = %q, expected prefix /custom/data", p.DB)
	}
}

func TestDetect_CacheOverride(t *testing.T) {
	p, err := Detect("", "", "/custom/cache", "", "")
	if err != nil {
		t.Fatalf("Detect error: %v", err)
	}
	if p.Cache != "/custom/cache" {
		t.Errorf("Cache = %q, want /custom/cache", p.Cache)
	}
}

func TestDetect_LogOverride(t *testing.T) {
	p, err := Detect("", "", "", "/custom/log", "")
	if err != nil {
		t.Fatalf("Detect error: %v", err)
	}
	if p.Log != "/custom/log" {
		t.Errorf("Log = %q, want /custom/log", p.Log)
	}
}

func TestDetect_BackupOverride(t *testing.T) {
	p, err := Detect("", "", "", "", "/custom/backup")
	if err != nil {
		t.Fatalf("Detect error: %v", err)
	}
	if p.Backup != "/custom/backup" {
		t.Errorf("Backup = %q, want /custom/backup", p.Backup)
	}
}

func TestDetect_AllOverrides(t *testing.T) {
	p, err := Detect("/cfg", "/dat", "/cch", "/log", "/bak")
	if err != nil {
		t.Fatalf("Detect error: %v", err)
	}
	if p.Config != "/cfg" {
		t.Errorf("Config = %q", p.Config)
	}
	if p.Data != "/dat" {
		t.Errorf("Data = %q", p.Data)
	}
	if p.Cache != "/cch" {
		t.Errorf("Cache = %q", p.Cache)
	}
	if p.Log != "/log" {
		t.Errorf("Log = %q", p.Log)
	}
	if p.Backup != "/bak" {
		t.Errorf("Backup = %q", p.Backup)
	}
}

func TestEnforcePrivatePathsLeavesNestedSymlinksAlone(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dataDir := filepath.Join(root, "data")
	if err := os.MkdirAll(filepath.Join(configDir, "server.d"), 0700); err != nil {
		t.Fatal(err)
	}
	external := filepath.Join(root, "external.yml")
	if err := os.WriteFile(external, []byte("server:\n  mode: production\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(external, filepath.Join(configDir, "server.d", "10-external.yml")); err != nil {
		t.Fatal(err)
	}
	paths := &Paths{
		Config: configDir, Data: dataDir, DB: filepath.Join(dataDir, "db"), SSL: filepath.Join(configDir, "ssl"),
		Security: filepath.Join(dataDir, "security"),
	}
	if err := enforcePrivatePaths(paths); err != nil {
		t.Fatalf("enforcePrivatePaths() error = %v", err)
	}
	info, err := os.Stat(external)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0644 {
		t.Fatalf("nested symlink target mode = %o, want 644", info.Mode().Perm())
	}
}

func TestEnsureUsesSymlinkedConfigDirectory(t *testing.T) {
	root := t.TempDir()
	configTarget := filepath.Join(root, "external-config")
	configLink := filepath.Join(root, "config-link")
	if err := os.MkdirAll(configTarget, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(configTarget, configLink); err != nil {
		t.Fatal(err)
	}
	paths := &Paths{
		Config: configLink, Data: filepath.Join(root, "data"), Cache: filepath.Join(root, "cache"),
		Log: filepath.Join(root, "log"), Backup: filepath.Join(root, "backup"),
		DB: filepath.Join(root, "db"), PID: filepath.Join(root, "run", "casspeed.pid"),
		SSL: filepath.Join(configLink, "ssl"), Security: filepath.Join(root, "data", "security"),
	}
	if err := paths.Ensure(); err != nil {
		t.Fatalf("Ensure() error = %v", err)
	}
	info, err := os.Lstat(configLink)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		t.Fatal("Ensure() replaced the configured directory symlink")
	}
	if info, err := os.Stat(filepath.Join(configTarget, "server.d")); err != nil || !info.IsDir() {
		t.Fatalf("symlink target server.d: info=%v err=%v", info, err)
	}
}

func TestResolvePathFollowsExistingAndDanglingFileLinks(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "external", "server.db")
	if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("db"), 0600); err != nil {
		t.Fatal(err)
	}
	existing := filepath.Join(root, "server.db")
	if err := os.Symlink(target, existing); err != nil {
		t.Fatal(err)
	}
	resolved, err := ResolvePath(existing)
	if err != nil || resolved != target {
		t.Fatalf("ResolvePath(existing) = %q, %v; want %q", resolved, err, target)
	}
	danglingTarget := filepath.Join(root, "external", "future.db")
	dangling := filepath.Join(root, "future.db")
	if err := os.Symlink(danglingTarget, dangling); err != nil {
		t.Fatal(err)
	}
	resolved, err = ResolvePath(dangling)
	if err != nil || resolved != danglingTarget {
		t.Fatalf("ResolvePath(dangling) = %q, %v; want %q", resolved, err, danglingTarget)
	}
}

// ---- Platform-specific path helpers -------------------------------------

func TestLinuxPrivilegedPaths(t *testing.T) {
	p := linuxPrivilegedPaths()
	if p.Config != "/etc/casapps/casspeed" {
		t.Errorf("Config = %q, want /etc/casapps/casspeed", p.Config)
	}
	if p.PID != "/var/run/casapps/casspeed/casspeed.pid" {
		t.Errorf("PID = %q", p.PID)
	}
	if p.Security != "/var/lib/casapps/casspeed/security" {
		t.Errorf("Security = %q", p.Security)
	}
}

func TestLinuxUserPaths(t *testing.T) {
	p := linuxUserPaths()
	if p.Config == "" {
		t.Error("Config should not be empty")
	}
	if !strings.Contains(p.Config, "casapps/casspeed") {
		t.Errorf("Config = %q, expected 'casapps/casspeed'", p.Config)
	}
}

func TestContainerPaths(t *testing.T) {
	p := containerPaths()
	if p.Config != "/config/casspeed" {
		t.Errorf("Config = %q, want /config/casspeed", p.Config)
	}
	if p.Data != "/data/casspeed" {
		t.Errorf("Data = %q, want /data/casspeed", p.Data)
	}
	if p.DB != "/data/db/sqlite" || p.Security != "/data/casspeed/security" {
		t.Errorf("container storage paths: db=%q security=%q", p.DB, p.Security)
	}
}

func TestPlatformPathDefaultsAreComplete(t *testing.T) {
	for _, test := range []struct {
		name  string
		paths *Paths
	}{
		{name: "macOS privileged", paths: darwinPrivilegedPaths()},
		{name: "macOS user", paths: darwinUserPaths()},
		{name: "BSD privileged", paths: bsdPrivilegedPaths()},
		{name: "BSD user", paths: bsdUserPaths()},
		{name: "Windows privileged", paths: windowsPrivilegedPaths()},
		{name: "Windows user", paths: windowsUserPaths()},
	} {
		t.Run(test.name, func(t *testing.T) {
			for name, value := range map[string]string{
				"config": test.paths.Config, "data": test.paths.Data,
				"cache": test.paths.Cache, "log": test.paths.Log,
				"backup": test.paths.Backup, "database": test.paths.DB,
				"pid": test.paths.PID, "ssl": test.paths.SSL,
				"security": test.paths.Security,
			} {
				if value == "" {
					t.Errorf("%s path is empty", name)
				}
			}
		})
	}
}

func TestWindowsPathOverridesAreRespected(t *testing.T) {
	t.Setenv("ProgramData", filepath.Join(t.TempDir(), "program-data"))
	privileged := windowsPrivilegedPaths()
	if !strings.HasPrefix(privileged.Config, os.Getenv("ProgramData")) {
		t.Fatalf("privileged config path = %q", privileged.Config)
	}
	t.Setenv("AppData", filepath.Join(t.TempDir(), "roaming"))
	t.Setenv("LocalAppData", filepath.Join(t.TempDir(), "local"))
	userPaths := windowsUserPaths()
	if !strings.HasPrefix(userPaths.Config, os.Getenv("AppData")) || !strings.HasPrefix(userPaths.Data, os.Getenv("LocalAppData")) {
		t.Fatalf("Windows user paths ignored environment overrides: %#v", userPaths)
	}
}

func TestEnsureCreatesConfiguredDirectories(t *testing.T) {
	root := t.TempDir()
	p := &Paths{
		Config:   filepath.Join(root, "config"),
		Data:     filepath.Join(root, "data"),
		Cache:    filepath.Join(root, "cache"),
		Log:      filepath.Join(root, "log"),
		Backup:   filepath.Join(root, "backup"),
		DB:       filepath.Join(root, "data", "db"),
		PID:      filepath.Join(root, "run", "casspeed.pid"),
		SSL:      filepath.Join(root, "config", "ssl"),
		Security: filepath.Join(root, "data", "security"),
	}
	if err := os.MkdirAll(p.Config, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(p.Config, "server.yml"), []byte("server: {}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := p.Ensure(); err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	for _, dir := range []string{
		p.Config, p.Data, p.Cache, p.Log, p.Backup, p.DB,
		filepath.Join(p.SSL, "letsencrypt"), filepath.Join(p.SSL, "local"),
		filepath.Join(p.Security, "geoip"), filepath.Join(p.Security, "blocklists"),
		filepath.Join(p.Security, "cve"), filepath.Join(p.Security, "trivy"),
		filepath.Join(p.Config, "server.d"), filepath.Join(p.Data, "assets"),
		filepath.Join(p.Config, "tor"), filepath.Join(p.Config, "i2p"),
		filepath.Join(p.Data, "tor", "site"), filepath.Dir(p.PID),
	} {
		info, err := os.Stat(dir)
		if err != nil || !info.IsDir() {
			t.Errorf("Ensure did not create directory %q: info=%v err=%v", dir, info, err)
		}
	}
	serverConfig, err := os.Stat(filepath.Join(p.Config, "server.yml"))
	if err != nil {
		t.Errorf("stat server.yml: %v", err)
	} else if serverConfig.Mode().Perm() != 0600 {
		t.Errorf("server.yml mode = %v, want 0600", serverConfig.Mode().Perm())
	}
	securityDir, err := os.Stat(p.Security)
	if err != nil {
		t.Errorf("stat security directory: %v", err)
	} else if securityDir.Mode().Perm() != 0700 {
		t.Errorf("security directory mode = %v, want 0700", securityDir.Mode().Perm())
	}
}

func TestEnsureLeavesDatabaseParentTraversableAndDatabasePrivate(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	p := &Paths{
		Config: filepath.Join(root, "config"), Data: dataDir, Cache: filepath.Join(root, "cache"),
		Log: filepath.Join(root, "log"), Backup: filepath.Join(root, "backup"),
		DB: filepath.Join(dataDir, "db", "sqlite"), PID: filepath.Join(root, "run", "casspeed.pid"),
		SSL: filepath.Join(root, "config", "ssl"), Security: filepath.Join(dataDir, "security"),
	}
	if err := p.Ensure(); err != nil {
		t.Fatalf("Ensure() error = %v", err)
	}
	parent, err := os.Stat(filepath.Dir(p.DB))
	if err != nil {
		t.Fatal(err)
	}
	wantParentMode := os.FileMode(0700)
	if os.Geteuid() == 0 {
		wantParentMode = 0755
	}
	if parent.Mode().Perm() != wantParentMode {
		t.Errorf("database parent mode = %04o, want %04o", parent.Mode().Perm(), wantParentMode)
	}
	database, err := os.Stat(p.DB)
	if err != nil {
		t.Fatal(err)
	}
	if database.Mode().Perm() != 0700 {
		t.Errorf("database directory mode = %04o, want 0700", database.Mode().Perm())
	}
}

func TestEnsureReportsDirectoryCreationFailure(t *testing.T) {
	root := t.TempDir()
	filePath := filepath.Join(root, "not-a-directory")
	if err := os.WriteFile(filePath, []byte("file"), 0600); err != nil {
		t.Fatal(err)
	}
	p := &Paths{Config: filePath}
	if err := p.Ensure(); err == nil {
		t.Fatal("Ensure should report when a configured directory is a regular file")
	}
}
