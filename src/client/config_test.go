package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestLoadCLIConfigRequiresPrivatePermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cli.yml")
	if err := os.WriteFile(path, []byte("server:\n  primary: https://speed.example\nauth:\n  token: usr_secret\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadCLIConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Primary != "https://speed.example" || cfg.Auth.Token != "usr_secret" {
		t.Fatalf("loaded config = %#v", cfg)
	}
	if err := makePrivatePathUnsafe(path); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCLIConfig(path); err == nil || !strings.Contains(err.Error(), "unsafe permissions") {
		t.Fatalf("insecure config error = %v", err)
	}
}

func TestLoadCLIConfigOutputEmojiPreference(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cli.yml")
	if err := os.WriteFile(path, []byte("output:\n  emoji: true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadCLIConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Output.Emoji == nil || !*cfg.Output.Emoji {
		t.Fatalf("output.emoji = %v, want true", cfg.Output.Emoji)
	}
}

func TestResolveClientOutputEmojiEnvironmentOverride(t *testing.T) {
	configured := true
	for _, test := range []struct {
		name        string
		environment string
		want        bool
		wantError   bool
	}{
		{name: "disable", environment: "false", want: false},
		{name: "enable", environment: "yes", want: true},
		{name: "invalid", environment: "maybe", want: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := resolveClientOutputEmoji(&configured, test.environment, true)
			if (err != nil) != test.wantError {
				t.Fatalf("error = %v, wantError %v", err, test.wantError)
			}
			if got == nil || *got != test.want {
				t.Fatalf("output emoji = %v, want %v", got, test.want)
			}
		})
	}
}

func TestValidateClientDisplayMode(t *testing.T) {
	for _, value := range []string{"", "auto", "tui", "gui"} {
		config := defaultCLIConfig()
		config.Display.Mode = value
		if err := validateClientPreferences(config); err != nil {
			t.Errorf("display.mode %q rejected: %v", value, err)
		}
	}
	config := defaultCLIConfig()
	config.Display.Mode = "terminal"
	if err := validateClientPreferences(config); err == nil || !strings.Contains(err.Error(), "display.mode") {
		t.Fatalf("invalid display mode error = %v", err)
	}
}

func TestSaveServerPrimaryPreservesValidValueAndSecuresNewConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "cli.yml")
	if err := saveServerPrimary(path, "https://primary.example"); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0600) {
		t.Fatalf("config file mode = %v, %v", info, err)
	}
	if err := saveServerPrimary(path, "https://temporary.example"); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadCLIConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Primary != "https://primary.example" {
		t.Fatalf("server.primary = %q, want existing valid URL", cfg.Server.Primary)
	}
}

func TestSaveServerPrimaryReplacesExistingConfigFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "cli.yml")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("auth:\n  token: usr_saved\nserver:\n  primary: invalid\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := securePrivatePath(path, false); err != nil {
		t.Fatal(err)
	}
	if err := saveServerPrimary(path, "https://primary.example"); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadCLIConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Primary != "https://primary.example" || cfg.Auth.Token != "usr_saved" {
		t.Fatalf("saved config = %#v", cfg)
	}
}

func TestSaveServerPrimaryReplacesConfiguredURLRejectedByDiscovery(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cli.yml")
	if err := os.WriteFile(path, []byte("server:\n  primary: https://old.example\nauth:\n  token: usr_saved\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := securePrivatePath(path, false); err != nil {
		t.Fatal(err)
	}
	if err := saveServerPrimaryIfInvalid(path, "https://new.example", func(candidate string) bool {
		return candidate == "https://new.example"
	}); err != nil {
		t.Fatal(err)
	}
	config, err := loadCLIConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if config.Server.Primary != "https://new.example" || config.Auth.Token != "usr_saved" {
		t.Fatalf("saved config = %#v", config)
	}
}

func TestCLIConfigPathResolvesNamedProfile(t *testing.T) {
	root := t.TempDir()
	t.Setenv("HOME", root)
	configRoot := filepath.Join(root, "config")
	if runtime.GOOS == "windows" {
		t.Setenv("USERPROFILE", root)
		t.Setenv("APPDATA", filepath.Join(root, "Roaming"))
		t.Setenv("LOCALAPPDATA", filepath.Join(root, "Local"))
		configRoot = filepath.Join(root, "Roaming")
	} else {
		t.Setenv("XDG_CONFIG_HOME", configRoot)
	}
	base := filepath.Join(configRoot, "casapps", "casspeed")
	if err := os.MkdirAll(base, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "existing.yaml"), []byte("{}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct{ input, want string }{
		{input: "staging", want: filepath.Join(base, "staging.yml")},
		{input: "nested/dev", want: filepath.Join(base, "nested", "dev.yml")},
		{input: "existing", want: filepath.Join(base, "existing.yaml")},
		{input: "~/testing/app.yml", want: filepath.Join(root, "testing", "app.yml")},
	} {
		t.Run(test.input, func(t *testing.T) {
			path, err := cliConfigPath(test.input)
			if err != nil {
				t.Fatal(err)
			}
			if path != test.want {
				t.Fatalf("profile path = %q, want %q", path, test.want)
			}
		})
	}
}

func TestInitializeCLIStorageCreatesPrivateDirectoriesAndDefaultConfig(t *testing.T) {
	root := t.TempDir()
	t.Setenv("HOME", root)
	if runtime.GOOS == "windows" {
		t.Setenv("USERPROFILE", root)
		t.Setenv("APPDATA", filepath.Join(root, "Roaming"))
		t.Setenv("LOCALAPPDATA", filepath.Join(root, "Local"))
	} else {
		t.Setenv("XDG_CONFIG_HOME", filepath.Join(root, "config"))
		t.Setenv("XDG_CACHE_HOME", filepath.Join(root, "cache"))
	}
	path, err := cliConfigPath("")
	if err != nil {
		t.Fatal(err)
	}
	if err := initializeCLIStorage(path); err != nil {
		t.Fatal(err)
	}
	config, err := loadCLIConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if config.Server.APIVersion != "v1" || config.Server.Timeout != "30s" || config.Server.Cluster == nil || config.Output.Format != "table" || config.TUI.Theme != "dark" || config.Cache.MaxSize != "100MB" {
		t.Fatalf("generated config lacks required defaults: %#v", config)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("default config mode = %v, %v; want 0600", info, err)
		}
	}
	if err := os.WriteFile(path, []byte("server:\n  primary: https://preserved.example\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := initializeCLIStorage(path); err != nil {
		t.Fatal(err)
	}
	config, err = loadCLIConfig(path)
	if err != nil || config.Server.Primary != "https://preserved.example" {
		t.Fatalf("existing config was not preserved: primary=%q err=%v", config.Server.Primary, err)
	}
}

func TestInitializeCLIStorageRequiresExistingExternalConfig(t *testing.T) {
	root := t.TempDir()
	t.Setenv("HOME", root)
	if runtime.GOOS == "windows" {
		t.Setenv("USERPROFILE", root)
		t.Setenv("APPDATA", filepath.Join(root, "Roaming"))
		t.Setenv("LOCALAPPDATA", filepath.Join(root, "Local"))
	} else {
		t.Setenv("XDG_CONFIG_HOME", filepath.Join(root, "config"))
		t.Setenv("XDG_CACHE_HOME", filepath.Join(root, "cache"))
	}
	path := filepath.Join(root, "external", "profile.yml")
	if err := initializeCLIStorage(path); err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("missing external profile error = %v", err)
	}
}

func TestResolveTokenUsesCLIConfigBeforeStandaloneToken(t *testing.T) {
	t.Setenv("CASSPEED_TOKEN", "")
	dir := t.TempDir()
	configPath := filepath.Join(dir, "cli.yml")
	if err := os.WriteFile(configPath, []byte("auth:\n  token: usr_config\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "token"), []byte("usr_file\n"), 0600); err != nil {
		t.Fatal(err)
	}
	token, err := resolveTokenWithConfig("", "", configPath, "usr_config")
	if err != nil || token != "usr_config" {
		t.Fatalf("resolved token = %q, %v; want config token", token, err)
	}
}

func TestResolveTokenUsesConfiguredTokenFileAfterEnvironmentAndConfigToken(t *testing.T) {
	t.Setenv("CASSPEED_TOKEN", "")
	tokenPath := filepath.Join(t.TempDir(), "alternate-token")
	if err := os.WriteFile(tokenPath, []byte("usr_file\n"), 0600); err != nil {
		t.Fatal(err)
	}
	token, err := resolveTokenWithConfig("", "", "", "", tokenPath)
	if err != nil || token != "usr_file" {
		t.Fatalf("configured token file = %q, %v", token, err)
	}
	t.Setenv("CASSPEED_TOKEN", "usr_environment")
	token, err = resolveTokenWithConfig("", "", "", "", tokenPath)
	if err != nil || token != "usr_environment" {
		t.Fatalf("environment token = %q, %v; want environment precedence", token, err)
	}
	t.Setenv("CASSPEED_TOKEN", "")
	token, err = resolveTokenWithConfig("", "", "", "usr_config", tokenPath)
	if err != nil || token != "usr_config" {
		t.Fatalf("config token resolution = %q, %v; want config token over token file", token, err)
	}
}

func TestRejectedConfiguredTokenFileIsUnreferencedWithoutDeletingUserFile(t *testing.T) {
	root := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", root)
	t.Setenv("CASSPEED_TOKEN", "")
	configPath := filepath.Join(root, "casapps", "casspeed", "cli.yml")
	tokenPath := filepath.Join(filepath.Dir(configPath), "access-token")
	if err := os.MkdirAll(filepath.Dir(configPath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(tokenPath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, []byte("auth:\n  token_file: access-token\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := securePrivatePath(configPath, false); err != nil {
		t.Fatal(err)
	}
	storedToken := "usr_" + strings.Repeat("a", 32)
	if err := os.WriteFile(tokenPath, []byte(storedToken+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := securePrivatePath(tokenPath, false); err != nil {
		t.Fatal(err)
	}

	if err := clearCachedCLIToken(configPath, "config_token_file", tokenPath); err != nil {
		t.Fatal(err)
	}
	config, err := loadCLIConfig(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if config.Auth.TokenFile != "" {
		t.Fatalf("configured token file reference = %q, want cleared", config.Auth.TokenFile)
	}
	contents, err := os.ReadFile(tokenPath)
	if err != nil || string(contents) != storedToken+"\n" {
		t.Fatalf("user token file contents = %q, %v; want preserved", contents, err)
	}
	token, err := resolveTokenWithConfig("", "", configPath, config.Auth.Token, config.Auth.TokenFile)
	if err != nil || token != "" {
		t.Fatalf("next invocation token = %q, %v; want no cached token", token, err)
	}
}

func TestExplicitTokenValidationAndPersistencePreserveExistingCredentials(t *testing.T) {
	valid := "usr_" + strings.Repeat("a", 32)
	for _, test := range []struct {
		name  string
		token string
		want  bool
	}{
		{name: "user token", token: valid, want: true},
		{name: "admin token", token: "adm_" + strings.Repeat("9", 32), want: true},
		{name: "organization token", token: "org_" + strings.Repeat("Z", 32), want: true},
		{name: "short secret", token: "usr_short", want: false},
		{name: "invalid character", token: "usr_" + strings.Repeat("a", 31) + "-", want: false},
		{name: "unsupported owner", token: "own_" + strings.Repeat("a", 32), want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := validCLIToken(test.token); got != test.want {
				t.Fatalf("validCLIToken(%q) = %t, want %t", test.token, got, test.want)
			}
		})
	}
	path := filepath.Join(t.TempDir(), "cli.yml")
	if err := os.WriteFile(path, []byte("server:\n  primary: https://saved.example\nauth:\n  token: invalid\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := saveCLITokenIfUnset(path, valid); err != nil {
		t.Fatal(err)
	}
	if err := saveCLITokenIfUnset(path, "adm_"+strings.Repeat("b", 32)); err != nil {
		t.Fatal(err)
	}
	config, err := loadCLIConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if config.Auth.Token != valid || config.Server.Primary != "https://saved.example" {
		t.Fatalf("saved config overwrote a valid credential or unrelated setting: %#v", config)
	}
}

func TestValidateClientPreferencesCoversRuntimeSettings(t *testing.T) {
	var config cliConfig
	config.Server.Timeout = "30s"
	config.Server.RetryDelay = "1s"
	retries := 3
	config.Server.Retry = &retries
	config.Output.Pager = "auto"
	config.Logging.Level = "warn"
	config.Logging.Rotate = "weekly,50MB"
	config.Logging.Keep = "30d"
	config.Cache.TTL = "5m"
	config.Cache.MaxSize = "100MB"
	if err := validateClientPreferences(config); err != nil {
		t.Fatalf("valid runtime settings rejected: %v", err)
	}
	for _, test := range []struct {
		name   string
		update func(*cliConfig)
	}{
		{name: "retry count", update: func(cfg *cliConfig) { invalid := -1; cfg.Server.Retry = &invalid }},
		{name: "rotation size", update: func(cfg *cliConfig) { cfg.Logging.Rotate = "weekly,invalid" }},
		{name: "retention", update: func(cfg *cliConfig) { cfg.Logging.Keep = "30x" }},
		{name: "cache size", update: func(cfg *cliConfig) { cfg.Cache.MaxSize = "0MB" }},
		{name: "timeout", update: func(cfg *cliConfig) { cfg.Server.Timeout = "0s" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			invalid := config
			test.update(&invalid)
			if err := validateClientPreferences(invalid); err == nil {
				t.Fatal("invalid runtime setting was accepted")
			}
		})
	}
}

func TestResolveCLIAPIVersionUsesOnlyConfiguredValue(t *testing.T) {
	for _, test := range []struct {
		name       string
		configured string
		want       string
		wantErr    bool
	}{
		{name: "default", want: "v1"},
		{name: "config", configured: "v2", want: "v2"},
		{name: "config", configured: "v3", want: "v3"},
		{name: "reject path", configured: "v1/admin", wantErr: true},
		{name: "reject zero", configured: "v0", wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := resolveCLIAPIVersion(test.configured)
			if (err != nil) != test.wantErr || got != test.want {
				t.Fatalf("resolved version = %q, error = %v; want %q, wantErr %t", got, err, test.want, test.wantErr)
			}
		})
	}
}

func TestResolveCLILanguageHonorsPrecedenceAndAutoDetection(t *testing.T) {
	for _, test := range []struct {
		name       string
		flag       string
		flagSet    bool
		configured string
		localeAll  string
		language   string
		want       string
	}{
		{name: "flag", flag: "es", flagSet: true, configured: "de", want: "es"},
		{name: "config", configured: "it", localeAll: "de", want: "it"},
		{name: "default auto", configured: "auto", localeAll: "ar_EG.UTF-8", want: "ar_EG.UTF-8"},
		{name: "flag auto", flag: "auto", flagSet: true, localeAll: "fr_FR.UTF-8", want: "fr_FR.UTF-8"},
		{name: "fallback", configured: "auto", want: "en"},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := resolveCLILanguage(test.flag, test.flagSet, test.configured, test.localeAll, test.language)
			if got != test.want {
				t.Fatalf("resolved language = %q, want %q", got, test.want)
			}
		})
	}
}

func TestResolveCLIRuntimePreferencesUsesOnlyListedEnvironment(t *testing.T) {
	var config cliConfig
	config.Server.Timeout = "20s"
	retries := 2
	config.Server.Retry = &retries
	config.Server.RetryDelay = "500ms"
	enabled := true
	config.Cache.Enabled = &enabled
	config.Cache.TTL = "2m"
	config.Cache.MaxSize = "20MB"
	preferences, err := resolveCLIRuntimePreferences(config, func(name string) string {
		if name == "CASSPEED_SERVER_TIMEOUT" {
			return "60"
		}
		return ""
	})
	if err != nil {
		t.Fatal(err)
	}
	if preferences.ServerTimeout != 60*time.Second || preferences.RetryAttempts != 2 || preferences.RetryDelay != 500*time.Millisecond || !preferences.CacheEnabled || preferences.CacheTTL != 2*time.Minute || preferences.CacheMaxSize != 20<<20 {
		t.Fatalf("resolved preferences = %#v", preferences)
	}
	preferences, err = resolveCLIRuntimePreferences(config, func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	if preferences.ServerTimeout != 20*time.Second || preferences.RetryAttempts != 2 || preferences.RetryDelay != 500*time.Millisecond || !preferences.CacheEnabled || preferences.CacheTTL != 2*time.Minute || preferences.CacheMaxSize != 20<<20 {
		t.Fatalf("config preferences = %#v", preferences)
	}
}

func TestResolveCLIRuntimePreferencesUsesConfiguredLogging(t *testing.T) {
	var config cliConfig
	config.Logging.Level = "info"
	config.Logging.File = "configured.log"
	config.Logging.Rotate = "daily,10MB"
	config.Logging.Keep = "14d"
	preferences, err := resolveCLIRuntimePreferences(config, func(name string) string {
		if name == "CASSPEED_LOGGING_LEVEL" {
			return "debug"
		}
		return ""
	})
	if err != nil {
		t.Fatal(err)
	}
	if preferences.LogLevel != "info" || preferences.LogFile != "configured.log" || preferences.LogRotate != "daily,10MB" || preferences.LogKeep != "14d" {
		t.Fatalf("configured logging preferences = %#v", preferences)
	}
}

func TestResolveCLIRuntimePreferencesRejectsInvalidEnvironment(t *testing.T) {
	if _, err := resolveCLIRuntimePreferences(cliConfig{}, func(name string) string {
		if name == "CASSPEED_SERVER_TIMEOUT" {
			return "soon"
		}
		return ""
	}); err == nil {
		t.Fatal("invalid listed environment setting was accepted")
	}
}

func TestResolveCLIRuntimePreferencesIgnoresUnlistedEnvironment(t *testing.T) {
	enabled := false
	var config cliConfig
	config.Cache.Enabled = &enabled
	preferences, err := resolveCLIRuntimePreferences(config, func(name string) string {
		if name == "CASSPEED_CACHE_ENABLED" || name == "CASSPEED_SERVER_RETRY" || name == "CASSPEED_LOGGING_LEVEL" {
			return "unexpected"
		}
		return ""
	})
	if err != nil || preferences.CacheEnabled || preferences.RetryAttempts != 3 || preferences.LogLevel != "warn" {
		t.Fatalf("unlisted environment changed preferences = %#v, %v", preferences, err)
	}
}
