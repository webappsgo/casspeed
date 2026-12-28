package config

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// ---- Default() tests -----------------------------------------------------

func TestDefault_NotNil(t *testing.T) {
	cfg := Default()
	if cfg == nil {
		t.Fatal("Default() returned nil")
	}
	if cfg.Server.Notifications.RetentionDays != 30 {
		t.Fatalf("default notification retention = %d, want 30", cfg.Server.Notifications.RetentionDays)
	}
	if cfg.Server.Security.Tokens.DefaultExpiry != "0" || cfg.Server.Security.Tokens.MaxExpiry != "365d" || cfg.Server.Security.Tokens.RotationReminder != "90d" {
		t.Fatalf("default token expiry policy = %+v", cfg.Server.Security.Tokens)
	}
}

func TestLoadSecurityTokenExpiryPolicy(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	contents := "server:\n  security:\n    tokens:\n      default_expiry: 30d\n      max_expiry: 60d\n      rotation_reminder: 15d\n"
	if err := os.WriteFile(configPath, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	want := SecurityTokensConfig{DefaultExpiry: "30d", MaxExpiry: "60d", RotationReminder: "15d"}
	if cfg.Server.Security.Tokens != want {
		t.Fatalf("loaded token expiry policy = %+v, want %+v", cfg.Server.Security.Tokens, want)
	}
}

func TestConfigSourceMapTracksEffectiveFileAndLine(t *testing.T) {
	baseData := []byte("server:\n  logs:\n    level: info\n  mode: production\n")
	dropInData := []byte("server:\n  logs:\n    level: warn\n")
	var baseValues, dropInValues map[string]any
	if err := yaml.Unmarshal(baseData, &baseValues); err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(dropInData, &dropInValues); err != nil {
		t.Fatal(err)
	}
	defaults := map[string]any{"server": map[string]any{"logs": map[string]any{"level": "default"}, "mode": "production"}}
	sources := buildConfigSourceMap(defaults, []configSourceOverlay{
		{file: "/config/server.yml", values: baseValues, data: baseData},
		{file: "/config/server.d/20-logs.yml", values: dropInValues, data: dropInData},
	})
	cfg := &Config{Runtime: RuntimeInfo{ConfigSources: sources}}
	if source := cfg.ConfigSourceFor("server.logs.level"); source.File != "/config/server.d/20-logs.yml" || source.Line != 3 {
		t.Fatalf("winning config source = %#v, want drop-in line 3", source)
	}
	if source := cfg.ConfigSourceFor("server.mode"); source.File != "/config/server.yml" || source.Line != 4 {
		t.Fatalf("base config source = %#v, want server.yml line 4", source)
	}
	if source := cfg.ConfigSourceFor("server.unknown"); source.File != "" {
		t.Fatalf("unknown key has source %#v", source)
	}
}

func TestWarnInvalidConfigKeyIsRedactedAndDeduplicated(t *testing.T) {
	var output bytes.Buffer
	previousOutput := log.Writer()
	previousFlags := log.Flags()
	log.SetOutput(&output)
	log.SetFlags(0)
	t.Cleanup(func() {
		log.SetOutput(previousOutput)
		log.SetFlags(previousFlags)
	})

	key := "server.auth.oidc.providers[0].client_secret"
	cfg := &Config{Runtime: RuntimeInfo{
		ConfigSources:  map[string]ConfigSource{key: {File: "/config/server.d/accounts.yml", Line: 12}},
		ConfigWarnings: &sync.Map{},
	}}
	cfg.WarnInvalidConfigKey(key)
	cfg.WarnInvalidConfigKey(key)

	logged := output.String()
	if strings.Count(logged, "invalid config") != 1 {
		t.Fatalf("invalid-key warnings = %q, want exactly one warning", logged)
	}
	for _, expected := range []string{"/config/server.d/accounts.yml:12", key, "using default"} {
		if !strings.Contains(logged, expected) {
			t.Errorf("warning %q does not contain %q", logged, expected)
		}
	}
	if strings.Contains(logged, "client_secret:") || strings.Contains(logged, "supersecret") {
		t.Fatalf("warning exposes a secret value: %q", logged)
	}
}

func TestLoadWarnsInvalidOverlayWithWinningFileAndLine(t *testing.T) {
	configDir := t.TempDir()
	configPath := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  mode: production\n"), 0600); err != nil {
		t.Fatal(err)
	}
	dropInDir := filepath.Join(configDir, "server.d")
	if err := os.MkdirAll(dropInDir, 0700); err != nil {
		t.Fatal(err)
	}
	dropInPath := filepath.Join(dropInDir, "maintenance.yml")
	if err := os.WriteFile(dropInPath, []byte("server:\n  backup:\n    retention:\n      max_backups: 0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	previousOutput := log.Writer()
	previousFlags := log.Flags()
	log.SetOutput(&output)
	log.SetFlags(0)
	t.Cleanup(func() {
		log.SetOutput(previousOutput)
		log.SetFlags(previousFlags)
	})
	if _, err := Load(configPath); err != nil {
		t.Fatal(err)
	}
	warning := output.String()
	for _, expected := range []string{dropInPath + ":4", "server.backup.retention.max_backups", "using default"} {
		if !strings.Contains(warning, expected) {
			t.Errorf("warning %q does not contain %q", warning, expected)
		}
	}
	if strings.Count(warning, "invalid config") != 1 {
		t.Fatalf("invalid overlay warnings = %q, want exactly one", warning)
	}
}

func TestLoadDuplicateConfigKeyDefaultsOnlyThatSetting(t *testing.T) {
	configDir := t.TempDir()
	configPath := filepath.Join(configDir, "server.yml")
	contents := "server:\n  mode: development\n  mode: debug\n  baseurl: /speed\n"
	if err := os.WriteFile(configPath, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	previousOutput := log.Writer()
	previousFlags := log.Flags()
	log.SetOutput(&output)
	log.SetFlags(0)
	t.Cleanup(func() {
		log.SetOutput(previousOutput)
		log.SetFlags(previousFlags)
	})
	cfg, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Mode != "production" || cfg.Server.BaseURL != "/speed" {
		t.Fatalf("duplicate scalar handling mode=%q baseurl=%q; want default mode and preserved base URL", cfg.Server.Mode, cfg.Server.BaseURL)
	}
	warning := output.String()
	if strings.Count(warning, "invalid config") != 1 || !strings.Contains(warning, configPath+":3 server.mode") {
		t.Fatalf("duplicate-key warning = %q, want one warning at server.yml:3", warning)
	}
}

func TestLoadWarnsAndIgnoresUnknownConfigKey(t *testing.T) {
	configDir := t.TempDir()
	configPath := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  mode: production\n  extension_unknown: private-value\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	previousOutput := log.Writer()
	previousFlags := log.Flags()
	log.SetOutput(&output)
	log.SetFlags(0)
	t.Cleanup(func() {
		log.SetOutput(previousOutput)
		log.SetFlags(previousFlags)
	})
	cfg, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Mode != "production" {
		t.Fatalf("unknown key changed known config: mode=%q", cfg.Server.Mode)
	}
	warning := output.String()
	if strings.Count(warning, "unknown config key") != 1 || !strings.Contains(warning, configPath+":3 server.extension_unknown; ignored") {
		t.Fatalf("unknown-key warning = %q, want one file/line/key warning", warning)
	}
	if strings.Contains(warning, "private-value") {
		t.Fatalf("unknown-key warning exposed its value: %q", warning)
	}
}

func TestCollectUnknownConfigKeysAcceptsServerSecretFields(t *testing.T) {
	values := map[string]any{
		"server": map[string]any{
			"token": "adm_test",
			"security": map[string]any{
				"encryption_key":         "encrypted-key",
				"encryption_key_version": 1,
			},
			"metrics": map[string]any{
				"auth": map[string]any{
					"tokens": map[string]any{"prometheus": "mtr_test"},
				},
			},
			"auth": map[string]any{
				"saml": map[string]any{
					"providers": []any{map[string]any{
						"name":               "primary",
						"sp_private_key_pem": "private-key",
						"extension_unknown":  "ignored-value",
					}},
				},
			},
			"extension_unknown": "ignored-value",
		},
	}
	var unknown []string
	collectUnknownConfigKeys(values, nil, reflect.TypeOf(Config{}), func(path string) {
		unknown = append(unknown, path)
	})
	sort.Strings(unknown)
	want := []string{"server.auth.saml.providers[0].extension_unknown", "server.extension_unknown"}
	if !reflect.DeepEqual(unknown, want) {
		t.Fatalf("unknown keys = %v, want only the genuinely unknown extensions", unknown)
	}
}

func TestLoadExplicitNullDefaultsOnlyThatSetting(t *testing.T) {
	configDir := t.TempDir()
	configPath := filepath.Join(configDir, "server.yml")
	contents := "server:\n  mode: development\n  baseurl: null\n"
	if err := os.WriteFile(configPath, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	previousOutput := log.Writer()
	previousFlags := log.Flags()
	log.SetOutput(&output)
	log.SetFlags(0)
	t.Cleanup(func() {
		log.SetOutput(previousOutput)
		log.SetFlags(previousFlags)
	})
	cfg, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Mode != "development" || cfg.Server.BaseURL != "/" {
		t.Fatalf("explicit null handling mode=%q baseurl=%q; want preserved mode and default base URL", cfg.Server.Mode, cfg.Server.BaseURL)
	}
	if warning := output.String(); strings.Contains(warning, "invalid config") {
		t.Fatalf("explicit null should be treated as unset without a warning: %q", warning)
	}
}

func TestLoadRejectsWrongContainerOverlayAndRetainsLastGoodDuringReload(t *testing.T) {
	configDir := t.TempDir()
	configPath := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  mode: development\n"), 0600); err != nil {
		t.Fatal(err)
	}
	dropInDir := filepath.Join(configDir, "server.d")
	if err := os.MkdirAll(dropInDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropInDir, "20-invalid.yml"), []byte("server: []\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Mode != "development" {
		t.Fatalf("wrong-container drop-in replaced valid base config: mode=%q", cfg.Server.Mode)
	}

	path := filepath.Join(t.TempDir(), "server.yml")
	schema := map[string]any{"server": map[string]any{"mode": "production"}}
	first, _, err := parseConfigFileDetailed(path, []byte("server:\n  mode: debug\n"), schema)
	if err != nil {
		t.Fatal(err)
	}
	reloaded, _, err := parseConfigFileDetailed(path, []byte("server: [\n"), schema)
	if err != nil {
		t.Fatal(err)
	}
	if first["server"].(map[string]any)["mode"] != "debug" || reloaded["server"].(map[string]any)["mode"] != "debug" {
		t.Fatalf("wrong-container reload did not retain last-good config: first=%#v reload=%#v", first, reloaded)
	}
}

func TestLoadNormalizesTypedProviderAndMapMembers(t *testing.T) {
	configDir := t.TempDir()
	configPath := filepath.Join(configDir, "server.yml")
	contents := "server:\n  auth:\n    oidc:\n      providers:\n        - name: example\n          enabled: invalid\n  users:\n    roles:\n      permissions:\n        reviewer:\n          - read\n          - 7\n"
	if err := os.WriteFile(configPath, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	previousOutput := log.Writer()
	previousFlags := log.Flags()
	log.SetOutput(&output)
	log.SetFlags(0)
	t.Cleanup(func() {
		log.SetOutput(previousOutput)
		log.SetFlags(previousFlags)
	})
	cfg, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Server.Users.Roles.Permissions["reviewer"]; len(got) != 1 || got[0] != "read" {
		t.Fatalf("typed map list = %#v, want only the valid sibling", got)
	}
	for _, expected := range []string{
		configPath + ":6 server.auth.oidc.providers[0].enabled",
		configPath + ":12 server.users.roles.permissions.reviewer[1]",
	} {
		if !strings.Contains(output.String(), expected) {
			t.Errorf("typed-member warnings %q do not contain %q", output.String(), expected)
		}
	}
}

func TestLoadNormalizesInvalidServerSettingsWithSourceWarnings(t *testing.T) {
	configDir := t.TempDir()
	configPath := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  mode: production\n  session:\n    admin:\n      max_age: invalid\n  notifications:\n    retention_days: 0\n    email:\n      smtp:\n        port: not-a-number\n      events:\n        unknown_event: true\n  geoip:\n    unknown_behavior: reject\n  database:\n    port: 70000\n    max_open: -1\n    max_idle: 1000\n"), 0600); err != nil {
		t.Fatal(err)
	}
	dropInDir := filepath.Join(configDir, "server.d")
	if err := os.MkdirAll(dropInDir, 0700); err != nil {
		t.Fatal(err)
	}
	logsPath := filepath.Join(dropInDir, "logs.yml")
	if err := os.WriteFile(logsPath, []byte("server:\n  logs:\n    level: purple\n"), 0600); err != nil {
		t.Fatal(err)
	}
	webPath := filepath.Join(dropInDir, "web.yml")
	if err := os.WriteFile(webPath, []byte("server:\n  api_version: 7\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	previousOutput := log.Writer()
	previousFlags := log.Flags()
	log.SetOutput(&output)
	log.SetFlags(0)
	t.Cleanup(func() {
		log.SetOutput(previousOutput)
		log.SetFlags(previousFlags)
	})
	cfg, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("normalized file config failed validation: %v", err)
	}
	defaults := Default()
	if cfg.Server.Session.Admin.MaxAge != "30d" || cfg.Server.Notifications.RetentionDays != 30 || cfg.Server.GeoIP.UnknownBehavior != "allow" || cfg.Server.Notifications.Email.SMTP.Port != 587 || cfg.Server.Logs.Level != "info" || cfg.Server.APIVersion != "v1" || cfg.Server.Database.Port != defaults.Server.Database.Port || cfg.Server.Database.MaxOpen != defaults.Server.Database.MaxOpen || cfg.Server.Database.MaxIdle != defaults.Server.Database.MaxIdle {
		t.Fatalf("invalid file settings were not replaced by defaults: session=%q retention=%d geoip=%q smtp_port=%d log_level=%q api_version=%q database=%#v", cfg.Server.Session.Admin.MaxAge, cfg.Server.Notifications.RetentionDays, cfg.Server.GeoIP.UnknownBehavior, cfg.Server.Notifications.Email.SMTP.Port, cfg.Server.Logs.Level, cfg.Server.APIVersion, cfg.Server.Database)
	}
	if _, ok := cfg.Server.Notifications.Email.Events["unknown_event"]; ok {
		t.Fatal("unsupported email event remained in file-loaded configuration")
	}
	for _, expected := range []string{
		configPath + ":5 server.session.admin.max_age",
		configPath + ":7 server.notifications.retention_days",
		configPath + ":14 server.geoip.unknown_behavior",
		configPath + ":10 server.notifications.email.smtp.port",
		configPath + ":12 server.notifications.email.events.unknown_event",
		configPath + ":16 server.database.port",
		configPath + ":17 server.database.max_open",
		configPath + ":18 server.database.max_idle",
		logsPath + ":3 server.logs.level",
		webPath + ":2 server.api_version",
	} {
		if !strings.Contains(output.String(), expected) {
			t.Errorf("warnings %q do not contain %q", output.String(), expected)
		}
	}
}

func TestConfigOwnerFileUsesEffectiveSourceAndSecretsRules(t *testing.T) {
	configDir := "/config"
	for path, want := range map[string]string{
		"server.branding.title":                                   "/config/server.yml",
		"web.ui.accent":                                           "/config/server.yml",
		"server.security.allowlist":                               "/config/server.yml",
		"server.auth.oidc.providers[0].issuer_url":                "/config/server.yml",
		"server.auth.oidc.providers[0].client_secret":             "/config/secrets.yml",
		"server.contact.general.webhooks.email_secret":            "/config/secrets.yml",
		"server.ssl.letsencrypt.dns_credentials.CF_DNS_API_TOKEN": "/config/secrets.yml",
		"project_extension.feature.enabled":                       "/config/server.yml",
		"server.database.url":                                     "/config/server.yml",
	} {
		if got := ConfigOwnerFile(configDir, path); got != want {
			t.Errorf("ConfigOwnerFile(%q) = %q, want %q", path, got, want)
		}
	}
	cfg := &Config{Runtime: RuntimeInfo{ConfigSources: map[string]ConfigSource{"server.security.allowlist": {File: "/config/server.d/20-security.yml"}}}}
	if got := ConfigOwnerFile(configDir, "server.security.allowlist", cfg); got != "/config/server.d/20-security.yml" {
		t.Fatalf("drop-in setting owner = %q, want its effective source", got)
	}
	cfg = Default()
	cfg.Server.Database.URL = "mysql://user:password@db.example.test/casspeed"
	if got := ConfigOwnerFile(configDir, "server.database.url", cfg); got != "/config/secrets.yml" {
		t.Fatalf("credential-bearing database URL owner = %q, want secrets.yml", got)
	}
}

func TestLoadRecordsSourcesWithoutSplittingConfiguration(t *testing.T) {
	configDir := t.TempDir()
	configPath := filepath.Join(configDir, "server.yml")
	contents := "server:\n  mode: production\n  logs:\n    level: warn\n"
	if err := os.WriteFile(configPath, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	logsSource := cfg.ConfigSourceFor("server.logs.level")
	if logsSource.File != configPath || logsSource.Line != 4 {
		t.Fatalf("base setting source = %#v, want server.yml and a source line", logsSource)
	}
	modeSource := cfg.ConfigSourceFor("server.mode")
	if modeSource.File != configPath || modeSource.Line != 2 {
		t.Fatalf("node-local setting source = %#v, want server.yml line 2", modeSource)
	}
}

func TestDefaultLogsConfiguration(t *testing.T) {
	logs := Default().Server.Logs
	if logs.Defaults.Rotate != "weekly,50MB" || logs.Defaults.Keep != "none" || logs.Access.Format != "apache" || logs.Access.Filename != "access.log" {
		t.Fatalf("local log defaults = %#v", logs)
	}
	if !logs.Audit.Enabled || logs.Audit.Format != "json" || logs.Audit.Rotate != "daily" || logs.Security.Format != "fail2ban" || logs.Debug.Enabled == nil || *logs.Debug.Enabled {
		t.Fatalf("log kind defaults = %#v", logs)
	}
	if logs.Remote.Loki.Enabled || logs.Remote.Loki.BatchSize != 1000 || logs.Remote.Loki.FlushInterval != "1s" || logs.Remote.Loki.QueueCapacity != 10000 || logs.Remote.Syslog.Enabled || logs.Remote.Syslog.Transport != "udp" || !logs.Remote.Syslog.TLS.VerifyPeer {
		t.Fatalf("remote log defaults = %#v", logs.Remote)
	}
}

func TestValidateLogsConfiguration(t *testing.T) {
	cfg := Default()
	cfg.Server.Logs.Remote.Loki.Enabled = true
	cfg.Server.Logs.Remote.Loki.PushURL = "https://logs.example/loki/api/v1/push"
	cfg.Server.Logs.Remote.Syslog.Enabled = true
	cfg.Server.Logs.Remote.Syslog.Address = "collector.example"
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Logs.Remote.Syslog.Address != "collector.example:514" {
		t.Fatalf("syslog address = %q, want default UDP port", cfg.Server.Logs.Remote.Syslog.Address)
	}

	for _, test := range []struct {
		name string
		edit func(*LogsConfig)
	}{
		{name: "unsupported audit format", edit: func(logs *LogsConfig) { logs.Audit.Format = "text" }},
		{name: "invalid rotation", edit: func(logs *LogsConfig) { logs.Access.Rotate = "whenever" }},
		{name: "Loki URL path", edit: func(logs *LogsConfig) {
			logs.Remote.Loki.Enabled = true
			logs.Remote.Loki.PushURL = "https://logs.example/push"
		}},
		{name: "Loki bearer credential", edit: func(logs *LogsConfig) { logs.Remote.Loki.Auth.Type = "bearer" }},
		{name: "syslog transport", edit: func(logs *LogsConfig) { logs.Remote.Syslog.Transport = "ssl" }},
		{name: "syslog path traversal", edit: func(logs *LogsConfig) { logs.Remote.Syslog.TLS.CAFile = "../client.pem" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := Default()
			test.edit(&cfg.Server.Logs)
			if err := cfg.Validate(); err == nil {
				t.Fatal("invalid log configuration unexpectedly passed validation")
			}
		})
	}
}

func TestLogLevelDefaultsFollowMode(t *testing.T) {
	for _, test := range []struct {
		mode string
		want string
	}{
		{mode: "production", want: "info"},
		{mode: "development", want: "debug"},
		{mode: "debug", want: "debug"},
	} {
		logs := defaultLogsConfig()
		if err := validateLogsConfig(&logs, test.mode); err != nil {
			t.Fatalf("validateLogsConfig(%q): %v", test.mode, err)
		}
		if logs.Level != test.want {
			t.Errorf("mode %q default log level = %q, want %q", test.mode, logs.Level, test.want)
		}
	}
}

func TestIsSystemInitPrecedesContainerMarkers(t *testing.T) {
	for _, test := range []struct {
		pid1   string
		openRC bool
		want   bool
	}{
		{pid1: "systemd", want: true},
		{pid1: "openrc-init", want: true},
		{pid1: "init", openRC: true, want: true},
		{pid1: "init", want: false},
		{pid1: "bash", openRC: true, want: false},
	} {
		if got := isSystemInit(test.pid1, test.openRC); got != test.want {
			t.Errorf("isSystemInit(%q, %t) = %t, want %t", test.pid1, test.openRC, got, test.want)
		}
	}
}

func TestApplyI2PEnvironmentUsesSharedBooleanParser(t *testing.T) {
	tests := []struct {
		name      string
		value     string
		initial   bool
		want      bool
		wantError bool
	}{
		{name: "extended true value", value: "enabled", want: true},
		{name: "extended false value", value: "no", initial: true, want: false},
		{name: "invalid value preserves lower precedence", value: "sometimes", initial: true, want: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("I2P_ENABLED", test.value)
			cfg := Default()
			cfg.Server.I2P.Enabled = test.initial
			err := applyI2PEnvironment(cfg)
			if (err != nil) != test.wantError {
				t.Fatalf("applyI2PEnvironment() error = %v, wantError %t", err, test.wantError)
			}
			if cfg.Server.I2P.Enabled != test.want {
				t.Fatalf("I2P.Enabled = %t, want %t", cfg.Server.I2P.Enabled, test.want)
			}
		})
	}
}

func TestDefaultGeoIPAndSecurityDatabaseSchedules(t *testing.T) {
	cfg := Default()
	if cfg.Server.GeoIP.UnknownBehavior != "allow" || cfg.Server.GeoIP.TorBehavior != "allow" || len(cfg.Server.GeoIP.AllowCountries) != 0 || len(cfg.Server.GeoIP.DenyCountries) != 0 {
		t.Fatalf("GeoIP defaults = %#v", cfg.Server.GeoIP)
	}
	for id, want := range map[string]string{"geoip_update": "0 3 * * 0", "cve_update": "0 5 * * *", "cookie_key_rotation": "20 3 * * *"} {
		task, ok := cfg.Server.Scheduler.Tasks[id]
		if !ok || !task.Enabled || task.Schedule != want {
			t.Errorf("scheduler task %q = %#v, want enabled schedule %q", id, task, want)
		}
	}
	for _, id := range []string{"geoip_update", "cve_update"} {
		if cfg.Server.Scheduler.Tasks[id].Timeout != "1h" {
			t.Errorf("scheduler task %q timeout = %q, want 1h", id, cfg.Server.Scheduler.Tasks[id].Timeout)
		}
	}
}

func TestGeoIPPresetNamesAndCountryLimits(t *testing.T) {
	cases := []struct {
		name    string
		preset  string
		count   int
		wantErr bool
	}{
		{name: "valid", preset: "north_america-1", count: 250},
		{name: "uppercase name", preset: "North-America", count: 1, wantErr: true},
		{name: "empty name", preset: "", count: 1, wantErr: true},
		{name: "too many countries", preset: "large", count: 251, wantErr: true},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			countries := make([]string, test.count)
			for index := range countries {
				countries[index] = "US"
			}
			configuration := GeoIPConfig{Presets: map[string][]string{test.preset: countries}}
			err := validateGeoIPConfig(&configuration)
			if (err != nil) != test.wantErr {
				t.Fatalf("validateGeoIPConfig() error = %v, wantErr %t", err, test.wantErr)
			}
		})
	}
}

func TestValidateGeoIPCountryListsAndBehavior(t *testing.T) {
	cfg := Default()
	cfg.Server.GeoIP.DenyCountries = []string{" cn ", "CN", "us"}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(cfg.Server.GeoIP.DenyCountries, ","); got != "CN,US" {
		t.Fatalf("normalized deny countries = %q, want CN,US", got)
	}
	cfg = Default()
	cfg.Server.GeoIP.UnknownBehavior = "sometimes"
	if err := cfg.Validate(); err == nil {
		t.Fatal("invalid unknown_behavior unexpectedly passed validation")
	}
}

func TestLoadInvalidGeoIPCollectionsFallsBackWithSourceWarnings(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	contents := "server:\n  geoip:\n    deny_countries: [US, USA]\n    allow_countries: [DE]\n    presets:\n      test: [FR, XYZ]\n    content_restrictions:\n      invalid: [speedtest:home]\n"
	if err := os.WriteFile(configPath, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	previousOutput := log.Writer()
	previousFlags := log.Flags()
	log.SetOutput(&output)
	log.SetFlags(0)
	t.Cleanup(func() {
		log.SetOutput(previousOutput)
		log.SetFlags(previousFlags)
	})
	cfg, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("loaded invalid GeoIP collections did not fall back: %v", err)
	}
	if len(cfg.Server.GeoIP.DenyCountries) != 0 || len(cfg.Server.GeoIP.AllowCountries) != 1 || cfg.Server.GeoIP.AllowCountries[0] != "DE" {
		t.Fatalf("country-list fallback = deny:%v allow:%v", cfg.Server.GeoIP.DenyCountries, cfg.Server.GeoIP.AllowCountries)
	}
	if _, exists := cfg.Server.GeoIP.Presets["test"]; exists {
		t.Fatalf("invalid preset was not removed: %#v", cfg.Server.GeoIP.Presets)
	}
	if len(cfg.Server.GeoIP.ContentRestrictions) != 0 {
		t.Fatalf("invalid content restriction was not removed: %#v", cfg.Server.GeoIP.ContentRestrictions)
	}
	for _, expected := range []string{
		configPath + ":3 server.geoip.deny_countries",
		configPath + ":6 server.geoip.presets.test",
		configPath + ":8 server.geoip.content_restrictions.invalid",
	} {
		if !strings.Contains(output.String(), expected) {
			t.Errorf("GeoIP fallback warning %q does not include %q", output.String(), expected)
		}
	}
}

func TestLoadInvalidTokenAndDatabaseSettingsFallBackWithSourceWarnings(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	contents := "data:\n  cve:\n    source: file:///invalid\nserver:\n  security:\n    tokens:\n      default_expiry: forever\n      max_expiry: -1d\n      rotation_reminder: invalid\n  database:\n    driver: unknown\n    port: 70000\n    max_open: 2\n    max_idle: 4\n    max_lifetime: -1s\n"
	if err := os.WriteFile(configPath, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	previousOutput := log.Writer()
	previousFlags := log.Flags()
	log.SetOutput(&output)
	log.SetFlags(0)
	t.Cleanup(func() {
		log.SetOutput(previousOutput)
		log.SetFlags(previousFlags)
	})
	cfg, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("loaded invalid token and database settings did not fall back: %v", err)
	}
	defaults := Default()
	if cfg.Server.Security.Tokens != defaults.Server.Security.Tokens {
		t.Fatalf("token settings = %#v, want defaults %#v", cfg.Server.Security.Tokens, defaults.Server.Security.Tokens)
	}
	if cfg.Server.Database.Driver != defaults.Server.Database.Driver || cfg.Server.Database.Port != defaults.Server.Database.Port || cfg.Server.Database.MaxOpen != defaults.Server.Database.MaxOpen || cfg.Server.Database.MaxIdle != defaults.Server.Database.MaxIdle || cfg.Server.Database.MaxLife != defaults.Server.Database.MaxLife {
		t.Fatalf("database settings did not fall back: got %#v, defaults %#v", cfg.Server.Database, defaults.Server.Database)
	}
	if cfg.Data.CVE.Source != defaults.Data.CVE.Source {
		t.Fatalf("CVE source = %q, want default %q", cfg.Data.CVE.Source, defaults.Data.CVE.Source)
	}
	for _, expected := range []string{
		configPath + ":3 data.cve.source",
		configPath + ":7 server.security.tokens.default_expiry",
		configPath + ":8 server.security.tokens.max_expiry",
		configPath + ":9 server.security.tokens.rotation_reminder",
		configPath + ":11 server.database.driver",
		configPath + ":12 server.database.port",
		configPath + ":13 server.database.max_open",
		configPath + ":14 server.database.max_idle",
		configPath + ":15 server.database.max_lifetime",
	} {
		if !strings.Contains(output.String(), expected) {
			t.Errorf("warnings %q do not include %q", output.String(), expected)
		}
	}
}

func TestDirectConfigValidationStillRejectsInvalidTokenAndDatabaseSettings(t *testing.T) {
	config := Default()
	config.Server.Security.Tokens.MaxExpiry = "invalid"
	if err := config.Validate(); err == nil || !strings.Contains(err.Error(), "server.security.tokens.max_expiry") {
		t.Fatalf("direct token validation error = %v, want max_expiry validation error", err)
	}
	config = Default()
	config.Server.Database.Port = 70000
	if err := config.Validate(); err == nil || !strings.Contains(err.Error(), "server.database.port") {
		t.Fatalf("direct database validation error = %v, want port validation error", err)
	}
	config = Default()
	config.Data.CVE.Source = "file:///invalid"
	if err := config.Validate(); err == nil || !strings.Contains(err.Error(), "data.cve.source") {
		t.Fatalf("direct CVE source validation error = %v, want source validation error", err)
	}
}

func TestLoadOutputSettingsAndEnvironmentOverride(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(path, []byte("output:\n  color: yes\n  emoji: true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CASSPEED_OUTPUT_COLOR", "no")
	t.Setenv("CASSPEED_OUTPUT_EMOJI", "false")
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Output.Color != "no" {
		t.Fatalf("output.color = %q, want environment override no", cfg.Output.Color)
	}
	if cfg.Output.Emoji == nil || *cfg.Output.Emoji {
		t.Fatalf("output.emoji = %v, want environment override false", cfg.Output.Emoji)
	}
}

func TestValidateCacheUnixSocketURL(t *testing.T) {
	cfg := Default()
	cfg.Server.Cache.Type = "valkey"
	cfg.Server.Cache.URL = "unix:///run/valkey/valkey.sock?db=0"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid Unix socket URL rejected: %v", err)
	}
	cfg.Server.Cache.URL = "unix://relative.sock"
	if err := cfg.Validate(); err == nil {
		t.Fatal("relative Unix socket path was accepted")
	}
}

func TestLoadSeedsCacheURLAndKeepsCredentialsOutOfServerConfig(t *testing.T) {
	configDir := t.TempDir()
	configPath := filepath.Join(configDir, "server.yml")
	t.Setenv("CACHE_URL", "valkey://user:private@cache.example:6379/0")
	cfg, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Cache.Type != "valkey" || cfg.Server.Cache.URL == "" {
		t.Fatalf("cache config was not seeded: %#v", cfg.Server.Cache)
	}
	if err := Save(cfg, configPath); err != nil {
		t.Fatal(err)
	}
	configBytes, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(configBytes), "private") {
		t.Fatal("cache credential leaked into server.yml")
	}
	secretBytes, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(secretBytes), "private") {
		t.Fatal("cache credential missing from secrets.yml")
	}
	info, err := os.Stat(filepath.Join(configDir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("secrets.yml mode = %o, want 600", info.Mode().Perm())
	}
}

func TestLoadSeedsUnixSocketCacheURL(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	t.Setenv("CACHE_URL", "unix:///run/valkey/valkey.sock?db=0")
	cfg, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Cache.Type != "valkey" || cfg.Server.Cache.URL != "unix:///run/valkey/valkey.sock?db=0" {
		t.Fatalf("cache configuration = %#v", cfg.Server.Cache)
	}
}

func TestLoadSeedsDatabaseURLAndInfersDriver(t *testing.T) {
	configDir := t.TempDir()
	path := filepath.Join(configDir, "server.yml")
	t.Setenv("DATABASE_URL", "mysql://casspeed:database-secret@db.example.test/casspeed")
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Database.Driver != "mysql" {
		t.Fatalf("Database.Driver = %q, want mysql", cfg.Server.Database.Driver)
	}
	if cfg.Server.Database.URL == "" {
		t.Fatal("Database.URL was not seeded from DATABASE_URL")
	}
	secrets, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(secrets), "database-secret") {
		t.Fatal("credential-bearing DATABASE_URL was not persisted in secrets.yml")
	}
}

func TestValidateDatabaseURLWinsOverSQLiteDefault(t *testing.T) {
	cfg := Default()
	cfg.Server.Database.URL = "mysql://casspeed:secret@db.example.test/casspeed"
	cfg.Server.Database.Driver = "mysql"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() rejected remote database URL: %v", err)
	}
	cfg.Server.Database.Driver = "sqlite"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() rejected URL-selected driver: %v", err)
	}
	if cfg.Server.Database.Driver != "mysql" {
		t.Fatalf("Database.Driver = %q, want URL-selected mysql", cfg.Server.Database.Driver)
	}
}

func TestValidatePostgresURLAcceptsUnixSocketHost(t *testing.T) {
	cfg := Default()
	cfg.Server.Database.URL = "postgresql://casspeed:secret@/casspeed?host=/run/postgresql" // trufflehog:ignore -- synthetic credential fixture
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() rejected PostgreSQL Unix socket URL: %v", err)
	}
	if cfg.Server.Database.Driver != "postgres" {
		t.Fatalf("Database.Driver = %q, want postgres", cfg.Server.Database.Driver)
	}
}

func TestValidateDatabaseURLSelectsRemoteDriverAndAcceptsLibSQLForms(t *testing.T) {
	tests := []struct {
		name  string
		url   string
		token string
		want  string
	}{
		{name: "mysql alias", url: "mariadb://db.example.test/casspeed", want: "mysql"},
		{name: "libsql separate token", url: "https://db.example.test", token: "secret", want: "libsql"},
		{name: "private HTTP libsql", url: "http://127.0.0.1:8080", token: "secret", want: "libsql"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := Default()
			cfg.Server.Database.URL = test.url
			cfg.Server.Database.Token = test.token
			if err := cfg.Validate(); err != nil {
				t.Fatalf("Validate() error = %v", err)
			}
			if got := cfg.Server.Database.Driver; got != test.want {
				t.Fatalf("Database.Driver = %q, want %q", got, test.want)
			}
		})
	}
}

func TestLoadMovesLibSQLURLTokenToSecrets(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  database:\n    driver: libsql\n    url: libsql://db.example.test?authToken=private-test-token&auth_token=private-test-token&jwt=private-test-token&token=private-test-token\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Database.URL != "libsql://db.example.test" || cfg.Server.Database.Token != "private-test-token" {
		t.Fatalf("normalized database settings = (%q, %q)", cfg.Server.Database.URL, cfg.Server.Database.Token)
	}
	serverYAML, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serverYAML), "private-test-token") || strings.Contains(string(serverYAML), "authToken") || strings.Contains(string(serverYAML), "auth_token") || strings.Contains(string(serverYAML), "jwt") || strings.Contains(string(serverYAML), "token=") {
		t.Fatal("saved server.yml retained the URL token")
	}
	secretsYAML, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var secrets struct {
		Server struct {
			Database Database `yaml:"database"`
		} `yaml:"server"`
	}
	if err := yaml.Unmarshal(secretsYAML, &secrets); err != nil {
		t.Fatal(err)
	}
	if secrets.Server.Database.Token != "private-test-token" || strings.Contains(secrets.Server.Database.URL, "private-test-token") {
		t.Fatal("secrets.yml did not store the token separately from the URL")
	}
}

func TestLoadKeepsSeparateLibSQLTokenOverEmbeddedURLToken(t *testing.T) {
	dir := t.TempDir()
	serverPath := filepath.Join(dir, "server.yml")
	secretsPath := filepath.Join(dir, "secrets.yml")
	if err := os.WriteFile(serverPath, []byte("server:\n  database:\n    driver: libsql\n    url: libsql://db.example.test?jwt=embedded-test-token\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secretsPath, []byte("server:\n  database:\n    token: existing-test-token\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(serverPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Database.Token != "existing-test-token" {
		t.Fatal("the existing separate libSQL token did not take precedence")
	}
	serverYAML, err := os.ReadFile(serverPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serverYAML), "jwt=") || strings.Contains(string(serverYAML), "embedded-test-token") {
		t.Fatal("server.yml retained the embedded libSQL token")
	}
	secretsYAML, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(secretsYAML), "embedded-test-token") {
		t.Fatal("the dropped URL token replaced the separate token in secrets.yml")
	}
}

func TestValidateDatabaseRejectsPublicLibSQLHTTPAndMissingCredentials(t *testing.T) {
	for _, test := range []struct {
		name  string
		url   string
		token string
	}{
		{name: "public HTTP", url: "http://8.8.8.8", token: "secret"},
		{name: "missing token", url: "https://db.example.test"},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := Default()
			cfg.Server.Database.Driver = "libsql"
			cfg.Server.Database.URL = test.url
			cfg.Server.Database.Token = test.token
			if err := cfg.Validate(); err == nil {
				t.Fatal("Validate() unexpectedly accepted invalid libSQL configuration")
			}
		})
	}
}

func TestValidateDatabaseRejectsLibSQLCredentialAndTLSQueryParameters(t *testing.T) {
	for _, key := range []string{"authToken", "auth_token", "jwt", "tls"} {
		t.Run(key, func(t *testing.T) {
			cfg := Default()
			cfg.Server.Database.Driver = "libsql"
			cfg.Server.Database.URL = "libsql://db.example.test?" + key + "=value"
			cfg.Server.Database.Token = "separate-token"
			if err := cfg.Validate(); err == nil {
				t.Fatalf("Validate() accepted %s query parameter", key)
			}
		})
	}
}

func TestValidateDatabaseRejectsLibSQLClusterMode(t *testing.T) {
	cfg := Default()
	cfg.Server.Database.Driver = "libsql"
	cfg.Server.Database.URL = "libsql://database.example.test?authToken=token-value"
	cfg.Server.Cluster.NodeID = "node-a"
	if err := cfg.Validate(); err == nil {
		t.Fatal("Validate() accepted libSQL cluster configuration")
	}
}

func TestLoadSeedsDatabaseDriverOnFirstRun(t *testing.T) {
	configDir := t.TempDir()
	path := filepath.Join(configDir, "server.yml")
	t.Setenv("DATABASE_URL", "")
	t.Setenv("DATABASE_DRIVER", "mysql")
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Database.Driver != "mysql" {
		t.Fatalf("Database.Driver = %q, want mysql", cfg.Server.Database.Driver)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "driver: mysql") {
		t.Fatalf("first-run database driver was not saved: %s", data)
	}
}

func TestLoadMergesOrderedDropInsWithRecursiveMapAndWholeListSemantics(t *testing.T) {
	dir := t.TempDir()
	configDir := filepath.Join(dir, "config")
	if err := os.MkdirAll(filepath.Join(configDir, "server.d"), 0700); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  rate_limit:\n    read:\n      requests: 77\n      window: 90\n    write:\n      requests: 12\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for name, contents := range map[string]string{
		"10-overrides.yml":  "server:\n  rate_limit:\n    read:\n      requests: 55\n  trusted_proxies:\n    additional: [10.0.0.0/8]\n",
		"20-overrides.yaml": "server:\n  rate_limit:\n    read:\n      window: 30\n    write: null\n",
	} {
		if err := os.WriteFile(filepath.Join(configDir, "server.d", name), []byte(contents), 0644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.d", "99-ignored.bak"), []byte("server:\n  rate_limit:\n    read:\n      requests: 1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.RateLimit.Read.Requests != 55 || cfg.Server.RateLimit.Read.Window != 30 {
		t.Fatalf("ordered recursive override = %#v", cfg.Server.RateLimit.Read)
	}
	if cfg.Server.RateLimit.Write.Requests != 12 {
		t.Fatalf("explicit null did not fall through to the lower layer: %#v", cfg.Server.RateLimit.Write)
	}
	if got := cfg.Server.TrustedProxies.Additional; len(got) != 1 || got[0] != "10.0.0.0/8" {
		t.Fatalf("drop-in-only nested setting = %#v", got)
	}
	for _, name := range []string{"10-overrides.yml", "20-overrides.yaml"} {
		info, err := os.Stat(filepath.Join(configDir, "server.d", name))
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("drop-in %s permissions = %v, err=%v", name, info, err)
		}
	}
}

func TestLoadInvalidEmptyAndNullDropInValuesFallThrough(t *testing.T) {
	configDir := t.TempDir()
	configPath := filepath.Join(configDir, "server.yml")
	base := "server:\n  admin_path: control\n  rate_limit:\n    write:\n      requests: 44\n"
	if err := os.WriteFile(configPath, []byte(base), 0600); err != nil {
		t.Fatal(err)
	}
	dropInDir := filepath.Join(configDir, "server.d")
	if err := os.MkdirAll(dropInDir, 0700); err != nil {
		t.Fatal(err)
	}
	overlay := "server:\n  admin_path: \"\"\n  rate_limit:\n    write:\n      requests: invalid\n  mode: null\n"
	if err := os.WriteFile(filepath.Join(dropInDir, "90-overlay.yml"), []byte(overlay), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.AdminPath != "control" || cfg.Server.RateLimit.Write.Requests != 44 {
		t.Fatalf("higher-layer unset or invalid values did not fall through: admin_path=%q write=%#v", cfg.Server.AdminPath, cfg.Server.RateLimit.Write)
	}
}

func TestClusterDropInOverridesEveryHandWrittenDropIn(t *testing.T) {
	configDir := t.TempDir()
	dropInDir := filepath.Join(configDir, "server.d")
	if err := os.MkdirAll(dropInDir, 0700); err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{"zzz-manual.yml": "64001", "cluster.yml": "64002"} {
		data := []byte("server:\n  port: " + value + "\n")
		if err := os.WriteFile(filepath.Join(dropInDir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	cfg, err := Load(filepath.Join(configDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Port != 64002 {
		t.Fatalf("server port = %#v, want generated cluster value 64002", cfg.Server.Port)
	}
}

func TestLoadDoesNotSplitServerConfigAcrossDropIns(t *testing.T) {
	configDir := t.TempDir()
	configPath := filepath.Join(configDir, "server.yml")
	original := []byte("server:\n  port: 64000\n  branding:\n    title: Legacy title\n    description: Legacy description\n  logs:\n    level: debug\n  geoip:\n    allow_countries: [US]\n    deny_countries: [FR]\nweb:\n  ui:\n    theme: dark\n    accent: blue\n  security:\n    report_url: https://security.example/report\n")
	if err := os.WriteFile(configPath, original, 0600); err != nil {
		t.Fatal(err)
	}
	dropInDir := filepath.Join(configDir, "server.d")
	if err := os.Mkdir(dropInDir, 0700); err != nil {
		t.Fatal(err)
	}
	dropInPath := filepath.Join(dropInDir, "10-policy.yml")
	if err := os.WriteFile(dropInPath, []byte("server:\n  geoip:\n    deny_countries: [DE]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Port != 64000 || cfg.Server.Branding.Title != "Legacy title" || cfg.Server.GeoIP.DenyCountries[0] != "DE" || cfg.Server.GeoIP.AllowCountries[0] != "US" || cfg.Web.UI.Theme != "dark" || cfg.Web.Security.ReportURL != "https://security.example/report" {
		t.Fatalf("merged configuration changed: %#v", cfg)
	}
	serverFile, err := os.ReadFile(configPath)
	if err != nil || string(serverFile) != string(original) {
		t.Fatalf("server.yml was changed during load: %q, err=%v", serverFile, err)
	}
	if _, err := os.Stat(configPath + ".bak"); !os.IsNotExist(err) {
		t.Fatalf("unexpected migration backup: %v", err)
	}
	entries, err := os.ReadDir(dropInDir)
	if err != nil || len(entries) != 1 || entries[0].Name() != "10-policy.yml" {
		t.Fatalf("server created drop-ins: %#v, err=%v", entries, err)
	}
}

func TestLoadMigratesLegacyKeysWithCanonicalValuesWinning(t *testing.T) {
	configDir := t.TempDir()
	configPath := filepath.Join(configDir, "server.yml")
	legacy := "server:\n  title: Legacy title\n  branding:\n    title: Canonical title\n  logging:\n    level: warn\n  logs:\n    level: info\n  security_headers:\n    hsts: false\n  schedule:\n    backup_daily: '@hourly'\n  scheduler:\n    tasks:\n      backup_daily:\n        schedule: '@daily'\nweb:\n  hsts:\n    enabled: true\n"
	if err := os.WriteFile(configPath, []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Branding.Title != "Canonical title" {
		t.Fatalf("canonical branding title = %q, want canonical value", cfg.Server.Branding.Title)
	}
	canonicalFile, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(canonicalFile), "level: info") || !strings.Contains(string(canonicalFile), "enabled: true") {
		t.Fatalf("canonical legacy-key migration was not written in place: %s", canonicalFile)
	}
	if _, err := os.Stat(filepath.Join(configDir, "server.d")); !os.IsNotExist(err) {
		t.Fatalf("legacy key migration created a drop-in directory: %v", err)
	}
	if task := cfg.Server.Scheduler.Tasks["backup_daily"]; task.Schedule != "@daily" {
		t.Fatalf("canonical backup schedule = %q, want @daily", task.Schedule)
	}
	if strings.Contains(string(legacy), "Legacy title") && cfg.Server.Branding.Title != "Canonical title" {
		t.Fatal("legacy alias overrode a canonical value")
	}
}

func TestLegacyCookieConsentMigrationPreservesUnknownKeys(t *testing.T) {
	values := map[string]any{
		"server": map[string]any{
			"web": map[string]any{
				"cookie_consent": map[string]any{
					"message":       "Legacy consent",
					"policy_url":    "/privacy",
					"enabled":       true,
					"vendor_option": "preserve-me",
				},
			},
		},
	}
	if !migrateLegacyKeys(values) {
		t.Fatal("legacy cookie consent settings were not migrated")
	}
	if got, exists := mapAtPath(values, []string{"server", "privacy", "consent", "message"}); !exists || got != "Legacy consent" {
		t.Fatalf("consent message = %#v, %t; want migrated value", got, exists)
	}
	if got, exists := mapAtPath(values, []string{"server", "privacy", "consent", "policy", "url"}); !exists || got != "/privacy" {
		t.Fatalf("consent policy URL = %#v, %t; want migrated value", got, exists)
	}
	if got, exists := mapAtPath(values, []string{"web", "cookie_consent", "vendor_option"}); !exists || got != "preserve-me" {
		t.Fatalf("unknown cookie consent key = %#v, %t; want retained value", got, exists)
	}
	if _, exists := mapAtPath(values, []string{"server", "web", "cookie_consent", "enabled"}); exists {
		t.Fatal("removed cookie consent enabled key remains")
	}
}

func TestLegacyKeyMigrationHonorsCrossFileCanonicalPrecedence(t *testing.T) {
	lower := map[string]any{"server": map[string]any{"title": "legacy title"}}
	higher := map[string]any{"server": map[string]any{"branding": map[string]any{"title": "canonical title"}}}
	changed, degraded := migrateLegacyKeysWithPrecedence(lower, []map[string]any{higher}, nil)
	if changed || degraded {
		t.Fatalf("lower legacy migration = changed %t, degraded %t; the higher canonical file must leave it untouched", changed, degraded)
	}
	if value, exists := mapAtPath(lower, []string{"server", "title"}); !exists || value != "legacy title" {
		t.Fatalf("lower legacy key = %#v, %t; want preserved", value, exists)
	}

	higherLegacy := map[string]any{"server": map[string]any{"title": "legacy title"}}
	lowerCanonical := map[string]any{"server": map[string]any{"branding": map[string]any{"title": "canonical title"}}}
	changed, degraded = migrateLegacyKeysWithPrecedence(higherLegacy, nil, []map[string]any{lowerCanonical})
	if !changed || degraded {
		t.Fatalf("higher legacy migration = changed %t, degraded %t; expected canonical winner cleanup", changed, degraded)
	}
	if _, exists := mapAtPath(higherLegacy, []string{"server", "title"}); exists {
		t.Fatal("legacy value overrode a canonical value from a lower-priority file")
	}
}

func TestLegacyDatabaseMigrationMapsPrimaryAndHonorsCanonicalValues(t *testing.T) {
	legacy := map[string]any{
		"database": map[string]any{
			"type":    "mysql",
			"primary": map[string]any{"host": "legacy-db", "port": 3306, "name": "casspeed"},
		},
	}
	changed, degraded := migrateLegacyKeysWithPrecedence(legacy, nil, nil)
	if !changed || degraded {
		t.Fatalf("database migration = changed %t, degraded %t", changed, degraded)
	}
	for path, want := range map[string]any{
		"server.database.driver": "mysql",
		"server.database.host":   "legacy-db",
		"server.database.port":   3306,
		"server.database.name":   "casspeed",
	} {
		if got, exists := mapAtPath(legacy, strings.Split(path, ".")); !exists || !reflect.DeepEqual(got, want) {
			t.Errorf("%s = %#v, %t; want %#v", path, got, exists, want)
		}
	}

	lowerCanonical := map[string]any{"server": map[string]any{"database": map[string]any{"host": "canonical-db"}}}
	legacy = map[string]any{"database": map[string]any{"host": "legacy-db"}}
	changed, degraded = migrateLegacyKeysWithPrecedence(legacy, nil, []map[string]any{lowerCanonical})
	if !changed || degraded {
		t.Fatalf("canonical database migration = changed %t, degraded %t", changed, degraded)
	}
	if _, exists := mapAtPath(legacy, []string{"database", "host"}); exists {
		t.Fatal("legacy database host remained after canonical value won")
	}

	higherCanonical := map[string]any{"server": map[string]any{"database": map[string]any{"host": "canonical-db"}}}
	legacy = map[string]any{"database": map[string]any{"host": "legacy-db"}}
	changed, degraded = migrateLegacyKeysWithPrecedence(legacy, []map[string]any{higherCanonical}, nil)
	if changed || degraded {
		t.Fatalf("higher-priority canonical database migration = changed %t, degraded %t", changed, degraded)
	}
	if got, exists := mapAtPath(legacy, []string{"database", "host"}); !exists || got != "legacy-db" {
		t.Fatalf("legacy database source = %#v, %t; want retained legacy value", got, exists)
	}
}

func TestLegacyLoggingUnknownKeysRemainInSource(t *testing.T) {
	values := map[string]any{"server": map[string]any{"logging": map[string]any{
		"level":   "warn",
		"mystery": "keep-me",
		"access":  map[string]any{"format": "json", "mystery": "nested-keep"},
	}}}
	if !migrateLegacyKeys(values) {
		t.Fatal("recognized legacy logging keys were not migrated")
	}
	if got, exists := mapAtPath(values, []string{"server", "logs", "level"}); !exists || got != "warn" {
		t.Fatalf("canonical logging level = %#v, %t", got, exists)
	}
	for path, want := range map[string]any{
		"server.logging.mystery":        "keep-me",
		"server.logging.access.mystery": "nested-keep",
	} {
		if got, exists := mapAtPath(values, strings.Split(path, ".")); !exists || got != want {
			t.Errorf("unknown legacy key %s = %#v, %t; want retained %q", path, got, exists, want)
		}
	}
}

func TestLegacyDNSCredentialAliasDefersToCanonicalMapAcrossSources(t *testing.T) {
	legacy := map[string]any{"server": map[string]any{"ssl": map[string]any{"letsencrypt": map[string]any{
		"credentials_encrypted": "enc:v1:preserve-until-backup",
	}}}}
	canonical := map[string]any{"server": map[string]any{"ssl": map[string]any{"letsencrypt": map[string]any{
		"dns_credentials": map[string]any{"CF_DNS_API_TOKEN": "enc:v1:canonical"},
	}}}}
	changed, degraded := migrateLegacyKeysWithPrecedence(legacy, nil, []map[string]any{canonical})
	if changed || degraded {
		t.Fatalf("legacy credential migration = changed %t, degraded %t; existing canonical map must take precedence", changed, degraded)
	}
	if got, exists := mapAtPath(legacy, []string{"server", "ssl", "letsencrypt", "credentials_encrypted"}); !exists || got != "enc:v1:preserve-until-backup" {
		t.Fatalf("legacy encrypted credential = %#v, %t; want preserved in its source", got, exists)
	}
}

func TestLegacyStructuredContentAndHTTPSPortRespectFilePriority(t *testing.T) {
	legacy := map[string]any{"server": map[string]any{
		"branding":   map[string]any{"footer_text": "<old>"},
		"pages":      map[string]any{"about": map[string]any{"content": "old page"}},
		"https_port": 8443,
	}}
	higher := map[string]any{"server": map[string]any{
		"branding": map[string]any{"content": map[string]any{
			"footer": map[string]any{"body": "new footer"},
			"about":  map[string]any{"body": "new page"},
		}},
		"port": "8080,9443",
	}}
	changed, degraded := migrateLegacyKeysWithPrecedence(legacy, []map[string]any{higher}, nil)
	if changed || degraded {
		t.Fatalf("higher-priority structured values migration = changed %t, degraded %t", changed, degraded)
	}
	for _, path := range [][]string{{"server", "branding", "footer_text"}, {"server", "pages", "about", "content"}, {"server", "https_port"}} {
		if _, exists := mapAtPath(legacy, path); !exists {
			t.Errorf("higher-priority canonical value caused source key %v to be rewritten", path)
		}
	}

	legacy = map[string]any{"server": map[string]any{"https_port": 8443}}
	lowerPort := map[string]any{"server": map[string]any{"port": 8080}}
	changed, degraded = migrateLegacyKeysWithPrecedence(legacy, nil, []map[string]any{lowerPort})
	if !changed || degraded {
		t.Fatalf("HTTPS port migration = changed %t, degraded %t", changed, degraded)
	}
	if got, exists := mapAtPath(legacy, []string{"server", "port"}); !exists || got != "8080,8443" {
		t.Fatalf("migrated dual port = %#v, %t; want 8080,8443", got, exists)
	}

	legacy = map[string]any{"web": map[string]any{"footer": map[string]any{"custom_html": "old footer"}}, "server": map[string]any{"pages": map[string]any{"privacy": map[string]any{"content": "old privacy"}}}}
	lowerCanonical := map[string]any{"server": map[string]any{"branding": map[string]any{"content": map[string]any{
		"footer":  map[string]any{"body": "canonical footer"},
		"privacy": map[string]any{"body": "canonical privacy"},
	}}}}
	changed, degraded = migrateLegacyKeysWithPrecedence(legacy, nil, []map[string]any{lowerCanonical})
	if !changed || degraded {
		t.Fatalf("lower-priority structured value migration = changed %t, degraded %t", changed, degraded)
	}
	for _, path := range [][]string{{"web", "footer", "custom_html"}, {"server", "pages", "privacy", "content"}} {
		if _, exists := mapAtPath(legacy, path); exists {
			t.Errorf("source key %v was retained despite a canonical destination", path)
		}
	}
}

func TestLegacySecurityHeaderPrecedenceRetainsBlockedSourceKeys(t *testing.T) {
	values := map[string]any{"server": map[string]any{
		"security_headers": map[string]any{"hsts": false, "hsts_max_age": 3600, "legacy_removed": true},
		"security": map[string]any{"headers": map[string]any{
			"clear_site_data": map[string]any{"cache": true},
			"legacy_removed":  true,
		}},
	}}
	higher := map[string]any{"web": map[string]any{
		"hsts":    map[string]any{"enabled": true},
		"headers": map[string]any{"clear_site_data": map[string]any{"cache": false}},
	}}
	if _, degraded := migrateLegacyKeysWithPrecedence(values, []map[string]any{higher}, nil); degraded {
		t.Fatal("security header migration unexpectedly degraded configuration")
	}
	if got, exists := mapAtPath(values, []string{"server", "security_headers", "hsts"}); !exists || got != false {
		t.Fatalf("blocked legacy HSTS source = %#v, %t; want retained false", got, exists)
	}
	if _, exists := mapAtPath(values, []string{"server", "security_headers", "legacy_removed"}); exists {
		t.Fatal("explicitly removed security_headers child remained")
	}
	if _, exists := mapAtPath(values, []string{"server", "security", "headers", "clear_site_data"}); !exists {
		t.Fatal("legacy clear_site_data source was removed despite a higher-priority canonical value")
	}
	if _, exists := mapAtPath(values, []string{"server", "security", "headers", "legacy_removed"}); exists {
		t.Fatal("explicitly removed security.headers child remained")
	}
}

func TestLoadMigratesEncryptedLegacyDNSCredentialsFromSecretsFile(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	secretsPath := filepath.Join(directory, "secrets.yml")
	key := []byte("0123456789abcdef0123456789abcdef")
	encodedKey := base64.StdEncoding.EncodeToString(key)
	plainCredentials, err := json.Marshal(map[string]string{"CF_DNS_API_TOKEN": "dns-secret-value"})
	if err != nil {
		t.Fatal(err)
	}
	legacyCredential, err := encryptSecretValue(key, string(plainCredentials))
	if err != nil {
		t.Fatal(err)
	}
	serverConfig := "server:\n  mode: production\n"
	if err := os.WriteFile(configPath, []byte(serverConfig), 0600); err != nil {
		t.Fatal(err)
	}
	secretsConfig := "server:\n  security:\n    encryption_key: " + encodedKey + "\n  ssl:\n    letsencrypt:\n      provider: cloudflare\n      credentials_encrypted: " + strconv.Quote(legacyCredential) + "\n"
	if err := os.WriteFile(secretsPath, []byte(secretsConfig), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.SSL.LetsEncrypt.DNSProvider != "cloudflare" {
		t.Fatalf("migrated provider = %q; want cloudflare", cfg.Server.SSL.LetsEncrypt.DNSProvider)
	}
	stored, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	contents := string(stored)
	if strings.Contains(contents, "credentials_encrypted") || strings.Contains(contents, "dns-secret-value") || !strings.Contains(contents, "dns_provider: cloudflare") || !strings.Contains(contents, "dns_credentials:") || !strings.Contains(contents, "enc:v1:") {
		t.Fatalf("legacy secret migration did not produce a canonical encrypted record: %s", contents)
	}
	if cfg.Runtime.ConfigDegraded {
		t.Fatal("valid legacy DNS credential migration degraded configuration")
	}
}

func TestLoadCapturesLegacyAppSecretsUntilDatabaseImport(t *testing.T) {
	configDir := t.TempDir()
	configPath := filepath.Join(configDir, "server.yml")
	installationSecret := "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="
	legacy := "server:\n  security:\n    installation_secret: " + installationSecret + "\n    installation_secret_previous_expires: '2026-12-02T00:00:00Z'\n"
	if err := os.WriteFile(configPath, []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Runtime.LegacyAppSecrets["installation_secret"] != installationSecret || cfg.Runtime.LegacyAppSecrets["installation_secret_previous_until"] != "2026-12-02T00:00:00Z" {
		t.Fatalf("legacy app-secret migration data = %#v", cfg.Runtime.LegacyAppSecrets)
	}
	if err := FinalizeLegacyAppSecrets(configPath); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{configPath, filepath.Join(configDir, "server.d", "security.yml")} {
		contents, err := os.ReadFile(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(contents), installationSecret) || strings.Contains(string(contents), "installation_secret_previous_expires") {
			t.Fatalf("legacy app secret remains in %s: %s", path, contents)
		}
	}
}

func TestLoadMovesFileSecretsAndEncryptsSAMLPrivateKey(t *testing.T) {
	configDir := t.TempDir()
	configPath := filepath.Join(configDir, "server.yml")
	key := "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="
	contents := "server:\n  token: adm_legacytoken\n  security:\n    encryption_key: " + key + "\n    encryption_key_version: 1\n  database:\n    password: database-password\n  auth:\n    saml:\n      providers:\n        - name: primary\n          entity_id: https://idp.example/entity\n          sp_private_key_pem: private-key-material\n"
	if err := os.WriteFile(configPath, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	secretsPath := filepath.Join(configDir, "secrets.yml")
	secretData, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	secretText := string(secretData)
	for _, expected := range []string{"adm_legacytoken", "database-password", "sp_private_key_pem: enc:v1:"} {
		if !strings.Contains(secretText, expected) {
			t.Errorf("secrets.yml does not contain %q", expected)
		}
	}
	if strings.Contains(secretText, "private-key-material") {
		t.Fatal("SAML private key was stored without encryption")
	}
	secretInfo, err := os.Stat(secretsPath)
	if err != nil || secretInfo.Mode().Perm() != 0600 {
		t.Fatalf("secrets.yml permissions = %v, err=%v, want 600", secretInfo, err)
	}
	serverData, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serverData), "adm_legacytoken") || strings.Contains(string(serverData), "database-password") || strings.Contains(string(serverData), "private-key-material") {
		t.Fatalf("server.yml retained secret material: %s", serverData)
	}
	if !strings.Contains(string(serverData), "entity_id: https://idp.example/entity") {
		t.Fatalf("server.yml did not retain nonsecret SAML configuration: %s", serverData)
	}
	if _, err := os.Stat(filepath.Join(configDir, "server.d", "accounts.yml")); !os.IsNotExist(err) {
		t.Fatalf("configuration migration generated an accounts drop-in: %v", err)
	}
	backup, err := os.ReadFile(configPath + ".bak")
	if err != nil || !strings.Contains(string(backup), "private-key-material") {
		t.Fatalf("original secret was not retained in server.yml.bak: err=%v", err)
	}
}

func TestLoadPreservesConflictingLegacyDNSProviderAliases(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	contents := "server:\n  ssl:\n    dns01:\n      provider: cloudflare\n    letsencrypt:\n      provider: route53\n"
	if err := os.WriteFile(configPath, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Runtime.ConfigDegraded {
		t.Fatal("conflicting legacy DNS providers did not degrade configuration health")
	}
	updated, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, provider := range []string{"cloudflare", "route53"} {
		if !strings.Contains(string(updated), provider) {
			t.Errorf("conflicting legacy provider %q was discarded: %s", provider, updated)
		}
	}
	if strings.Contains(string(updated), "dns_provider:") {
		t.Fatalf("conflicting aliases unexpectedly selected a canonical provider: %s", updated)
	}
}

func TestLoadPreservesCrossFileLegacyDNSProviderConflict(t *testing.T) {
	configDir := t.TempDir()
	configPath := filepath.Join(configDir, "server.yml")
	dropInDir := filepath.Join(configDir, "server.d")
	if err := os.MkdirAll(dropInDir, 0700); err != nil {
		t.Fatal(err)
	}
	base := "server:\n  ssl:\n    dns01:\n      provider: cloudflare\n"
	dropIn := "server:\n  ssl:\n    letsencrypt:\n      provider: route53\n"
	if err := os.WriteFile(configPath, []byte(base), 0600); err != nil {
		t.Fatal(err)
	}
	dropInPath := filepath.Join(dropInDir, "20-ssl.yml")
	if err := os.WriteFile(dropInPath, []byte(dropIn), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Runtime.ConfigDegraded {
		t.Fatal("cross-file provider conflict did not degrade configuration health")
	}
	for path, provider := range map[string]string{configPath: "cloudflare", dropInPath: "route53"} {
		contents, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(contents), provider) {
			t.Errorf("provider alias %q was not preserved in %s: %s", provider, path, contents)
		}
		if strings.Contains(string(contents), "dns_provider:") {
			t.Errorf("conflicting aliases in %s were partially canonicalized: %s", path, contents)
		}
	}
}

func TestLoadMigratesEncryptedLegacyDNSCredentialsToSecrets(t *testing.T) {
	configDir := t.TempDir()
	configPath := filepath.Join(configDir, "server.yml")
	key := []byte("0123456789abcdef0123456789abcdef")
	encrypted, err := encryptSecretValue(key, `{"CF_DNS_API_TOKEN":"dns-credential-value"}`)
	if err != nil {
		t.Fatal(err)
	}
	encodedKey := base64.StdEncoding.EncodeToString(key)
	contents := "server:\n  security:\n    encryption_key: " + encodedKey + "\n    encryption_key_version: 1\n  ssl:\n    letsencrypt:\n      provider: cloudflare\n      credentials_encrypted: " + encrypted + "\n"
	if err := os.WriteFile(configPath, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(configPath); err != nil {
		t.Fatal(err)
	}
	secretData, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	secretText := string(secretData)
	if !strings.Contains(secretText, "CF_DNS_API_TOKEN:") || strings.Contains(secretText, "dns-credential-value") {
		t.Fatalf("legacy DNS credentials were not safely migrated: %s", secretText)
	}
	var secretValues map[string]any
	if err := yaml.Unmarshal(secretData, &secretValues); err != nil {
		t.Fatal(err)
	}
	encodedStored, _ := yamlPath(secretValues, "server", "ssl", "letsencrypt", "dns_credentials", "CF_DNS_API_TOKEN").(string)
	decoded, err := decryptSecretValue(key, encodedStored)
	if err != nil || decoded != "dns-credential-value" {
		t.Fatalf("migrated DNS credential decrypt = %q, err=%v", decoded, err)
	}
	serverData, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serverData), "credentials_encrypted") || strings.Contains(string(serverData), "dns-credential-value") || strings.Contains(string(serverData), encodedKey) || !strings.Contains(string(serverData), "dns_provider: cloudflare") {
		t.Fatalf("server.yml retained migrated DNS secrets: %s", serverData)
	}
}

func TestLoadNormalizesLegacyIPBlockKeyAndRetainsHistorySetting(t *testing.T) {
	for _, test := range []struct {
		name string
		yaml string
		want int
	}{
		{name: "legacy singular key", yaml: "server:\n  security:\n    ip_block:\n      enabled: false\n      history_retention_days: 45\n", want: 45},
		{name: "canonical plural key", yaml: "server:\n  security:\n    ip_blocks:\n      enabled: false\n      history_retention_days: 60\n", want: 60},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "server.yml")
			if err := os.WriteFile(path, []byte(test.yaml), 0600); err != nil {
				t.Fatal(err)
			}
			cfg, err := Load(path)
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Server.Security.IPBlock.Enabled || cfg.Server.Security.IPBlock.HistoryRetentionDays != test.want {
				t.Fatalf("IP block configuration was not loaded: %#v", cfg.Server.Security.IPBlock)
			}
		})
	}
	cfg := Default()
	if cfg.Server.Security.IPBlock.HistoryRetentionDays != 90 {
		t.Fatalf("default IP block history retention = %d, want 90", cfg.Server.Security.IPBlock.HistoryRetentionDays)
	}
}

func TestLoadMigratesLegacyServerYAML(t *testing.T) {
	configDir := t.TempDir()
	legacyPath := filepath.Join(configDir, "server.yaml")
	currentPath := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(legacyPath, []byte("server:\n  mode: development\n"), 0644); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(currentPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Mode != "development" {
		t.Fatalf("migrated server mode = %q", cfg.Server.Mode)
	}
	if _, err := os.Stat(legacyPath); !os.IsNotExist(err) {
		t.Fatalf("legacy server.yaml remains after migration: %v", err)
	}
	info, err := os.Stat(currentPath)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("migrated server.yml mode = %v, err=%v", info, err)
	}
}

func TestSaveMovesCredentialsToSecretsAndEncryptsDNSValues(t *testing.T) {
	configDir := t.TempDir()
	configPath := filepath.Join(configDir, "server.yml")
	key := []byte("0123456789abcdef0123456789abcdef")
	secrets := "server:\n  security:\n    encryption_key: " + base64.StdEncoding.EncodeToString(key) + "\n    encryption_key_version: 1\n"
	if err := os.WriteFile(filepath.Join(configDir, "secrets.yml"), []byte(secrets), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := Default()
	cfg.Server.Notifications.Email.SMTP.Password = "smtp-private"
	cfg.Server.Cache.Password = "cache-private"
	cfg.Server.Database.Password = "database-private"
	cfg.Server.Pages.Contact.CaptchaSecretKey = "captcha-private"
	cfg.Server.SSL.LetsEncrypt.DNSCredentials = map[string]string{"CF_DNS_API_TOKEN": "dns-private"}
	if err := Save(cfg, configPath); err != nil {
		t.Fatal(err)
	}
	serverYAML, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"smtp-private", "cache-private", "database-private", "captcha-private", "dns-private", "dns_credentials"} {
		if strings.Contains(string(serverYAML), secret) {
			t.Errorf("server.yml contains secret %q", secret)
		}
	}
	secretsYAML, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"smtp-private", "cache-private", "database-private", "captcha-private", "enc:v1:"} {
		if !strings.Contains(string(secretsYAML), secret) {
			t.Errorf("secrets.yml is missing %q", secret)
		}
	}
	if strings.Contains(string(secretsYAML), "dns-private") {
		t.Fatal("secrets.yml contains plaintext DNS credentials")
	}
}

func TestLoadMergesOIDCProviderDropInsByName(t *testing.T) {
	configDir := t.TempDir()
	dropInDir := filepath.Join(configDir, "server.d")
	if err := os.MkdirAll(dropInDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  auth:\n    oidc:\n      providers:\n        - name: corp\n          issuer: https://issuer.example.test\n          client_id: speed\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropInDir, "20-oidc.yml"), []byte("server:\n  auth:\n    oidc:\n      providers:\n        - name: corp\n          enabled: true\n          client_id: updated-speed\n        - name: partner\n          issuer: https://partner.example.test\n          client_id: partner-speed\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(filepath.Join(configDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	providers := cfg.Server.Auth.OIDC.Providers
	if len(providers) != 2 || providers[0].Name != "corp" || !providers[0].Enabled || providers[0].Issuer != "https://issuer.example.test" || providers[0].ClientID != "updated-speed" || providers[1].Name != "partner" {
		t.Fatalf("merged OIDC providers = %#v", providers)
	}
}

func TestLoadReadsSymlinkedDropInsAndIgnoresMalformedFiles(t *testing.T) {
	configDir := t.TempDir()
	dropInDir := filepath.Join(configDir, "server.d")
	if err := os.MkdirAll(dropInDir, 0700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside.yml")
	if err := os.WriteFile(outside, []byte("server:\n  mode: debug\n"), 0640); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dropInDir, "10-outside.yml")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropInDir, "20-malformed.yml"), []byte("server: [unterminated"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  rate_limit:\n    read:\n      requests: 44\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(filepath.Join(configDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Mode != "debug" {
		t.Fatalf("symlinked drop-in mode = %q, want debug", cfg.Server.Mode)
	}
	info, err := os.Stat(outside)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0640 {
		t.Fatalf("read-only symlink target permissions = %o, want 640", info.Mode().Perm())
	}
	cfg.Server.Mode = "development"
	if err := Save(cfg, filepath.Join(configDir, "server.yml")); err == nil || !strings.Contains(err.Error(), "read-only symlink") {
		t.Fatalf("Save() error = %v, want read-only symlink rejection", err)
	}
}

func TestLoadReadsSymlinkedDropInDirectory(t *testing.T) {
	configDir := t.TempDir()
	targetDir := filepath.Join(t.TempDir(), "external-config")
	if err := os.MkdirAll(targetDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(targetDir, "10-mode.yml"), []byte("server:\n  mode: debug\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(targetDir, filepath.Join(configDir, "server.d")); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  mode: production\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Mode != "debug" {
		t.Fatalf("symlinked drop-in directory mode = %q, want debug", cfg.Server.Mode)
	}
}

func TestLoadCacheURLFromSecretsOverridesEnvironment(t *testing.T) {
	configDir := t.TempDir()
	configPath := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  cache:\n    type: valkey\n    url: ''\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "secrets.yml"), []byte("server:\n  cache:\n    url: valkey://user:saved@cache.example:6379/0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CACHE_URL", "valkey://user:ignored@other.example:6379/0")
	cfg, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cfg.Server.Cache.URL, "saved@") || strings.Contains(cfg.Server.Cache.URL, "ignored") {
		t.Fatalf("saved cache URL precedence failed: %q", cfg.Server.Cache.URL)
	}
}

func TestDefault_BrandingTitle(t *testing.T) {
	cfg := Default()
	if cfg.Server.Branding.Title != "casspeed" {
		t.Errorf("Branding.Title = %q, want %q", cfg.Server.Branding.Title, "casspeed")
	}
}

func TestDefault_AdminPath(t *testing.T) {
	cfg := Default()
	if cfg.Server.AdminPath != "administration" {
		t.Errorf("AdminPath = %q, want %q", cfg.Server.AdminPath, "administration")
	}
}

func TestDefault_Mode(t *testing.T) {
	cfg := Default()
	if cfg.Server.Mode != "production" {
		t.Errorf("Mode = %q, want %q", cfg.Server.Mode, "production")
	}
}

func TestDefault_ServerUpdateConfiguration(t *testing.T) {
	cfg := Default()
	if cfg.Server.Update.Branch != "stable" || cfg.Server.Update.AutoInstall || cfg.Server.Update.DeferDays != 0 {
		t.Fatalf("server.update = %#v, want stable, notify-only, and no defer", cfg.Server.Update)
	}
}

func TestValidateNormalizesServerUpdateConfiguration(t *testing.T) {
	for _, alias := range []string{"daily", "rolling", "dev", "development"} {
		t.Run(alias, func(t *testing.T) {
			cfg := Default()
			cfg.Server.Update.Branch = alias
			if err := cfg.Validate(); err != nil {
				t.Fatal(err)
			}
			if cfg.Server.Update.Branch != "devel" {
				t.Fatalf("normalized branch = %q, want devel", cfg.Server.Update.Branch)
			}
		})
	}
	for _, deferDays := range []int{-1, 366} {
		cfg := Default()
		cfg.Server.Update.DeferDays = deferDays
		if err := cfg.Validate(); err != nil {
			t.Fatal(err)
		}
		if cfg.Server.Update.DeferDays != 0 {
			t.Fatalf("normalized defer_days = %d, want 0", cfg.Server.Update.DeferDays)
		}
	}
}

func TestSaveUpdateBranchPersistsCanonicalValueAndPreservesMaintenanceSettings(t *testing.T) {
	configDir := newConfigTestDir(t)
	dropInDir := filepath.Join(configDir, "server.d")
	if err := os.MkdirAll(dropInDir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dropInDir, "maintenance.yml")
	contents := "server:\n  update:\n    branch: beta\n  maintenance:\n    self_healing:\n      retry_interval: 45s\n"
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	if err := SaveUpdateBranch(configDir, "development"); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(filepath.Join(configDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Server.Update.Branch != "devel" || loaded.Server.Maintenance.SelfHealing.RetryInterval != "45s" {
		t.Fatalf("loaded update/maintenance settings = %#v / %#v", loaded.Server.Update, loaded.Server.Maintenance.SelfHealing)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("maintenance config mode = %04o, want 0600", info.Mode().Perm())
	}
}

func TestSaveUpdateBranchRejectsInvalidChannelWithoutChangingFile(t *testing.T) {
	configDir := newConfigTestDir(t)
	dropInDir := filepath.Join(configDir, "server.d")
	if err := os.MkdirAll(dropInDir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dropInDir, "maintenance.yml")
	initial := []byte("server:\n  update:\n    branch: beta\n")
	if err := os.WriteFile(path, initial, 0600); err != nil {
		t.Fatal(err)
	}
	if err := SaveUpdateBranch(configDir, "nightly"); err == nil {
		t.Fatal("invalid update channel was accepted")
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(initial) {
		t.Fatalf("invalid update channel changed maintenance config: %q", got)
	}
}

func newConfigTestDir(t *testing.T) string {
	t.Helper()
	return t.TempDir()
}

func TestDefault_UsersRegistrationIsOpen(t *testing.T) {
	cfg := Default()
	if !cfg.Server.Users.Enabled || cfg.Server.Users.PasswordResetTTL != "1h" || cfg.Server.Users.Registration.Mode != "open" || !cfg.Server.Users.Registration.RequireEmailVerification || cfg.Server.Users.Roles.Default != "user" || !reflect.DeepEqual(cfg.Server.Users.Roles.Available, []string{"admin", "moderator", "user"}) || cfg.Server.Users.Auth.PasswordMinLength != 8 || !cfg.Server.Users.Auth.Allow2FA {
		t.Fatalf("users config = %#v, want enabled open registration, roles, password policy and email verification", cfg.Server.Users)
	}
}

func TestValidatePasswordResetTTL(t *testing.T) {
	tests := []struct {
		name    string
		value   string
		wantErr bool
		want    string
	}{
		{name: "default", value: "", want: "1h"},
		{name: "configured", value: "90m", want: "90m"},
		{name: "invalid", value: "soon", wantErr: true},
		{name: "zero", value: "0s", wantErr: true},
		{name: "negative", value: "-1h", wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := Default()
			cfg.Server.Users.PasswordResetTTL = test.value
			err := cfg.Validate()
			if (err != nil) != test.wantErr {
				t.Fatalf("Validate() error = %v, wantErr %v", err, test.wantErr)
			}
			if !test.wantErr && cfg.Server.Users.PasswordResetTTL != test.want {
				t.Fatalf("password reset TTL = %q, want %q", cfg.Server.Users.PasswordResetTTL, test.want)
			}
		})
	}
}

func TestValidateRejectsUserRoleDefaultNotInAvailable(t *testing.T) {
	cfg := Default()
	cfg.Server.Users.Roles.Default = "guest"
	if err := cfg.Validate(); err == nil {
		t.Fatal("configuration accepted an undefined default user role")
	}
}

func TestValidateAddsMissingBuiltInUserRoles(t *testing.T) {
	cfg := Default()
	cfg.Server.Users.Roles.Available = []string{"reviewer"}
	cfg.Server.Users.Roles.Default = "reviewer"
	cfg.Server.Users.Roles.Permissions = map[string][]string{"reviewer": {"read"}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, builtin := range []string{"admin", "moderator", "user"} {
		found := false
		for _, role := range cfg.Server.Users.Roles.Available {
			if role == builtin {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("built-in role %q was not restored: %v", builtin, cfg.Server.Users.Roles.Available)
		}
	}
}

func TestValidateRejectsInvalidSecurityConfiguration(t *testing.T) {
	tests := []struct {
		name   string
		update func(*Config)
	}{
		{name: "non-increasing lockout thresholds", update: func(cfg *Config) { cfg.Server.Security.AccountLockout.HardLockAttempts = 5 }},
		{name: "invalid lockout duration", update: func(cfg *Config) { cfg.Server.Security.AccountLockout.SoftLockWindow = "later" }},
		{name: "invalid token default expiry", update: func(cfg *Config) { cfg.Server.Security.Tokens.DefaultExpiry = "later" }},
		{name: "invalid token maximum expiry", update: func(cfg *Config) { cfg.Server.Security.Tokens.MaxExpiry = "0" }},
		{name: "token default exceeds maximum", update: func(cfg *Config) {
			cfg.Server.Security.Tokens.DefaultExpiry = "366d"
			cfg.Server.Security.Tokens.MaxExpiry = "365d"
		}},
		{name: "invalid token rotation reminder", update: func(cfg *Config) { cfg.Server.Security.Tokens.RotationReminder = "later" }},
		{name: "invalid allowlist CIDR", update: func(cfg *Config) { cfg.Server.Security.Allowlist = []SecurityAllowlistEntry{{CIDR: "not-an-ip"}} }},
		{name: "IP block retention below range", update: func(cfg *Config) { cfg.Server.Security.IPBlock.HistoryRetentionDays = 0 }},
		{name: "IP block retention above range", update: func(cfg *Config) { cfg.Server.Security.IPBlock.HistoryRetentionDays = 3651 }},
		{name: "non-HTTPS blocklist", update: func(cfg *Config) {
			cfg.Server.Security.Blocklists.ExtraSources = []BlocklistSource{{ID: "test_list", Type: "ip", URL: "http://example.test/list", Enabled: true}}
		}},
		{name: "credentialed blocklist URL", update: func(cfg *Config) {
			cfg.Server.Security.Blocklists.ExtraSources = []BlocklistSource{{ID: "test_list", Type: "ip", URL: "https://user:password@example.test/list", Enabled: true}} // trufflehog:ignore -- synthetic invalid credential fixture
		}},
		{name: "fragmented blocklist URL", update: func(cfg *Config) {
			cfg.Server.Security.Blocklists.ExtraSources = []BlocklistSource{{ID: "test_list", Type: "ip", URL: "https://example.test/list#fragment", Enabled: true}}
		}},
		{name: "invalid blocklist source name", update: func(cfg *Config) {
			cfg.Server.Security.Blocklists.ExtraSources = []BlocklistSource{{ID: "UpperCase", Type: "ip", URL: "https://example.test/list", Enabled: true}}
		}},
		{name: "overlong blocklist reject message", update: func(cfg *Config) {
			cfg.Server.Security.Blocklists.RejectMessage = strings.Repeat("x", 513)
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := Default()
			test.update(cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatal("invalid security configuration was accepted")
			}
		})
	}
}

func TestDefault_SSLDefaults(t *testing.T) {
	cfg := Default()
	if cfg.Server.SSL.Enabled {
		t.Error("SSL.Enabled should default to false")
	}
	if cfg.Server.SSL.MinVersion != "TLS1.2" {
		t.Errorf("SSL.MinVersion = %q, want TLS1.2", cfg.Server.SSL.MinVersion)
	}
}

func TestDefault_TestConfig(t *testing.T) {
	cfg := Default()
	if cfg.Test.MaxConcurrent < 1 {
		t.Errorf("Test.MaxConcurrent = %d, want >= 1", cfg.Test.MaxConcurrent)
	}
	if cfg.Test.MaxThreads < 1 || cfg.Test.MaxThreads > 16 {
		t.Errorf("Test.MaxThreads = %d, want in [1,16]", cfg.Test.MaxThreads)
	}
	if cfg.Test.ChunkSize < 65536 || cfg.Test.ChunkSize > 10485760 {
		t.Errorf("Test.ChunkSize = %d, out of valid range", cfg.Test.ChunkSize)
	}
	if cfg.Test.Timeout < 10 {
		t.Errorf("Test.Timeout = %d, want >= 10", cfg.Test.Timeout)
	}
}

func TestDefault_SchedulerTasks(t *testing.T) {
	cfg := Default()
	expectedSchedules := map[string]string{
		"ssl_renewal": "0 3 * * *", "geoip_update": "0 3 * * 0", "blocklist_update": "0 4 * * *",
		"security_cleanup": "30 3 * * *", "keyserver_retry": "@every 15m", "cve_update": "0 5 * * *",
		"update_check": "0 6 * * *", "session_cleanup": "*/15 * * * *", "public_ip_refresh": "@every 12h",
		"ip_block_cleanup": "@every 1m", "token_cleanup": "*/15 * * * *", "log_rotation": "0 0 * * *",
		"backup_daily": "0 2 * * *", "backup_hourly": "@hourly", "healthcheck_self": "@every 5m",
		"tor_health": "@every 10m", "i2p_health": "@every 10m", "cluster_heartbeat": "@every 30s",
		"learned_origins_cleanup":    "0 3 * * *",
		"saml_cert_rotation":         "30 3 * * *",
		"breach_notification_worker": "*/1 * * * *",
	}
	for name, schedule := range expectedSchedules {
		task, ok := cfg.Server.Scheduler.Tasks[name]
		if !ok || task.Schedule != schedule {
			t.Errorf("scheduler task %q = %#v, want schedule %q", name, task, schedule)
		}
	}
	if cfg.Server.Scheduler.Tasks["backup_hourly"].Enabled {
		t.Error("backup_hourly must be disabled by default")
	}
	if task := cfg.Server.Scheduler.Tasks["breach_notification_worker"]; !task.RetryOnFail || task.RetryDelay != "5m" {
		t.Errorf("breach notification worker retry defaults = %#v", task)
	}
	if cfg.Server.Backup.Retention.MaxBackups != 1 || cfg.Server.Backup.Retention.MaxTotalSize != "10%" {
		t.Errorf("backup retention defaults = %#v", cfg.Server.Backup.Retention)
	}
	if _, ok := cfg.Server.Scheduler.Tasks["backup"]; ok {
		t.Error("legacy backup task is still present")
	}
	if _, ok := cfg.Server.Scheduler.Tasks["saml_certificate_rotation"]; ok {
		t.Error("legacy SAML certificate task is still present in defaults")
	}
}

func TestLoadMigratesLegacySchedulerFieldsAndBackupRetention(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	contents := "server:\n  scheduler:\n    tasks:\n      backup:\n        enabled: true\n        schedule: '0 1 * * *'\n        retention: 4\n      health_check:\n        enabled: true\n        schedule: '@every 3m'\n      log_rotation:\n        max_age: 14d\n        max_size: 50MB\n      ssl_renewal:\n        renew_before: 7d\n"
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := cfg.Server.Scheduler.Tasks["backup"]; exists {
		t.Fatal("legacy backup task was not migrated")
	}
	if got := cfg.Server.Scheduler.Tasks["backup_daily"].Schedule; got != "0 1 * * *" {
		t.Fatalf("migrated backup schedule = %q", got)
	}
	if cfg.Server.Backup.Retention.MaxBackups != 4 {
		t.Fatalf("migrated backup retention = %d, want 4", cfg.Server.Backup.Retention.MaxBackups)
	}
	if _, exists := cfg.Server.Scheduler.Tasks["health_check"]; exists {
		t.Fatal("legacy health_check task was not migrated")
	}
	if got := cfg.Server.Scheduler.Tasks["healthcheck_self"].Schedule; got != "@every 3m" {
		t.Fatalf("migrated health-check schedule = %q", got)
	}
	if _, exists := cfg.Server.Scheduler.Tasks["saml_certificate_rotation"]; exists {
		t.Fatal("legacy SAML certificate task was not migrated")
	}
}

func TestLoadMigratesLegacySAMLRotationTask(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	contents := "server:\n  scheduler:\n    tasks:\n      saml_certificate_rotation:\n        enabled: false\n        schedule: '@every 8h'\n"
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := cfg.Server.Scheduler.Tasks["saml_certificate_rotation"]; exists {
		t.Fatal("legacy SAML certificate task was not migrated")
	}
	if task := cfg.Server.Scheduler.Tasks["saml_cert_rotation"]; task.Enabled || task.Schedule != "@every 8h" {
		t.Fatalf("migrated SAML certificate task = %#v", task)
	}
}

func TestLoadNormalizesBackupRetentionFalseyAndInvalidValues(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	contents := "server:\n  backup:\n    retention:\n      max_backups: 0\n      keep_weekly: off\n      keep_monthly: 99\n      keep_yearly: 2\n      max_total_size: no\n"
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	retention := cfg.Server.Backup.Retention
	if retention.MaxBackups != 1 || retention.KeepWeekly != 0 || retention.KeepMonthly != 0 || retention.KeepYearly != 2 || retention.MaxTotalSize != "0" {
		t.Fatalf("normalized backup retention = %#v", retention)
	}
}

func TestValidateBackupRetentionUsesSafeDefaults(t *testing.T) {
	cfg := Default()
	cfg.Server.Backup.Retention = BackupRetentionConfig{MaxBackups: 0, KeepWeekly: -1, KeepMonthly: 13, KeepYearly: 2, MaxTotalSize: "invalid"}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	retention := cfg.Server.Backup.Retention
	if retention.MaxBackups != 1 || retention.KeepWeekly != 0 || retention.KeepMonthly != 0 || retention.KeepYearly != 2 || retention.MaxTotalSize != "10%" {
		t.Fatalf("validated backup retention = %#v", retention)
	}
}

func TestRestoreLimitsParseUnitsAndNormalizeInvalidValues(t *testing.T) {
	if got, err := ParseRestoreSize("20GB"); err != nil || got != 20*(1<<30) {
		t.Fatalf("ParseRestoreSize(20GB) = %d, %v", got, err)
	}
	cfg := Default()
	cfg.Server.Restore = RestoreConfig{MaxArchiveSize: "0", MaxExpandedSize: "invalid", MaxFiles: 0, MaxPathLength: -1}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Restore != (RestoreConfig{MaxArchiveSize: "20GB", MaxExpandedSize: "50GB", MaxFiles: 1_000_000, MaxPathLength: 4096}) {
		t.Fatalf("normalized restore limits = %#v", cfg.Server.Restore)
	}
}

func TestRequestLimitsLoadDefaultsAndNormalizeInvalidValues(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	contents := "server:\n  limits:\n    max_body_size: 2MB\n    max_active_requests: 100\n    read_timeout: 2m\n    write_timeout: invalid\n    idle_timeout: 0s\n"
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Limits.MaxBodySize != "2MB" || cfg.Server.Limits.MaxActiveRequests == nil || *cfg.Server.Limits.MaxActiveRequests != 100 || cfg.Server.Limits.ReadTimeout != "2m0s" || cfg.Server.Limits.WriteTimeout != "30s" || cfg.Server.Limits.IdleTimeout != "120s" {
		t.Fatalf("loaded request limits = %#v", cfg.Server.Limits)
	}

	invalidPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(invalidPath, []byte("server:\n  limits:\n    max_active_requests: 0\n    max_body_size: invalid\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err = Load(invalidPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Limits.MaxActiveRequests != nil || cfg.Server.Limits.MaxBodySize != "10MB" {
		t.Fatalf("invalid request limits were not reset to defaults: %#v", cfg.Server.Limits)
	}
}

func TestLoadRestoreLimitsFromMaintenanceArea(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	contents := "server:\n  restore:\n    max_archive_size: 2MB\n    max_expanded_size: 100MB\n    max_files: 12\n    max_path_length: 2048\n"
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Restore != (RestoreConfig{MaxArchiveSize: "2MB", MaxExpandedSize: "100MB", MaxFiles: 12, MaxPathLength: 2048}) {
		t.Fatalf("loaded restore limits = %#v", cfg.Server.Restore)
	}
}

func TestDefault_RateLimit(t *testing.T) {
	cfg := Default()
	if cfg.Server.RateLimit.Read.Requests != 120 || cfg.Server.RateLimit.Read.Window != 60 {
		t.Errorf("Read rate limit = %#v, want 120 requests / 60s", cfg.Server.RateLimit.Read)
	}
	if cfg.Server.RateLimit.Write.Requests != 10 || cfg.Server.RateLimit.GlobalBurst != 240 {
		t.Errorf("write/global rate limits = %#v/%d, want 10/240", cfg.Server.RateLimit.Write, cfg.Server.RateLimit.GlobalBurst)
	}
}

func TestDefault_I18nUsesEmbeddedLocaleRegistry(t *testing.T) {
	cfg := Default()
	if cfg.Server.I18n.DefaultLanguage != "en" || len(cfg.Server.I18n.AvailableLanguages) < 6 {
		t.Fatalf("default i18n config = %#v", cfg.Server.I18n)
	}
	for _, language := range []string{"en", "es", "fr", "de", "it", "ar"} {
		found := false
		for _, available := range cfg.Server.I18n.AvailableLanguages {
			if available == language {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("required locale %q missing from defaults", language)
		}
	}
}

func TestDefault_ThemeIsDark(t *testing.T) {
	cfg := Default()
	if cfg.Web.UI.Theme != "dark" {
		t.Errorf("Web.UI.Theme = %q, want dark", cfg.Web.UI.Theme)
	}
}

// ---- Validate() tests ----------------------------------------------------

func validConfig() *Config {
	cfg := Default()
	// Ensure all required fields satisfy the validator.
	cfg.Server.Mode = "production"
	cfg.Server.SSL.MinVersion = "TLS1.2"
	cfg.Server.SSL.LetsEncrypt.Challenge = "http-01"
	cfg.Test.MaxConcurrent = 3
	cfg.Test.MinInterval = 5
	cfg.Test.DefaultDuration = 10
	cfg.Test.MaxThreads = 4
	cfg.Test.ChunkSize = 1048576
	cfg.Test.Timeout = 30
	return cfg
}

func TestValidate_ValidConfigNoError(t *testing.T) {
	if err := validConfig().Validate(); err != nil {
		t.Errorf("valid config failed validation: %v", err)
	}
}

func TestValidateUserInviteExpiration(t *testing.T) {
	for _, value := range []string{"1h", "6h", "24h", "48h", "7d"} {
		cfg := validConfig()
		cfg.Server.Users.Registration.InviteExpiration = value
		if err := cfg.Validate(); err != nil {
			t.Errorf("Validate() rejected invite expiration %q: %v", value, err)
		}
	}
	cfg := validConfig()
	cfg.Server.Users.Registration.InviteExpiration = "2d"
	if err := cfg.Validate(); err == nil {
		t.Fatal("Validate() accepted unsupported user invite expiration")
	}
}

func TestValidateStartupAllowsDatabaseConfigurationRecovery(t *testing.T) {
	for _, database := range []Database{
		{Driver: "postgres", URL: "://invalid"},
		{Driver: "unsupported", URL: "postgres://db.example.test/app"},
	} {
		cfg := validConfig()
		cfg.Server.Database = database
		if err := cfg.ValidateStartup(); err != nil {
			t.Errorf("ValidateStartup() rejected recoverable database configuration: %v", err)
		}
		if cfg.Server.Database != database {
			t.Errorf("ValidateStartup() changed database configuration: got %#v, want %#v", cfg.Server.Database, database)
		}
		if err := cfg.Validate(); err == nil {
			t.Errorf("Validate() accepted invalid database configuration %#v", database)
		}
	}
}

func TestValidateBaseURLDefaultsInvalidValuesAndAcceptsPathPrefix(t *testing.T) {
	for _, invalid := range []string{"myproject", "/a/../b", "/a?b", "/a\\b"} {
		cfg := validConfig()
		cfg.Server.BaseURL = invalid
		if err := cfg.Validate(); err != nil {
			t.Fatalf("invalid base URL %q failed whole configuration validation: %v", invalid, err)
		}
		if cfg.Server.BaseURL != "/" {
			t.Errorf("invalid base URL %q normalized to %q, want /", invalid, cfg.Server.BaseURL)
		}
	}
	cfg := validConfig()
	cfg.Server.BaseURL = "/myproject"
	if err := cfg.Validate(); err != nil || cfg.Server.BaseURL != "/myproject" {
		t.Fatalf("valid base URL validation: value=%q err=%v", cfg.Server.BaseURL, err)
	}
	cfg.Server.BaseURL = "/myproject/"
	if err := cfg.Validate(); err != nil || cfg.Server.BaseURL != "/myproject" {
		t.Fatalf("trailing slash normalization: value=%q err=%v", cfg.Server.BaseURL, err)
	}
}

func TestPublicOriginNormalizationAndValidation(t *testing.T) {
	for _, test := range []struct {
		value string
		want  string
	}{
		{value: " https://EXAMPLE.test:443 ", want: "https://example.test"},
		{value: "http://10.0.0.2:8080", want: "http://10.0.0.2:8080"},
		{value: "https://[2001:4860:4860::8888]", want: "https://[2001:4860:4860::8888]"},
	} {
		cfg := validConfig()
		cfg.Server.PublicOrigin = test.value
		if err := cfg.Validate(); err != nil || cfg.Server.PublicOrigin != test.want {
			t.Errorf("public origin %q normalized to %q, error %v; want %q", test.value, cfg.Server.PublicOrigin, err, test.want)
		}
	}
	for _, value := range []string{"http://example.test", "https://example.test/", "https://example.test/path", "https://user@example.test", "file:///tmp/file", "https://example.test:70000"} {
		cfg := validConfig()
		cfg.Server.PublicOrigin = value
		if err := cfg.Validate(); err != nil || cfg.Server.PublicOrigin != "" {
			t.Errorf("invalid public origin %q remained %q, error %v", value, cfg.Server.PublicOrigin, err)
		}
	}
}

func TestURLDetectionDefaultsAndBounds(t *testing.T) {
	cfg := validConfig()
	cfg.Server.URLDetection.MinSamples = 0
	cfg.Server.URLDetection.SampleWindow = "invalid"
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if cfg.Server.URLDetection.MinSamples != 3 || cfg.Server.URLDetection.SampleWindow != "5m" {
		t.Fatalf("invalid URL detection values = %+v", cfg.Server.URLDetection)
	}
}

func TestNotificationRetentionDaysDefaultAndBounds(t *testing.T) {
	cfg := validConfig()
	cfg.Server.Notifications.RetentionDays = 0
	if err := cfg.Validate(); err != nil {
		t.Fatalf("zero retention should select the default: %v", err)
	}
	if cfg.Server.Notifications.RetentionDays != 30 {
		t.Fatalf("default notification retention = %d, want 30", cfg.Server.Notifications.RetentionDays)
	}
	for _, days := range []int{1, 3650} {
		cfg = validConfig()
		cfg.Server.Notifications.RetentionDays = days
		if err := cfg.Validate(); err != nil {
			t.Errorf("retention %d should be valid: %v", days, err)
		}
	}
	for _, days := range []int{-1, 3651} {
		cfg = validConfig()
		cfg.Server.Notifications.RetentionDays = days
		if err := cfg.Validate(); err == nil {
			t.Errorf("retention %d should be rejected", days)
		}
	}
}

func TestSSLExpiryReminderDefaultAndSupportedRungs(t *testing.T) {
	cfg := Default()
	if cfg.Server.Notifications.SSLExpiringDays != 7 {
		t.Fatalf("default SSL expiry rung = %d, want 7", cfg.Server.Notifications.SSLExpiringDays)
	}
	for _, days := range []int{7, 3, 1} {
		cfg = Default()
		cfg.Server.Notifications.SSLExpiringDays = days
		if err := cfg.Validate(); err != nil {
			t.Errorf("SSL expiry rung %d should be valid: %v", days, err)
		}
	}
	for _, days := range []int{0, 2, 14, 3650} {
		cfg = Default()
		cfg.Server.Notifications.SSLExpiringDays = days
		if err := cfg.Validate(); err != nil {
			t.Errorf("invalid config rung %d should fall back to default: %v", days, err)
		}
		if cfg.Server.Notifications.SSLExpiringDays != 7 {
			t.Errorf("invalid SSL expiry rung %d normalized to %d, want default 7", days, cfg.Server.Notifications.SSLExpiringDays)
		}
	}
}

func TestWebUINotificationToastSettings(t *testing.T) {
	cfg := validConfig()
	if cfg.Server.Notifications.WebUI.Position != "top-right" || cfg.Server.Notifications.WebUI.Duration != 3 || cfg.Server.Notifications.WebUI.WarningDuration != 5 {
		t.Fatalf("default WebUI notification settings = %+v", cfg.Server.Notifications.WebUI)
	}
	for _, position := range []string{"top-right", "top-left", "bottom-right", "bottom-left"} {
		cfg = validConfig()
		cfg.Server.Notifications.WebUI.Position = position
		cfg.Server.Notifications.WebUI.Duration = 0
		cfg.Server.Notifications.WebUI.WarningDuration = 0
		if err := cfg.Validate(); err != nil {
			t.Errorf("position %q with manual toast dismissal is invalid: %v", position, err)
		}
	}
	cfg = validConfig()
	cfg.Server.Notifications.WebUI.Position = "center"
	if err := cfg.Validate(); err == nil {
		t.Error("unsupported toast position was accepted")
	}
	cfg = validConfig()
	cfg.Server.Notifications.WebUI.WarningDuration = -1
	if err := cfg.Validate(); err == nil {
		t.Error("negative warning toast duration was accepted")
	}
}

func TestValidateTrackingProviders(t *testing.T) {
	valid := []TrackingConfig{
		{Type: "none"}, {Type: "google", ID: "G-ABC123"},
		{Type: "matomo", ID: "1", URL: "https://metrics.example"},
		{Type: "piwik", ID: "2", URL: "http://metrics.example"},
		{Type: "owa", ID: "site", URL: "https://metrics.example"},
		{Type: "fathom", ID: "site"}, {Type: "plausible", ID: "example.org"},
		{Type: "umami", ID: "12345678-1234-1234-1234-123456789abc", URL: "https://metrics.example"},
		{Type: "simple"}, {Type: "cloudflare", ID: "beacon"},
	}
	for _, tracking := range valid {
		if err := ValidateTracking(&tracking); err != nil {
			t.Errorf("valid tracking config %+v: %v", tracking, err)
		}
	}
	invalid := []TrackingConfig{
		{Type: "other"}, {Type: "google", ID: "G-invalid"}, {Type: "matomo", ID: "abc", URL: "https://metrics.example"},
		{Type: "owa", ID: "site"}, {Type: "umami", ID: "not-a-uuid", URL: "https://metrics.example"},
		{Type: "cloudflare"}, {Type: "fathom", ID: "site", URL: "javascript:alert(1)"},
	}
	for _, tracking := range invalid {
		if err := ValidateTracking(&tracking); err == nil {
			t.Errorf("invalid tracking config accepted: %+v", tracking)
		}
	}
}

func TestValidate_InvalidMode(t *testing.T) {
	cfg := validConfig()
	cfg.Server.Mode = "staging"
	if err := cfg.Validate(); err == nil {
		t.Error("expected error for invalid mode")
	}
}

func TestValidate_ValidModes(t *testing.T) {
	for _, mode := range []string{"production", "development", "debug"} {
		cfg := validConfig()
		cfg.Server.Mode = mode
		if err := cfg.Validate(); err != nil {
			t.Errorf("mode %q should be valid, got: %v", mode, err)
		}
	}
}

func TestValidate_InvalidSSLMinVersion(t *testing.T) {
	cfg := validConfig()
	cfg.Server.SSL.MinVersion = "TLS1.0"
	if err := cfg.Validate(); err == nil {
		t.Error("expected error for TLS1.0 min version")
	}
}

func TestValidate_ValidSSLMinVersions(t *testing.T) {
	for _, v := range []string{"TLS1.2", "TLS1.3"} {
		cfg := validConfig()
		cfg.Server.SSL.MinVersion = v
		if err := cfg.Validate(); err != nil {
			t.Errorf("SSL min version %q should be valid, got: %v", v, err)
		}
	}
}

func TestValidate_InvalidLetsEncryptChallenge(t *testing.T) {
	cfg := validConfig()
	cfg.Server.SSL.LetsEncrypt.Challenge = "ftp-01"
	if err := cfg.Validate(); err == nil {
		t.Error("expected error for invalid LE challenge")
	}
}

func TestValidate_ValidLetsEncryptChallenges(t *testing.T) {
	for _, ch := range []string{"http-01", "tls-alpn-01", "dns-01"} {
		cfg := validConfig()
		cfg.Server.SSL.LetsEncrypt.Challenge = ch
		if err := cfg.Validate(); err != nil {
			t.Errorf("challenge %q should be valid, got: %v", ch, err)
		}
	}
}

func TestValidate_TestMaxConcurrentZero(t *testing.T) {
	cfg := validConfig()
	cfg.Test.MaxConcurrent = 0
	if err := cfg.Validate(); err == nil {
		t.Error("expected error for MaxConcurrent=0")
	}
}

func TestValidate_TestMinIntervalNegative(t *testing.T) {
	cfg := validConfig()
	cfg.Test.MinInterval = -1
	if err := cfg.Validate(); err == nil {
		t.Error("expected error for MinInterval=-1")
	}
}

func TestValidate_TestDefaultDurationZero(t *testing.T) {
	cfg := validConfig()
	cfg.Test.DefaultDuration = 0
	if err := cfg.Validate(); err == nil {
		t.Error("expected error for DefaultDuration=0")
	}
}

func TestValidate_TestMaxThreadsBounds(t *testing.T) {
	cases := []struct {
		threads int
		valid   bool
	}{
		{0, false},
		{1, true},
		{8, true},
		{16, true},
		{17, false},
	}
	for _, tc := range cases {
		cfg := validConfig()
		cfg.Test.MaxThreads = tc.threads
		err := cfg.Validate()
		if tc.valid && err != nil {
			t.Errorf("MaxThreads=%d should be valid, got: %v", tc.threads, err)
		}
		if !tc.valid && err == nil {
			t.Errorf("MaxThreads=%d should be invalid", tc.threads)
		}
	}
}

func TestValidate_TestChunkSizeBounds(t *testing.T) {
	cases := []struct {
		size  int
		valid bool
	}{
		{65535, false},
		{65536, true},
		{1048576, true},
		{10485760, true},
		{10485761, false},
	}
	for _, tc := range cases {
		cfg := validConfig()
		cfg.Test.ChunkSize = tc.size
		err := cfg.Validate()
		if tc.valid && err != nil {
			t.Errorf("ChunkSize=%d should be valid, got: %v", tc.size, err)
		}
		if !tc.valid && err == nil {
			t.Errorf("ChunkSize=%d should be invalid", tc.size)
		}
	}
}

func TestValidate_TestTimeoutTooLow(t *testing.T) {
	cfg := validConfig()
	cfg.Test.Timeout = 9
	if err := cfg.Validate(); err == nil {
		t.Error("expected error for Timeout=9")
	}
}

func TestValidate_TestTimeoutMinimum(t *testing.T) {
	cfg := validConfig()
	cfg.Test.Timeout = 10
	if err := cfg.Validate(); err != nil {
		t.Errorf("Timeout=10 should be valid, got: %v", err)
	}
}

// ---- ParseDuration tests -------------------------------------------------

func TestParseDuration(t *testing.T) {
	cases := []struct {
		input   string
		want    time.Duration
		wantErr bool
	}{
		{"30d", 30 * 24 * time.Hour, false},
		{"1d", 24 * time.Hour, false},
		{"2h", 2 * time.Hour, false},
		{"15m", 15 * time.Minute, false},
		{"30s", 30 * time.Second, false},
		{"", 0, true},
		{"x", 0, true},
		{"5w", 0, true},
		{"bad", 0, true},
	}

	for _, tc := range cases {
		t.Run(tc.input, func(t *testing.T) {
			got, err := ParseDuration(tc.input)
			if (err != nil) != tc.wantErr {
				t.Errorf("ParseDuration(%q) err=%v, wantErr=%v", tc.input, err, tc.wantErr)
			}
			if err == nil && got != tc.want {
				t.Errorf("ParseDuration(%q) = %v, want %v", tc.input, got, tc.want)
			}
		})
	}
}

// ---- Load() tests --------------------------------------------------------

func TestLoad_NonExistentFileReturnsDefaults(t *testing.T) {
	cfg, err := Load("/tmp/casspeed_test_nonexistent_12345.yaml")
	if err != nil {
		t.Fatalf("expected no error for missing file, got: %v", err)
	}
	if cfg == nil {
		t.Fatal("expected non-nil config")
	}
	if cfg.Server.Branding.Title != "casspeed" {
		t.Errorf("expected default branding, got: %q", cfg.Server.Branding.Title)
	}
}

func TestLoad_ValidYAML(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")

	yaml := `server:
  mode: development
  admin_path: myadmin
`
	if err := os.WriteFile(cfgPath, []byte(yaml), 0644); err != nil {
		t.Fatalf("write temp config: %v", err)
	}

	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load error: %v", err)
	}
	if cfg.Server.Mode != "development" {
		t.Errorf("Mode = %q, want development", cfg.Server.Mode)
	}
	if cfg.Server.AdminPath != "myadmin" {
		t.Errorf("AdminPath = %q, want myadmin", cfg.Server.AdminPath)
	}
}

func TestLoadParsesBooleanVocabularyFromYAML(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  i2p:\n    enabled: always\n  scheduler:\n    cookie_key_rotation:\n      schedule: '@every 6h'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(configPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.Server.I2P.Enabled {
		t.Fatal("YAML boolean vocabulary was not parsed as true")
	}
	if schedule := cfg.Server.Scheduler.Tasks["cookie_key_rotation"].Schedule; schedule != "@every 6h" {
		t.Fatalf("cookie key rotation schedule = %q, want @every 6h", schedule)
	}
}

func TestLoad_InvalidYAMLFallsBackToDefaults(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "bad.yaml")

	if err := os.WriteFile(cfgPath, []byte("{{{{not yaml"), 0644); err != nil {
		t.Fatalf("write temp file: %v", err)
	}

	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load invalid YAML: %v", err)
	}
	if cfg.Server.Mode != Default().Server.Mode {
		t.Errorf("invalid YAML mode = %q, want default %q", cfg.Server.Mode, Default().Server.Mode)
	}
}

// ---- Save() tests --------------------------------------------------------

func TestSave_RoundTrip(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "sub", "server.yml")

	original := Default()
	original.Server.Mode = "development"
	original.Server.AdminPath = "testadmin"

	if err := Save(original, cfgPath); err != nil {
		t.Fatalf("Save error: %v", err)
	}
	if info, err := os.Stat(cfgPath); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("saved config mode = %v, err=%v, want 600", info, err)
	}
	saved, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(saved), "# Base configuration.") || strings.Contains(string(saved), "port:") {
		t.Fatalf("first save should contain the fixed header and only non-default values: %s", saved)
	}

	loaded, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load error: %v", err)
	}
	if loaded.Server.Mode != "development" {
		t.Errorf("Mode after round-trip = %q, want development", loaded.Server.Mode)
	}
	if loaded.Server.AdminPath != "testadmin" {
		t.Errorf("AdminPath after round-trip = %q, want testadmin", loaded.Server.AdminPath)
	}
}

func TestSaveUpdatesOnlyTheEffectiveDropInKeyAndPreservesComments(t *testing.T) {
	configDir := t.TempDir()
	configPath := filepath.Join(configDir, "server.yml")
	base := "# Keep this base comment\nserver:\n  mode: production\n"
	if err := os.WriteFile(configPath, []byte(base), 0600); err != nil {
		t.Fatal(err)
	}
	dropInDir := filepath.Join(configDir, "server.d")
	if err := os.MkdirAll(dropInDir, 0700); err != nil {
		t.Fatal(err)
	}
	dropInPath := filepath.Join(dropInDir, "20-logs.yml")
	dropIn := "# Keep this drop-in comment\nserver:\n  logs:\n    level: warn\n    # Keep this neighboring setting\n    defaults:\n      keep: none\n"
	if err := os.WriteFile(dropInPath, []byte(dropIn), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Server.Logs.Level = "debug"
	if err := Save(cfg, configPath); err != nil {
		t.Fatal(err)
	}
	baseAfter, err := os.ReadFile(configPath)
	if err != nil || string(baseAfter) != base {
		t.Fatalf("unrelated base config changed: %q, err=%v", baseAfter, err)
	}
	dropInAfter, err := os.ReadFile(dropInPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"Keep this drop-in comment", "Keep this neighboring setting", "level: debug", "keep: none"} {
		if !strings.Contains(string(dropInAfter), expected) {
			t.Errorf("drop-in lost or failed to update %q: %s", expected, dropInAfter)
		}
	}
}

func TestSave_PagesConfigurationDoesNotCreateDropIns(t *testing.T) {
	configDir := t.TempDir()
	configPath := filepath.Join(configDir, "server.yml")
	cfg := Default()
	cfg.Server.Pages.SecurityPolicy = "## Updated policy"
	cfg.Server.Pages.Help.Content = "Help content remains configured"
	if err := Save(cfg, configPath); err != nil {
		t.Fatalf("save configuration: %v", err)
	}
	serverFile, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("read server configuration: %v", err)
	}
	if !strings.Contains(string(serverFile), "security_policy:") || !strings.Contains(string(serverFile), "Help content remains configured") {
		t.Fatalf("server.yml is missing saved page settings: %s", serverFile)
	}
	if _, err := os.Stat(filepath.Join(configDir, "server.d")); !os.IsNotExist(err) {
		t.Fatalf("save created a drop-in directory: %v", err)
	}
	loaded, err := Load(configPath)
	if err != nil {
		t.Fatalf("reload configuration: %v", err)
	}
	if loaded.Server.Pages.SecurityPolicy != cfg.Server.Pages.SecurityPolicy || loaded.Server.Pages.Help.Content != cfg.Server.Pages.Help.Content {
		t.Fatalf("reloaded pages = %#v, want %#v", loaded.Server.Pages, cfg.Server.Pages)
	}
}

func TestLoadSecuresExistingConfigPermissions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "config")
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  mode: production\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err != nil {
		t.Fatal(err)
	}
	fileInfo, err := os.Stat(path)
	if err != nil || fileInfo.Mode().Perm() != 0600 {
		t.Fatalf("config file mode = %v, err=%v, want 600", fileInfo, err)
	}
	dirInfo, err := os.Stat(dir)
	if err != nil || dirInfo.Mode().Perm() != 0700 {
		t.Fatalf("config directory mode = %v, err=%v, want 700", dirInfo, err)
	}
}

// ---- ParseBool tests -----------------------------------------------------

func TestParseBool_TruthyValues(t *testing.T) {
	truthy := []string{"1", "y", "t", "yes", "true", "on", "ok", "okay", "ja", "agree", "approve", "permit", "include", "active", "confirm", "enable", "enabled",
		"yep", "yup", "yeah", "aye", "si", "oui", "da", "hai",
		"affirmative", "accept", "allow", "grant", "sure", "totally", "always",
		"YES", "TRUE", "On", " true "}
	for _, s := range truthy {
		got, err := ParseBool(s, false)
		if err != nil {
			t.Errorf("ParseBool(%q) unexpected error: %v", s, err)
		}
		if !got {
			t.Errorf("ParseBool(%q) = false, want true", s)
		}
	}
}

func TestParseBool_FalsyValues(t *testing.T) {
	falsy := []string{"0", "n", "f", "no", "false", "off", "disable", "disabled",
		"nope", "nah", "nay", "nein", "non", "niet", "iie", "lie",
		"negative", "reject", "block", "revoke", "deny", "never", "noway",
		"nee", "nix", "disagree", "decline", "forbid", "exclude", "inactive", "cancel", "none", "FALSE", "NO", "Off", " false "}
	for _, s := range falsy {
		got, err := ParseBool(s, true)
		if err != nil {
			t.Errorf("ParseBool(%q) unexpected error: %v", s, err)
		}
		if got {
			t.Errorf("ParseBool(%q) = true, want false", s)
		}
	}
}

func TestParseBool_EmptyUsesDefault(t *testing.T) {
	got, err := ParseBool("", true)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !got {
		t.Error("empty string should return default=true")
	}

	got, err = ParseBool("", false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got {
		t.Error("empty string should return default=false")
	}
}

func TestParseBool_InvalidReturnsError(t *testing.T) {
	invalids := []string{"maybe", "2", "yesno", "tru", "fals", "random"}
	for _, s := range invalids {
		_, err := ParseBool(s, false)
		if err == nil {
			t.Errorf("ParseBool(%q) expected error, got nil", s)
		}
	}
}

func TestParseBoolOrDefaultUsesLowerPrecedenceValueOnInvalidInput(t *testing.T) {
	if got := ParseBoolOrDefault("test.boolean.setting", "maybe", true); !got {
		t.Fatal("invalid config value should preserve the lower-precedence true value")
	}
	if got := ParseBoolOrDefault("test.boolean.setting", "no", true); got {
		t.Fatal("valid false config value should override the lower-precedence true value")
	}
}

func TestIsTruthy(t *testing.T) {
	if !IsTruthy("yes") {
		t.Error("IsTruthy(yes) should be true")
	}
	if IsTruthy("no") {
		t.Error("IsTruthy(no) should be false")
	}
	if IsTruthy("") {
		t.Error("IsTruthy('') should be false")
	}
	if IsTruthy("maybe") {
		t.Error("IsTruthy(maybe) should be false")
	}
}

func TestIsFalsy(t *testing.T) {
	if !IsFalsy("no") {
		t.Error("IsFalsy(no) should be true")
	}
	if IsFalsy("yes") {
		t.Error("IsFalsy(yes) should be false")
	}
	if IsFalsy("") {
		t.Error("IsFalsy('') should be false")
	}
}

// ---- Database default test -----------------------------------------------

func TestDefault_DatabaseDriverIsFile(t *testing.T) {
	cfg := Default()
	if cfg.Server.Database.Driver != "file" {
		t.Errorf("Database.Driver = %q, want file", cfg.Server.Database.Driver)
	}
}

// ---- Idempotency ---------------------------------------------------------

func TestDefault_CalledTwiceProducesEquivalentConfigs(t *testing.T) {
	c1 := Default()
	c2 := Default()
	if c1.Server.Branding.Title != c2.Server.Branding.Title {
		t.Error("Default() is not idempotent")
	}
	if c1.Server.AdminPath != c2.Server.AdminPath {
		t.Error("Default() AdminPath differs between calls")
	}
	// Test config should be identical between calls
	if c1.Test.DefaultDuration != c2.Test.DefaultDuration {
		t.Error("Default() Test.DefaultDuration differs between calls")
	}
}

func TestMaintenanceConfigDefaultsAndInvalidValues(t *testing.T) {
	cfg := Default()
	if cfg.Server.Maintenance.SelfHealing.RetryInterval != "30s" || cfg.Server.Maintenance.Cleanup.DiskThreshold != 90 || cfg.Server.Maintenance.Cleanup.LogRetentionDays != 7 || !cfg.Server.Maintenance.Notify.OnEnter || !cfg.Server.Maintenance.Notify.OnExit {
		t.Fatalf("maintenance defaults = %#v", cfg.Server.Maintenance)
	}
	cfg.Server.Maintenance.SelfHealing.RetryInterval = "invalid"
	cfg.Server.Maintenance.SelfHealing.MaxAttempts = -1
	cfg.Server.Maintenance.Cleanup.DiskThreshold = 101
	cfg.Server.Maintenance.Cleanup.LogRetentionDays = 0
	if err := cfg.Validate(); err != nil {
		t.Fatalf("validate normalized maintenance settings: %v", err)
	}
	if cfg.Server.Maintenance.SelfHealing.RetryInterval != "30s" || cfg.Server.Maintenance.SelfHealing.MaxAttempts != 0 || cfg.Server.Maintenance.Cleanup.DiskThreshold != 90 || cfg.Server.Maintenance.Cleanup.LogRetentionDays != 7 {
		t.Fatalf("normalized maintenance config = %#v", cfg.Server.Maintenance)
	}
}

// ---- AdminConfig default email contains hostname -------------------------

func TestDefault_AdminEmailContainsAt(t *testing.T) {
	cfg := Default()
	if !strings.Contains(cfg.Server.Admin.Email, "@") {
		t.Errorf("Admin.Email %q missing '@'", cfg.Server.Admin.Email)
	}
}

func TestLoadOrCreateSecretsPersistsPrivateEncryptionKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secrets.yml")
	first, err := LoadOrCreateSecrets(path)
	if err != nil {
		t.Fatalf("LoadOrCreateSecrets: %v", err)
	}
	if len(first.EncryptionKey) != 32 || first.EncryptionKeyVersion != 1 || !validOperatorToken(first.ServerToken) || !first.ServerTokenGenerated || !first.EncryptionKeyGenerated {
		t.Fatalf("unexpected generated secrets: key length %d, version %d, valid operator token %t, token generated %t, encryption key generated %t", len(first.EncryptionKey), first.EncryptionKeyVersion, validOperatorToken(first.ServerToken), first.ServerTokenGenerated, first.EncryptionKeyGenerated)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("secrets file mode = %o, want 600", info.Mode().Perm())
	}
	var persisted map[string]any
	encoded, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(encoded, &persisted); err != nil {
		t.Fatal(err)
	}
	if _, legacy := persisted["security"]; legacy {
		t.Fatal("encryption key was written outside the canonical server.security path")
	}
	serverConfig, _ := persisted["server"].(map[string]any)
	security, _ := serverConfig["security"].(map[string]any)
	if security["encryption_key"] == "" || security["encryption_key_version"] == nil {
		t.Fatal("canonical server.security encryption-key fields were not persisted")
	}
	second, err := LoadOrCreateSecrets(path)
	if err != nil {
		t.Fatalf("reload secrets: %v", err)
	}
	if string(first.EncryptionKey) != string(second.EncryptionKey) || first.EncryptionKeyVersion != second.EncryptionKeyVersion {
		t.Fatal("reloading secrets changed persisted key material")
	}
	if first.ServerToken != second.ServerToken || second.ServerTokenGenerated || second.EncryptionKeyGenerated {
		t.Fatal("reloading secrets changed the operator token or reported it as newly generated")
	}
}

func TestLoadOrCreateSecretsPreservesMalformedOperatorToken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secrets.yml")
	const configuredToken = "adm_operator-token-with-invalid-format"
	if err := os.WriteFile(path, []byte("server:\n  token: "+configuredToken+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	secrets, err := LoadOrCreateSecrets(path)
	if err != nil {
		t.Fatalf("LoadOrCreateSecrets rejected configured token: %v", err)
	}
	if secrets.ServerToken != configuredToken || secrets.ServerTokenGenerated || !secrets.ServerTokenInvalid {
		t.Fatalf("operator token = %q, generated = %t, invalid = %t; want configured value preserved and marked invalid", secrets.ServerToken, secrets.ServerTokenGenerated, secrets.ServerTokenInvalid)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "token: "+configuredToken) {
		t.Fatalf("secrets file did not preserve configured operator token")
	}
}

func TestLoadOrCreateSecretsPreservesUnreadableFileWithoutGeneratingCredentials(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secrets.yml")
	original := []byte("server:\n  token: [broken\n")
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	secrets, err := LoadOrCreateSecrets(path)
	if err != nil {
		t.Fatalf("LoadOrCreateSecrets: %v", err)
	}
	if !secrets.SecretsUnreadable || secrets.SecretsUnreadableLine != 1 {
		t.Fatalf("unreadable state = %v at line %d", secrets.SecretsUnreadable, secrets.SecretsUnreadableLine)
	}
	if secrets.ServerToken != "" || len(secrets.EncryptionKey) != 0 || len(secrets.MetricsTokens) != 0 {
		t.Fatalf("unreadable secrets were generated: %#v", secrets)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, original) {
		t.Fatalf("unreadable file changed: %q", got)
	}
}

func TestConfigLoadMarksUnreadableSecretsWhileRetainingLastGoodValues(t *testing.T) {
	root := t.TempDir()
	configPath := filepath.Join(root, "server.yml")
	secretsPath := filepath.Join(root, "secrets.yml")
	valid := []byte("server:\n  token: adm_0123456789abcdefghijklmnopqrstuv\n")
	if err := os.WriteFile(secretsPath, valid, 0600); err != nil {
		t.Fatal(err)
	}
	first, err := Load(configPath)
	if err != nil || first.Runtime.SecretsUnreadable {
		t.Fatalf("initial config load = %#v, %v", first, err)
	}
	if err := os.WriteFile(secretsPath, []byte("server:\n  token: [broken\n"), 0600); err != nil {
		t.Fatal(err)
	}
	degraded, err := Load(configPath)
	if err != nil || !degraded.Runtime.SecretsUnreadable {
		t.Fatalf("invalid secrets reload = %#v, %v", degraded, err)
	}
	if err := os.WriteFile(secretsPath, valid, 0600); err != nil {
		t.Fatal(err)
	}
	recovered, err := Load(configPath)
	if err != nil || recovered.Runtime.SecretsUnreadable {
		t.Fatalf("repaired secrets reload = %#v, %v", recovered, err)
	}
}

func TestLoadOrCreateSecretsMigratesLegacyTopLevelEncryptionKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secrets.yml")
	legacy := "server:\n  token: adm_0123456789abcdefghijklmnopqrstuv\nsecurity:\n  encryption_key: " + base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32))) + "\n  encryption_key_version: 4\n"
	if err := os.WriteFile(path, []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadOrCreateSecrets(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.EncryptionKeyVersion != 4 || string(loaded.EncryptionKey) != strings.Repeat("k", 32) {
		t.Fatal("legacy encryption key was not preserved")
	}
	encoded, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var persisted map[string]any
	if err := yaml.Unmarshal(encoded, &persisted); err != nil {
		t.Fatal(err)
	}
	if _, legacy := persisted["security"]; legacy {
		t.Fatal("legacy top-level security section remains after migration")
	}
	serverConfig, _ := persisted["server"].(map[string]any)
	security, _ := serverConfig["security"].(map[string]any)
	if security["encryption_key_version"] != 4 {
		t.Fatalf("migrated key version = %#v, want 4", security["encryption_key_version"])
	}
}

func TestRotateOperatorTokenPersistsNewValueAndPreservesSecrets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secrets.yml")
	if _, err := LoadOrCreateSecrets(path); err != nil {
		t.Fatal(err)
	}
	old, err := LoadOrCreateSecrets(path)
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := RotateOperatorToken(path)
	if err != nil {
		t.Fatal(err)
	}
	if !validOperatorToken(rotated) || rotated == old.ServerToken {
		t.Fatalf("rotated token is invalid or unchanged")
	}
	loaded, err := LoadOrCreateSecrets(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.ServerToken != rotated || loaded.ServerTokenGenerated {
		t.Fatal("rotated token was not persisted as an existing credential")
	}
	if string(loaded.EncryptionKey) != string(old.EncryptionKey) {
		t.Fatal("operator-token rotation changed the encryption key")
	}
}

func TestUpdateMetricsTokensRotatesSelectedServicesAtomically(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secrets.yml")
	if _, err := LoadOrCreateSecrets(path); err != nil {
		t.Fatal(err)
	}
	before, err := LoadOrCreateSecrets(path)
	if err != nil {
		t.Fatal(err)
	}
	updated, err := UpdateMetricsTokens(path, map[string]string{"prometheus": "", "grafana": before.MetricsTokens["grafana"]})
	if err != nil {
		t.Fatal(err)
	}
	if !validMetricsToken(updated["prometheus"]) || updated["prometheus"] == before.MetricsTokens["prometheus"] {
		t.Fatal("blank token did not generate a replacement")
	}
	if updated["grafana"] != before.MetricsTokens["grafana"] {
		t.Fatal("explicit Grafana token was not preserved")
	}
	after, err := LoadOrCreateSecrets(path)
	if err != nil {
		t.Fatal(err)
	}
	if after.MetricsTokens["prometheus"] != updated["prometheus"] || after.MetricsTokens["grafana"] != before.MetricsTokens["grafana"] || after.MetricsTokens["loki"] != before.MetricsTokens["loki"] {
		t.Fatal("metrics token update changed unexpected service credentials")
	}
	if _, err := UpdateMetricsTokens(path, map[string]string{"prometheus": "invalid"}); err == nil {
		t.Fatal("invalid metrics token was accepted")
	}
	if _, err := UpdateMetricsTokens(path, map[string]string{"unknown": ""}); err == nil {
		t.Fatal("unknown metrics service was accepted")
	}
}

func TestACMEDNSCredentialsStayEncryptedInSecretsFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secrets.yml")
	key := []byte("0123456789abcdef0123456789abcdef")
	plain := map[string]string{"CF_DNS_API_TOKEN": "dns-provider-secret"}
	if err := SaveEncryptedACMEDNSCredentials(path, key, plain); err != nil {
		t.Fatal(err)
	}
	stored, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(stored), plain["CF_DNS_API_TOKEN"]) || !strings.Contains(string(stored), "enc:v1:") {
		t.Fatalf("secrets file did not protect DNS credentials: %s", stored)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("secrets file permissions = %v, err=%v", info, err)
	}
	loaded, err := LoadEncryptedACMEDNSCredentials(path, key)
	if err != nil {
		t.Fatal(err)
	}
	value, err := decryptSecretValue(key, loaded["CF_DNS_API_TOKEN"])
	if err != nil || value != plain["CF_DNS_API_TOKEN"] {
		t.Fatalf("loaded DNS credential = %q, err=%v", value, err)
	}
	if err := SaveEncryptedACMEDNSCredentials(path, key, map[string]string{}); err != nil {
		t.Fatal(err)
	}
	loaded, err = LoadEncryptedACMEDNSCredentials(path, key)
	if err != nil || len(loaded) != 0 {
		t.Fatalf("cleared DNS credentials = %#v, err=%v", loaded, err)
	}
}

func TestLoadEncryptedACMEDNSCredentialsMigratesPlaintext(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secrets.yml")
	plain := "dns-provider-secret"
	if err := os.WriteFile(path, []byte("server:\n  ssl:\n    letsencrypt:\n      dns_credentials:\n        CF_DNS_API_TOKEN: "+plain+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	key := []byte("0123456789abcdef0123456789abcdef")
	credentials, err := LoadEncryptedACMEDNSCredentials(path, key)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(stored), plain) {
		t.Fatalf("plaintext DNS credential remained in secrets file: %s", stored)
	}
	value, err := decryptSecretValue(key, credentials["CF_DNS_API_TOKEN"])
	if err != nil || value != plain {
		t.Fatalf("migrated DNS credential = %q, err=%v", value, err)
	}
}

func TestDefaultEmailEventPoliciesReturnsDefensiveDefaults(t *testing.T) {
	policies := DefaultEmailEventPolicies()
	if !policies["welcome"] || !policies["password_changed"] || !policies["recovery_keys_low"] || policies["update_available"] {
		t.Fatalf("email event defaults = %#v", policies)
	}
	policies["welcome"] = false
	if !DefaultEmailEventPolicies()["welcome"] {
		t.Fatal("mutating returned email policy changed the defaults")
	}
}

func TestNormalizeEmailEventPoliciesPreservesOverridesAndFillsDefaults(t *testing.T) {
	policies := map[string]bool{"welcome": false}
	if err := normalizeEmailEventPolicies(&policies); err != nil {
		t.Fatal(err)
	}
	if policies["welcome"] || !policies["password_changed"] || !policies["login_alert"] || policies["update_available"] {
		t.Fatalf("normalized email event policies = %#v", policies)
	}
	invalid := map[string]bool{"not_an_event": true}
	if err := normalizeEmailEventPolicies(&invalid); err == nil || !strings.Contains(err.Error(), "not a supported event") {
		t.Fatalf("unknown email event error = %v", err)
	}
}

func TestResolveDatabaseTLSFilesRestrictsPathsToConfigSSL(t *testing.T) {
	configDir := t.TempDir()
	sslDir := filepath.Join(configDir, "ssl")
	if err := os.Mkdir(sslDir, 0700); err != nil {
		t.Fatal(err)
	}
	caPath := filepath.Join(sslDir, "ca.pem")
	keyPath := filepath.Join(sslDir, "client.key")
	if err := os.WriteFile(caPath, []byte("ca"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte("key"), 0600); err != nil {
		t.Fatal(err)
	}
	database := &Database{Driver: "postgres", SSLCA: "ca.pem", SSLCert: "ca.pem", SSLKey: "client.key", URL: "postgresql://db.example.test/casspeed?sslrootcert=ca.pem"}
	if err := resolveDatabaseTLSFiles(database, configDir); err != nil {
		t.Fatalf("resolve in-directory database TLS files: %v", err)
	}
	parsedURL, err := url.Parse(database.URL)
	if err != nil || database.SSLCA != caPath || database.SSLCert != caPath || database.SSLKey != keyPath || parsedURL.Query().Get("sslrootcert") != caPath {
		t.Fatalf("resolved database TLS paths = %#v, want absolute files under config_dir/ssl", database)
	}
	if err := os.WriteFile(keyPath, []byte("key"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(keyPath, 0644); err != nil {
		t.Fatal(err)
	}
	if err := resolveDatabaseTLSFiles(&Database{Driver: "postgres", SSLKey: "client.key"}, configDir); err == nil {
		t.Fatal("accepted a client private key without mode 0600")
	}
	if err := resolveDatabaseTLSFiles(&Database{Driver: "mysql", SSLCA: "../outside.pem"}, configDir); err == nil {
		t.Fatal("accepted a database TLS path outside config_dir/ssl")
	}
	if err := resolveDatabaseTLSFiles(&Database{Driver: "postgres"}, configDir); err != nil {
		t.Fatalf("database without TLS files required an ssl directory: %v", err)
	}
}
