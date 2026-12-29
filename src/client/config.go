package main

import (
	"errors"
	"fmt"
	"math"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	projectconfig "github.com/casapps/casspeed/src/config"
	"gopkg.in/yaml.v3"
)

type cliConfig struct {
	Server struct {
		Primary    string   `yaml:"primary"`
		Cluster    []string `yaml:"cluster"`
		APIVersion string   `yaml:"api_version"`
		AdminPath  string   `yaml:"admin_path"`
		Timeout    string   `yaml:"timeout"`
		Retry      *int     `yaml:"retry"`
		RetryDelay string   `yaml:"retry_delay"`
	} `yaml:"server"`
	Auth struct {
		Token     string `yaml:"token"`
		TokenFile string `yaml:"token_file"`
	} `yaml:"auth"`
	Update struct {
		Auto          bool   `yaml:"auto"`
		CheckInterval string `yaml:"check_interval"`
	} `yaml:"update"`
	Display struct {
		Mode string `yaml:"mode"`
	} `yaml:"display"`
	Output struct {
		Color   string `yaml:"color"`
		Emoji   *bool  `yaml:"emoji,omitempty"`
		Format  string `yaml:"format"`
		Pager   string `yaml:"pager"`
		Quiet   bool   `yaml:"quiet"`
		Verbose bool   `yaml:"verbose"`
	} `yaml:"output"`
	TUI struct {
		Enabled *bool  `yaml:"enabled"`
		Theme   string `yaml:"theme"`
		Mouse   *bool  `yaml:"mouse"`
		Unicode *bool  `yaml:"unicode"`
	} `yaml:"tui"`
	Logging struct {
		Level  string `yaml:"level"`
		File   string `yaml:"file"`
		Rotate string `yaml:"rotate"`
		Keep   string `yaml:"keep"`
	} `yaml:"logging"`
	Cache struct {
		Enabled *bool  `yaml:"enabled"`
		TTL     string `yaml:"ttl"`
		MaxSize string `yaml:"max_size"`
	} `yaml:"cache"`
	Debug    bool `yaml:"debug"`
	Defaults struct {
		Language string `yaml:"lang"`
		Limit    int    `yaml:"limit"`
	} `yaml:"defaults"`
}

type cliRuntimePreferences struct {
	ServerTimeout time.Duration
	RetryAttempts int
	RetryDelay    time.Duration
	CacheEnabled  bool
	CacheTTL      time.Duration
	CacheMaxSize  int64
	LogLevel      string
	LogFile       string
	LogRotate     string
	LogKeep       string
}

func resolveCLIRuntimePreferences(config cliConfig, lookupEnv func(string) string) (cliRuntimePreferences, error) {
	preferences := cliRuntimePreferences{ServerTimeout: 30 * time.Second, RetryAttempts: 3, RetryDelay: time.Second, CacheEnabled: true, CacheTTL: 5 * time.Minute, CacheMaxSize: 100 << 20, LogLevel: "warn", LogRotate: "weekly,50MB", LogKeep: "none"}
	if config.Server.Timeout != "" {
		preferences.ServerTimeout, _ = parseClientDuration(config.Server.Timeout)
	}
	if config.Server.Retry != nil {
		preferences.RetryAttempts = *config.Server.Retry
	}
	if config.Server.RetryDelay != "" {
		preferences.RetryDelay, _ = parseClientDuration(config.Server.RetryDelay)
	}
	preferences.CacheEnabled = configuredBool(config.Cache.Enabled, true)
	if config.Cache.TTL != "" {
		preferences.CacheTTL, _ = parseClientDuration(config.Cache.TTL)
	}
	if config.Cache.MaxSize != "" {
		preferences.CacheMaxSize, _ = parseByteSize(config.Cache.MaxSize)
	}
	if config.Logging.Level != "" {
		preferences.LogLevel = config.Logging.Level
	}
	if config.Logging.File != "" {
		preferences.LogFile = config.Logging.File
	}
	if config.Logging.Rotate != "" {
		preferences.LogRotate = config.Logging.Rotate
	}
	if config.Logging.Keep != "" {
		preferences.LogKeep = config.Logging.Keep
	}
	_, name := moduleOrgAndName()
	prefix := strings.ToUpper(name)
	if value := lookupEnv(prefix + "_SERVER_TIMEOUT"); value != "" {
		parsed, err := parseClientDuration(value)
		if err != nil || parsed <= 0 {
			return preferences, fmt.Errorf("%s_SERVER_TIMEOUT must be a positive duration or number of seconds", prefix)
		}
		preferences.ServerTimeout = parsed
	}
	loggingConfig := cliConfig{}
	loggingConfig.Logging.Level = preferences.LogLevel
	loggingConfig.Logging.File = preferences.LogFile
	loggingConfig.Logging.Rotate = preferences.LogRotate
	loggingConfig.Logging.Keep = preferences.LogKeep
	if err := validateClientPreferences(loggingConfig); err != nil {
		return preferences, fmt.Errorf("invalid CLI logging preference: %w", err)
	}
	return preferences, nil
}

func resolveClientOutputEmoji(configured *bool, environment string, exists bool) (*bool, error) {
	if !exists || strings.TrimSpace(environment) == "" {
		return configured, nil
	}
	lowerPriority := false
	if configured != nil {
		lowerPriority = *configured
	}
	value := projectconfig.ParseBoolOrDefault("CASSPEED_OUTPUT_EMOJI", environment, lowerPriority)
	return &value, nil
}

func validateClientPreferences(cfg cliConfig) error {
	if value := strings.TrimSpace(cfg.Display.Mode); value != "" && value != "auto" && value != "gui" && value != "tui" {
		return errors.New("display.mode must be auto, gui, or tui")
	}
	if value := strings.TrimSpace(cfg.Output.Format); value != "" && value != "table" && value != "json" && value != "plain" {
		return fmt.Errorf("output.format must be table, json, or plain")
	}
	if value := strings.TrimSpace(cfg.Output.Color); value != "" && !strings.EqualFold(value, "auto") {
		if _, err := projectconfig.ParseBool(value, false); err != nil {
			return fmt.Errorf("output.color must be auto or a boolean value")
		}
	}
	if value := strings.TrimSpace(cfg.Output.Pager); value != "" && value != "auto" && value != "always" && value != "never" {
		return fmt.Errorf("output.pager must be auto, always, or never")
	}
	if value := strings.TrimSpace(cfg.TUI.Theme); value != "" && value != "dark" && value != "light" && value != "system" {
		return fmt.Errorf("tui.theme must be dark, light, or system")
	}
	if value := strings.TrimSpace(cfg.Logging.Level); value != "" && value != "debug" && value != "info" && value != "warn" && value != "error" {
		return fmt.Errorf("logging.level must be debug, info, warn, or error")
	}
	if cfg.Server.Retry != nil && *cfg.Server.Retry < 0 {
		return errors.New("server.retry cannot be negative")
	}
	if value := strings.TrimSpace(cfg.Logging.File); value != "" && strings.ContainsRune(value, '\x00') {
		return errors.New("logging.file contains an invalid character")
	}
	if value := strings.TrimSpace(cfg.Logging.Rotate); value != "" {
		if err := validateRotation(value); err != nil {
			return fmt.Errorf("logging.rotate: %w", err)
		}
	}
	if value := strings.TrimSpace(cfg.Logging.Keep); value != "" {
		if err := validateRetention(value); err != nil {
			return fmt.Errorf("logging.keep: %w", err)
		}
	}
	if value := strings.TrimSpace(cfg.Cache.MaxSize); value != "" {
		if _, err := parseByteSize(value); err != nil {
			return fmt.Errorf("cache.max_size: %w", err)
		}
	}
	for name, value := range map[string]string{"server.timeout": cfg.Server.Timeout, "server.retry_delay": cfg.Server.RetryDelay, "cache.ttl": cfg.Cache.TTL} {
		if value != "" {
			parsed, err := parseClientDuration(value)
			if err != nil {
				return fmt.Errorf("%s must be a valid duration: %w", name, err)
			}
			if parsed <= 0 {
				return fmt.Errorf("%s must be greater than zero", name)
			}
		}
	}
	return nil
}

func resolveCLIAPIVersion(configured string) (string, error) {
	version := strings.TrimSpace(configured)
	if version == "" {
		version = "v1"
	}
	if len(version) < 2 || version[0] != 'v' {
		return "", errors.New("server.api_version must be v followed by a positive integer")
	}
	for _, digit := range version[1:] {
		if digit < '0' || digit > '9' {
			return "", errors.New("server.api_version must be v followed by a positive integer")
		}
	}
	if strings.TrimLeft(version[1:], "0") == "" {
		return "", errors.New("server.api_version must be v followed by a positive integer")
	}
	return version, nil
}

func cliDomainServerURL(domain, port string) (string, error) {
	domain = strings.TrimSpace(domain)
	port = strings.TrimSpace(port)
	if domain == "" {
		return "", nil
	}
	if port != "" {
		parsedPort, err := strconv.Atoi(port)
		if err != nil || parsedPort < 1 || parsedPort > 65535 {
			return "", errors.New("PORT must be between 1 and 65535")
		}
		port = strconv.Itoa(parsedPort)
	}
	if strings.Contains(domain, "://") {
		parsed, err := url.Parse(domain)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
			return "", errors.New("DOMAIN must be a valid HTTP or HTTPS server URL")
		}
		if port != "" && parsed.Port() == "" {
			parsed.Host = net.JoinHostPort(parsed.Hostname(), port)
		}
		return strings.TrimRight(parsed.String(), "/"), nil
	}
	host := strings.TrimSuffix(domain, ".")
	if host == "" || strings.ContainsAny(host, "/?#@ \t\r\n") {
		return "", errors.New("DOMAIN must be a hostname or server URL")
	}
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	}
	scheme := "https"
	if port == "80" {
		scheme = "http"
	}
	if port != "" {
		host = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") && net.ParseIP(host) != nil {
		host = "[" + host + "]"
	}
	return scheme + "://" + host, nil
}

func resolveCLILanguage(flagValue string, flagSet bool, configured, localeAll, language string) string {
	if flagSet {
		if value := strings.TrimSpace(flagValue); value != "" && !strings.EqualFold(value, "auto") {
			return value
		}
	} else if value := strings.TrimSpace(configured); value != "" && !strings.EqualFold(value, "auto") {
		return value
	}
	if value := strings.TrimSpace(localeAll); value != "" {
		return value
	}
	if value := strings.TrimSpace(language); value != "" {
		return value
	}
	return "en"
}

func resolveCLIStringSetting(flagValue string, flagSet bool, environment, configured, fallback string) string {
	if flagSet {
		return flagValue
	}
	if strings.TrimSpace(environment) != "" {
		return environment
	}
	if strings.TrimSpace(configured) != "" {
		return configured
	}
	return fallback
}

func validateRotation(value string) error {
	parts := strings.Split(value, ",")
	if len(parts) > 2 {
		return errors.New("expected a schedule, an optional size limit, or both")
	}
	schedule := strings.TrimSpace(parts[0])
	if schedule != "daily" && schedule != "weekly" && schedule != "monthly" && schedule != "yearly" {
		if _, err := parseByteSize(schedule); err != nil {
			return errors.New("schedule must be daily, weekly, monthly, yearly, or a size limit")
		}
	}
	if len(parts) == 2 {
		if _, err := parseByteSize(strings.TrimSpace(parts[1])); err != nil {
			return fmt.Errorf("invalid size limit: %w", err)
		}
	}
	return nil
}

func validateRetention(value string) error {
	if value == "none" || value == "forever" {
		return nil
	}
	if len(value) < 2 {
		return errors.New("must be none, forever, or a duration such as 30d, 12m, or 2w")
	}
	amount, err := strconv.Atoi(value[:len(value)-1])
	if err != nil || amount < 1 || !strings.ContainsRune("dwm", rune(value[len(value)-1])) {
		return errors.New("must be none, forever, or a duration such as 30d, 12m, or 2w")
	}
	return nil
}

func parseByteSize(value string) (int64, error) {
	value = strings.ToUpper(strings.TrimSpace(value))
	unit := int64(1)
	for _, sizeUnit := range []struct {
		suffix     string
		multiplier int64
	}{{"KIB", 1 << 10}, {"MIB", 1 << 20}, {"GIB", 1 << 30}, {"KB", 1 << 10}, {"MB", 1 << 20}, {"GB", 1 << 30}, {"B", 1}} {
		suffix, multiplier := sizeUnit.suffix, sizeUnit.multiplier
		if strings.HasSuffix(value, suffix) {
			unit = multiplier
			value = strings.TrimSpace(strings.TrimSuffix(value, suffix))
			break
		}
	}
	amount, err := strconv.ParseFloat(value, 64)
	if err != nil || amount <= 0 || amount > float64(math.MaxInt64)/float64(unit) {
		return 0, errors.New("must be a positive size such as 50MB")
	}
	return int64(amount * float64(unit)), nil
}

func parseClientDuration(value string) (time.Duration, error) {
	if duration, err := time.ParseDuration(strings.TrimSpace(value)); err == nil {
		return duration, nil
	}
	seconds, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
	if err != nil || seconds <= 0 || seconds > int64((1<<63-1)/int64(time.Second)) {
		return 0, fmt.Errorf("invalid duration %q", value)
	}
	return time.Duration(seconds) * time.Second, nil
}

func configuredBool(value *bool, fallback bool) bool {
	if value == nil {
		return fallback
	}
	return *value
}

func cliConfigPath(profile string) (string, error) {
	root, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("locate user config directory: %w", err)
	}
	org, name := moduleOrgAndName()
	base := filepath.Join(root, org, name)
	if profile == "" {
		return filepath.Join(base, "cli.yml"), nil
	}
	path := profile
	if path == "~" || strings.HasPrefix(path, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("locate user home directory: %w", err)
		}
		if path == "~" {
			path = home
		} else {
			path = filepath.Join(home, path[2:])
		}
	} else if !filepath.IsAbs(path) {
		path = filepath.Join(base, path)
	}
	if filepath.Ext(path) == "" {
		if _, err := os.Stat(path + ".yml"); err == nil {
			path += ".yml"
			return filepath.Clean(path), nil
		}
		if _, err := os.Stat(path + ".yaml"); err == nil {
			path += ".yaml"
		} else {
			path += ".yml"
		}
	}
	return path, nil
}

func initializeCLIStorage(configPath string) error {
	configRoot, err := os.UserConfigDir()
	if err != nil {
		return fmt.Errorf("locate user config directory: %w", err)
	}
	org, name := moduleOrgAndName()
	home, err := os.UserHomeDir()
	if err != nil {
		return fmt.Errorf("locate user home directory: %w", err)
	}
	dataRoot, logRoot := filepath.Join(home, ".local", "share"), filepath.Join(home, ".local", "log")
	var cacheRoot string
	if os.PathSeparator == '\\' {
		local := os.Getenv("LOCALAPPDATA")
		if local == "" {
			return errors.New("LOCALAPPDATA is required for CLI runtime storage")
		}
		dataRoot, cacheRoot, logRoot = filepath.Join(local, org, name, "data"), filepath.Join(local, org, name, "cache"), filepath.Join(local, org, name, "log")
	} else {
		cacheRoot, err = os.UserCacheDir()
		if err != nil {
			return fmt.Errorf("locate user cache directory: %w", err)
		}
	}
	directories := []string{
		filepath.Join(configRoot, org, name),
		filepath.Join(dataRoot, org, name),
		filepath.Join(cacheRoot, org, name),
		filepath.Join(logRoot, org, name),
	}
	for _, directory := range directories {
		if err := os.MkdirAll(directory, 0700); err != nil {
			return fmt.Errorf("create CLI runtime directory %s: %w", directory, err)
		}
		info, err := os.Lstat(directory)
		if err != nil {
			return fmt.Errorf("inspect CLI runtime directory %s: %w", directory, err)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("CLI runtime path %s is not a real directory", directory)
		}
		if err := securePrivatePath(directory, true); err != nil {
			return fmt.Errorf("secure CLI runtime directory %s: %w", directory, err)
		}
		if err := verifyPrivateOwner(directory); err != nil {
			return fmt.Errorf("verify CLI runtime directory owner %s: %w", directory, err)
		}
	}
	configPath = filepath.Clean(configPath)
	relative, err := filepath.Rel(filepath.Join(configRoot, org, name), configPath)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(os.PathSeparator)) || filepath.IsAbs(relative) {
		if _, statErr := os.Lstat(configPath); errors.Is(statErr, os.ErrNotExist) {
			return fmt.Errorf("specified CLI config file does not exist: %s", configPath)
		} else if statErr != nil {
			return fmt.Errorf("inspect specified CLI config file: %w", statErr)
		}
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(configPath), 0700); err != nil {
		return fmt.Errorf("create CLI profile directory: %w", err)
	}
	if err := securePrivatePath(filepath.Dir(configPath), true); err != nil {
		return fmt.Errorf("secure CLI profile directory: %w", err)
	}
	if _, err := os.Lstat(configPath); err == nil {
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect CLI config: %w", err)
	}
	encoded, err := yaml.Marshal(defaultCLIConfig())
	if err != nil {
		return fmt.Errorf("encode default CLI config: %w", err)
	}
	file, err := os.OpenFile(configPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if errors.Is(err, os.ErrExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("create CLI config: %w", err)
	}
	if _, err := file.Write(encoded); err != nil {
		_ = file.Close()
		return fmt.Errorf("write CLI config: %w", err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return fmt.Errorf("sync CLI config: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close CLI config: %w", err)
	}
	if err := securePrivatePath(configPath, false); err != nil {
		return fmt.Errorf("secure CLI config: %w", err)
	}
	if err := verifyPrivateOwner(configPath); err != nil {
		return fmt.Errorf("verify CLI config owner: %w", err)
	}
	return nil
}

func defaultCLIConfig() cliConfig {
	var config cliConfig
	config.Server.APIVersion = "v1"
	config.Server.AdminPath = "administration"
	config.Server.Cluster = []string{}
	config.Server.Timeout = "30s"
	retries := 3
	config.Server.Retry = &retries
	config.Server.RetryDelay = "1s"
	config.Output.Format = "table"
	config.Output.Color = "auto"
	config.Output.Pager = "auto"
	enabled := true
	config.TUI.Enabled = &enabled
	config.TUI.Theme = "dark"
	config.TUI.Mouse = &enabled
	config.TUI.Unicode = &enabled
	config.Logging.Level = "warn"
	config.Logging.Rotate = "weekly,50MB"
	config.Logging.Keep = "none"
	cacheEnabled := true
	config.Cache.Enabled = &cacheEnabled
	config.Cache.TTL = "5m"
	config.Cache.MaxSize = "100MB"
	config.Defaults.Language = "auto"
	config.Defaults.Limit = 20
	config.Update.CheckInterval = "per_invocation"
	config.Display.Mode = "auto"
	return config
}

func loadCLIConfig(path string) (cliConfig, error) {
	var cfg cliConfig
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return cfg, nil
	}
	if err != nil {
		return cfg, fmt.Errorf("stat CLI config: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return cfg, errors.New("CLI config must be a regular file")
	}
	if err := validatePrivatePath(path, info); err != nil {
		return cfg, fmt.Errorf("CLI config %s has unsafe permissions: %w", path, err)
	}
	if err := verifyPrivateOwner(path); err != nil {
		return cfg, fmt.Errorf("CLI config %s has unsafe ownership: %w", path, err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, fmt.Errorf("read CLI config: %w", err)
	}
	if err := projectconfig.UnmarshalYAMLWithBooleanWords(data, &cfg); err != nil {
		return cfg, fmt.Errorf("parse CLI config: %w", err)
	}
	return cfg, nil
}

func saveServerPrimary(path, primary string) error {
	return saveServerPrimaryIfInvalid(path, primary, validServerURL)
}

func saveServerPrimaryIfInvalid(path, primary string, validate func(string) bool) error {
	current, err := loadCLIConfig(path)
	if err != nil {
		return err
	}
	if validate == nil {
		validate = validServerURL
	}
	if validate(current.Server.Primary) {
		return nil
	}
	data := map[string]any{}
	if raw, err := os.ReadFile(path); err == nil {
		if err := yaml.Unmarshal(raw, &data); err != nil {
			return fmt.Errorf("parse CLI config before saving: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read CLI config before saving: %w", err)
	}
	server, _ := data["server"].(map[string]any)
	if server == nil {
		server = map[string]any{}
		data["server"] = server
	}
	server["primary"] = primary
	encoded, err := yaml.Marshal(data)
	if err != nil {
		return fmt.Errorf("encode CLI config: %w", err)
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("create CLI config directory: %w", err)
	}
	if err := securePrivatePath(dir, true); err != nil {
		return fmt.Errorf("secure CLI config directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".cli.yml-*")
	if err != nil {
		return fmt.Errorf("create temporary CLI config: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("secure temporary CLI config: %w", err)
	}
	if _, err := tmp.Write(encoded); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temporary CLI config: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temporary CLI config: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temporary CLI config: %w", err)
	}
	if err := securePrivatePath(tmpPath, false); err != nil {
		return fmt.Errorf("secure temporary CLI config: %w", err)
	}
	if err := replacePrivateFile(tmpPath, path); err != nil {
		return fmt.Errorf("install CLI config: %w", err)
	}
	return securePrivatePath(path, false)
}

func saveCLISetupConfig(path, primary, token string) error {
	if !validServerURL(primary) {
		return errors.New("setup server URL is invalid")
	}
	if token != "" && !validCLIToken(token) {
		return errors.New("setup API token is invalid")
	}
	data := map[string]any{}
	if raw, err := os.ReadFile(path); err == nil {
		if err := yaml.Unmarshal(raw, &data); err != nil {
			return fmt.Errorf("parse CLI config before saving setup: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read CLI config before saving setup: %w", err)
	}
	server, _ := data["server"].(map[string]any)
	if server == nil {
		server = map[string]any{}
		data["server"] = server
	}
	server["primary"] = primary
	if token != "" {
		auth, _ := data["auth"].(map[string]any)
		if auth == nil {
			auth = map[string]any{}
			data["auth"] = auth
		}
		auth["token"] = token
	}
	encoded, err := yaml.Marshal(data)
	if err != nil {
		return fmt.Errorf("encode CLI setup config: %w", err)
	}
	return replaceCLIConfig(path, encoded)
}

func saveServerCluster(path string, cluster []string) error {
	return updateServerConfig(path, func(server map[string]any) {
		server["cluster"] = cluster
	})
}

func promoteServerPrimary(path, primary string) error {
	if !validServerURL(primary) {
		return errors.New("cannot promote an invalid server URL")
	}
	return updateServerConfig(path, func(server map[string]any) {
		server["primary"] = primary
	})
}

func updateServerConfig(path string, update func(map[string]any)) error {
	if path == "" {
		return errors.New("CLI config path is empty")
	}
	data := map[string]any{}
	if _, err := os.Stat(path); err == nil {
		if _, err := loadCLIConfig(path); err != nil {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read CLI config before updating server settings: %w", err)
		}
		if err := yaml.Unmarshal(raw, &data); err != nil {
			return fmt.Errorf("parse CLI config before updating server settings: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read CLI config before updating server settings: %w", err)
	}
	server, _ := data["server"].(map[string]any)
	if server == nil {
		server = map[string]any{}
		data["server"] = server
	}
	update(server)
	encoded, err := yaml.Marshal(data)
	if err != nil {
		return fmt.Errorf("encode CLI config: %w", err)
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("create CLI config directory: %w", err)
	}
	if err := securePrivatePath(dir, true); err != nil {
		return fmt.Errorf("secure CLI config directory: %w", err)
	}
	temporary, err := os.CreateTemp(dir, ".cli.yml-server-*")
	if err != nil {
		return fmt.Errorf("create temporary CLI config: %w", err)
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("secure temporary CLI config: %w", err)
	}
	if _, err := temporary.Write(encoded); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("write temporary CLI config: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("sync temporary CLI config: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close temporary CLI config: %w", err)
	}
	if err := securePrivatePath(temporaryPath, false); err != nil {
		return fmt.Errorf("secure temporary CLI config: %w", err)
	}
	if err := replacePrivateFile(temporaryPath, path); err != nil {
		return fmt.Errorf("install CLI config: %w", err)
	}
	return securePrivatePath(path, false)
}

func clearCLIConfigTokenFields(path string, fields ...string) error {
	if path == "" {
		return nil
	}
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("stat CLI config: %w", err)
	}
	if err := validatePrivatePath(path, info); err != nil {
		return fmt.Errorf("CLI config %s has unsafe permissions: %w", path, err)
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read CLI config: %w", err)
	}
	data := make(map[string]any)
	if err := yaml.Unmarshal(contents, &data); err != nil {
		return fmt.Errorf("parse CLI config before clearing token: %w", err)
	}
	auth, _ := data["auth"].(map[string]any)
	if auth == nil {
		return nil
	}
	changed := false
	for _, field := range fields {
		if _, exists := auth[field]; exists {
			delete(auth, field)
			changed = true
		}
	}
	if !changed {
		return nil
	}
	encoded, err := yaml.Marshal(data)
	if err != nil {
		return fmt.Errorf("encode CLI config after clearing token: %w", err)
	}
	temporary, err := os.CreateTemp(filepath.Dir(path), ".cli.yml-token-*")
	if err != nil {
		return fmt.Errorf("create temporary CLI config: %w", err)
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("secure temporary CLI config: %w", err)
	}
	if err := securePrivatePath(temporaryPath, false); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("secure temporary CLI config: %w", err)
	}
	if _, err := temporary.Write(encoded); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("write temporary CLI config: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("sync temporary CLI config: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close temporary CLI config: %w", err)
	}
	if err := replacePrivateFile(temporaryPath, path); err != nil {
		return fmt.Errorf("install CLI config without cached token: %w", err)
	}
	if err := securePrivatePath(path, false); err != nil {
		return fmt.Errorf("secure CLI config after clearing token: %w", err)
	}
	return nil
}

func validServerURL(value string) bool {
	parsed, err := url.Parse(strings.TrimSpace(value))
	return err == nil && parsed != nil && (parsed.Scheme == "http" || parsed.Scheme == "https") && parsed.Host != "" && parsed.User == nil
}
