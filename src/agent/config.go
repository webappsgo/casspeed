package main

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/common/i18n"
	projectconfig "github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/paths"
	"gopkg.in/yaml.v3"
)

type config struct {
	Lang   string `yaml:"lang"`
	Server struct {
		Primary    string   `yaml:"primary"`
		Cluster    []string `yaml:"cluster"`
		APIVersion string   `yaml:"api_version"`
		AdminPath  string   `yaml:"admin_path"`
		Timeout    string   `yaml:"timeout"`
		Retry      int      `yaml:"retry"`
		RetryDelay string   `yaml:"retry_delay"`
	} `yaml:"server"`
	Auth struct {
		Token     string `yaml:"token"`
		TokenFile string `yaml:"token_file"`
	} `yaml:"auth"`
	Debug    bool   `yaml:"debug"`
	Mode     string `yaml:"mode"`
	Identity struct {
		Hostname    string            `yaml:"hostname"`
		DisplayName string            `yaml:"display_name"`
		Tags        []string          `yaml:"tags"`
		Labels      map[string]string `yaml:"labels"`
	} `yaml:"identity"`
	Collection struct {
		Enabled    bool   `yaml:"enabled"`
		Interval   string `yaml:"interval"`
		BatchSize  int    `yaml:"batch_size"`
		BufferSize int    `yaml:"buffer_size"`
	} `yaml:"collection"`
	Logging struct {
		Level  string `yaml:"level"`
		File   string `yaml:"file"`
		Rotate string `yaml:"rotate"`
		Keep   string `yaml:"keep"`
	} `yaml:"logging"`
	Health struct {
		Enabled  bool   `yaml:"enabled"`
		Interval string `yaml:"interval"`
	} `yaml:"health"`
	Update struct {
		Auto          bool   `yaml:"auto"`
		CheckInterval string `yaml:"check_interval"`
	} `yaml:"update"`
	Output struct {
		Color string `yaml:"color"`
		Emoji *bool  `yaml:"emoji,omitempty"`
	} `yaml:"output"`
}

type runtimeConfig struct {
	config
	configPath     string
	dataPath       string
	logPath        string
	interval       time.Duration
	healthInterval time.Duration
	timeout        time.Duration
	retryDelay     time.Duration
	updateInterval time.Duration
	apiVersion     string
}

func defaultConfig() config {
	c := config{Lang: "auto"}
	c.Server.APIVersion = "v1"
	c.Server.AdminPath = "administration"
	c.Server.Timeout = "30s"
	c.Server.Retry = 3
	c.Server.RetryDelay = "5s"
	c.Collection.Enabled = true
	c.Collection.Interval = "60s"
	c.Collection.BatchSize = 100
	c.Collection.BufferSize = 1000
	c.Health.Enabled = true
	c.Health.Interval = "30s"
	c.Output.Color = "auto"
	c.Logging.Level = "info"
	c.Logging.Rotate = "weekly,50MB"
	c.Logging.Keep = "none"
	c.Update.Auto = false
	c.Update.CheckInterval = "6h"
	return c
}

func loadConfig(configDir, dataDir, serverOverride string, env func(string) string, logOverrides ...string) (runtimeConfig, error) {
	var out runtimeConfig
	logDir := ""
	if configDir == "" || dataDir == "" {
		p, err := paths.Detect(configDir, dataDir, "", "", "")
		if err != nil {
			return out, err
		}
		if configDir == "" {
			configDir = p.Config
		}
		if dataDir == "" {
			dataDir = p.Data
		}
		logDir = p.Log
	}
	if len(logOverrides) > 0 && logOverrides[0] != "" {
		logDir = logOverrides[0]
	}
	if logDir == "" {
		logDir = filepath.Join(dataDir, "log")
	}
	if err := os.MkdirAll(configDir, 0700); err != nil {
		return out, fmt.Errorf("create config directory: %w", err)
	}
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		return out, fmt.Errorf("create data directory: %w", err)
	}
	if err := os.MkdirAll(logDir, 0700); err != nil {
		return out, fmt.Errorf("create log directory: %w", err)
	}
	path := filepath.Join(configDir, "agent.yml")
	c := defaultConfig()
	if b, err := os.ReadFile(path); err == nil {
		if err = yaml.Unmarshal(b, &c); err != nil {
			return out, fmt.Errorf("parse agent config: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return out, err
	}
	if err := applyAgentEnv(&c, env); err != nil {
		return out, err
	}
	if strings.EqualFold(strings.TrimSpace(c.Lang), "auto") {
		c.Lang = env("LANG")
	}
	c.Lang = i18n.Normalize(c.Lang)
	if serverOverride != "" {
		c.Server.Primary = serverOverride
	}
	if host := env("CASSPEED_AGENT_HOSTNAME"); host != "" {
		c.Identity.Hostname = host
	}
	if v := env("CASSPEED_AGENT_COLLECTION_INTERVAL"); v != "" {
		c.Collection.Interval = v
	}
	if c.Server.Primary == "" {
		c.Server.Primary = strings.TrimSpace(OfficialSite)
	}
	if c.Server.Primary == "" {
		return out, errors.New("server.primary is required; use --server")
	}
	if c.Output.Color != "auto" {
		if _, err := projectconfig.ParseBool(c.Output.Color, false); err != nil {
			return out, errors.New("output.color must be auto or a truthy/falsey value")
		}
	}
	if c.Identity.Hostname == "" {
		h, e := os.Hostname()
		if e != nil {
			return out, e
		}
		c.Identity.Hostname = strings.SplitN(h, ".", 2)[0]
	}
	if c.Collection.Interval == "" {
		c.Collection.Interval = "60s"
	}
	interval, e := time.ParseDuration(c.Collection.Interval)
	if e != nil || interval < time.Second {
		return out, errors.New("collection.interval must be at least 1s")
	}
	if c.Health.Interval == "" {
		c.Health.Interval = "30s"
	}
	health, e := time.ParseDuration(c.Health.Interval)
	if e != nil || health < time.Second {
		return out, errors.New("health.interval must be at least 1s")
	}
	if c.Server.Timeout == "" {
		c.Server.Timeout = "30s"
	}
	timeout, e := time.ParseDuration(c.Server.Timeout)
	if e != nil || timeout <= 0 {
		return out, errors.New("server.timeout must be positive")
	}
	if c.Server.RetryDelay == "" {
		c.Server.RetryDelay = "5s"
	}
	retry, e := time.ParseDuration(c.Server.RetryDelay)
	if e != nil || retry < 0 {
		return out, errors.New("server.retry_delay must not be negative")
	}
	if c.Server.APIVersion == "" {
		c.Server.APIVersion = "v1"
	}
	if strings.ContainsAny(c.Server.APIVersion, "/\\") {
		return out, errors.New("invalid server.api_version")
	}
	if c.Server.AdminPath == "" {
		c.Server.AdminPath = "administration"
	}
	if strings.ContainsAny(c.Server.AdminPath, "/\\") {
		return out, errors.New("invalid server.admin_path")
	}
	if c.Collection.BatchSize < 1 {
		c.Collection.BatchSize = 100
	}
	if c.Collection.BatchSize > 1000 {
		return out, errors.New("collection.batch_size must not exceed 1000")
	}
	if c.Collection.BufferSize < 1 {
		c.Collection.BufferSize = 1000
	}
	if c.Collection.BufferSize > 100000 {
		return out, errors.New("collection.buffer_size must not exceed 100000")
	}
	if c.Server.Retry < 0 || c.Server.Retry > 20 {
		return out, errors.New("server.retry must be between 0 and 20")
	}
	if c.Update.CheckInterval == "" {
		c.Update.CheckInterval = "6h"
	}
	updateInterval, e := time.ParseDuration(c.Update.CheckInterval)
	if e != nil || updateInterval <= 0 {
		return out, errors.New("update.check_interval must be positive")
	}
	if c.Logging.Level == "" {
		c.Logging.Level = "info"
	}
	if c.Logging.Level != "debug" && c.Logging.Level != "info" && c.Logging.Level != "warn" && c.Logging.Level != "error" {
		return out, errors.New("logging.level must be debug, info, warn, or error")
	}
	if c.Logging.Rotate == "" {
		c.Logging.Rotate = "weekly,50MB"
	}
	if c.Logging.Keep == "" {
		c.Logging.Keep = "none"
	}
	if c.Logging.File != "" && !filepath.IsAbs(c.Logging.File) {
		c.Logging.File = filepath.Join(logDir, c.Logging.File)
	}
	if c.Server.Primary == "" {
		c.Server.Primary = strings.TrimSpace(OfficialSite)
	}
	if c.Server.Primary == "" {
		return out, errors.New("server.primary is required; use --server")
	}
	return runtimeConfig{config: c, configPath: path, dataPath: dataDir, logPath: logDir, interval: interval, healthInterval: health, timeout: timeout, retryDelay: retry, updateInterval: updateInterval, apiVersion: c.Server.APIVersion}, nil
}

func applyAgentEnv(c *config, env func(string) string) error {
	if v := env("CASSPEED_AGENT_SERVER_PRIMARY"); v != "" {
		c.Server.Primary = v
	} else if domain := strings.TrimSpace(env("DOMAIN")); domain != "" {
		primary, err := agentDomainURL(domain, strings.TrimSpace(env("PORT")))
		if err != nil {
			return err
		}
		c.Server.Primary = primary
	}
	if v := env("CASSPEED_AGENT_TOKEN"); v != "" {
		c.Auth.Token = v
	} else if v := env("TOKEN"); v != "" {
		c.Auth.Token = v
	}
	if v := env("CASSPEED_OUTPUT_COLOR"); v != "" {
		c.Output.Color = v
	}
	if v := env("CASSPEED_OUTPUT_EMOJI"); v != "" {
		parsed, e := projectconfig.ParseBool(v, false)
		if e != nil {
			return fmt.Errorf("CASSPEED_OUTPUT_EMOJI must use a supported truthy or falsey value")
		}
		c.Output.Emoji = &parsed
	}
	if v := env("CASSPEED_DEBUG"); v != "" {
		parsed, e := projectconfig.ParseBool(v, false)
		if e != nil {
			return fmt.Errorf("CASSPEED_DEBUG must use a supported truthy or falsey value")
		}
		c.Debug = parsed
	}
	return nil
}

func agentDomainURL(domain, port string) (string, error) {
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

func saveConfig(path string, c config) error {
	b, err := yaml.Marshal(c)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".agent-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if err = tmp.Chmod(0600); err == nil {
		_, err = tmp.Write(b)
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(name, path)
}
