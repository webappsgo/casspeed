package config

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"log"
	"math/big"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/casapps/casspeed/src/common/i18n"
	"github.com/fsnotify/fsnotify"
	"gopkg.in/yaml.v3"
)

var lastGoodConfigFiles = struct {
	sync.Mutex
	data map[string][]byte
}{data: make(map[string][]byte)}

var configWarnings sync.Map
var configFileParseErrors sync.Map

var validBlocklistIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
var validGeoIPPresetNamePattern = regexp.MustCompile(`^[a-z0-9_-]{1,64}$`)
var validBackupSizePattern = regexp.MustCompile(`(?i)^(?:100|[1-9]?\d)(?:\.\d+)?%$|^\d+(?:\.\d+)?(?:b|k|kb|m|mb|g|gb|t|tb|kib|mib|gib|tib)$`)
var secretsParseLinePattern = regexp.MustCompile(`line\s+(\d+)`)

func parseConfigFileDetailed(path string, data []byte, schema ...map[string]any) (map[string]any, []configDuplicateKey, error) {
	var parsed map[string]any
	normalizedData, duplicates, err := normalizeDuplicateYAMLKeys(data)
	if err != nil {
		configFileParseErrors.Store(filepath.Clean(path), err)
		lastGoodConfigFiles.Lock()
		previous := append([]byte(nil), lastGoodConfigFiles.data[filepath.Clean(path)]...)
		lastGoodConfigFiles.Unlock()
		if len(previous) == 0 {
			return nil, nil, err
		}
		if previousErr := yaml.Unmarshal(previous, &parsed); previousErr != nil {
			return nil, nil, err
		}
		log.Printf("config.reload_rejected: invalid edit to %s; retaining last known-good configuration", filepath.Base(path))
		return parsed, nil, nil
	}
	decodeErr := yaml.Unmarshal(normalizedData, &parsed)
	if decodeErr != nil {
		configFileParseErrors.Store(filepath.Clean(path), decodeErr)
		lastGoodConfigFiles.Lock()
		previous := append([]byte(nil), lastGoodConfigFiles.data[filepath.Clean(path)]...)
		lastGoodConfigFiles.Unlock()
		if len(previous) == 0 {
			return nil, nil, decodeErr
		}
		if previousErr := yaml.Unmarshal(previous, &parsed); previousErr != nil {
			return nil, nil, decodeErr
		}
		log.Printf("config.reload_rejected: invalid edit to %s; retaining last known-good configuration", filepath.Base(path))
		return parsed, nil, nil
	}
	lastGoodConfigFiles.Lock()
	lastGoodConfigFiles.data[filepath.Clean(path)] = append([]byte(nil), normalizedData...)
	lastGoodConfigFiles.Unlock()
	configFileParseErrors.Delete(filepath.Clean(path))
	return parsed, duplicates, nil
}

// Watcher applies valid configuration file changes through onReload. The
// callback runs only after all watched configuration files have been merged.
type Watcher struct {
	watcher  *fsnotify.Watcher
	stop     chan struct{}
	done     chan struct{}
	once     sync.Once
	closeErr error
}

// Watch observes server.yml, server.d/, secrets.yml, and data assets for changes.
// Invalid YAML files keep their previous valid contents through Load.
func Watch(path string, onReload func(*Config), dataDirs ...string) (*Watcher, error) {
	if onReload == nil {
		return nil, fmt.Errorf("configuration reload callback is required")
	}
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return nil, fmt.Errorf("create config watcher: %w", err)
	}
	configDir := filepath.Dir(path)
	dataDir := configDir
	if len(dataDirs) > 0 && dataDirs[0] != "" {
		dataDir = dataDirs[0]
	}
	dropInDir, err := configDropInDir(configDir)
	if err != nil {
		_ = watcher.Close()
		return nil, err
	}
	directories := []string{configDir, dropInDir, filepath.Join(dataDir, "assets")}
	for _, directory := range directories {
		if info, statErr := os.Stat(directory); statErr == nil && info.IsDir() {
			if addErr := watcher.Add(directory); addErr != nil {
				_ = watcher.Close()
				return nil, fmt.Errorf("watch config directory %s: %w", directory, addErr)
			}
		}
	}
	w := &Watcher{watcher: watcher, stop: make(chan struct{}), done: make(chan struct{})}
	go w.run(path, configDir, dropInDir, dataDir, onReload)
	return w, nil
}

// Close stops a configuration watcher and waits for its event loop to exit.
func (w *Watcher) Close() error {
	if w == nil {
		return nil
	}
	w.once.Do(func() {
		close(w.stop)
		<-w.done
		w.closeErr = w.watcher.Close()
	})
	return w.closeErr
}

func (w *Watcher) run(path, configDir, dropInDir, dataDir string, onReload func(*Config)) {
	defer close(w.done)
	var timer *time.Timer
	var timerC <-chan time.Time
	for {
		select {
		case <-w.stop:
			if timer != nil {
				timer.Stop()
			}
			return
		case event, ok := <-w.watcher.Events:
			if !ok {
				return
			}
			if event.Op&fsnotify.Create != 0 {
				if info, err := os.Stat(event.Name); err == nil && info.IsDir() {
					_ = w.watcher.Add(event.Name)
				}
			}
			if !isConfigWatchEvent(event, path, configDir, dataDir, dropInDir) {
				continue
			}
			if timer == nil {
				timer = time.NewTimer(100 * time.Millisecond)
			} else {
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				timer.Reset(100 * time.Millisecond)
			}
			timerC = timer.C
		case <-timerC:
			timerC = nil
			cfg, err := Load(path)
			if err != nil {
				log.Printf("config.reload_rejected: configuration load failed; keeping active configuration")
				continue
			}
			onReload(cfg)
		case err, ok := <-w.watcher.Errors:
			if !ok {
				return
			}
			log.Printf("WARN: config watcher: %v", err)
		}
	}
}

func isConfigWatchEvent(event fsnotify.Event, path, configDir string, dataDirs ...string) bool {
	name := filepath.Clean(event.Name)
	configDir = filepath.Clean(configDir)
	if name == filepath.Clean(path) || name == filepath.Join(configDir, "secrets.yml") {
		return true
	}
	dataDir, dropInDir := configDir, filepath.Join(configDir, "server.d")
	if len(dataDirs) > 0 && dataDirs[0] != "" {
		dataDir = dataDirs[0]
	}
	if len(dataDirs) > 1 && dataDirs[1] != "" {
		dropInDir = dataDirs[1]
	}
	for _, directory := range []string{dropInDir, filepath.Join(dataDir, "assets")} {
		if name == directory || strings.HasPrefix(name, directory+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

func configDropInDir(configDir string) (string, error) {
	current := filepath.Join(configDir, "server.d")
	legacy := filepath.Join(configDir, "yaml.d")
	currentInfo, currentErr := os.Stat(current)
	legacyInfo, legacyErr := os.Stat(legacy)
	if currentErr != nil && !os.IsNotExist(currentErr) {
		return "", fmt.Errorf("inspect server drop-in directory: %w", currentErr)
	}
	if legacyErr != nil && !os.IsNotExist(legacyErr) {
		return "", fmt.Errorf("inspect legacy drop-in directory: %w", legacyErr)
	}
	currentExists, legacyExists := currentErr == nil, legacyErr == nil
	if currentExists && !currentInfo.IsDir() {
		return "", errors.New("server.d is not a regular directory")
	}
	if legacyExists && !legacyInfo.IsDir() {
		return "", errors.New("yaml.d is not a regular directory")
	}
	if currentExists {
		if legacyExists {
			warnConfigOnce("legacy-yaml-d-ignored", "WARN: ignoring legacy yaml.d because server.d already exists")
		}
		return current, nil
	}
	if !legacyExists {
		return current, nil
	}
	if err := os.Rename(legacy, current); err == nil {
		return current, nil
	}
	warnConfigOnce("legacy-yaml-d-readonly", "WARN: using legacy yaml.d as server.d because the directory could not be renamed")
	return legacy, nil
}

// Config represents the complete server configuration
type Config struct {
	CLI      CLIConfig          `yaml:"cli"`
	Data     SecurityDataConfig `yaml:"data"`
	Language string             `yaml:"lang"`
	Output   OutputConfig       `yaml:"output"`
	Server   ServerConfig       `yaml:"server"`
	Web      WebConfig          `yaml:"web"`
	Test     TestConfig         `yaml:"test"`
	Runtime  RuntimeInfo        `yaml:"-" json:"-"`
}

// SecurityDataConfig configures external vulnerability databases.
type SecurityDataConfig struct {
	CVE   CVEDatabaseConfig   `yaml:"cve"`
	Trivy TrivyDatabaseConfig `yaml:"trivy"`
}

// CVEDatabaseConfig configures the NVD CVE feed.
type CVEDatabaseConfig struct {
	Source string `yaml:"source"`
}

// TrivyDatabaseConfig configures the optional Trivy OCI database.
type TrivyDatabaseConfig struct {
	Enabled bool   `yaml:"enabled"`
	Source  string `yaml:"source"`
}

// GeoIPConfig defines operator-authored country and content restrictions.
type GeoIPConfig struct {
	DenyCountries       []string            `yaml:"deny_countries"`
	AllowCountries      []string            `yaml:"allow_countries"`
	UnknownBehavior     string              `yaml:"unknown_behavior"`
	TorBehavior         string              `yaml:"tor_behavior"`
	ContentRestrictions map[string][]string `yaml:"content_restrictions"`
	Presets             map[string][]string `yaml:"presets"`
}

type OutputConfig struct {
	Color string `yaml:"color"`
	Emoji *bool  `yaml:"emoji,omitempty"`
}

// RuntimeInfo carries process metadata that is not part of the user-managed YAML.
type RuntimeInfo struct {
	ConfigDir               string
	DataDir                 string
	DBDir                   string
	CacheDir                string
	LogDir                  string
	BackupDir               string
	PIDFile                 string
	Version                 string
	CommitID                string
	BuildEpoch              string
	OfficialSite            string
	BackupProbeError        string
	ConfigDegraded          bool
	ConfigSources           map[string]ConfigSource
	ConfigWarnings          *sync.Map
	ForceColor              *bool
	Debug                   bool
	DebugFlagExplicit       bool
	LegacyAppSecrets        map[string]string
	GeneratedWebhookSecrets []string
	SecretsUnreadable       bool
	SharedConfigSave        func(map[string]string) error
}

type CLIConfig struct {
	BinaryDownload CLIBinaryDownloadConfig `yaml:"binary_download"`
}

type CLIBinaryDownloadConfig struct {
	Dir         string `yaml:"dir"`
	RequireAuth bool   `yaml:"require_auth"`
}

// APIBasePath returns the configured versioned REST API prefix.
func (c *Config) APIBasePath() string {
	if c == nil || c.Server.APIVersion == "" {
		return "/api/v1"
	}
	return "/api/" + c.Server.APIVersion
}

// UserConfig controls regular-user registration independently of admin auth.
type UserConfig struct {
	Enabled          bool               `yaml:"enabled"`
	PasswordResetTTL string             `yaml:"password_reset_ttl"`
	Registration     RegistrationConfig `yaml:"registration"`
	Roles            UserRolesConfig    `yaml:"roles"`
	Auth             UserAuthConfig     `yaml:"auth"`
}

type RegistrationConfig struct {
	Mode                     string   `yaml:"mode"`
	RequireEmailVerification bool     `yaml:"require_email_verification"`
	AllowedDomains           []string `yaml:"allowed_domains"`
	BlockedDomains           []string `yaml:"blocked_domains"`
	InviteExpiration         string   `yaml:"invite_expiration"`
}

type UserRolesConfig struct {
	Available   []string            `yaml:"available"`
	Default     string              `yaml:"default"`
	Permissions map[string][]string `yaml:"permissions"`
}

type UserAuthConfig struct {
	Require2FA               bool `yaml:"require_2fa" json:"require_2fa"`
	Allow2FA                 bool `yaml:"allow_2fa" json:"allow_2fa"`
	PasswordMinLength        int  `yaml:"password_min_length" json:"password_min_length"`
	PasswordRequireUppercase bool `yaml:"password_require_uppercase" json:"password_require_uppercase"`
	PasswordRequireNumber    bool `yaml:"password_require_number" json:"password_require_number"`
	PasswordRequireSpecial   bool `yaml:"password_require_special" json:"password_require_special"`
}

// SessionConfig defines absolute and idle lifetimes and browser cookie policy.
type SessionConfig struct {
	Admin            SessionRoleConfig `yaml:"admin"`
	User             SessionRoleConfig `yaml:"user"`
	ExtendOnActivity bool              `yaml:"extend_on_activity"`
	Secure           string            `yaml:"secure"`
	HTTPOnly         bool              `yaml:"http_only"`
	SameSite         string            `yaml:"same_site"`
}

// SessionRoleConfig configures a role-specific session cookie and lifetime.
type SessionRoleConfig struct {
	CookieName  string `yaml:"cookie_name"`
	MaxAge      string `yaml:"max_age"`
	IdleTimeout string `yaml:"idle_timeout"`
}

// ServerConfig contains server settings
type ServerConfig struct {
	Port           interface{}           `yaml:"port"` // Can be int, string (for dual), or empty (random)
	FQDN           string                `yaml:"fqdn"`
	PublicOrigin   string                `yaml:"public_origin"`
	Address        string                `yaml:"address"`
	BaseURL        string                `yaml:"baseurl"`
	Mode           string                `yaml:"mode"`       // production, development, or debug
	AdminPath      string                `yaml:"admin_path"` // Admin panel path (default: "admin")
	APIVersion     string                `yaml:"api_version"`
	Session        SessionConfig         `yaml:"session"`
	Limits         RequestLimitsConfig   `yaml:"limits"`
	Branding       Branding              `yaml:"branding"`
	SEO            SEO                   `yaml:"seo"`
	User           string                `yaml:"user"`
	Group          string                `yaml:"group"`
	PIDFile        bool                  `yaml:"pidfile"`
	Daemonize      bool                  `yaml:"daemonize"`
	Admin          AdminConfig           `yaml:"admin"`
	Contact        ContactConfig         `yaml:"contact"`
	Pages          PagesConfig           `yaml:"pages"`
	Notifications  NotificationConfig    `yaml:"notifications"`
	SSL            SSLConfig             `yaml:"ssl"`
	Backup         BackupConfig          `yaml:"backup"`
	Restore        RestoreConfig         `yaml:"restore"`
	TrustedProxies TrustedProxyConfig    `yaml:"trusted_proxies"`
	URLDetection   URLDetectionConfig    `yaml:"url_detection"`
	Scheduler      Scheduler             `yaml:"scheduler"`
	RateLimit      RateLimit             `yaml:"rate_limit"`
	Database       Database              `yaml:"database"`
	Cache          CacheConfig           `yaml:"cache"`
	Cluster        ClusterIdentityConfig `yaml:"cluster"`
	I18n           I18nConfig            `yaml:"i18n"`
	Users          UserConfig            `yaml:"users"`
	Auth           ExternalAuthConfig    `yaml:"auth"`
	Security       ServerSecurityConfig  `yaml:"security"`
	GeoIP          GeoIPConfig           `yaml:"geoip"`
	Privacy        PrivacyConfig         `yaml:"privacy"`
	Compliance     map[string]bool       `yaml:"compliance"`
	Tracking       TrackingConfig        `yaml:"tracking"`
	Healthz        HealthzConfig         `yaml:"healthz"`
	Metrics        MetricsConfig         `yaml:"metrics"`
	Maintenance    MaintenanceConfig     `yaml:"maintenance"`
	Update         ServerUpdateConfig    `yaml:"update"`
	I2P            I2PConfig             `yaml:"i2p"`
	Tor            TorConfig             `yaml:"tor"`
	Logs           LogsConfig            `yaml:"logs"`
}

// URLDetectionConfig controls trusted-proxy domain learning.
type URLDetectionConfig struct {
	Learning     bool   `yaml:"learning"`
	MinSamples   int    `yaml:"min_samples"`
	SampleWindow string `yaml:"sample_window"`
	LogChanges   bool   `yaml:"log_changes"`
	LiveReload   bool   `yaml:"live_reload"`
}

// LogsConfig defines local log policies and optional remote delivery sinks.
type LogsConfig struct {
	Level     string            `yaml:"level"`
	Defaults  LogDefaultsConfig `yaml:"defaults"`
	Access    LogKindConfig     `yaml:"access"`
	ServerLog LogKindConfig     `yaml:"server"`
	Error     LogKindConfig     `yaml:"error"`
	Audit     AuditLogConfig    `yaml:"audit"`
	Security  LogKindConfig     `yaml:"security"`
	Debug     LogKindConfig     `yaml:"debug"`
	Remote    RemoteLogsConfig  `yaml:"remote"`
}

type LogDefaultsConfig struct {
	Custom string `yaml:"custom"`
	Rotate string `yaml:"rotate"`
	Keep   string `yaml:"keep"`
}

type LogKindConfig struct {
	Enabled  *bool  `yaml:"enabled,omitempty"`
	Filename string `yaml:"filename"`
	Format   string `yaml:"format"`
	Custom   string `yaml:"custom"`
	Rotate   string `yaml:"rotate"`
	Keep     string `yaml:"keep"`
}

type AuditLogConfig struct {
	Enabled  bool   `yaml:"enabled"`
	Filename string `yaml:"filename"`
	Format   string `yaml:"format"`
	Custom   string `yaml:"custom"`
	Rotate   string `yaml:"rotate"`
	Keep     string `yaml:"keep"`
	Compress bool   `yaml:"compress"`
	Group    string `yaml:"group"`
}

type RemoteLogsConfig struct {
	Loki   LokiLogConfig   `yaml:"loki"`
	Syslog SyslogLogConfig `yaml:"syslog"`
}

type LokiLogConfig struct {
	Enabled       bool              `yaml:"enabled"`
	PushURL       string            `yaml:"push_url"`
	TenantID      string            `yaml:"tenant_id"`
	Auth          LokiAuthConfig    `yaml:"auth"`
	Labels        map[string]string `yaml:"labels"`
	BatchSize     int               `yaml:"batch_size"`
	FlushInterval string            `yaml:"flush_interval"`
	QueueCapacity int               `yaml:"queue_capacity"`
}

type LokiAuthConfig struct {
	Type        string `yaml:"type"`
	BearerToken string `yaml:"bearer_token"`
	Username    string `yaml:"username"`
	Password    string `yaml:"password"`
}

type SyslogLogConfig struct {
	Enabled   bool            `yaml:"enabled"`
	Address   string          `yaml:"address"`
	Transport string          `yaml:"transport"`
	AppName   string          `yaml:"app_name"`
	Facility  string          `yaml:"facility"`
	TLS       SyslogTLSConfig `yaml:"tls"`
}

type SyslogTLSConfig struct {
	VerifyPeer     bool   `yaml:"verify_peer"`
	CAFile         string `yaml:"ca_file"`
	ClientCertFile string `yaml:"client_cert_file"`
	ClientKeyFile  string `yaml:"client_key_file"`
}

// RequestLimitsConfig bounds request size, concurrent handler work, and HTTP
// connection timeouts.
type RequestLimitsConfig struct {
	MaxBodySize       string `yaml:"max_body_size" json:"max_body_size"`
	MaxActiveRequests *int   `yaml:"max_active_requests,omitempty" json:"max_active_requests,omitempty"`
	ReadTimeout       string `yaml:"read_timeout" json:"read_timeout"`
	WriteTimeout      string `yaml:"write_timeout" json:"write_timeout"`
	IdleTimeout       string `yaml:"idle_timeout" json:"idle_timeout"`
}

type BackupConfig struct {
	Encryption BackupEncryptionConfig `yaml:"encryption" json:"encryption"`
	Retention  BackupRetentionConfig  `yaml:"retention" json:"retention"`
}

type RestoreConfig struct {
	MaxArchiveSize  string `yaml:"max_archive_size"`
	MaxExpandedSize string `yaml:"max_expanded_size"`
	MaxFiles        int64  `yaml:"max_files"`
	MaxPathLength   int    `yaml:"max_path_length"`
}

type BackupRetentionConfig struct {
	MaxBackups   int    `yaml:"max_backups" json:"max_backups"`
	KeepWeekly   int    `yaml:"keep_weekly" json:"keep_weekly"`
	KeepMonthly  int    `yaml:"keep_monthly" json:"keep_monthly"`
	KeepYearly   int    `yaml:"keep_yearly" json:"keep_yearly"`
	MaxTotalSize string `yaml:"max_total_size" json:"max_total_size"`
}

type BackupEncryptionConfig struct {
	Enabled            bool   `yaml:"enabled" json:"enabled"`
	Password           string `yaml:"-" json:"-"`
	PasswordUnreadable bool   `yaml:"-" json:"-"`
}

// TorConfig controls the app-managed hidden service and optional outbound client.
type TorConfig struct {
	Binary                    string `yaml:"binary" json:"binary"`
	Expose                    bool   `yaml:"expose" json:"expose"`
	ContactEmail              string `yaml:"contact_email" json:"contact_email"`
	UseNetwork                bool   `yaml:"use_network" json:"use_network"`
	AllowUserPreference       bool   `yaml:"allow_user_preference" json:"allow_user_preference"`
	MaxCircuits               int    `yaml:"max_circuits" json:"max_circuits"`
	StartupTimeout            int    `yaml:"startup_timeout" json:"startup_timeout"`
	CircuitTimeout            int    `yaml:"circuit_timeout" json:"circuit_timeout"`
	BootstrapTimeout          int    `yaml:"bootstrap_timeout" json:"bootstrap_timeout"`
	SafeLogging               bool   `yaml:"safe_logging" json:"safe_logging"`
	MaxStreamsPerCircuit      int    `yaml:"max_streams_per_circuit" json:"max_streams_per_circuit"`
	CloseCircuitOnStreamLimit bool   `yaml:"close_circuit_on_stream_limit" json:"close_circuit_on_stream_limit"`
	BandwidthRate             string `yaml:"bandwidth_rate" json:"bandwidth_rate"`
	BandwidthBurst            string `yaml:"bandwidth_burst" json:"bandwidth_burst"`
	MaxMonthlyBandwidth       string `yaml:"max_monthly_bandwidth" json:"max_monthly_bandwidth"`
	NumIntroPoints            int    `yaml:"num_intro_points" json:"num_intro_points"`
	VirtualPort               int    `yaml:"virtual_port" json:"virtual_port"`
}

// I2PConfig controls the optional eepsite provider. BootstrapTimeout is seconds.
type I2PConfig struct {
	Enabled          bool   `yaml:"enabled" json:"enabled"`
	Expose           bool   `yaml:"expose" json:"expose"`
	Binary           string `yaml:"binary" json:"binary"`
	SAMAddress       string `yaml:"sam_address" json:"sam_address"`
	VirtualPort      int    `yaml:"virtual_port" json:"virtual_port"`
	InboundLength    int    `yaml:"inbound_length" json:"inbound_length"`
	OutboundLength   int    `yaml:"outbound_length" json:"outbound_length"`
	InboundQuantity  int    `yaml:"inbound_quantity" json:"inbound_quantity"`
	OutboundQuantity int    `yaml:"outbound_quantity" json:"outbound_quantity"`
	SignatureType    int    `yaml:"signature_type" json:"signature_type"`
	BootstrapTimeout int    `yaml:"bootstrap_timeout" json:"bootstrap_timeout"`
}

type ServerUpdateConfig struct {
	Branch          string `yaml:"branch"`
	AutoInstall     bool   `yaml:"auto_install"`
	DeferDays       int    `yaml:"defer_days"`
	CLIMinVersion   string `yaml:"cli_min_version"`
	AgentMinVersion string `yaml:"agent_min_version"`
}

type MaintenanceConfig struct {
	SelfHealing MaintenanceSelfHealingConfig `yaml:"self_healing"`
	Cleanup     MaintenanceCleanupConfig     `yaml:"cleanup"`
	Notify      MaintenanceNotifyConfig      `yaml:"notify"`
}

type MaintenanceSelfHealingConfig struct {
	RetryInterval string `yaml:"retry_interval"`
	MaxAttempts   int    `yaml:"max_attempts"`
}

type MaintenanceCleanupConfig struct {
	DiskThreshold    int `yaml:"disk_threshold"`
	LogRetentionDays int `yaml:"log_retention_days"`
}

type MaintenanceNotifyConfig struct {
	OnEnter bool `yaml:"on_enter"`
	OnExit  bool `yaml:"on_exit"`
}

type HealthzConfig struct {
	Root HealthzRootConfig `yaml:"root"`
}

type HealthzRootConfig struct {
	Enabled bool `yaml:"enabled"`
}

type MetricsConfig struct {
	Enabled         bool              `yaml:"enabled"`
	Root            MetricsRootConfig `yaml:"root"`
	Auth            MetricsAuthConfig `yaml:"auth"`
	IncludeSystem   bool              `yaml:"include_system"`
	IncludeRuntime  bool              `yaml:"include_runtime"`
	Loki            MetricsLokiConfig `yaml:"loki"`
	DurationBuckets []float64         `yaml:"duration_buckets"`
	SizeBuckets     []int64           `yaml:"size_buckets"`
}

type MetricsRootConfig struct {
	Enabled bool `yaml:"enabled"`
}

type MetricsAuthConfig struct {
	AllowUnauthenticated bool `yaml:"allow_unauthenticated"`
}

type MetricsLokiConfig struct {
	MaxEntries int    `yaml:"max_entries"`
	MaxAge     string `yaml:"max_age"`
}

// DefaultI2PEnabled returns the computed runtime default, without applying a
// config-file, environment, or command-line override.
func DefaultI2PEnabled() bool {
	return applicationContainer()
}

func applicationContainer() bool {
	parentID := os.Getppid()
	if os.Getenv("INVOCATION_ID") != "" || os.Getenv("RC_SVCNAME") != "" {
		return false
	}
	if runningSystemInit() {
		return false
	}
	for _, marker := range []string{"/.dockerenv", "/run/.containerenv", "/dev/lxc"} {
		if _, err := os.Stat(marker); err == nil {
			return true
		}
	}
	if os.Getenv("container") != "" || os.Getenv("KUBERNETES_SERVICE_HOST") != "" {
		return true
	}
	parent := parentProcessName(parentID)
	switch parent {
	case "tini", "dumb-init", "s6-svscan", "runsv", "runsvdir", "catatonit", "casspeed":
		return true
	}
	if data, err := os.ReadFile("/proc/1/cgroup"); err == nil {
		content := string(data)
		if strings.Contains(content, "docker") || strings.Contains(content, "kubepods") || strings.Contains(content, "lxc") {
			return true
		}
	}
	return false
}

func runningSystemInit() bool {
	pid1, err := os.ReadFile("/proc/1/comm")
	if err != nil {
		return false
	}
	openRC := false
	if _, err := os.Stat("/run/openrc"); err == nil {
		openRC = true
	}
	return isSystemInit(strings.TrimSpace(string(pid1)), openRC)
}

func isSystemInit(pid1 string, openRC bool) bool {
	switch pid1 {
	case "systemd", "openrc-init":
		return true
	case "init":
		return openRC
	}
	return false
}

func parentProcessName(pid int) string {
	if pid <= 0 {
		return ""
	}
	if content, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "comm")); err == nil {
		return strings.TrimSpace(string(content))
	}
	output, err := exec.Command("ps", "-p", strconv.Itoa(pid), "-o", "comm=").Output()
	if err != nil {
		return ""
	}
	return filepath.Base(strings.TrimSpace(string(output)))
}

type TrackingConfig struct {
	Type string `yaml:"type" json:"type"`
	ID   string `yaml:"id" json:"id"`
	URL  string `yaml:"url" json:"url"`
}

type I18nConfig struct {
	DefaultLanguage    string   `yaml:"default_language"`
	AvailableLanguages []string `yaml:"available_languages"`
}

type PrivacyConfig struct {
	Data       PrivacyDataConfig       `yaml:"data" json:"data"`
	Retention  PrivacyRetentionConfig  `yaml:"retention" json:"retention"`
	Consent    PrivacyConsentConfig    `yaml:"consent" json:"consent"`
	Cookies    PrivacyCookiesConfig    `yaml:"cookies" json:"cookies"`
	ThirdParty PrivacyThirdPartyConfig `yaml:"third_party" json:"third_party"`
}

type PrivacyDataConfig struct {
	Sold           bool                 `yaml:"sold" json:"sold"`
	StoredOnServer bool                 `yaml:"stored_on_server" json:"stored_on_server"`
	Sharing        []PrivacySharingRule `yaml:"sharing" json:"sharing"`
}

type PrivacySharingRule struct {
	Condition string `yaml:"condition" json:"condition"`
	When      string `yaml:"when" json:"when"`
	Data      string `yaml:"data" json:"data"`
}

type PrivacyRetentionConfig struct {
	Period            string `yaml:"period" json:"period"`
	ExportAvailable   bool   `yaml:"export_available" json:"export_available"`
	DeletionAvailable bool   `yaml:"deletion_available" json:"deletion_available"`
}

type PrivacyConsentConfig struct {
	ShowUntilAcknowledged bool                  `yaml:"show_until_acknowledged" json:"show_until_acknowledged"`
	Message               string                `yaml:"message" json:"message"`
	MessageIfSold         string                `yaml:"message_if_sold" json:"message_if_sold"`
	Policy                PrivacyPolicyLink     `yaml:"policy" json:"policy"`
	Buttons               PrivacyConsentButtons `yaml:"buttons" json:"buttons"`
	Position              string                `yaml:"position" json:"position"`
	ShowPreferences       bool                  `yaml:"show_preferences" json:"show_preferences"`
	PreferencesText       string                `yaml:"preferences_text" json:"preferences_text"`
}

type PrivacyPolicyLink struct {
	Text    string `yaml:"text" json:"text"`
	URL     string `yaml:"url" json:"url"`
	Version string `yaml:"version" json:"version"`
}

type PrivacyConsentButtons struct {
	Decline string `yaml:"decline" json:"decline"`
	Accept  string `yaml:"accept" json:"accept"`
}

type PrivacyCookiesConfig struct {
	Essential   PrivacyCookieCategory    `yaml:"essential" json:"essential"`
	Preferences PrivacyCookieCategory    `yaml:"preferences" json:"preferences"`
	Analytics   PrivacyAnalyticsCategory `yaml:"analytics" json:"analytics"`
}

type PrivacyCookieCategory struct {
	Enabled     bool   `yaml:"enabled" json:"enabled"`
	Description string `yaml:"description" json:"description"`
}

type PrivacyAnalyticsCategory struct {
	Enabled                  bool   `yaml:"enabled" json:"enabled"`
	Description              string `yaml:"description" json:"description"`
	DescriptionSuffixNotSold string `yaml:"description_suffix_not_sold" json:"description_suffix_not_sold"`
	DescriptionSuffixSold    string `yaml:"description_suffix_sold" json:"description_suffix_sold"`
}

type PrivacyThirdPartyConfig struct {
	Services []PrivacyThirdPartyService `yaml:"services" json:"services"`
}

type PrivacyThirdPartyService struct {
	Name      string `yaml:"name" json:"name"`
	Purpose   string `yaml:"purpose" json:"purpose"`
	DataSent  string `yaml:"data_sent" json:"data_sent"`
	PolicyURL string `yaml:"policy_url" json:"policy_url"`
}

// TrustedProxyConfig controls which network peers may supply proxy headers.
type TrustedProxyConfig struct {
	Additional     []string `yaml:"additional"`
	ClientIPHeader string   `yaml:"client_ip_header"`
	ListenAddress  string   `yaml:"-"`
}

// Branding contains branding information
type Branding struct {
	Title       string          `yaml:"title" json:"title"`
	Tagline     string          `yaml:"tagline" json:"tagline"`
	Description string          `yaml:"description" json:"description"`
	Logo        string          `yaml:"logo" json:"logo"`
	Favicon     string          `yaml:"favicon" json:"favicon"`
	Theme       string          `yaml:"-" json:"theme,omitempty"`
	AccentColor string          `yaml:"-" json:"accent_color,omitempty"`
	Content     BrandingContent `yaml:"content" json:"content"`
}

type BrandingContent struct {
	About   string `yaml:"about"`
	Privacy string `yaml:"privacy"`
	Terms   string `yaml:"terms"`
	Footer  string `yaml:"footer"`
}

// SEO contains SEO metadata
type SEO struct {
	Keywords       []string          `yaml:"keywords" json:"keywords"`
	Author         string            `yaml:"author" json:"author"`
	OGImage        string            `yaml:"og_image" json:"og_image"`
	TwitterHandle  string            `yaml:"twitter_handle" json:"twitter_handle"`
	TitleSeparator string            `yaml:"title_separator" json:"title_separator"`
	MetaTags       map[string]string `yaml:"meta_tags" json:"meta_tags"`
	Canonical      string            `yaml:"canonical" json:"canonical"`
	NoIndex        bool              `yaml:"noindex" json:"noindex"`
	OpenGraph      OpenGraphSEO      `yaml:"opengraph" json:"opengraph"`
	Twitter        TwitterSEO        `yaml:"twitter" json:"twitter"`
}

type OpenGraphSEO struct {
	Enabled  bool   `yaml:"enabled" json:"enabled"`
	Type     string `yaml:"type" json:"type"`
	SiteName string `yaml:"site_name" json:"site_name"`
}

type TwitterSEO struct {
	Enabled bool   `yaml:"enabled" json:"enabled"`
	Card    string `yaml:"card" json:"card"`
	Creator string `yaml:"creator" json:"creator"`
}

// AdminConfig contains admin panel settings
type AdminConfig struct {
	Email string `yaml:"email"`
}

type NotificationConfig struct {
	RetentionDays     int                     `yaml:"retention_days" json:"retention_days"`
	BackupSuccess     bool                    `yaml:"backup_success" json:"backup_success"`
	BackupFailure     bool                    `yaml:"backup_failure" json:"backup_failure"`
	SSLExpiring       bool                    `yaml:"ssl_expiring" json:"ssl_expiring"`
	SSLExpiringDays   int                     `yaml:"ssl_expiring_days" json:"ssl_expiring_days"`
	SSLRenewalFailure bool                    `yaml:"ssl_renewal_failure" json:"ssl_renewal_failure"`
	SecurityAlerts    bool                    `yaml:"security_alerts" json:"security_alerts"`
	UpdateAvailable   bool                    `yaml:"update_available" json:"update_available"`
	WebUI             WebUINotificationConfig `yaml:"webui" json:"webui"`
	Email             EmailNotificationConfig `yaml:"email" json:"email"`
}

type WebUINotificationConfig struct {
	Position        string `yaml:"position"`
	Duration        int    `yaml:"duration"`
	WarningDuration int    `yaml:"warning_duration"`
}

type EmailNotificationConfig struct {
	SMTP   SMTPConfig      `yaml:"smtp"`
	From   EmailFromConfig `yaml:"from"`
	Events map[string]bool `yaml:"events" json:"events"`
}

// DefaultEmailEventPolicies returns the supported server-wide email defaults.
func DefaultEmailEventPolicies() map[string]bool {
	return map[string]bool{
		"startup": false, "shutdown": false,
		"backup_complete": false, "backup_failed": true,
		"ssl_expiring": true, "ssl_renewed": false, "ssl_renewal_failed": true,
		"login_alert": true, "security_alert": true, "scheduler_error": true,
		"password_changed": true, "two_factor_changed": true, "token_regenerated": true,
		"recovery_key_used": true, "recovery_keys_low": true,
		"update_available": false, "update_installed": true, "update_failed": true,
		"update_staged": true, "welcome": true,
	}
}

func normalizeEmailEventPolicies(policies *map[string]bool) error {
	defaults := DefaultEmailEventPolicies()
	if *policies == nil {
		*policies = defaults
		return nil
	}
	for event := range *policies {
		if _, supported := defaults[event]; !supported {
			return fmt.Errorf("server.notifications.email.events.%s is not a supported event", event)
		}
	}
	for event, enabled := range defaults {
		if _, exists := (*policies)[event]; !exists {
			(*policies)[event] = enabled
		}
	}
	return nil
}

type SMTPConfig struct {
	Host     string `yaml:"host"`
	Port     int    `yaml:"port"`
	Username string `yaml:"username"`
	Password string `yaml:"password"`
	TLS      string `yaml:"tls"`
}

type EmailFromConfig struct {
	Name  string `yaml:"name"`
	Email string `yaml:"email"`
}

// ContactConfig contains notification recipients grouped by role.
type ContactConfig struct {
	Admin    ContactRoleConfig `yaml:"admin"`
	Security ContactRoleConfig `yaml:"security"`
	Abuse    ContactRoleConfig `yaml:"abuse"`
	General  ContactRoleConfig `yaml:"general"`
	DPO      DPOConfig         `yaml:"dpo"`
}

// ContactRoleConfig contains a role's email and webhook recipients.
type ContactRoleConfig struct {
	Email    string            `yaml:"email"`
	Webhooks map[string]string `yaml:"webhooks"`
}

// DPOConfig contains the public data protection contact.
type DPOConfig struct {
	Name  string `yaml:"name"`
	Email string `yaml:"email"`
}

// PagesConfig contains configurable public page behavior.
type PagesConfig struct {
	Contact        ContactPageConfig `yaml:"contact"`
	Help           HelpPageConfig    `yaml:"help"`
	SecurityPolicy string            `yaml:"security_policy"`
}

type HelpPageConfig struct {
	Content string `yaml:"content"`
	MCP     string `yaml:"mcp"`
}

// ContactPageConfig controls the public report form.
type ContactPageConfig struct {
	Enabled          bool                  `yaml:"enabled"`
	Captcha          string                `yaml:"captcha"`
	SuccessMessage   string                `yaml:"success_message"`
	CaptchaSiteKey   string                `yaml:"captcha_site_key"`
	CaptchaSecretKey string                `yaml:"captcha_secret_key"`
	Antispam         ContactAntispamConfig `yaml:"antispam"`
}

// ContactAntispamConfig controls the report form's server-side abuse checks.
type ContactAntispamConfig struct {
	Honeypot             bool     `yaml:"honeypot"`
	MinFillSeconds       int      `yaml:"min_fill_seconds"`
	MaxAgeSeconds        int      `yaml:"max_age_seconds"`
	ReviewMinSeconds     int      `yaml:"review_min_seconds"`
	ReviewMaxSeconds     int      `yaml:"review_max_seconds"`
	PerIP                int      `yaml:"per_ip"`
	PerEmail             int      `yaml:"per_email"`
	Global               int      `yaml:"global"`
	Window               string   `yaml:"window"`
	Strikes              int      `yaml:"strikes"`
	BanHours             int      `yaml:"ban_hours"`
	RejectMarkup         bool     `yaml:"reject_markup"`
	MaxLinks             int      `yaml:"max_links"`
	DuplicateWindowHours int      `yaml:"duplicate_window_hours"`
	BlockedWords         []string `yaml:"blocked_words"`
	BlockedEmailDomains  []string `yaml:"blocked_email_domains"`
}

// SSLConfig contains SSL/TLS settings
type SSLConfig struct {
	Enabled     bool              `yaml:"enabled" json:"enabled"`
	Cert        string            `yaml:"cert" json:"cert"`
	Key         string            `yaml:"key" json:"key"`
	MinVersion  string            `yaml:"min_version" json:"min_version"`
	LetsEncrypt LetsEncryptConfig `yaml:"letsencrypt" json:"letsencrypt"`
}

// LetsEncryptConfig contains Let's Encrypt settings
type LetsEncryptConfig struct {
	Enabled bool   `yaml:"enabled" json:"enabled"`
	Email   string `yaml:"email" json:"email"`
	// Challenge accepts http-01, tls-alpn-01, or dns-01.
	Challenge      string            `yaml:"challenge" json:"challenge"`
	DNSProvider    string            `yaml:"dns_provider" json:"dns_provider"`
	DNSCredentials map[string]string `yaml:"dns_credentials" json:"dns_credentials"`
	Staging        bool              `yaml:"staging" json:"staging"`
	Domains        []string          `yaml:"domains" json:"domains"`
}

// Scheduler contains scheduler configuration
type Scheduler struct {
	Timezone      string                   `yaml:"timezone"`
	CatchUpWindow string                   `yaml:"catch_up_window"`
	Tasks         map[string]ScheduledTask `yaml:"tasks"`
}

// ScheduledTask represents a scheduled task configuration
type ScheduledTask struct {
	Enabled     bool   `yaml:"enabled"`
	Schedule    string `yaml:"schedule"`
	RetryOnFail bool   `yaml:"retry_on_fail"`
	RetryDelay  string `yaml:"retry_delay"`
	Timeout     string `yaml:"timeout"`
}

// RateLimit contains rate limiting settings
type RateLimit struct {
	Read         RateWindowLimit `yaml:"read" json:"read"`
	Write        RateWindowLimit `yaml:"write" json:"write"`
	Health       RateWindowLimit `yaml:"health" json:"health"`
	Strict       RateWindowLimit `yaml:"strict" json:"strict"`
	AuthFailures RateWindowLimit `yaml:"auth_failures" json:"auth_failures"`
	GlobalBurst  int             `yaml:"global_burst" json:"global_burst"`
	Auth         AuthRateLimits  `yaml:"auth" json:"auth"`
}

type RateWindowLimit struct {
	Requests int `yaml:"requests" json:"requests"`
	Window   int `yaml:"window" json:"window"`
}

type AuthRateLimits struct {
	Login         RateWindowLimit `yaml:"login" json:"login"`
	PasswordReset RateWindowLimit `yaml:"password_reset" json:"password_reset"`
	Registration  RateWindowLimit `yaml:"registration" json:"registration"`
}

// Database contains database configuration
type Database struct {
	Driver   string `yaml:"driver"` // file, sqlite, postgres, mysql, etc.
	URL      string `yaml:"url"`
	Host     string `yaml:"host"`
	Port     int    `yaml:"port"`
	Name     string `yaml:"name"`
	Username string `yaml:"username"`
	Password string `yaml:"password"`
	Token    string `yaml:"token"`
	SSLMode  string `yaml:"sslmode"`
	SSLCA    string `yaml:"ssl_ca"`
	SSLCert  string `yaml:"ssl_cert"`
	SSLKey   string `yaml:"ssl_key"`
	MaxOpen  int    `yaml:"max_open"`
	MaxIdle  int    `yaml:"max_idle"`
	MaxLife  string `yaml:"max_lifetime"`
}

type ClusterIdentityConfig struct {
	NodeID      string `yaml:"node_id"`
	DisplayName string `yaml:"display_name"`
	PublicURL   string `yaml:"public_url"`
	PruneAfter  string `yaml:"prune_after"`
}

// CacheConfig describes the optional Valkey/Redis cache connection.
type CacheConfig struct {
	Type          string   `yaml:"type"`
	URL           string   `yaml:"url"`
	Host          string   `yaml:"host"`
	Port          int      `yaml:"port"`
	Username      string   `yaml:"username"`
	Password      string   `yaml:"password"`
	DB            int      `yaml:"db"`
	TLS           bool     `yaml:"tls"`
	TLSSkipVerify bool     `yaml:"tls_skip_verify"`
	TLSCA         string   `yaml:"tls_ca"`
	TLSCert       string   `yaml:"tls_cert"`
	TLSKey        string   `yaml:"tls_key"`
	PoolSize      int      `yaml:"pool_size"`
	MinIdle       int      `yaml:"min_idle"`
	Timeout       string   `yaml:"timeout"`
	Prefix        string   `yaml:"prefix"`
	TTL           string   `yaml:"ttl"`
	Cluster       bool     `yaml:"cluster"`
	ClusterNodes  []string `yaml:"cluster_nodes"`
}

// WebConfig contains web UI settings
type WebConfig struct {
	Announcements WebAnnouncementsConfig `yaml:"announcements" json:"announcements"`
	UI            UIConfig               `yaml:"ui" json:"ui"`
	CORS          string                 `yaml:"cors" json:"cors"`
	Security      WebSecurityConfig      `yaml:"security" json:"security"`
	Reports       WebReportsConfig       `yaml:"reports" json:"reports"`
	CSP           WebCSPConfig           `yaml:"csp" json:"csp"`
	LLMS          WebLLMSConfig          `yaml:"llms" json:"llms"`
	Robots        WebRobotsConfig        `yaml:"robots" json:"robots"`
}

type WebAnnouncementsConfig struct {
	Enabled  bool              `yaml:"enabled" json:"enabled"`
	Messages []WebAnnouncement `yaml:"messages" json:"messages"`
}

type WebAnnouncement struct {
	ID          string `yaml:"id" json:"id"`
	Type        string `yaml:"type" json:"type"`
	Title       string `yaml:"title" json:"title"`
	Message     string `yaml:"message" json:"message"`
	Start       string `yaml:"start" json:"start"`
	End         string `yaml:"end" json:"end"`
	Dismissible bool   `yaml:"dismissible" json:"dismissible"`
}

type WebReportsConfig struct {
	RateLimitPerMinute  int `yaml:"rate_limit_per_minute" json:"rate_limit_per_minute"`
	RateLimitPerIPBurst int `yaml:"rate_limit_per_ip_burst" json:"rate_limit_per_ip_burst"`
}

type WebCSPConfig struct {
	ReportsSampleRate int `yaml:"reports_sample_rate" json:"reports_sample_rate"`
}

type WebRobotsConfig struct {
	Allow []string `yaml:"allow" json:"allow"`
	Deny  []string `yaml:"deny" json:"deny"`
}

// WebLLMSConfig controls the generated AI-agent discovery document.
type WebLLMSConfig struct {
	IncludeEndpoints bool                `yaml:"include_endpoints" json:"include_endpoints"`
	IncludeSchemas   bool                `yaml:"include_schemas" json:"include_schemas"`
	CustomSections   []LLMSCustomSection `yaml:"custom_sections" json:"custom_sections"`
}

// LLMSCustomSection is an operator-authored section appended to llms.txt.
type LLMSCustomSection struct {
	Title   string `yaml:"title" json:"title"`
	Content string `yaml:"content" json:"content"`
}

// ServerSecurityConfig contains server-side security report retention settings.
type ServerSecurityConfig struct {
	Reports        SecurityReportsConfig    `yaml:"reports" json:"reports"`
	Password       PasswordPolicyConfig     `yaml:"password" json:"password"`
	Tokens         SecurityTokensConfig     `yaml:"tokens" json:"tokens"`
	AccountLockout AccountLockoutConfig     `yaml:"account_lockout" json:"account_lockout"`
	IPBlock        IPBlockConfig            `yaml:"ip_blocks" json:"ip_blocks"`
	Allowlist      []SecurityAllowlistEntry `yaml:"allowlist" json:"allowlist"`
	Blocklist      []string                 `yaml:"blocklist" json:"blocklist"`
	Blocklists     BlocklistsConfig         `yaml:"blocklists" json:"blocklists"`
}

// SecurityTokensConfig controls expiry defaults and limits for API tokens.
type SecurityTokensConfig struct {
	DefaultExpiry    string `yaml:"default_expiry" json:"default_expiry"`
	MaxExpiry        string `yaml:"max_expiry" json:"max_expiry"`
	RotationReminder string `yaml:"rotation_reminder" json:"rotation_reminder"`
}

// PasswordPolicyConfig defines password validation and rotation behavior.
type PasswordPolicyConfig struct {
	MinLength        int  `yaml:"min_length" json:"min_length"`
	RequireUppercase bool `yaml:"require_uppercase" json:"require_uppercase"`
	RequireLowercase bool `yaml:"require_lowercase" json:"require_lowercase"`
	RequireNumber    bool `yaml:"require_number" json:"require_number"`
	RequireSpecial   bool `yaml:"require_special" json:"require_special"`
	MaxAgeDays       int  `yaml:"max_age_days" json:"max_age_days"`
	HistoryCount     int  `yaml:"history_count" json:"history_count"`
}

type AccountLockoutConfig struct {
	SoftLockAttempts      int    `yaml:"soft_lock_attempts" json:"soft_lock_attempts"`
	SoftLockWindow        string `yaml:"soft_lock_window" json:"soft_lock_window"`
	SoftLockDuration      string `yaml:"soft_lock_duration" json:"soft_lock_duration"`
	HardLockAttempts      int    `yaml:"hard_lock_attempts" json:"hard_lock_attempts"`
	HardLockWindow        string `yaml:"hard_lock_window" json:"hard_lock_window"`
	HardLockDuration      string `yaml:"hard_lock_duration" json:"hard_lock_duration"`
	PermanentLockAttempts int    `yaml:"permanent_lock_attempts" json:"permanent_lock_attempts"`
	PermanentLockWindow   string `yaml:"permanent_lock_window" json:"permanent_lock_window"`
}

type IPBlockConfig struct {
	Enabled              bool   `yaml:"enabled" json:"enabled"`
	Escalation           bool   `yaml:"escalation" json:"escalation"`
	FirstDuration        string `yaml:"first_duration" json:"first_duration"`
	MaxDuration          string `yaml:"max_duration" json:"max_duration"`
	HistoryRetentionDays int    `yaml:"history_retention_days" json:"history_retention_days"`
}

type SecurityAllowlistEntry struct {
	CIDR        string    `yaml:"cidr" json:"cidr"`
	Description string    `yaml:"description,omitempty" json:"description,omitempty"`
	AddedAt     time.Time `yaml:"-" json:"added_at,omitempty"`
	AddedBy     string    `yaml:"-" json:"added_by,omitempty"`
}

type BlocklistSource struct {
	ID      string `yaml:"id" json:"id"`
	Type    string `yaml:"type" json:"type"`
	URL     string `yaml:"url" json:"url"`
	Format  string `yaml:"format" json:"format"`
	Enabled bool   `yaml:"enabled" json:"enabled"`
}

type BlocklistsConfig struct {
	Enabled       bool              `yaml:"enabled" json:"enabled"`
	AutoUpdate    bool              `yaml:"auto_update" json:"auto_update"`
	ExtraSources  []BlocklistSource `yaml:"extra_sources" json:"extra_sources"`
	Action        string            `yaml:"action" json:"action"`
	RejectMessage string            `yaml:"reject_message,omitempty" json:"reject_message,omitempty"`
	LogBlocked    bool              `yaml:"log_blocked" json:"log_blocked"`
}

// SecurityReportsConfig controls how long closed disclosure reports are retained.
type SecurityReportsConfig struct {
	RetentionDays int `yaml:"retention_days" json:"retention_days"`
}

// WebSecurityConfig controls the public RFC 9116 security contact file.
type WebSecurityConfig struct {
	ReportURL  string   `yaml:"report_url" json:"report_url"`
	Expires    string   `yaml:"expires" json:"expires"`
	Policy     string   `yaml:"policy" json:"policy"`
	Keyservers []string `yaml:"keyservers" json:"keyservers"`
}

// UIConfig contains site theme and accent settings.
type UIConfig struct {
	Theme  string `yaml:"theme" json:"theme"`
	Accent string `yaml:"accent" json:"accent"`
}

// TestConfig contains speedtest-specific settings
type TestConfig struct {
	MaxConcurrent    int `yaml:"max_concurrent"`    // Max concurrent tests per IP
	MinInterval      int `yaml:"min_interval"`      // Minimum seconds between tests
	DefaultDuration  int `yaml:"default_duration"`  // Default test duration in seconds
	MaxThreads       int `yaml:"max_threads"`       // Max threads for multi-threaded tests
	ResultsRetention int `yaml:"results_retention"` // Days to keep test results (0=unlimited)
	ChunkSize        int `yaml:"chunk_size"`        // Data chunk size in bytes
	Timeout          int `yaml:"timeout"`           // Test timeout in seconds
}

// Default returns a config with sane defaults
func Default() *Config {
	availableLanguages := []string{"en", "es", "fr", "de", "it", "ar"}
	if registered, err := i18n.Supported(); err == nil {
		availableLanguages = make([]string, 0, len(registered))
		for _, locale := range registered {
			availableLanguages = append(availableLanguages, locale.Language)
		}
	}
	hostname, _ := os.Hostname()
	if hostname == "" {
		hostname = "localhost"
	}

	// Auto-detect optimal thread count based on CPU cores
	numCPU := runtime.NumCPU()
	maxThreads := numCPU
	if maxThreads < 4 {
		maxThreads = 4 // Minimum 4 threads for decent speed testing
	}
	if maxThreads > 16 {
		maxThreads = 16 // Cap at 16 per PART 36 validation
	}

	// Auto-detect chunk size based on thread count
	// More threads = smaller chunks for better parallelism
	chunkSize := 1048576 // Default 1MB
	if maxThreads <= 4 {
		chunkSize = 2097152 // 2MB for fewer threads
	} else if maxThreads >= 12 {
		chunkSize = 524288 // 512KB for many threads
	}

	return &Config{
		Data: SecurityDataConfig{
			CVE:   CVEDatabaseConfig{Source: "https://nvd.nist.gov/feeds/json/cve/2.0"},
			Trivy: TrivyDatabaseConfig{Source: "ghcr.io/aquasecurity/trivy-db:2"},
		},
		Output: OutputConfig{Color: "auto"},
		Server: ServerConfig{
			Cluster: ClusterIdentityConfig{PruneAfter: "1h"},
			Logs:    defaultLogsConfig(),
			Limits:  RequestLimitsConfig{MaxBodySize: "10MB", ReadTimeout: "30s", WriteTimeout: "30s", IdleTimeout: "120s"},
			Update:  ServerUpdateConfig{Branch: "stable"},
			Maintenance: MaintenanceConfig{
				SelfHealing: MaintenanceSelfHealingConfig{RetryInterval: "30s"},
				Cleanup:     MaintenanceCleanupConfig{DiskThreshold: 90, LogRetentionDays: 7},
				Notify:      MaintenanceNotifyConfig{OnEnter: true, OnExit: true},
			},
			Port:         "", // Random port in 64xxx range
			PublicOrigin: "",
			URLDetection: URLDetectionConfig{Learning: true, MinSamples: 3, SampleWindow: "5m", LogChanges: true, LiveReload: true},
			BaseURL:      "/",
			FQDN:         hostname,
			Address:      "[::]",
			Mode:         "production",
			I2P: I2PConfig{
				Enabled: DefaultI2PEnabled(), Expose: false, Binary: "", SAMAddress: "127.0.0.1:7656",
				VirtualPort: 80, InboundLength: 3, OutboundLength: 3, InboundQuantity: 5,
				OutboundQuantity: 5, SignatureType: 7, BootstrapTimeout: 300,
			},
			Tor: TorConfig{
				Expose: false, AllowUserPreference: true, MaxCircuits: 32, StartupTimeout: 60,
				CircuitTimeout: 60, BootstrapTimeout: 180, SafeLogging: true,
				MaxStreamsPerCircuit: 100, CloseCircuitOnStreamLimit: true,
				BandwidthRate: "1 MB", BandwidthBurst: "2 MB", MaxMonthlyBandwidth: "100 GB",
				NumIntroPoints: 3, VirtualPort: 80,
			},
			// Default admin path (PART 17).
			AdminPath:  "administration",
			APIVersion: "v1",
			Metrics: MetricsConfig{
				Enabled:         true,
				Root:            MetricsRootConfig{Enabled: true},
				IncludeSystem:   true,
				IncludeRuntime:  true,
				Loki:            MetricsLokiConfig{MaxEntries: 1000, MaxAge: "1h"},
				DurationBuckets: []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10},
				SizeBuckets:     []int64{100, 1000, 10000, 100000, 1000000, 10000000},
			},
			Branding: Branding{
				Title:       "casspeed",
				Tagline:     "",
				Description: "A self-hosted, privacy-respecting internet speed testing service and a free, open-source alternative to commercial speed test sites.",
				Theme:       "dark",
			},
			SEO: SEO{
				Keywords: []string{}, TitleSeparator: " - ",
				OpenGraph: OpenGraphSEO{Enabled: true, Type: "website"},
				Twitter:   TwitterSEO{Enabled: true, Card: "summary_large_image"},
			},
			User:           "auto",
			Group:          "auto",
			PIDFile:        true,
			Daemonize:      false,
			TrustedProxies: TrustedProxyConfig{ClientIPHeader: "auto"},
			Admin: AdminConfig{
				Email: fmt.Sprintf("admin@%s", hostname),
			},
			Session: SessionConfig{
				Admin:            SessionRoleConfig{CookieName: "admin_session", MaxAge: "30d", IdleTimeout: "24h"},
				User:             SessionRoleConfig{CookieName: "user_session", MaxAge: "7d", IdleTimeout: "24h"},
				ExtendOnActivity: true,
				Secure:           "auto",
				HTTPOnly:         true,
				SameSite:         "strict",
			},
			Contact: ContactConfig{
				Admin:    ContactRoleConfig{Email: fmt.Sprintf("admin@%s", hostname), Webhooks: map[string]string{}},
				Security: ContactRoleConfig{Email: fmt.Sprintf("security@%s", hostname), Webhooks: map[string]string{}},
				Abuse:    ContactRoleConfig{Webhooks: map[string]string{}},
				General:  ContactRoleConfig{Webhooks: map[string]string{}},
			},
			Pages: PagesConfig{Contact: ContactPageConfig{
				Enabled: true, Captcha: "simple", SuccessMessage: "Thank you for your message. We'll respond soon.",
				Antispam: ContactAntispamConfig{Honeypot: true, MinFillSeconds: 3, MaxAgeSeconds: 43200, ReviewMinSeconds: 2, ReviewMaxSeconds: 900, PerIP: 5, PerEmail: 3, Global: 60, Window: "1h", Strikes: 3, BanHours: 24, RejectMarkup: true, MaxLinks: 10, DuplicateWindowHours: 24},
			}},
			Notifications: NotificationConfig{
				RetentionDays: 30, BackupFailure: true, SSLExpiring: true, SSLExpiringDays: 7,
				SSLRenewalFailure: true, SecurityAlerts: true,
				WebUI: WebUINotificationConfig{Position: "top-right", Duration: 3, WarningDuration: 5},
				Email: EmailNotificationConfig{
					SMTP:   SMTPConfig{Port: 587, TLS: "auto"},
					From:   EmailFromConfig{Name: "CasSpeed", Email: fmt.Sprintf("no-reply@%s", hostname)},
					Events: DefaultEmailEventPolicies(),
				},
			},
			SSL: SSLConfig{
				Enabled:    false,
				Cert:       "",
				Key:        "",
				MinVersion: "TLS1.2",
				LetsEncrypt: LetsEncryptConfig{
					Enabled:        false,
					Email:          fmt.Sprintf("admin@%s", hostname),
					Challenge:      "http-01",
					DNSCredentials: map[string]string{},
					Staging:        false,
				},
			},
			Scheduler: Scheduler{
				Timezone:      "America/New_York",
				CatchUpWindow: "1h",
				Tasks: map[string]ScheduledTask{
					"log_rotation": {
						Enabled: true, Schedule: "0 0 * * *",
					},
					"session_cleanup": {
						Enabled: true, Schedule: "*/15 * * * *",
					},
					"token_cleanup": {
						Enabled: true, Schedule: "*/15 * * * *",
					},
					"security_cleanup": {
						Enabled: true, Schedule: "30 3 * * *",
					},
					"blocklist_update": {
						Enabled:     true,
						Schedule:    "0 4 * * *",
						RetryOnFail: true,
						RetryDelay:  "1h",
					},
					"geoip_update": {
						Enabled:     true,
						Schedule:    "0 3 * * 0",
						RetryOnFail: true,
						RetryDelay:  "5m",
						Timeout:     "1h",
					},
					"cve_update": {
						Enabled:     true,
						Schedule:    "0 5 * * *",
						RetryOnFail: true,
						RetryDelay:  "5m",
						Timeout:     "1h",
					},
					"keyserver_retry": {
						Enabled: true, Schedule: "@every 15m",
					},
					"ssl_renewal": {
						Enabled: true, Schedule: "0 3 * * *",
					},
					"cookie_key_rotation": {
						Enabled: true, Schedule: "20 3 * * *",
					},
					"update_check": {
						Enabled: true, Schedule: "0 6 * * *",
					},
					"public_ip_refresh": {
						Enabled: true, Schedule: "@every 12h",
					},
					"ip_block_cleanup": {
						Enabled: true, Schedule: "@every 1m",
					},
					"backup_daily": {
						Enabled: true, Schedule: "0 2 * * *",
					},
					"backup_hourly": {
						Enabled: false, Schedule: "@hourly",
					},
					"healthcheck_self": {
						Enabled: true, Schedule: "@every 5m",
					},
					"tor_health": {
						Enabled: true, Schedule: "@every 10m",
					},
					"i2p_health": {
						Enabled: true, Schedule: "@every 10m",
					},
					"cluster_heartbeat": {
						Enabled: true, Schedule: "@every 30s",
					},
					"learned_origins_cleanup": {
						Enabled: true, Schedule: "0 3 * * *",
					},
					"saml_cert_rotation": {
						Enabled: true, Schedule: "30 3 * * *",
					},
					"privacy_request_worker": {
						Enabled: true, Schedule: "*/1 * * * *",
					},
					"breach_notification_worker": {
						Enabled: true, Schedule: "*/1 * * * *", RetryOnFail: true, RetryDelay: "5m",
					},
					"privacy_request_cleanup": {
						Enabled: true, Schedule: "45 3 * * *",
					},
				},
			},
			Backup:  BackupConfig{Retention: BackupRetentionConfig{MaxBackups: 1, MaxTotalSize: "10%"}},
			Restore: RestoreConfig{MaxArchiveSize: "20GB", MaxExpandedSize: "50GB", MaxFiles: 1_000_000, MaxPathLength: 4096},
			RateLimit: RateLimit{
				Read:         RateWindowLimit{Requests: 120, Window: 60},
				Write:        RateWindowLimit{Requests: 10, Window: 60},
				Health:       RateWindowLimit{Requests: 120, Window: 60},
				Strict:       RateWindowLimit{Requests: 10, Window: 900},
				AuthFailures: RateWindowLimit{Requests: 5, Window: 900},
				GlobalBurst:  240,
				Auth:         AuthRateLimits{Login: RateWindowLimit{Requests: 5, Window: 900}, PasswordReset: RateWindowLimit{Requests: 3, Window: 3600}, Registration: RateWindowLimit{Requests: 5, Window: 3600}},
			},
			Database: Database{
				Driver: "file", MaxOpen: 25, MaxIdle: 5, MaxLife: "5m",
			},
			Cache: CacheConfig{Type: "memory", Host: "localhost", Port: 6379, TLS: false, TLSSkipVerify: true, PoolSize: 10, MinIdle: 2, Timeout: "5s", Prefix: "casspeed:", TTL: "1h", ClusterNodes: []string{}},
			I18n:  I18nConfig{DefaultLanguage: "en", AvailableLanguages: availableLanguages},
			Users: UserConfig{Enabled: true, PasswordResetTTL: "1h", Registration: RegistrationConfig{Mode: "open", RequireEmailVerification: true, InviteExpiration: "7d"}, Roles: UserRolesConfig{Available: []string{"admin", "moderator", "user"}, Default: "user", Permissions: map[string][]string{}}, Auth: UserAuthConfig{Allow2FA: true, PasswordMinLength: 8}},
			Security: ServerSecurityConfig{
				Reports:        SecurityReportsConfig{RetentionDays: 365},
				Password:       PasswordPolicyConfig{MinLength: 8},
				Tokens:         SecurityTokensConfig{DefaultExpiry: "0", MaxExpiry: "365d", RotationReminder: "90d"},
				AccountLockout: AccountLockoutConfig{SoftLockAttempts: 5, SoftLockWindow: "15m", SoftLockDuration: "15m", HardLockAttempts: 10, HardLockWindow: "1h", HardLockDuration: "1h", PermanentLockAttempts: 15, PermanentLockWindow: "24h"},
				IPBlock:        IPBlockConfig{Enabled: true, Escalation: true, FirstDuration: "1h", MaxDuration: "168h", HistoryRetentionDays: 90},
				Allowlist:      []SecurityAllowlistEntry{}, Blocklist: []string{},
				Blocklists: BlocklistsConfig{Enabled: true, AutoUpdate: true, ExtraSources: []BlocklistSource{}, Action: "reject", LogBlocked: true},
			},
			GeoIP: GeoIPConfig{DenyCountries: []string{}, AllowCountries: []string{}, UnknownBehavior: "allow", TorBehavior: "allow", ContentRestrictions: map[string][]string{}, Presets: map[string][]string{}},
			Privacy: PrivacyConfig{
				Data: PrivacyDataConfig{StoredOnServer: true, Sharing: []PrivacySharingRule{
					{Condition: "analytics", When: "Tracking configured (server.tracking.type set) AND user consents", Data: "Anonymized: page views, browser type, country"},
					{Condition: "email", When: "SMTP configured for sending emails", Data: "Email address, message content"},
					{Condition: "user_initiated", When: "User explicitly shares content", Data: "Whatever user chooses to share"},
				}},
				Retention:  PrivacyRetentionConfig{Period: "Account data is retained while your account is active. Upon account deletion, all personal data is permanently deleted within 30 days. Anonymized analytics data may be retained for up to 12 months.", ExportAvailable: true, DeletionAvailable: true},
				Consent:    PrivacyConsentConfig{ShowUntilAcknowledged: true, Message: "In accordance with the EU GDPR law this message is being displayed. We use cookies for essential site functionality and, with your consent, for preferences and analytics. Your data is stored on our servers and is never sold.", MessageIfSold: "In accordance with the EU GDPR law this message is being displayed. We use cookies for essential site functionality and, with your consent, for preferences and analytics. Your data may be shared with or sold to third parties as described in our Privacy Policy.", Policy: PrivacyPolicyLink{Text: "Privacy Policy", URL: "/server/privacy", Version: "1"}, Buttons: PrivacyConsentButtons{Decline: "Decline", Accept: "I Agree"}, Position: "bottom", ShowPreferences: true, PreferencesText: "Manage Preferences"},
				Cookies:    PrivacyCookiesConfig{Essential: PrivacyCookieCategory{Enabled: true, Description: "Required for the site to function. Includes session management, security tokens (CSRF), and authentication. These cookies are strictly necessary and cannot be disabled."}, Preferences: PrivacyCookieCategory{Enabled: true, Description: "Remember your settings such as theme (dark/light), language, and UI preferences. Without it nothing is saved and the defaults apply on each visit."}, Analytics: PrivacyAnalyticsCategory{Enabled: true, Description: "Help us understand how visitors use our site to improve the experience.", DescriptionSuffixNotSold: "Analytics data is anonymized and never sold.", DescriptionSuffixSold: "Analytics data may be shared with third parties."}},
				ThirdParty: PrivacyThirdPartyConfig{Services: []PrivacyThirdPartyService{}},
			},
			Tracking: TrackingConfig{Type: "none"},
		},
		Web: WebConfig{
			Announcements: WebAnnouncementsConfig{Enabled: true, Messages: []WebAnnouncement{}},
			Reports:       WebReportsConfig{RateLimitPerMinute: 60, RateLimitPerIPBurst: 10},
			CSP:           WebCSPConfig{ReportsSampleRate: 100},
			LLMS:          WebLLMSConfig{IncludeEndpoints: true, CustomSections: []LLMSCustomSection{}},
			Security: WebSecurityConfig{
				ReportURL: "https://github.com/webappsgo/casspeed/security/advisories/new",
				Expires:   "1y",
			},
			UI: UIConfig{
				Theme: "dark",
			},
			CORS: "*",
		},
		Test: TestConfig{
			MaxConcurrent:    3,
			MinInterval:      5,
			DefaultDuration:  10,
			MaxThreads:       maxThreads,
			ResultsRetention: 30,
			ChunkSize:        chunkSize,
			Timeout:          60,
		},
	}
}

func defaultLogsConfig() LogsConfig {
	return LogsConfig{
		Defaults:  LogDefaultsConfig{Rotate: "weekly,50MB", Keep: "none"},
		Access:    LogKindConfig{Filename: "access.log", Format: "apache", Rotate: "monthly"},
		ServerLog: LogKindConfig{Filename: "server.log", Format: "text"},
		Error:     LogKindConfig{Filename: "error.log", Format: "text"},
		Audit:     AuditLogConfig{Enabled: true, Filename: "audit.log", Format: "json", Rotate: "daily", Keep: "none"},
		Security:  LogKindConfig{Filename: "security.log", Format: "fail2ban"},
		Debug:     LogKindConfig{Enabled: boolPointer(false), Filename: "debug.log", Format: "text"},
		Remote: RemoteLogsConfig{
			Loki:   LokiLogConfig{Auth: LokiAuthConfig{Type: "none"}, Labels: map[string]string{"service": "casspeed", "environment": ""}, BatchSize: 1000, FlushInterval: "1s", QueueCapacity: 10000},
			Syslog: SyslogLogConfig{Transport: "udp", AppName: "casspeed", Facility: "user", TLS: SyslogTLSConfig{VerifyPeer: true}},
		},
	}
}

func boolPointer(value bool) *bool { return &value }

func applyI2PEnvironment(cfg *Config) error {
	value, exists := os.LookupEnv("I2P_ENABLED")
	if !exists {
		return nil
	}
	cfg.Server.I2P.Enabled = ParseBoolOrDefault("I2P_ENABLED", value, cfg.Server.I2P.Enabled)
	return nil
}

type configDropIn struct {
	path string
	data []byte
}

func readConfigDropIns(directory string) ([]configDropIn, error) {
	entries, err := os.ReadDir(directory)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read config drop-in directory: %w", err)
	}
	if err := os.Chmod(directory, 0700); err != nil {
		info, statErr := os.Stat(directory)
		if statErr != nil || info.Mode().Perm()&0022 != 0 {
			return nil, fmt.Errorf("secure config drop-in directory: %w", err)
		}
		warnConfigOnce("readonly-dropin-dir:"+directory, "WARN: using read-only config drop-in directory %s without changing permissions", directory)
	}
	var dropIns []configDropIn
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".bak") || strings.HasSuffix(name, "~") || strings.HasSuffix(name, ".orig") || (filepath.Ext(name) != ".yml" && filepath.Ext(name) != ".yaml") {
			continue
		}
		path := filepath.Join(directory, name)
		info, err := os.Lstat(path)
		if err != nil {
			log.Printf("WARN: ignoring config drop-in %s: %v", path, err)
			continue
		}
		symlinked := info.Mode()&os.ModeSymlink != 0
		if symlinked {
			info, err = os.Stat(path)
			if err != nil {
				log.Printf("WARN: ignoring config drop-in %s: %v", path, err)
				continue
			}
		}
		if !info.Mode().IsRegular() {
			continue
		}
		if !symlinked {
			if err := os.Chmod(path, 0600); err != nil {
				if info.Mode().Perm()&0022 != 0 {
					log.Printf("WARN: ignoring group/world-writable config drop-in %s: unable to secure permissions", path)
					continue
				}
				warnConfigOnce("readonly-dropin-file:"+path, "WARN: using read-only config drop-in %s without changing permissions", path)
			}
		} else {
			warnConfigOnce("readonly-symlink-dropin:"+path, "WARN: using symlinked config drop-in %s as read-only", path)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			log.Printf("WARN: ignoring config drop-in %s: %v", path, err)
			continue
		}
		dropIns = append(dropIns, configDropIn{path: path, data: data})
	}
	// Cluster configuration is generated and authoritative, so it overlays
	// every hand-written drop-in regardless of its filename.
	sort.SliceStable(dropIns, func(i, j int) bool {
		iCluster := filepath.Base(dropIns[i].path) == "cluster.yml"
		jCluster := filepath.Base(dropIns[j].path) == "cluster.yml"
		return !iCluster && jCluster
	})
	return dropIns, nil
}

func warnConfigOnce(key, format string, values ...any) {
	if _, loaded := configWarnings.LoadOrStore(key, struct{}{}); !loaded {
		log.Printf(format, values...)
	}
}

func cloneYAMLMap(values map[string]any) map[string]any {
	cloned := make(map[string]any, len(values))
	for key, value := range values {
		cloned[key] = cloneYAMLValue(value)
	}
	return cloned
}

func mergeYAMLMap(target, overlay, defaults map[string]any, parentPath string) {
	for key, value := range overlay {
		if parentPath == "server.security" && key == "ip_block" {
			if _, canonicalExists := overlay["ip_blocks"]; canonicalExists {
				continue
			}
			key = "ip_blocks"
		}
		currentPath := key
		if parentPath != "" {
			currentPath = parentPath + "." + key
		}
		if value == nil {
			if defaultValue, ok := defaults[key]; ok {
				delete(target, key)
				mergeYAMLMap(target, map[string]any{key: defaultValue}, defaults, parentPath)
			} else {
				delete(target, key)
			}
			continue
		}
		if overlayMap, ok := value.(map[string]any); ok {
			targetMap, ok := target[key].(map[string]any)
			if !ok {
				targetMap = map[string]any{}
				if defaultMap, ok := defaults[key].(map[string]any); ok {
					targetMap = cloneYAMLMap(defaultMap)
				}
				target[key] = targetMap
			}
			defaultMap, _ := defaults[key].(map[string]any)
			mergeYAMLMap(targetMap, overlayMap, defaultMap, currentPath)
			continue
		}
		if key == "providers" && (parentPath == "server.auth.oidc" || parentPath == "server.auth.ldap" || parentPath == "server.auth.saml") {
			if incoming, ok := value.([]any); ok {
				mergeNamedProviderList(target, key, incoming, defaults[key], currentPath)
				continue
			}
		}
		target[key] = value
	}
}

func mergeNamedProviderList(target map[string]any, key string, incoming []any, defaultValue any, path string) {
	existing, _ := target[key].([]any)
	defaults, _ := defaultValue.([]any)
	merged := append([]any(nil), existing...)
	indices := make(map[string]int, len(merged))
	for index, value := range merged {
		if provider, ok := value.(map[string]any); ok {
			if name, ok := provider["name"].(string); ok {
				indices[name] = index
			}
		}
	}
	for _, value := range incoming {
		provider, ok := value.(map[string]any)
		if !ok {
			continue
		}
		name, ok := provider["name"].(string)
		if !ok || name == "" {
			continue
		}
		if index, exists := indices[name]; exists {
			current, ok := merged[index].(map[string]any)
			if !ok {
				current = map[string]any{}
			}
			mergeYAMLMap(current, provider, providerDefaults(defaults, name), path+"["+name+"]")
			merged[index] = current
			continue
		}
		indices[name] = len(merged)
		merged = append(merged, cloneYAMLMap(provider))
	}
	target[key] = merged
}

func mapAtPath(values map[string]any, path []string) (any, bool) {
	var current any = values
	for _, key := range path {
		object, ok := current.(map[string]any)
		if !ok {
			return nil, false
		}
		current, ok = object[key]
		if !ok {
			return nil, false
		}
	}
	return current, true
}

func setAtPath(values map[string]any, path []string, value any) {
	current := values
	for _, key := range path[:len(path)-1] {
		next, ok := current[key].(map[string]any)
		if !ok {
			next = map[string]any{}
			current[key] = next
		}
		current = next
	}
	current[path[len(path)-1]] = value
}

func removeAtPath(values map[string]any, path []string) {
	if len(path) == 0 {
		return
	}
	current := values
	for _, key := range path[:len(path)-1] {
		next, ok := current[key].(map[string]any)
		if !ok {
			return
		}
		current = next
	}
	delete(current, path[len(path)-1])
}

func cloneYAMLValue(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		return cloneYAMLMap(typed)
	case []any:
		cloned := make([]any, len(typed))
		for index, child := range typed {
			cloned[index] = cloneYAMLValue(child)
		}
		return cloned
	default:
		return typed
	}
}

func pathExists(values map[string]any, path ...string) bool {
	_, exists := mapAtPath(values, path)
	return exists
}

func mergeLegacyMap(target, source map[string]any) {
	for key, value := range source {
		if sourceMap, ok := value.(map[string]any); ok {
			targetMap, targetIsMap := target[key].(map[string]any)
			if !targetIsMap {
				if _, exists := target[key]; exists {
					continue
				}
				targetMap = map[string]any{}
				target[key] = targetMap
			}
			mergeLegacyMap(targetMap, sourceMap)
			continue
		}
		if _, exists := target[key]; !exists {
			target[key] = cloneYAMLValue(value)
		}
	}
}

func firstOverlayValue(overlays []map[string]any, path []string) any {
	for index := len(overlays) - 1; index >= 0; index-- {
		overlay := overlays[index]
		if value, exists := mapAtPath(overlay, path); exists {
			return value
		}
	}
	return nil
}

func conflictingLegacyDNSProviders(overlays []map[string]any) bool {
	canonicalPath := []string{"server", "ssl", "letsencrypt", "dns_provider"}
	for _, overlay := range overlays {
		if pathExists(overlay, canonicalPath...) {
			return false
		}
	}
	dns01Path := []string{"server", "ssl", "dns01", "provider"}
	letsencryptPath := []string{"server", "ssl", "letsencrypt", "provider"}
	if !pathExistsInOverlays(overlays, dns01Path) || !pathExistsInOverlays(overlays, letsencryptPath) {
		return false
	}
	return !reflect.DeepEqual(firstOverlayValue(overlays, dns01Path), firstOverlayValue(overlays, letsencryptPath))
}

func pathExistsInOverlays(overlays []map[string]any, path []string) bool {
	for _, overlay := range overlays {
		if pathExists(overlay, path...) {
			return true
		}
	}
	return false
}

func encryptLegacyDNSCredentialsForFile(secrets map[string]any, keySources []map[string]any) error {
	credentialPath := []string{"server", "ssl", "letsencrypt", "dns_credentials"}
	rawCredentials, exists := mapAtPath(secrets, credentialPath)
	if !exists {
		return nil
	}
	credentials, ok := rawCredentials.(map[string]any)
	if !ok {
		return errors.New("DNS credentials must be a flat map")
	}
	encodedKey, _ := yamlPath(secrets, "server", "security", "encryption_key").(string)
	if encodedKey == "" {
		for _, source := range keySources {
			if candidate, ok := yamlPath(source, "server", "security", "encryption_key").(string); ok && candidate != "" {
				encodedKey = candidate
				break
			}
		}
	}
	key, err := base64.StdEncoding.DecodeString(encodedKey)
	if err != nil || len(key) != 32 {
		return errors.New("DNS credentials require the server encryption key")
	}
	encrypted := make(map[string]any, len(credentials))
	for name, rawValue := range credentials {
		value, ok := rawValue.(string)
		if !ok || value == "" {
			return errors.New("DNS credential value is invalid")
		}
		if strings.HasPrefix(value, "enc:v1:") {
			if _, err := decryptSecretValue(key, value); err != nil {
				return errors.New("DNS credential cannot be decrypted")
			}
			encrypted[name] = value
			continue
		}
		value, err = encryptSecretValue(key, value)
		if err != nil {
			return err
		}
		encrypted[name] = value
	}
	setAtPath(secrets, credentialPath, encrypted)
	return nil
}

func migrateLegacyKeys(values map[string]any, additionalValues ...map[string]any) bool {
	changed, _ := migrateLegacyKeysWithPrecedence(values, nil, nil, additionalValues...)
	return changed
}

func migrateLegacyKeysWithPrecedence(values map[string]any, higherPrecedence, lowerPrecedence []map[string]any, additionalValues ...map[string]any) (bool, bool) {
	return migrateLegacyKeysWithDNSConflict(values, higherPrecedence, lowerPrecedence, false, additionalValues...)
}

func migrateLegacyKeysWithDNSConflict(values map[string]any, higherPrecedence, lowerPrecedence []map[string]any, preserveProviderConflict bool, additionalValues ...map[string]any) (bool, bool) {
	changed := false
	degraded := false
	existsIn := func(overlays []map[string]any, path []string) bool {
		for _, overlay := range overlays {
			if pathExists(overlay, path...) {
				return true
			}
		}
		return false
	}
	move := func(oldPath, newPath []string, onlyIfEmpty bool) {
		oldValue, exists := mapAtPath(values, oldPath)
		if !exists {
			return
		}
		if existsIn(higherPrecedence, newPath) {
			return
		}
		newValue, destinationExists := mapAtPath(values, newPath)
		lowerDestinationExists := existsIn(lowerPrecedence, newPath)
		if !destinationExists && lowerDestinationExists {
			lowerValue := firstOverlayValue(lowerPrecedence, newPath)
			if onlyIfEmpty && (lowerValue == nil || lowerValue == "") {
				setAtPath(values, newPath, cloneYAMLValue(oldValue))
			} else {
				removeAtPath(values, oldPath)
			}
			changed = true
			return
		}
		if !destinationExists || (onlyIfEmpty && (newValue == nil || newValue == "")) {
			setAtPath(values, newPath, cloneYAMLValue(oldValue))
		}
		removeAtPath(values, oldPath)
		changed = true
	}
	remove := func(path ...string) {
		if pathExists(values, path...) {
			removeAtPath(values, path)
			changed = true
		}
	}
	moveSection := func(oldPath, newPath []string) {
		oldValue, exists := mapAtPath(values, oldPath)
		if !exists {
			return
		}
		if existsIn(higherPrecedence, newPath) {
			return
		}
		legacy, legacyIsMap := oldValue.(map[string]any)
		if legacyIsMap {
			current, exists := mapAtPath(values, newPath)
			if !exists && existsIn(lowerPrecedence, newPath) {
				lowerValue := firstOverlayValue(lowerPrecedence, newPath)
				currentMap, isMap := cloneYAMLValue(lowerValue).(map[string]any)
				if !isMap {
					removeAtPath(values, oldPath)
					changed = true
					return
				}
				mergeLegacyMap(currentMap, legacy)
				setAtPath(values, newPath, currentMap)
				removeAtPath(values, oldPath)
				changed = true
				return
			}
			if !exists {
				setAtPath(values, newPath, map[string]any{})
				current = map[string]any{}
			}
			if canonical, ok := current.(map[string]any); ok {
				mergeLegacyMap(canonical, legacy)
			} else if current == nil {
				setAtPath(values, newPath, cloneYAMLValue(legacy))
			}
		} else if !pathExists(values, newPath...) {
			if existsIn(lowerPrecedence, newPath) {
				removeAtPath(values, oldPath)
				changed = true
				return
			}
			setAtPath(values, newPath, cloneYAMLValue(oldValue))
		}
		removeAtPath(values, oldPath)
		changed = true
	}

	move([]string{"server", "web", "cookie_consent", "message"}, []string{"server", "privacy", "consent", "message"}, false)
	move([]string{"server", "web", "cookie_consent", "policy_url"}, []string{"server", "privacy", "consent", "policy", "url"}, false)
	remove("server", "web", "cookie_consent", "enabled")
	if consentValue, exists := mapAtPath(values, []string{"server", "web", "cookie_consent"}); exists {
		consent, ok := consentValue.(map[string]any)
		if ok {
			unknown := make([]string, 0, len(consent))
			for key := range consent {
				if key != "message" && key != "policy_url" && key != "enabled" {
					unknown = append(unknown, key)
				}
			}
			sort.Strings(unknown)
			for _, key := range unknown {
				log.Printf("WARN: unknown legacy key server.web.cookie_consent.%s ignored and retained", key)
			}
			if len(unknown) > 0 {
				retained, _ := mapAtPath(values, []string{"web", "cookie_consent"})
				retainedMap, _ := retained.(map[string]any)
				if retainedMap == nil {
					retainedMap = make(map[string]any)
				}
				for _, key := range unknown {
					retainedMap[key] = cloneYAMLValue(consent[key])
				}
				setAtPath(values, []string{"web", "cookie_consent"}, retainedMap)
			}
			remove("server", "web", "cookie_consent")
		}
	}
	move([]string{"server", "logging", "access_format"}, []string{"server", "logs", "access", "format"}, false)
	move([]string{"server", "logging", "level"}, []string{"server", "logs", "level"}, false)
	for _, kind := range []string{"access", "server", "error", "audit", "security", "debug"} {
		for _, field := range []string{"filename", "format", "rotate", "keep"} {
			move([]string{"server", "logging", kind, field}, []string{"server", "logs", kind, field}, false)
		}
		kindPath := []string{"server", "logging", kind}
		if kindValue, exists := mapAtPath(values, kindPath); exists {
			legacyKind, ok := kindValue.(map[string]any)
			if !ok {
				continue
			}
			unknown := make([]string, 0, len(legacyKind))
			for key := range legacyKind {
				unknown = append(unknown, key)
			}
			sort.Strings(unknown)
			for _, key := range unknown {
				log.Printf("WARN: unknown legacy key server.logging.%s.%s ignored and retained", kind, key)
			}
			if len(legacyKind) == 0 {
				remove(kindPath...)
			}
		}
	}
	if legacyLogging, ok := yamlPath(values, "server", "logging").(map[string]any); ok {
		unknown := make([]string, 0, len(legacyLogging))
		for key := range legacyLogging {
			switch key {
			case "access_format", "level", "access", "server", "error", "audit", "security", "debug":
			default:
				unknown = append(unknown, key)
			}
		}
		sort.Strings(unknown)
		for _, key := range unknown {
			log.Printf("WARN: unknown legacy key server.logging.%s ignored and retained", key)
		}
		if len(legacyLogging) == 0 {
			remove("server", "logging")
		}
	}
	if legacySchedules, ok := yamlPath(values, "server", "schedule").(map[string]any); ok {
		server, _ := values["server"].(map[string]any)
		scheduler, _ := server["scheduler"].(map[string]any)
		tasks, _ := scheduler["tasks"].(map[string]any)
		known := Default().Server.Scheduler.Tasks
		for id, schedule := range legacySchedules {
			if _, supported := known[id]; !supported {
				log.Printf("WARN: retaining unknown legacy scheduler task %q in server.yml.bak", id)
				continue
			}
			text, ok := schedule.(string)
			if !ok || strings.TrimSpace(text) == "" {
				log.Printf("WARN: retaining malformed legacy scheduler task %q in server.yml.bak", id)
				continue
			}
			canonicalSchedulePath := []string{"server", "scheduler", "tasks", id, "schedule"}
			if existsIn(higherPrecedence, canonicalSchedulePath) {
				continue
			}
			if existsIn(lowerPrecedence, canonicalSchedulePath) {
				delete(legacySchedules, id)
				changed = true
				continue
			}
			if tasks == nil {
				tasks = map[string]any{}
				if scheduler == nil {
					scheduler = map[string]any{}
					server["scheduler"] = scheduler
				}
				scheduler["tasks"] = tasks
			}
			current, _ := tasks[id].(map[string]any)
			if current == nil {
				current = map[string]any{}
				tasks[id] = current
			}
			if _, exists := current["schedule"]; !exists {
				current["schedule"] = text
			}
			delete(legacySchedules, id)
			changed = true
		}
		if len(legacySchedules) == 0 {
			remove("server", "schedule")
		}
	}
	move([]string{"server", "security_headers", "hsts"}, []string{"web", "hsts", "enabled"}, false)
	move([]string{"server", "security_headers", "hsts_max_age"}, []string{"web", "hsts", "max_age_seconds"}, false)
	if legacyHeaders, ok := yamlPath(values, "server", "security_headers").(map[string]any); ok {
		for key := range legacyHeaders {
			if key != "hsts" && key != "hsts_max_age" {
				delete(legacyHeaders, key)
				changed = true
			}
		}
		if len(legacyHeaders) == 0 {
			remove("server", "security_headers")
		}
	}
	moveSection([]string{"server", "security", "hsts"}, []string{"web", "hsts"})
	moveSection([]string{"server", "security", "nel"}, []string{"web", "headers", "nel"})
	moveSection([]string{"server", "security", "headers", "clear_site_data"}, []string{"web", "headers", "clear_site_data"})
	if legacyHeaders, ok := yamlPath(values, "server", "security", "headers").(map[string]any); ok {
		for key := range legacyHeaders {
			if key != "clear_site_data" {
				delete(legacyHeaders, key)
				changed = true
			}
		}
		if len(legacyHeaders) == 0 {
			remove("server", "security", "headers")
		}
	}
	moveSection([]string{"server", "security", "csrf"}, []string{"server", "csrf"})
	moveSection([]string{"web", "csrf"}, []string{"server", "csrf"})
	moveSection([]string{"server", "web"}, []string{"web"})
	if database, ok := values["database"].(map[string]any); ok {
		legacyDatabase := cloneYAMLMap(database)
		if primary, ok := database["primary"].(map[string]any); ok {
			legacyDatabase = cloneYAMLMap(primary)
			mergeLegacyMap(legacyDatabase, database)
			delete(legacyDatabase, "primary")
		}
		if _, hasDriver := legacyDatabase["driver"]; hasDriver {
			if _, hasType := legacyDatabase["type"]; hasType {
				if !existsIn(higherPrecedence, []string{"server", "database", "driver"}) {
					delete(database, "type")
					if primary, ok := database["primary"].(map[string]any); ok {
						delete(primary, "type")
					}
					changed = true
				}
				delete(legacyDatabase, "type")
			}
		}
		for key, value := range legacyDatabase {
			destination := key
			if key == "type" {
				destination = "driver"
			}
			destinationPath := []string{"server", "database", destination}
			if existsIn(higherPrecedence, destinationPath) {
				continue
			}
			if pathExists(values, destinationPath...) || existsIn(lowerPrecedence, destinationPath) {
				delete(database, key)
				if primary, ok := database["primary"].(map[string]any); ok {
					delete(primary, key)
				}
				changed = true
				continue
			}
			setAtPath(values, destinationPath, cloneYAMLValue(value))
			delete(database, key)
			if primary, ok := database["primary"].(map[string]any); ok {
				delete(primary, key)
			}
			changed = true
		}
		if primary, ok := database["primary"].(map[string]any); ok && len(primary) == 0 {
			delete(database, "primary")
			changed = true
		}
		if len(database) == 0 {
			delete(values, "database")
			changed = true
		}
	}
	move([]string{"server", "title"}, []string{"server", "branding", "title"}, false)
	move([]string{"server", "description"}, []string{"server", "branding", "description"}, false)
	move([]string{"server", "seo", "default_title"}, []string{"server", "branding", "title"}, true)
	move([]string{"server", "seo", "default_description"}, []string{"server", "branding", "description"}, true)
	move([]string{"server", "seo", "opengraph", "image"}, []string{"server", "seo", "og_image"}, true)
	remove("server", "seo", "opengraph", "description")
	move([]string{"server", "seo", "twitter", "site"}, []string{"server", "seo", "twitter_handle"}, true)
	remove("server", "seo", "enabled")
	remove("server", "seo", "sitemap", "enabled")
	remove("server", "seo", "feed", "enabled")
	if seo, ok := yamlPath(values, "server", "seo").(map[string]any); ok {
		known := map[string]bool{
			"keywords": true, "author": true, "og_image": true, "twitter_handle": true,
			"title_separator": true, "meta_tags": true, "canonical": true, "noindex": true,
			"opengraph": true, "twitter": true, "default_title": true, "default_description": true,
			"enabled": true, "sitemap": true, "feed": true,
		}
		unknown := make([]string, 0, len(seo))
		for key := range seo {
			if !known[key] {
				unknown = append(unknown, key)
			}
		}
		sort.Strings(unknown)
		for _, key := range unknown {
			log.Printf("WARN: unknown legacy key server.seo.%s ignored and retained", key)
		}
		for name, allowed := range map[string]map[string]bool{
			"opengraph": {"image": true, "description": true, "enabled": true, "type": true, "site_name": true},
			"twitter":   {"site": true, "enabled": true, "card": true, "creator": true},
		} {
			if section, ok := seo[name].(map[string]any); ok {
				keys := make([]string, 0, len(section))
				for key := range section {
					if !allowed[key] {
						keys = append(keys, key)
					}
				}
				sort.Strings(keys)
				for _, key := range keys {
					log.Printf("WARN: unknown legacy key server.seo.%s.%s ignored and retained", name, key)
				}
			}
		}
	}
	move([]string{"server", "branding", "logo_url"}, []string{"server", "branding", "logo"}, false)
	move([]string{"server", "branding", "favicon_url"}, []string{"server", "branding", "favicon"}, false)
	move([]string{"server", "branding", "primary_color"}, []string{"web", "ui", "accent"}, false)
	if footer, ok := mapAtPath(values, []string{"server", "branding", "footer_text"}); ok {
		if text, ok := footer.(string); ok {
			newPath := []string{"server", "branding", "content", "footer"}
			if !existsIn(higherPrecedence, newPath) && !pathExists(values, newPath...) && !existsIn(lowerPrecedence, newPath) {
				setAtPath(values, newPath, map[string]any{"format": "html", "body": "<p>" + html.EscapeString(text) + "</p>"})
			}
			if !existsIn(higherPrecedence, newPath) {
				remove("server", "branding", "footer_text")
			}
		}
	}
	remove("server", "branding", "theme_color")
	remove("server", "branding", "source_code_url")
	move([]string{"web", "favicon_url"}, []string{"server", "branding", "favicon"}, false)
	move([]string{"web", "ui", "favicon"}, []string{"server", "branding", "favicon"}, false)
	move([]string{"web", "ui", "logo"}, []string{"server", "branding", "logo"}, false)
	if content, ok := mapAtPath(values, []string{"web", "footer", "custom_html"}); ok {
		newPath := []string{"server", "branding", "content", "footer"}
		if !existsIn(higherPrecedence, newPath) && !pathExists(values, newPath...) && !existsIn(lowerPrecedence, newPath) {
			setAtPath(values, newPath, map[string]any{"format": "html", "body": content})
		}
		if !existsIn(higherPrecedence, newPath) {
			remove("web", "footer", "custom_html")
		}
	}
	for _, page := range []string{"about", "privacy", "terms"} {
		oldPath := []string{"server", "pages", page, "content"}
		if content, ok := mapAtPath(values, oldPath); ok {
			newPath := []string{"server", "branding", "content", page}
			if existsIn(higherPrecedence, newPath) {
				continue
			}
			if !pathExists(values, newPath...) && !existsIn(lowerPrecedence, newPath) {
				setAtPath(values, newPath, map[string]any{"format": "md", "body": content})
			}
			removeAtPath(values, oldPath)
			changed = true
		}
	}
	move([]string{"server", "admin", "email"}, []string{"server", "contact", "admin", "email"}, false)
	move([]string{"server", "admin", "path"}, []string{"server", "admin_path"}, false)
	for _, key := range []string{"password", "token", "username", "two_factor"} {
		remove("server", "admin", key)
	}
	if admin, ok := yamlPath(values, "server", "admin").(map[string]any); ok {
		unknown := make([]string, 0, len(admin))
		for key := range admin {
			if key != "email" && key != "path" {
				unknown = append(unknown, key)
			}
		}
		sort.Strings(unknown)
		for _, key := range unknown {
			log.Printf("WARN: unknown legacy key server.admin.%s ignored and retained", key)
		}
	}
	httpsPortPath := []string{"server", "https_port"}
	if httpsPort, ok := mapAtPath(values, httpsPortPath); ok {
		portPath := []string{"server", "port"}
		if !existsIn(higherPrecedence, portPath) {
			portValue, hasPort := mapAtPath(values, portPath)
			if !hasPort && existsIn(lowerPrecedence, portPath) {
				portValue = firstOverlayValue(lowerPrecedence, portPath)
			}
			port := fmt.Sprint(portValue)
			if _, err := strconv.Atoi(port); err == nil {
				httpsText := fmt.Sprint(httpsPort)
				if httpsNumber, err := strconv.Atoi(httpsText); err == nil && httpsNumber > 0 {
					setAtPath(values, portPath, fmt.Sprintf("%s,%d", port, httpsNumber))
				}
			}
			remove("server", "https_port")
		}
	}

	legacyDNS01, hasDNS01 := mapAtPath(values, []string{"server", "ssl", "dns01", "provider"})
	legacyLetsEncrypt, hasLetsEncrypt := mapAtPath(values, []string{"server", "ssl", "letsencrypt", "provider"})
	providerPath := []string{"server", "ssl", "letsencrypt", "dns_provider"}
	_, hasCanonicalProvider := mapAtPath(values, providerPath)
	higherCanonicalProvider := existsIn(higherPrecedence, providerPath)
	lowerCanonicalProvider := existsIn(lowerPrecedence, providerPath)
	if (hasDNS01 || hasLetsEncrypt) && !preserveProviderConflict {
		if higherCanonicalProvider {
			// A later file already supplies the canonical value; keep this source untouched.
		} else if hasCanonicalProvider || lowerCanonicalProvider {
			remove("server", "ssl", "dns01", "provider")
			remove("server", "ssl", "letsencrypt", "provider")
		} else if hasDNS01 && hasLetsEncrypt && legacyDNS01 != legacyLetsEncrypt {
			log.Printf("WARN: legacy DNS provider aliases differ; preserving both values and degrading configuration health")
			degraded = true
		} else {
			provider := legacyDNS01
			if !hasDNS01 {
				provider = legacyLetsEncrypt
			}
			setAtPath(values, providerPath, provider)
			remove("server", "ssl", "dns01", "provider")
			remove("server", "ssl", "letsencrypt", "provider")
		}
	}
	dnsCredentialAliases := [][]string{{"server", "ssl", "dns01", "credentials_encrypted"}, {"server", "ssl", "letsencrypt", "credentials_encrypted"}}
	legacyCredentialValues := make([]struct {
		path  []string
		value string
	}, 0, len(dnsCredentialAliases))
	legacyCredentialMalformed := false
	for _, legacyPath := range dnsCredentialAliases {
		if raw, exists := mapAtPath(values, legacyPath); exists {
			if encrypted, ok := raw.(string); ok {
				legacyCredentialValues = append(legacyCredentialValues, struct {
					path  []string
					value string
				}{legacyPath, encrypted})
			} else {
				legacyCredentialMalformed = true
			}
		}
	}
	credentialDestination := []string{"server", "ssl", "letsencrypt", "dns_credentials"}
	if legacyCredentialMalformed {
		log.Printf("ERROR: encrypted DNS credential migration failed validation; legacy values were preserved and configuration health is degraded")
		degraded = true
	} else if len(legacyCredentialValues) > 0 && !preserveProviderConflict && !existsIn(higherPrecedence, credentialDestination) && !pathExists(values, credentialDestination...) && !existsIn(lowerPrecedence, credentialDestination) {
		provider, providerOK := mapAtPath(values, []string{"server", "ssl", "letsencrypt", "dns_provider"})
		if !providerOK {
			if providerValue, exists := firstOverlayValue(higherPrecedence, []string{"server", "ssl", "letsencrypt", "dns_provider"}), existsIn(higherPrecedence, []string{"server", "ssl", "letsencrypt", "dns_provider"}); exists {
				provider, providerOK = providerValue, true
			} else if providerValue, exists := firstOverlayValue(lowerPrecedence, []string{"server", "ssl", "letsencrypt", "dns_provider"}), existsIn(lowerPrecedence, []string{"server", "ssl", "letsencrypt", "dns_provider"}); exists {
				provider, providerOK = providerValue, true
			}
		}
		encodedKey, keyOK := yamlPath(values, "server", "security", "encryption_key").(string)
		if !keyOK {
			for _, additional := range additionalValues {
				if candidate, ok := yamlPath(additional, "server", "security", "encryption_key").(string); ok {
					encodedKey, keyOK = candidate, true
					break
				}
			}
		}
		key, keyErr := base64.StdEncoding.DecodeString(encodedKey)
		credentials, _ := mapAtPath(values, credentialDestination)
		current := map[string]any{}
		if existing, ok := credentials.(map[string]any); ok {
			current = cloneYAMLMap(existing)
		}
		converted := map[string]any{}
		valid := providerOK && strings.TrimSpace(fmt.Sprint(provider)) != "" && keyOK && keyErr == nil && len(key) == 32
		for _, legacy := range legacyCredentialValues {
			if !strings.HasPrefix(legacy.value, "enc:v1:") {
				valid = false
				break
			}
			plain, err := decryptSecretValue(key, legacy.value)
			if err != nil {
				valid = false
				break
			}
			decoded := map[string]string{}
			if err := json.Unmarshal([]byte(plain), &decoded); err != nil || len(decoded) == 0 {
				valid = false
				break
			}
			for name, value := range decoded {
				if strings.TrimSpace(name) == "" || value == "" {
					valid = false
					break
				}
				if _, exists := current[name]; exists {
					valid = false
					break
				}
				if _, exists := converted[name]; exists {
					valid = false
					break
				}
				converted[name] = value
			}
			if !valid {
				break
			}
		}
		if valid {
			for name, value := range converted {
				current[name] = value
			}
			setAtPath(values, []string{"server", "ssl", "letsencrypt", "dns_credentials"}, current)
			for _, legacy := range legacyCredentialValues {
				removeAtPath(values, legacy.path)
			}
			changed = true
		} else {
			log.Printf("ERROR: encrypted DNS credential migration failed validation; legacy values were preserved and configuration health is degraded")
			degraded = true
		}
	}
	for _, path := range [][]string{{"web", "llms", "enabled"}, {"server", "mcp"}, {"server", "rate_limit", "enabled"}, {"server", "rate_limit", "requests"}, {"server", "rate_limit", "window"}, {"server", "scheduler", "enabled"}, {"server", "maintenance_mode"}, {"server", "i18n", "auto_detect"}, {"server", "i18n", "rtl_languages"}, {"server", "i18n", "show_selector"}, {"server", "i18n", "translations_dir"}, {"server", "geoip", "enabled"}, {"server", "geoip", "dir"}, {"server", "geoip", "databases"}, {"server", "geoip", "country_mode"}, {"server", "database", "sqlite"}, {"server", "metrics", "endpoint"}, {"server", "notifications", "email_enabled"}, {"server", "notifications", "webhook_enabled"}, {"server", "secret_key"}, {"web", "permissions_policy"}, {"web", "honor_dnt"}, {"web", "robots", "ai_bots"}} {
		remove(path...)
	}
	return changed, degraded
}

func mergeConfigProviderSecrets(secrets map[string]any, path []string, values []any, field string, encrypted bool, key []byte) error {
	var stored []any
	if existing, exists := mapAtPath(secrets, path); exists {
		if entries, ok := existing.([]any); ok {
			stored = entries
		}
	}
	for _, item := range values {
		provider, ok := item.(map[string]any)
		if !ok {
			continue
		}
		name, _ := provider["name"].(string)
		secret, exists := provider[field]
		if name == "" || !exists || secret == "" {
			continue
		}
		value := secret
		if encrypted {
			plain, ok := secret.(string)
			if !ok {
				return fmt.Errorf("provider secret is invalid")
			}
			if strings.HasPrefix(plain, "enc:v1:") {
				if _, err := decryptSecretValue(key, plain); err != nil {
					return fmt.Errorf("provider secret cannot be decrypted")
				}
			} else {
				ciphertext, err := encryptSecretValue(key, plain)
				if err != nil {
					return err
				}
				value = ciphertext
			}
		}
		found := false
		for _, storedItem := range stored {
			entry, ok := storedItem.(map[string]any)
			if !ok || entry["name"] != name {
				continue
			}
			found = true
			if _, secretExists := entry[field]; !secretExists {
				entry[field] = value
			}
			break
		}
		if !found {
			stored = append(stored, map[string]any{"name": name, field: value})
		}
	}
	if len(stored) > 0 {
		setAtPath(secrets, path, stored)
	}
	return nil
}

func removeNestedProviderSecret(configuration map[string]any, path []string, field string) bool {
	value, exists := mapAtPath(configuration, path)
	providers, ok := value.([]any)
	if !exists || !ok {
		return false
	}
	changed := false
	for _, item := range providers {
		if provider, ok := item.(map[string]any); ok {
			if _, exists := provider[field]; exists {
				delete(provider, field)
				changed = true
			}
		}
	}
	return changed
}

func migrateFileSecrets(configDir string, base map[string]any, dropIns []map[string]any, dropInPaths []string, dirtyDropIns map[string]map[string]any, secrets map[string]any, original []byte) (bool, bool) {
	effective := map[string]any{}
	defaults := map[string]any{}
	if base != nil {
		mergeYAMLMap(effective, base, defaults, "")
	}
	for _, overlay := range dropIns {
		mergeYAMLMap(effective, overlay, defaults, "")
	}
	updatedSecrets := cloneYAMLMap(secrets)
	key, keyErr := encryptionKeyFromSecrets(updatedSecrets)
	keyAvailable := keyErr == nil
	if !keyAvailable {
		if encoded, ok := yamlPath(effective, "server", "security", "encryption_key").(string); ok {
			decoded, err := base64.StdEncoding.DecodeString(encoded)
			if err == nil && len(decoded) == 32 {
				key = decoded
				keyAvailable = true
				setYAMLPath(updatedSecrets, encoded, "server", "security", "encryption_key")
			}
		}
	}
	changed := false
	secretPaths := [][]string{
		{"server", "token"}, {"server", "security", "encryption_key"}, {"server", "security", "encryption_key_version"},
		{"server", "notifications", "email", "smtp", "password"}, {"server", "cache", "password"}, {"server", "builds", "egress_proxy_token"},
		{"server", "database", "password"}, {"server", "database", "token"}, {"server", "pages", "contact", "captcha_secret_key"},
		{"server", "backup", "encryption_password"}, {"data", "cve", "api_key"},
		{"server", "metrics", "auth", "tokens", "prometheus"}, {"server", "metrics", "auth", "tokens", "grafana"}, {"server", "metrics", "auth", "tokens", "loki"},
		{"server", "logs", "remote", "loki", "auth", "bearer_token"}, {"server", "logs", "remote", "loki", "auth", "username"}, {"server", "logs", "remote", "loki", "auth", "password"},
	}
	for _, path := range secretPaths {
		value, exists := mapAtPath(effective, path)
		if !exists {
			continue
		}
		if (strings.Join(path, ".") == "server.database.url" || strings.Join(path, ".") == "server.cache.url") && !cacheURLHasCredential(fmt.Sprint(value)) {
			continue
		}
		if !pathExists(updatedSecrets, path...) {
			setAtPath(updatedSecrets, path, cloneYAMLValue(value))
		}
		changed = true
	}
	for _, role := range []string{"admin", "security", "abuse", "general", "dpo"} {
		path := []string{"server", "contact", role, "webhooks"}
		if value, exists := mapAtPath(effective, path); exists {
			if !pathExists(updatedSecrets, path...) {
				setAtPath(updatedSecrets, path, cloneYAMLValue(value))
			}
			changed = true
		}
	}
	for _, urlPath := range [][]string{{"server", "database", "url"}, {"server", "cache", "url"}} {
		if value, exists := mapAtPath(effective, urlPath); exists {
			if raw, ok := value.(string); ok && cacheURLHasCredential(raw) && !pathExists(updatedSecrets, urlPath...) {
				setAtPath(updatedSecrets, urlPath, raw)
				changed = true
			}
		}
	}
	providerCases := []struct {
		path      []string
		field     string
		encrypted bool
	}{
		{[]string{"server", "auth", "ldap", "providers"}, "bind_password", false},
		{[]string{"server", "auth", "oidc", "providers"}, "client_secret", false},
		{[]string{"server", "auth", "saml", "providers"}, "sp_private_key_pem", true},
	}
	for _, item := range providerCases {
		if value, exists := mapAtPath(effective, item.path); exists {
			providers, ok := value.([]any)
			if !ok {
				continue
			}
			hasSecret := false
			for _, providerValue := range providers {
				if provider, ok := providerValue.(map[string]any); ok && provider[item.field] != nil && provider[item.field] != "" {
					hasSecret = true
					break
				}
			}
			if !hasSecret {
				continue
			}
			if item.encrypted && len(providers) > 0 && !keyAvailable {
				log.Printf("ERROR: legacy SAML private keys cannot be migrated without the installation encryption key")
				return false, false
			}
			if err := mergeConfigProviderSecrets(updatedSecrets, item.path, providers, item.field, item.encrypted, key); err != nil {
				log.Printf("ERROR: legacy provider credential migration failed")
				return false, false
			}
			changed = true
		}
	}
	credentialValue, credentialsExist := mapAtPath(effective, []string{"server", "ssl", "letsencrypt", "dns_credentials"})
	if credentials, ok := credentialValue.(map[string]any); credentialsExist && ok && len(credentials) > 0 {
		if !keyAvailable {
			log.Printf("ERROR: legacy DNS credentials cannot be migrated without the installation encryption key")
			return false, false
		}
		stored := map[string]any{}
		if currentValue, exists := mapAtPath(updatedSecrets, []string{"server", "ssl", "letsencrypt", "dns_credentials"}); exists {
			if current, ok := currentValue.(map[string]any); ok {
				stored = cloneYAMLMap(current)
			}
		}
		for name, raw := range credentials {
			plain, ok := raw.(string)
			if !ok || plain == "" {
				log.Printf("ERROR: legacy DNS credential migration failed validation")
				return false, false
			}
			if _, collision := stored[name]; collision {
				continue
			}
			if strings.HasPrefix(plain, "enc:v1:") {
				if _, err := decryptSecretValue(key, plain); err != nil {
					log.Printf("ERROR: legacy DNS credential migration could not decrypt a value")
					return false, false
				}
				stored[name] = plain
			} else {
				encrypted, err := encryptSecretValue(key, plain)
				if err != nil {
					log.Printf("ERROR: legacy DNS credential migration could not encrypt a value")
					return false, false
				}
				stored[name] = encrypted
			}
		}
		setAtPath(updatedSecrets, []string{"server", "ssl", "letsencrypt", "dns_credentials"}, stored)
		changed = true
	}
	if !changed {
		return false, false
	}
	if err := atomicConfigWrite(filepath.Join(configDir, "server.yml.bak"), original); err != nil {
		log.Printf("WARN: legacy credential migration skipped because server.yml.bak could not be written: %v", err)
		return false, false
	}
	if err := writeSecretsAtomic(filepath.Join(configDir, "secrets.yml"), updatedSecrets); err != nil {
		log.Printf("WARN: legacy credential migration could not update secrets.yml: %v", err)
		return false, false
	}
	baseChanged := false
	removePaths := append([][]string(nil), secretPaths...)
	removePaths = append(removePaths, []string{"server", "ssl", "letsencrypt", "dns_credentials"})
	for _, role := range []string{"admin", "security", "abuse", "general", "dpo"} {
		removePaths = append(removePaths, []string{"server", "contact", role, "webhooks"})
	}
	for _, path := range removePaths {
		if base != nil && pathExists(base, path...) {
			removeAtPath(base, path)
			baseChanged = true
		}
		for index, overlay := range dropIns {
			if pathExists(overlay, path...) {
				removeAtPath(overlay, path)
				if index < len(dropInPaths) {
					dirtyDropIns[dropInPaths[index]] = overlay
				}
			}
		}
	}
	for _, item := range providerCases {
		for index, overlay := range dropIns {
			if removeNestedProviderSecret(overlay, item.path, item.field) && index < len(dropInPaths) {
				dirtyDropIns[dropInPaths[index]] = overlay
			}
		}
		if base != nil && removeNestedProviderSecret(base, item.path, item.field) {
			baseChanged = true
		}
	}
	for index, overlay := range dropIns {
		for _, path := range [][]string{{"server", "database", "url"}, {"server", "cache", "url"}} {
			if value, ok := mapAtPath(overlay, path); ok {
				if raw, ok := value.(string); ok && cacheURLHasCredential(raw) {
					removeAtPath(overlay, path)
					if index < len(dropInPaths) {
						dirtyDropIns[dropInPaths[index]] = overlay
					}
				}
			}
		}
	}
	if base != nil {
		for _, path := range [][]string{{"server", "database", "url"}, {"server", "cache", "url"}} {
			if value, ok := mapAtPath(base, path); ok {
				if raw, ok := value.(string); ok && cacheURLHasCredential(raw) {
					removeAtPath(base, path)
					baseChanged = true
				}
			}
		}
	}
	return baseChanged, true
}

func atomicConfigWrite(path string, data []byte) error {
	resolved, err := resolveAtomicWritePath(path)
	if err != nil {
		return err
	}
	path = resolved
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0700); err != nil {
		return err
	}
	if err := os.Chmod(directory, 0700); err != nil {
		return err
	}
	temporary, err := os.CreateTemp(directory, ".config-migration-*")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := temporary.Write(data); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return err
	}
	if err := os.Chmod(path, 0600); err != nil {
		return err
	}
	parent, err := os.Open(directory)
	if err != nil {
		return err
	}
	syncErr := parent.Sync()
	closeErr := parent.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

func resolveAtomicWritePath(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return path, nil
		}
		return "", fmt.Errorf("inspect configuration path %s: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		return path, nil
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err == nil {
		return resolved, nil
	}
	if !os.IsNotExist(err) {
		return "", fmt.Errorf("resolve symlink %s: %w", path, err)
	}
	target, err := os.Readlink(path)
	if err != nil {
		return "", fmt.Errorf("read symlink %s: %w", path, err)
	}
	if !filepath.IsAbs(target) {
		target = filepath.Join(filepath.Dir(path), target)
	}
	target = filepath.Clean(target)
	if parent, parentErr := filepath.EvalSymlinks(filepath.Dir(target)); parentErr == nil {
		target = filepath.Join(parent, filepath.Base(target))
	}
	return target, nil
}

func preserveYAMLMapChanges(original []byte, before, after map[string]any) ([]byte, bool, error) {
	var document yaml.Node
	if err := yaml.Unmarshal(original, &document); err != nil {
		return nil, false, err
	}
	if len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
		return nil, false, errors.New("configuration root must be a YAML mapping")
	}
	changed, err := syncYAMLMapping(document.Content[0], before, after)
	if err != nil || !changed {
		return nil, changed, err
	}
	data, err := yaml.Marshal(&document)
	return data, true, err
}

func syncYAMLMapping(node *yaml.Node, before, after map[string]any) (bool, error) {
	changed := false
	for key, oldValue := range before {
		newValue, exists := after[key]
		keyIndex := -1
		for index := 0; index+1 < len(node.Content); index += 2 {
			if node.Content[index].Value == key {
				keyIndex = index
				break
			}
		}
		if !exists {
			if keyIndex >= 0 {
				node.Content = append(node.Content[:keyIndex], node.Content[keyIndex+2:]...)
				changed = true
			}
			continue
		}
		oldMap, oldIsMap := oldValue.(map[string]any)
		newMap, newIsMap := newValue.(map[string]any)
		if oldIsMap && newIsMap && keyIndex >= 0 && node.Content[keyIndex+1].Kind == yaml.MappingNode {
			nestedChanged, err := syncYAMLMapping(node.Content[keyIndex+1], oldMap, newMap)
			if err != nil {
				return false, err
			}
			changed = changed || nestedChanged
			continue
		}
		if reflect.DeepEqual(oldValue, newValue) {
			continue
		}
		encoded, err := yaml.Marshal(newValue)
		if err != nil {
			return false, err
		}
		var replacement yaml.Node
		if err := yaml.Unmarshal(encoded, &replacement); err != nil {
			return false, err
		}
		if len(replacement.Content) == 0 {
			return false, errors.New("unable to encode changed configuration value")
		}
		newNode := replacement.Content[0]
		if keyIndex < 0 {
			keyNode := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}
			node.Content = append(node.Content, keyNode, newNode)
		} else {
			oldNode := node.Content[keyIndex+1]
			newNode.HeadComment, newNode.LineComment, newNode.FootComment = oldNode.HeadComment, oldNode.LineComment, oldNode.FootComment
			node.Content[keyIndex+1] = newNode
		}
		changed = true
	}
	for key, value := range after {
		if _, existed := before[key]; existed {
			continue
		}
		encoded, err := yaml.Marshal(value)
		if err != nil {
			return false, err
		}
		var replacement yaml.Node
		if err := yaml.Unmarshal(encoded, &replacement); err != nil {
			return false, err
		}
		if len(replacement.Content) == 0 {
			return false, errors.New("unable to encode added configuration value")
		}
		node.Content = append(node.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, replacement.Content[0])
		changed = true
	}
	return changed, nil
}

func persistConfigMigration(path string, original []byte, before, after map[string]any) error {
	updated, changed, err := preserveYAMLMapChanges(original, before, after)
	if err != nil || !changed {
		return err
	}
	if err := atomicConfigWrite(path+".bak", original); err != nil {
		return fmt.Errorf("write migration backup: %w", err)
	}
	if err := atomicConfigWrite(path, updated); err != nil {
		return fmt.Errorf("write migrated configuration: %w", err)
	}
	return nil
}

func providerDefaults(values []any, name string) map[string]any {
	for _, value := range values {
		if provider, ok := value.(map[string]any); ok && provider["name"] == name {
			return provider
		}
	}
	return nil
}

// Load reads configuration from file, merging with defaults
func Load(path string) (*Config, error) {
	cfg := Default()
	cfg.Runtime.ConfigDir = filepath.Dir(path)
	dropInDir, dropInErr := configDropInDir(filepath.Dir(path))
	if dropInErr != nil {
		return nil, dropInErr
	}
	cfg.Runtime.ConfigWarnings = &sync.Map{}
	invalidConfigKeys := make(map[string]string)
	invalidConfigLines := make(map[string]int)
	duplicateConfigKeys := make(map[string]ConfigSource)
	unknownConfigKeys := make(map[string]struct{})
	collectInvalidConfigKey := func(file, key string) {
		invalidConfigKeys[key] = file
	}
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		legacyPath := strings.TrimSuffix(path, filepath.Ext(path)) + ".yaml"
		if legacyInfo, legacyErr := os.Lstat(legacyPath); legacyErr == nil {
			if !legacyInfo.Mode().IsRegular() {
				return nil, fmt.Errorf("legacy config path is not a regular file: %s", legacyPath)
			}
			if err := os.Chmod(legacyPath, 0600); err != nil {
				return nil, fmt.Errorf("secure legacy config file: %w", err)
			}
			if err := os.Rename(legacyPath, path); err != nil {
				return nil, fmt.Errorf("migrate legacy config file: %w", err)
			}
			info, err = os.Lstat(path)
		} else if !os.IsNotExist(legacyErr) {
			return nil, fmt.Errorf("inspect legacy config file: %w", legacyErr)
		}
	}
	if err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("failed to inspect config file: %w", err)
	}
	configExists := err == nil
	if err == nil && !info.Mode().IsRegular() {
		return nil, fmt.Errorf("config path is not a regular file: %s", path)
	}
	configDir := filepath.Dir(path)
	if _, err := os.Stat(configDir); err == nil {
		if err := os.Chmod(configDir, 0700); err != nil {
			info, statErr := os.Stat(configDir)
			if statErr != nil || info.Mode().Perm()&0022 != 0 {
				return nil, fmt.Errorf("failed to secure config directory: %w", err)
			}
			warnConfigOnce("readonly-config-dir:"+configDir, "WARN: using read-only configuration directory %s without changing permissions", configDir)
		}
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("failed to secure config directory: %w", err)
	}
	defaultsYAML, err := yaml.Marshal(cfg)
	if err != nil {
		return nil, fmt.Errorf("failed to prepare default config: %w", err)
	}
	var defaults map[string]any
	if err := yaml.Unmarshal(defaultsYAML, &defaults); err != nil {
		return nil, fmt.Errorf("failed to decode default config: %w", err)
	}
	merged := cloneYAMLMap(defaults)
	var data []byte
	var base map[string]any
	if configExists {
		if err := os.Chmod(path, 0600); err != nil {
			info, statErr := os.Stat(path)
			if statErr != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 {
				return nil, fmt.Errorf("failed to secure config file: %w", err)
			}
			warnConfigOnce("readonly-config-file:"+path, "WARN: using read-only configuration file %s without changing permissions", path)
		}
		data, err = os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("failed to read config: %w", err)
		}
		parsedBase, duplicates, parseErr := parseConfigFileDetailed(path, data, defaults)
		for _, duplicate := range duplicates {
			duplicateConfigKeys[duplicate.path] = ConfigSource{File: path, Line: duplicate.line}
			invalidConfigLines[duplicate.path] = duplicate.line
			removeConfigMapPath(parsedBase, strings.Split(duplicate.path, "."))
		}
		if parseErr != nil {
			log.Printf("WARN: ignoring invalid config file %s: %v", path, parseErr)
		} else {
			base = parsedBase
			sanitizeConfigOverlay(base, defaults, reflect.TypeOf(Config{}), func(key string) {
				invalidConfigKeys[key] = path
				invalidConfigLines[key] = sourceLineForPath(yamlSourceLines(data), key)
			})
			normalizeSchedulerConfigOverlay(base, func(key string) { collectInvalidConfigKey(path, key) })
			mergeYAMLMap(merged, base, defaults, "")
		}
	}
	dropIns, err := readConfigDropIns(dropInDir)
	if err != nil {
		return nil, err
	}
	parsedDropIns := make([]map[string]any, 0, len(dropIns))
	dropInPaths := make([]string, 0, len(dropIns))
	dirtyDropIns := map[string]map[string]any{}
	for _, dropIn := range dropIns {
		overlay, duplicates, parseErr := parseConfigFileDetailed(dropIn.path, dropIn.data, defaults)
		for _, duplicate := range duplicates {
			duplicateConfigKeys[duplicate.path] = ConfigSource{File: dropIn.path, Line: duplicate.line}
			invalidConfigLines[duplicate.path] = duplicate.line
			removeConfigMapPath(overlay, strings.Split(duplicate.path, "."))
		}
		if parseErr != nil {
			log.Printf("WARN: ignoring invalid config drop-in %s: %v", dropIn.path, parseErr)
			continue
		}
		sanitizeConfigOverlay(overlay, defaults, reflect.TypeOf(Config{}), func(key string) {
			invalidConfigKeys[key] = dropIn.path
			invalidConfigLines[key] = sourceLineForPath(yamlSourceLines(dropIn.data), key)
		})
		normalizeSchedulerConfigOverlay(overlay, func(key string) { collectInvalidConfigKey(dropIn.path, key) })
		parsedDropIns = append(parsedDropIns, overlay)
		dropInPaths = append(dropInPaths, dropIn.path)
		mergeYAMLMap(merged, overlay, defaults, "")
	}
	baseBeforeMigration := cloneYAMLMap(base)
	dropInsBeforeMigration := make([]map[string]any, len(parsedDropIns))
	for index, overlay := range parsedDropIns {
		dropInsBeforeMigration[index] = cloneYAMLMap(overlay)
	}
	secretsPath := filepath.Join(configDir, "secrets.yml")
	secretsOverlay := map[string]any{}
	secretsUsable := true
	if secretsInfo, err := os.Lstat(secretsPath); err == nil {
		if !secretsInfo.Mode().IsRegular() {
			return nil, fmt.Errorf("secrets file is not a regular file: %s", secretsPath)
		}
		if chmodErr := os.Chmod(secretsPath, 0600); chmodErr != nil {
			info, statErr := os.Stat(secretsPath)
			if statErr != nil || info.Mode().Perm()&0022 != 0 {
				return nil, fmt.Errorf("unable to secure secrets file %s: %w", secretsPath, chmodErr)
			}
			warnConfigOnce("readonly-secrets-file:"+secretsPath, "WARN: using read-only secrets file %s without changing permissions", secretsPath)
		}
		secretData, readErr := os.ReadFile(secretsPath)
		if readErr != nil {
			return nil, fmt.Errorf("read secrets file %s: %w", secretsPath, readErr)
		}
		overlay, duplicates, parseErr := parseConfigFileDetailed(secretsPath, secretData, defaults)
		for _, duplicate := range duplicates {
			duplicateConfigKeys[duplicate.path] = ConfigSource{File: secretsPath, Line: duplicate.line}
			invalidConfigLines[duplicate.path] = duplicate.line
			removeConfigMapPath(overlay, strings.Split(duplicate.path, "."))
		}
		if parseErr != nil {
			log.Printf("WARN: ignoring invalid secrets file %s: %v", secretsPath, parseErr)
			secretsUsable = false
		} else {
			secretsOverlay = overlay
			sanitizeConfigOverlay(secretsOverlay, defaults, reflect.TypeOf(Config{}), func(key string) {
				invalidConfigKeys[key] = secretsPath
				invalidConfigLines[key] = sourceLineForPath(yamlSourceLines(secretData), key)
			})
			normalizeSchedulerConfigOverlay(overlay, func(key string) { collectInvalidConfigKey(secretsPath, key) })
			mergeYAMLMap(merged, secretsOverlay, defaults, "")
		}
	} else if os.IsNotExist(err) {
		configFileParseErrors.Delete(filepath.Clean(secretsPath))
	} else {
		log.Printf("WARN: unable to inspect secrets file %s: %v", secretsPath, err)
		secretsUsable = false
	}
	migrationSources := make([]map[string]any, 0, len(parsedDropIns)+2)
	if base != nil {
		migrationSources = append(migrationSources, base)
	}
	migrationSources = append(migrationSources, parsedDropIns...)
	migrationSources = append(migrationSources, secretsOverlay)
	preserveProviderConflict := conflictingLegacyDNSProviders(migrationSources)
	if preserveProviderConflict {
		log.Printf("WARN: legacy DNS provider aliases differ; preserving both values and degrading configuration health")
	}
	keySources := []map[string]any{secretsOverlay}
	for index := len(parsedDropIns) - 1; index >= 0; index-- {
		keySources = append(keySources, parsedDropIns[index])
	}
	if base != nil {
		keySources = append(keySources, base)
	}
	higherThanBase := append(append([]map[string]any(nil), parsedDropIns...), secretsOverlay)
	baseLegacyChanged, baseDegraded := migrateLegacyKeysWithDNSConflict(base, higherThanBase, nil, preserveProviderConflict, keySources...)
	configDegraded := preserveProviderConflict || baseDegraded
	for index, overlay := range parsedDropIns {
		higher := append(append([]map[string]any(nil), parsedDropIns[index+1:]...), secretsOverlay)
		lower := make([]map[string]any, 0, index+1)
		if base != nil {
			lower = append(lower, base)
		}
		for lowerIndex := 0; lowerIndex < index; lowerIndex++ {
			lower = append(lower, parsedDropIns[lowerIndex])
		}
		changed, degraded := migrateLegacyKeysWithDNSConflict(overlay, higher, lower, preserveProviderConflict, keySources...)
		configDegraded = configDegraded || degraded
		if changed && index < len(dropInPaths) {
			dirtyDropIns[dropInPaths[index]] = overlay
		}
	}
	lowerThanSecrets := make([]map[string]any, 0, len(parsedDropIns)+1)
	if base != nil {
		lowerThanSecrets = append(lowerThanSecrets, base)
	}
	lowerThanSecrets = append(lowerThanSecrets, parsedDropIns...)
	secretsLegacyChanged, secretsDegraded := false, false
	if secretsUsable && len(secretsOverlay) != 0 {
		secretsLegacyChanged, secretsDegraded = migrateLegacyKeysWithDNSConflict(secretsOverlay, nil, lowerThanSecrets, preserveProviderConflict, keySources...)
	}
	configDegraded = configDegraded || secretsDegraded
	secretsMigrationPersistable := true
	if secretsLegacyChanged {
		if err := encryptLegacyDNSCredentialsForFile(secretsOverlay, keySources); err != nil {
			log.Printf("ERROR: legacy DNS credentials in secrets.yml could not be safely migrated; configuration health is degraded")
			configDegraded = true
			secretsMigrationPersistable = false
		}
	}
	if baseLegacyChanged || len(dirtyDropIns) > 0 || secretsLegacyChanged {
		merged = cloneYAMLMap(defaults)
		if base != nil {
			mergeYAMLMap(merged, base, defaults, "")
		}
		for _, overlay := range parsedDropIns {
			mergeYAMLMap(merged, overlay, defaults, "")
		}
		mergeYAMLMap(merged, secretsOverlay, defaults, "")
	}
	if secretsLegacyChanged && secretsMigrationPersistable {
		if err := writeSecretsAtomic(secretsPath, secretsOverlay); err != nil {
			log.Printf("WARN: legacy keys in secrets.yml could not be migrated; keeping the merged configuration active: %v", err)
			configDegraded = true
		}
	}
	secretBaseChanged := false
	if base != nil && secretsUsable {
		secretBaseChanged, _ = migrateFileSecrets(configDir, base, parsedDropIns, dropInPaths, dirtyDropIns, secretsOverlay, data)
		baseLegacyChanged = baseLegacyChanged || secretBaseChanged
	}
	if base != nil && !reflect.DeepEqual(baseBeforeMigration, base) {
		if err := persistConfigMigration(path, data, baseBeforeMigration, base); err != nil {
			log.Printf("WARN: configuration migration could not update %s: %v", path, err)
		}
	}
	for index, overlay := range parsedDropIns {
		if !reflect.DeepEqual(dropInsBeforeMigration[index], overlay) {
			if err := persistConfigMigration(dropInPaths[index], dropIns[index].data, dropInsBeforeMigration[index], overlay); err != nil {
				log.Printf("WARN: configuration migration could not update %s: %v", dropInPaths[index], err)
			}
		}
	}
	if baseLegacyChanged || len(dirtyDropIns) > 0 || secretsLegacyChanged || secretBaseChanged {
		merged = cloneYAMLMap(defaults)
		if base != nil {
			mergeYAMLMap(merged, base, defaults, "")
		}
		for _, overlay := range parsedDropIns {
			mergeYAMLMap(merged, overlay, defaults, "")
		}
		mergeYAMLMap(merged, secretsOverlay, defaults, "")
	}
	generatedWebhookSecrets := []string(nil)
	if secretsUsable {
		generatedWebhookSecrets, err = ensureWebhookSecrets(configDir, merged, secretsOverlay)
		if err != nil {
			return nil, err
		}
	}
	preMigrationSources := map[string]ConfigSource{}
	if len(data) > 0 {
		migrationSources := make([]configSourceOverlay, 0, len(parsedDropIns)+2)
		if base != nil {
			migrationSources = append(migrationSources, configSourceOverlay{file: path, values: base, data: data})
		}
		for index, overlay := range parsedDropIns {
			migrationSources = append(migrationSources, configSourceOverlay{file: dropInPaths[index], values: overlay, data: dropIns[index].data})
		}
		if len(secretsOverlay) > 0 {
			migrationSources = append(migrationSources, configSourceOverlay{file: secretsPath, values: secretsOverlay})
		}
		preMigrationSources = buildConfigSourceMap(defaults, migrationSources)
	}
	normalizeConfigScalarTypes(merged, defaults, nil, reflect.TypeOf(Config{}), func(key string) { invalidConfigKeys[key] = "" })
	collectUnknownConfigKeys(merged, nil, reflect.TypeOf(Config{}), func(key string) { unknownConfigKeys[key] = struct{}{} })
	normalizeLoadedConfigMap(merged, func(key string) { invalidConfigKeys[key] = "" })
	mergedData, err := yaml.Marshal(merged)
	if err != nil {
		return nil, fmt.Errorf("failed to merge config files: %w", err)
	}

	var legacy struct {
		Server struct {
			Branding Branding `yaml:"branding"`
			SEO      SEO      `yaml:"seo"`
		} `yaml:"server"`
		Web struct {
			UI UIConfig `yaml:"ui"`
		} `yaml:"web"`
	}
	if err := yaml.Unmarshal(mergedData, &legacy); err != nil {
		return nil, fmt.Errorf("failed to parse legacy branding config: %w", err)
	}
	if err := yaml.Unmarshal(mergedData, cfg); err != nil {
		return nil, fmt.Errorf("failed to parse config: %w", err)
	}
	cfg.Runtime.LegacyAppSecrets = legacyAppSecrets(merged)
	cfg.Runtime.ConfigDegraded = configDegraded
	_, secretsParseFailed := configFileParseErrors.Load(filepath.Clean(secretsPath))
	cfg.Runtime.SecretsUnreadable = !secretsUsable || secretsParseFailed
	cfg.Runtime.GeneratedWebhookSecrets = generatedWebhookSecrets
	if color := strings.TrimSpace(os.Getenv("CASSPEED_OUTPUT_COLOR")); color != "" {
		cfg.Output.Color = color
	}
	if emoji, exists := os.LookupEnv("CASSPEED_OUTPUT_EMOJI"); exists && strings.TrimSpace(emoji) != "" {
		lowerPriority := false
		if cfg.Output.Emoji != nil {
			lowerPriority = *cfg.Output.Emoji
		}
		parsed := ParseBoolOrDefault("CASSPEED_OUTPUT_EMOJI", emoji, lowerPriority)
		cfg.Output.Emoji = &parsed
	}
	if legacy.Server.Branding.Title != "" || legacy.Server.Branding.Tagline != "" || legacy.Server.Branding.Description != "" || legacy.Server.Branding.Logo != "" || legacy.Server.Branding.Favicon != "" || legacy.Server.Branding.Theme != "" || legacy.Server.Branding.AccentColor != "" {
		cfg.Server.Branding = legacy.Server.Branding
		cfg.Server.SEO = legacy.Server.SEO
	}
	if legacy.Web.UI.Theme != "" || legacy.Web.UI.Accent != "" {
		cfg.Web.UI = legacy.Web.UI
	} else if legacy.Server.Branding.Theme != "" || legacy.Server.Branding.AccentColor != "" {
		cfg.Web.UI = UIConfig{Theme: legacy.Server.Branding.Theme, Accent: legacy.Server.Branding.AccentColor}
	}
	if err := applyI2PEnvironment(cfg); err != nil {
		return nil, err
	}
	if err := applyCacheEnvironment(cfg, configDir, !configExists); err != nil {
		return nil, err
	}
	if err := applyDatabaseEnvironment(cfg, configDir, path, !configExists); err != nil {
		return nil, err
	}
	applySMTPEnvironment(cfg)
	normalizeLoadedConfigValues(cfg, func(key string) { invalidConfigKeys[key] = "" })
	cfg.Runtime.ConfigSources = loadRuntimeConfigSources(path, defaults)
	for key, originalSource := range preMigrationSources {
		currentSource, exists := cfg.Runtime.ConfigSources[key]
		if exists && currentSource.File == originalSource.File && originalSource.Line > 0 {
			currentSource.Line = originalSource.Line
			cfg.Runtime.ConfigSources[key] = currentSource
		}
	}
	unknownKeys := make([]string, 0, len(unknownConfigKeys))
	for key := range unknownConfigKeys {
		unknownKeys = append(unknownKeys, key)
	}
	sort.Strings(unknownKeys)
	for _, key := range unknownKeys {
		source := cfg.ConfigSourceFor(key)
		root := strings.SplitN(key, ".", 2)[0]
		if source.File != "" && configYAMLChildType(reflect.TypeOf(Config{}), root) != nil {
			currentSource, hadCurrentSource := cfg.Runtime.ConfigSources[key]
			if originalSource := preMigrationSources[key]; originalSource.File != "" {
				cfg.Runtime.ConfigSources[key] = originalSource
			}
			cfg.WarnUnknownConfigKey(key)
			if hadCurrentSource {
				cfg.Runtime.ConfigSources[key] = currentSource
			}
		}
	}
	for key, source := range duplicateConfigKeys {
		invalidConfigKeys[key] = source.File
		cfg.Runtime.ConfigSources[key] = source
	}
	invalidKeys := make([]string, 0, len(invalidConfigKeys))
	for key, file := range invalidConfigKeys {
		source := cfg.ConfigSourceFor(key)
		preMigrationSource := preMigrationSources[key]
		if file == "" || source.File == file || preMigrationSource.File == file || invalidConfigLines[key] > 0 {
			invalidKeys = append(invalidKeys, key)
		}
	}
	sort.Strings(invalidKeys)
	for _, key := range invalidKeys {
		currentSource, hadCurrentSource := cfg.Runtime.ConfigSources[key]
		file := invalidConfigKeys[key]
		if file != "" {
			line := invalidConfigLines[key]
			if line == 0 && currentSource.File == file {
				line = currentSource.Line
			}
			if line == 0 && preMigrationSources[key].File == file {
				line = preMigrationSources[key].Line
			}
			cfg.Runtime.ConfigSources[key] = ConfigSource{File: file, Line: line}
		} else if preMigrationSource := preMigrationSources[key]; preMigrationSource.File != "" {
			cfg.Runtime.ConfigSources[key] = preMigrationSource
		}
		cfg.WarnInvalidConfigKey(key)
		if hadCurrentSource {
			cfg.Runtime.ConfigSources[key] = currentSource
		}
	}
	normalizeConfiguredBaseURL(&cfg.Server.BaseURL, path, cfg)

	return cfg, nil
}

func legacyAppSecrets(values map[string]any) map[string]string {
	legacyNames := map[string]string{
		"installation_secret":                  "installation_secret",
		"installation_secret_previous":         "installation_secret_previous",
		"installation_secret_previous_expires": "installation_secret_previous_until",
		"encryption_key_previous":              "encryption_key_previous",
		"encryption_key_previous_expires":      "encryption_key_previous_until",
	}
	secrets := make(map[string]string)
	for legacyName, storedName := range legacyNames {
		value, exists := mapAtPath(values, []string{"server", "security", legacyName})
		if !exists || value == nil {
			continue
		}
		text, ok := value.(string)
		if timestamp, isTimestamp := value.(time.Time); isTimestamp {
			text, ok = timestamp.UTC().Format(time.RFC3339Nano), true
		}
		if !ok || strings.TrimSpace(text) == "" {
			continue
		}
		secrets[storedName] = text
	}
	if len(secrets) == 0 {
		return nil
	}
	return secrets
}

// FinalizeLegacyAppSecrets removes imported rotation values from configuration
// only after the database has durably stored them.
func FinalizeLegacyAppSecrets(path string) error {
	configDir := filepath.Dir(path)
	paths := []string{path, filepath.Join(configDir, "secrets.yml")}
	for _, pattern := range []string{filepath.Join(configDir, "server.d", "*.yml"), filepath.Join(configDir, "server.d", "*.yaml")} {
		matches, err := filepath.Glob(pattern)
		if err != nil {
			return err
		}
		paths = append(paths, matches...)
	}
	legacyNames := []string{"installation_secret", "installation_secret_previous", "installation_secret_previous_expires", "encryption_key_previous", "encryption_key_previous_expires"}
	for _, sourcePath := range paths {
		data, err := os.ReadFile(sourcePath)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return fmt.Errorf("read config during app-secret migration: %w", err)
		}
		var values map[string]any
		if err := yaml.Unmarshal(data, &values); err != nil {
			return fmt.Errorf("parse config during app-secret migration: %w", err)
		}
		changed := false
		for _, name := range legacyNames {
			if pathExists(values, "server", "security", name) {
				removeAtPath(values, []string{"server", "security", name})
				changed = true
			}
		}
		if !changed {
			continue
		}
		if err := atomicConfigWrite(sourcePath+".bak", data); err != nil {
			return fmt.Errorf("back up config during app-secret migration: %w", err)
		}
		updated, err := yaml.Marshal(values)
		if err != nil {
			return fmt.Errorf("encode config during app-secret migration: %w", err)
		}
		if err := atomicConfigWrite(sourcePath, updated); err != nil {
			if errors.Is(err, os.ErrPermission) {
				log.Printf("WARN: app-secret cleanup skipped for read-only configuration file %s", sourcePath)
				continue
			}
			return fmt.Errorf("remove imported app secrets from config: %w", err)
		}
	}
	return nil
}

func normalizeSchedulerConfigOverlay(configuration map[string]any, warning ...func(string)) {
	server, ok := configuration["server"].(map[string]any)
	if !ok {
		return
	}
	var warn func(string)
	if len(warning) > 0 {
		warn = warning[0]
	}
	normalizeBackupRetention(server, warn)
	scheduler, ok := server["scheduler"].(map[string]any)
	if !ok {
		return
	}
	tasks, ok := scheduler["tasks"].(map[string]any)
	if !ok {
		tasks = map[string]any{}
	}
	taskNames := []string{
		"cookie_key_rotation", "session_cleanup", "token_cleanup", "privacy_request_worker", "breach_notification_worker",
		"webhook_delivery_worker", "learned_origins_cleanup", "privacy_request_cleanup", "public_ip_refresh", "log_rotation",
		"ip_block_cleanup", "security_cleanup", "database_integrity_check", "keyserver_retry", "update_check", "backup_daily",
		"backup_hourly", "blocklist_update", "geoip_update", "cve_update", "ssl_renewal", "health_probe", "healthcheck_self",
		"saml_cert_rotation", "agent_cleanup", "agent_status", "tor_health", "i2p_health", "cluster_heartbeat", "cluster_secret_sync",
		"cluster_prune", "cluster_update_rollout",
	}
	for _, name := range taskNames {
		if direct, exists := scheduler[name]; exists {
			if _, nestedExists := tasks[name]; !nestedExists {
				tasks[name] = direct
			}
			delete(scheduler, name)
		}
	}
	if len(tasks) > 0 {
		scheduler["tasks"] = tasks
	} else {
		return
	}
	for oldName, currentName := range map[string]string{
		"backup":                    "backup_daily",
		"health_check":              "healthcheck_self",
		"saml_certificate_rotation": "saml_cert_rotation",
	} {
		legacy, exists := tasks[oldName]
		if !exists {
			continue
		}
		legacyTask, _ := legacy.(map[string]any)
		currentTask, _ := tasks[currentName].(map[string]any)
		if currentTask == nil {
			currentTask = map[string]any{}
		}
		for key, value := range legacyTask {
			if _, alreadySet := currentTask[key]; !alreadySet {
				currentTask[key] = value
			}
		}
		tasks[currentName] = currentTask
		delete(tasks, oldName)
	}
	if legacy, ok := tasks["backup_daily"].(map[string]any); ok {
		if retention, exists := legacy["retention"]; exists {
			backup, _ := server["backup"].(map[string]any)
			if backup == nil {
				backup = map[string]any{}
			}
			retentionConfig, _ := backup["retention"].(map[string]any)
			if retentionConfig == nil {
				retentionConfig = map[string]any{}
			}
			if _, alreadySet := retentionConfig["max_backups"]; !alreadySet {
				retentionConfig["max_backups"] = retention
			}
			backup["retention"] = retentionConfig
			server["backup"] = backup
			delete(legacy, "retention")
		}
	}
	for _, rawTask := range tasks {
		task, ok := rawTask.(map[string]any)
		if !ok {
			continue
		}
		for key := range task {
			switch key {
			case "enabled", "schedule", "retry_on_fail", "retry_delay", "timeout":
			default:
				delete(task, key)
			}
		}
	}
	normalizeBackupRetention(server, warn)
}

func normalizeBackupRetention(server map[string]any, warn func(string)) {
	backup, ok := server["backup"].(map[string]any)
	if !ok {
		return
	}
	retention, ok := backup["retention"].(map[string]any)
	if !ok {
		return
	}
	for _, field := range []struct {
		name     string
		minimum  int
		maximum  int
		fallback int
	}{
		{name: "max_backups", minimum: 1, maximum: 365, fallback: 1},
		{name: "keep_weekly", minimum: 0, maximum: 52},
		{name: "keep_monthly", minimum: 0, maximum: 12},
		{name: "keep_yearly", minimum: 0, maximum: 10},
	} {
		raw, exists := retention[field.name]
		if !exists {
			continue
		}
		value, valid := 0, false
		if field.minimum == 0 && isDisabledValue(fmt.Sprint(raw)) {
			valid = true
		} else {
			value, valid = backupRetentionInteger(raw)
		}
		if !valid || value < field.minimum || value > field.maximum {
			value = field.fallback
			if warn != nil {
				warn("server.backup.retention." + field.name)
			}
		}
		retention[field.name] = value
	}
	if raw, exists := retention["max_total_size"]; exists {
		value := strings.TrimSpace(fmt.Sprint(raw))
		if isDisabledValue(value) {
			value = "0"
		} else if !validBackupSizePattern.MatchString(value) {
			value = "10%"
			if warn != nil {
				warn("server.backup.retention.max_total_size")
			}
		}
		retention["max_total_size"] = value
	}
}

func backupRetentionInteger(raw any) (int, bool) {
	switch value := raw.(type) {
	case int:
		return value, true
	case int64:
		return int(value), int64(int(value)) == value
	case uint64:
		return int(value), uint64(int(value)) == value
	case float64:
		integer := int(value)
		return integer, float64(integer) == value
	case string:
		integer, err := strconv.Atoi(strings.TrimSpace(value))
		return integer, err == nil
	default:
		return 0, false
	}
}

func isDisabledValue(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "0", "false", "no", "none", "disable", "disabled", "off":
		return true
	default:
		return false
	}
}

// applyCacheEnvironment seeds CACHE_URL only when no saved URL exists. A URL
// carrying credentials is persisted in secrets.yml and loaded from there.
func applyCacheEnvironment(cfg *Config, configDir string, firstRun bool) error {
	cacheURL := strings.TrimSpace(cfg.Server.Cache.URL)
	savedCache := cfg.Server.Cache
	secretsPath := filepath.Join(configDir, "secrets.yml")
	if data, err := os.ReadFile(secretsPath); err == nil {
		var secrets struct {
			Server struct {
				Cache struct {
					URL string `yaml:"url"`
				} `yaml:"cache"`
			} `yaml:"server"`
		}
		if yaml.Unmarshal(data, &secrets) == nil && secrets.Server.Cache.URL != "" {
			cacheURL = secrets.Server.Cache.URL
			cfg.Server.Cache.URL = cacheURL
		}
	}
	if cacheURL == "" {
		if firstRun {
			cacheURL = strings.TrimSpace(os.Getenv("CACHE_URL"))
		} else if value := strings.TrimSpace(os.Getenv("CACHE_URL")); value != "" && value != cacheURL {
			warnConfigOnce("cache.url.init-only", "WARN: CACHE_URL differs from the saved cache URL; ignoring the environment value")
		}
	}
	if cacheURL != "" {
		cfg.Server.Cache.URL = cacheURL
		ignored := nonemptyEnvironmentNames("CACHE_TYPE", "CACHE_HOST", "CACHE_PORT", "CACHE_DB", "CACHE_USER", "CACHE_PASSWORD")
		if len(ignored) > 0 {
			warnConfigOnce("cache.url.fields.ignored", "WARN: CACHE_URL takes precedence; ignoring %s", strings.Join(ignored, ", "))
		}
		if firstRun {
			if cacheURLHasCredential(cacheURL) {
				if err := persistSecretCacheURL(secretsPath, cacheURL); err != nil {
					return fmt.Errorf("persist cache URL in secrets.yml: %w", err)
				}
				if err := removeSavedCacheURL(filepath.Join(configDir, "server.yml")); err != nil {
					return fmt.Errorf("remove credential-bearing cache URL from server.yml: %w", err)
				}
			} else if err := persistServerCacheSettings(filepath.Join(configDir, "server.yml"), map[string]any{"url": cacheURL}); err != nil {
				return fmt.Errorf("persist first-run cache URL: %w", err)
			}
		}
	} else if firstRun {
		cache := &cfg.Server.Cache
		cacheType := strings.ToLower(strings.TrimSpace(os.Getenv("CACHE_TYPE")))
		cacheHost := strings.TrimSpace(os.Getenv("CACHE_HOST"))
		cachePort, portErr := configuredEnvInt("CACHE_PORT", cache.Port)
		if portErr != nil || (strings.TrimSpace(os.Getenv("CACHE_PORT")) != "" && (cachePort < 1 || cachePort > 65535)) {
			return errors.New("CACHE_PORT must be between 1 and 65535")
		}
		if cachePort == 0 {
			cachePort = 6379
		}
		cacheDB, dbErr := configuredEnvInt("CACHE_DB", cache.DB)
		if dbErr != nil || cacheDB < 0 {
			return errors.New("CACHE_DB must be a non-negative integer")
		}
		cacheUser := strings.TrimSpace(os.Getenv("CACHE_USER"))
		cachePassword, passwordSet := os.LookupEnv("CACHE_PASSWORD")
		passwordSet = passwordSet && cachePassword != ""
		if cacheType == "" && cacheHost != "" {
			cacheType = "valkey"
		}
		if cacheType != "" {
			cache.Type = cacheType
		}
		if cacheHost != "" {
			if strings.HasPrefix(cacheHost, "unix://") {
				unixURL, err := cacheUnixURL(cacheHost, cacheUser, cachePassword, cacheDB)
				if err != nil {
					return fmt.Errorf("CACHE_HOST: %w", err)
				}
				cache.URL = unixURL
				cache.Host = ""
			} else {
				cache.Host = cacheHost
				cache.Port = cachePort
				cache.DB = cacheDB
				cache.Username = cacheUser
				if passwordSet {
					cache.Password = cachePassword
				}
			}
		}
		if cache.URL != "" {
			if cacheURLHasCredential(cache.URL) {
				if err := persistSecretCacheURL(secretsPath, cache.URL); err != nil {
					return fmt.Errorf("persist cache connection in secrets.yml: %w", err)
				}
			} else if err := persistServerCacheSettings(filepath.Join(configDir, "server.yml"), map[string]any{"url": cache.URL}); err != nil {
				return fmt.Errorf("persist cache connection URL: %w", err)
			}
		} else {
			cache.Port = cachePort
			cache.DB = cacheDB
			cache.Username = cacheUser
			if passwordSet {
				cache.Password = cachePassword
				if err := persistSecretConnectionValue(secretsPath, "cache", "password", cachePassword); err != nil {
					return fmt.Errorf("persist cache password in secrets.yml: %w", err)
				}
			}
			fields := map[string]any{}
			if cacheType != "" {
				fields["type"] = cacheType
			}
			if cacheHost != "" {
				fields["host"] = cacheHost
			}
			if strings.TrimSpace(os.Getenv("CACHE_PORT")) != "" {
				fields["port"] = cachePort
			}
			if strings.TrimSpace(os.Getenv("CACHE_DB")) != "" {
				fields["db"] = cacheDB
			}
			if strings.TrimSpace(os.Getenv("CACHE_USER")) != "" {
				fields["username"] = cacheUser
			}
			if err := persistServerCacheSettings(filepath.Join(configDir, "server.yml"), fields); err != nil {
				return fmt.Errorf("persist first-run cache settings: %w", err)
			}
		}
	}
	if !firstRun {
		cacheEnvNames := nonemptyEnvironmentNames("CACHE_TYPE", "CACHE_HOST", "CACHE_PORT", "CACHE_DB", "CACHE_USER", "CACHE_PASSWORD")
		if cacheURL != "" && len(cacheEnvNames) > 0 {
			warnConfigOnce("cache.url.fields.ignored", "WARN: saved CACHE_URL takes precedence; ignoring %s", strings.Join(cacheEnvNames, ", "))
		} else if cacheURL == "" {
			var differing []string
			for _, field := range []struct{ env, saved string }{
				{"CACHE_TYPE", savedCache.Type}, {"CACHE_HOST", savedCache.Host},
				{"CACHE_USER", savedCache.Username}, {"CACHE_PASSWORD", savedCache.Password},
			} {
				if value := os.Getenv(field.env); strings.TrimSpace(value) != "" && value != field.saved {
					differing = append(differing, field.env)
				}
			}
			for _, field := range []struct {
				env   string
				saved int
			}{{"CACHE_PORT", savedCache.Port}, {"CACHE_DB", savedCache.DB}} {
				if value := strings.TrimSpace(os.Getenv(field.env)); value != "" {
					parsed, err := strconv.Atoi(value)
					if err != nil || parsed != field.saved {
						differing = append(differing, field.env)
					}
				}
			}
			if len(differing) > 0 {
				warnConfigOnce("cache.fields.init-only", "WARN: %s differ from saved cache settings; ignoring these environment variables", strings.Join(differing, ", "))
			}
		}
	}
	cacheURL = strings.TrimSpace(cfg.Server.Cache.URL)
	if cacheURL != "" {
		if value := strings.TrimSpace(os.Getenv("CACHE_URL")); value != "" && value != cacheURL && !firstRun {
			warnConfigOnce("cache.url.env.mismatch", "WARN: CACHE_URL differs from the saved cache URL; ignoring the environment value")
		}
	}
	if parsed, err := url.Parse(cacheURL); err == nil {
		switch strings.ToLower(parsed.Scheme) {
		case "valkey", "redis":
			if cfg.Server.Cache.Type == "memory" || cfg.Server.Cache.Type == "none" || cfg.Server.Cache.Type == "" {
				cfg.Server.Cache.Type = strings.ToLower(parsed.Scheme)
			}
		case "valkeys", "rediss":
			if cfg.Server.Cache.Type == "memory" || cfg.Server.Cache.Type == "none" || cfg.Server.Cache.Type == "" {
				cfg.Server.Cache.Type = strings.TrimSuffix(strings.ToLower(parsed.Scheme), "s")
			}
			cfg.Server.Cache.TLS = true
		case "unix":
			if cfg.Server.Cache.Type == "memory" || cfg.Server.Cache.Type == "none" || cfg.Server.Cache.Type == "" {
				cfg.Server.Cache.Type = "valkey"
			}
		}
	}
	return nil
}

func nonemptyEnvironmentNames(names ...string) []string {
	var values []string
	for _, name := range names {
		if os.Getenv(name) != "" {
			values = append(values, name)
		}
	}
	return values
}

func configuredEnvInt(name string, fallback int) (int, error) {
	value := strings.TrimSpace(os.Getenv(name))
	if value == "" {
		return fallback, nil
	}
	parsed, err := strconv.Atoi(value)
	if err != nil || parsed < 0 {
		return 0, fmt.Errorf("%s must be a non-negative integer", name)
	}
	return parsed, nil
}

func cacheUnixURL(rawHost, username, password string, database int) (string, error) {
	parsed, err := url.Parse(rawHost)
	if err != nil || parsed.Scheme != "unix" || parsed.Host != "" || !filepath.IsAbs(parsed.Path) || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", errors.New("unix socket must be unix:// followed by an absolute socket path")
	}
	parsed.RawPath = ""
	if username != "" || password != "" {
		parsed.User = url.UserPassword(username, password)
	}
	query := url.Values{}
	query.Set("db", strconv.Itoa(database))
	parsed.RawQuery = query.Encode()
	return parsed.String(), nil
}

func sqliteDatabaseURL(value string) (string, bool, error) {
	value = strings.TrimSpace(value)
	if filepath.IsAbs(value) {
		cleaned := filepath.Clean(value)
		if volume := filepath.VolumeName(cleaned); volume != "" {
			cleaned = "/" + filepath.ToSlash(cleaned)
		}
		return (&url.URL{Scheme: "file", Path: filepath.ToSlash(cleaned)}).String(), true, nil
	}
	parsed, err := url.Parse(value)
	if err != nil {
		return "", false, fmt.Errorf("invalid SQLite path")
	}
	if parsed.Scheme != "file" {
		return "", false, nil
	}
	if parsed.Host != "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || !filepath.IsAbs(parsed.Path) {
		return "", false, errors.New("SQLite file URL must be file:///absolute/path without credentials or query options")
	}
	parsed.Path = filepath.ToSlash(filepath.Clean(parsed.Path))
	parsed.RawPath = ""
	return parsed.String(), true, nil
}

func databaseDriverForURL(value string) string {
	if _, sqlite, err := sqliteDatabaseURL(value); err == nil && sqlite {
		return "sqlite"
	}
	parsed, err := url.Parse(strings.TrimSpace(value))
	if err != nil {
		return ""
	}
	switch strings.ToLower(parsed.Scheme) {
	case "libsql", "libsqls", "https", "http":
		return "libsql"
	case "postgres", "postgresql":
		return "postgres"
	case "mysql", "mariadb":
		return "mysql"
	case "sqlserver", "mssql":
		return "mssql"
	default:
		return ""
	}
}

// SQLiteDatabasePath returns the absolute file path from a SQLite path or file URL.
func SQLiteDatabasePath(value string) (string, bool, error) {
	normalized, ok, err := sqliteDatabaseURL(value)
	if err != nil || !ok {
		return "", ok, err
	}
	parsed, err := url.Parse(normalized)
	if err != nil {
		return "", false, fmt.Errorf("parse normalized SQLite file URL: %w", err)
	}
	path := filepath.FromSlash(parsed.Path)
	if runtime.GOOS == "windows" && len(path) >= 4 && path[0] == os.PathSeparator && path[2] == ':' {
		path = path[1:]
	}
	return path, true, nil
}

func persistServerCacheSettings(path string, settings map[string]any) error {
	if len(settings) == 0 {
		return nil
	}
	return persistServerConnectionSettings(path, "cache", settings)
}

func persistServerConnectionSettings(path, section string, settings map[string]any) error {
	dotted := make(map[string]any, len(settings))
	for key, value := range settings {
		dotted["server."+section+"."+key] = value
	}
	return writeConfigSettings(path, dotted)
}

func persistSecretConnectionValue(path, section, key, value string) error {
	if value == "" {
		return nil
	}
	values := map[string]any{}
	if data, err := os.ReadFile(path); err == nil {
		if err := yaml.Unmarshal(data, &values); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	server, ok := values["server"].(map[string]any)
	if !ok {
		server = map[string]any{}
		values["server"] = server
	}
	connection, ok := server[section].(map[string]any)
	if !ok {
		connection = map[string]any{}
		server[section] = connection
	}
	connection[key] = value
	return writeSecretsAtomic(path, values)
}

func removeSavedCacheURL(path string) error {
	values := map[string]any{}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := yaml.Unmarshal(data, &values); err != nil {
		return err
	}
	server, _ := values["server"].(map[string]any)
	cache, _ := server["cache"].(map[string]any)
	if _, exists := cache["url"]; !exists {
		return nil
	}
	delete(cache, "url")
	encoded, err := yaml.Marshal(values)
	if err != nil {
		return err
	}
	return atomicConfigWrite(path, encoded)
}

func applyDatabaseEnvironment(cfg *Config, configDir, configPath string, firstRun bool) error {
	databaseURL := strings.TrimSpace(cfg.Server.Database.URL)
	secretsPath := filepath.Join(configDir, "secrets.yml")
	if data, err := os.ReadFile(secretsPath); err == nil {
		var secrets struct {
			Server struct {
				Database struct {
					URL string `yaml:"url"`
				} `yaml:"database"`
			} `yaml:"server"`
		}
		if yaml.Unmarshal(data, &secrets) == nil && strings.TrimSpace(secrets.Server.Database.URL) != "" {
			databaseURL = strings.TrimSpace(secrets.Server.Database.URL)
			cfg.Server.Database.URL = databaseURL
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("read database URL from secrets.yml: %w", err)
	}
	databaseSettings := cfg.Server.Database
	fieldNames := []string{"DB_TYPE", "DB_HOST", "DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD", "DATABASE_DRIVER"}
	fieldEnvNames := nonemptyEnvironmentNames(fieldNames...)
	environmentURL := strings.TrimSpace(os.Getenv("DATABASE_URL"))
	settingsToPersist := map[string]any{}
	environmentType := strings.TrimSpace(os.Getenv("DB_TYPE"))
	legacyEnvironmentType := strings.TrimSpace(os.Getenv("DATABASE_DRIVER"))
	if firstRun && environmentType != "" && legacyEnvironmentType != "" && normalizeDatabaseDriver(environmentType) != normalizeDatabaseDriver(legacyEnvironmentType) {
		warnConfigOnce("database.driver.alias.conflict", "WARN: DB_TYPE and deprecated DATABASE_DRIVER differ; using DB_TYPE")
	}
	if databaseURL != "" && environmentURL != "" && environmentURL != databaseURL {
		warnConfigOnce("database.url.env.mismatch", "WARN: DATABASE_URL differs from the saved database URL; ignoring the environment value")
	}
	if databaseURL == "" {
		if firstRun {
			databaseURL = environmentURL
		} else if environmentURL != "" && environmentURL != databaseURL {
			warnConfigOnce("database.url.init-only", "WARN: DATABASE_URL differs from the saved database URL; ignoring the environment value")
		}
	}
	if databaseURL != "" {
		selectedType := environmentType
		if selectedType == "" {
			selectedType = legacyEnvironmentType
		}
		if firstRun && selectedType != "" {
			urlType := databaseDriverForURL(databaseURL)
			if urlType != "" && normalizeDatabaseDriver(selectedType) != urlType {
				warnConfigOnce("database.url.driver.mismatch", "WARN: DATABASE_URL selects a different database driver; its scheme takes precedence over DB_TYPE")
			}
		}
		if len(fieldEnvNames) > 0 {
			warnConfigOnce("database.url.fields.ignored", "WARN: DATABASE_URL takes precedence; ignoring %s", strings.Join(fieldEnvNames, ", "))
		}
		if databaseURL != "" {
			cfg.Server.Database.URL = databaseURL
			if cacheURLHasCredential(databaseURL) {
				if err := persistSecretDatabaseURL(secretsPath, databaseURL); err != nil {
					return fmt.Errorf("persist database URL in secrets.yml: %w", err)
				}
			}
		}
	} else if firstRun && len(fieldEnvNames) > 0 {
		driver := environmentType
		if driver == "" {
			driver = strings.TrimSpace(os.Getenv("DATABASE_DRIVER"))
			if driver != "" {
				warnConfigOnce("database.driver.alias.deprecated", "WARN: DATABASE_DRIVER is deprecated; use DB_TYPE")
			}
		}
		driver = normalizeDatabaseDriver(driver)
		host := strings.TrimSpace(os.Getenv("DB_HOST"))
		if driver == "" && host != "" {
			if sqliteURL, isSQLite, err := sqliteDatabaseURL(host); err != nil {
				return fmt.Errorf("DB_HOST: %w", err)
			} else if isSQLite {
				driver = "sqlite"
				databaseURL = sqliteURL
				cfg.Server.Database.URL = sqliteURL
				settingsToPersist["url"] = sqliteURL
			} else {
				log.Printf("ERROR: DB_TYPE is required when DB_HOST names a remote database or Unix socket")
				databaseURL = "invalid-database-type-required"
				cfg.Server.Database.URL = databaseURL
			}
		}
		if driver != "" {
			cfg.Server.Database.Driver = driver
			settingsToPersist["driver"] = driver
		}
		if host != "" && databaseURL == "" {
			if strings.HasPrefix(host, "unix://") {
				parsed, err := url.Parse(host)
				if err != nil || parsed.Scheme != "unix" || !filepath.IsAbs(parsed.Path) || parsed.Host != "" {
					return errors.New("DB_HOST Unix socket must use unix:///absolute/path")
				}
				host = parsed.Path
			}
			cfg.Server.Database.Host = host
			settingsToPersist["host"] = host
		}
		if databaseURL == "" {
			port, err := configuredEnvInt("DB_PORT", cfg.Server.Database.Port)
			if err != nil || (strings.TrimSpace(os.Getenv("DB_PORT")) != "" && (port < 1 || port > 65535)) {
				return errors.New("DB_PORT must be between 1 and 65535")
			}
			if strings.TrimSpace(os.Getenv("DB_PORT")) != "" {
				cfg.Server.Database.Port = port
				settingsToPersist["port"] = port
			}
			for _, field := range []struct {
				env, key string
				target   *string
			}{
				{"DB_NAME", "name", &cfg.Server.Database.Name},
				{"DB_USER", "username", &cfg.Server.Database.Username},
			} {
				if value, exists := os.LookupEnv(field.env); exists && strings.TrimSpace(value) != "" {
					*field.target = strings.TrimSpace(value)
					settingsToPersist[field.key] = *field.target
				}
			}
			if password, exists := os.LookupEnv("DB_PASSWORD"); exists && password != "" {
				cfg.Server.Database.Password = password
				if err := persistSecretConnectionValue(secretsPath, "database", "password", cfg.Server.Database.Password); err != nil {
					return fmt.Errorf("persist database password in secrets.yml: %w", err)
				}
			}
		}
		if driver != "" && (driver == "file" || driver == "sqlite") && host != "" && databaseURL == "" {
			sqliteURL, valid, err := sqliteDatabaseURL(host)
			if err != nil || !valid {
				return errors.New("DB_HOST for SQLite must be an absolute path or file:///absolute/path")
			}
			cfg.Server.Database.URL = sqliteURL
			databaseURL = sqliteURL
			settingsToPersist["url"] = sqliteURL
			delete(settingsToPersist, "host")
		}
		if len(settingsToPersist) > 0 {
			if err := persistServerConnectionSettings(configPath, "database", settingsToPersist); err != nil {
				return fmt.Errorf("persist first-run database settings: %w", err)
			}
		}
	} else if !firstRun && len(fieldEnvNames) > 0 {
		if databaseURL != "" || databaseSettings.URL != "" {
			warnConfigOnce("database.url.fields.ignored", "WARN: saved DATABASE_URL takes precedence; ignoring %s", strings.Join(fieldEnvNames, ", "))
		} else {
			var differing []string
			for _, field := range []struct{ env, key, saved string }{
				{"DB_TYPE", "driver", databaseSettings.Driver}, {"DB_HOST", "host", databaseSettings.Host},
				{"DB_NAME", "name", databaseSettings.Name}, {"DB_USER", "username", databaseSettings.Username},
				{"DB_PASSWORD", "password", databaseSettings.Password},
			} {
				if value := strings.TrimSpace(os.Getenv(field.env)); value != "" && value != strings.TrimSpace(field.saved) {
					differing = append(differing, field.env)
				}
			}
			if len(differing) > 0 {
				warnConfigOnce("database.fields.init-only", "WARN: %s differ from saved database settings; ignoring these environment variables", strings.Join(differing, ", "))
			}
		}
	}
	driver := strings.ToLower(strings.TrimSpace(cfg.Server.Database.Driver))
	if databaseURL != "" && (driver == "" || driver == "file" || driver == "sqlite" || driver == "sqlite2" || driver == "sqlite3") {
		driver = ""
	}
	if driver == "" && databaseURL != "" {
		if _, isSQLite, _ := sqliteDatabaseURL(databaseURL); isSQLite {
			driver = "sqlite"
		} else if parsed, err := url.Parse(databaseURL); err == nil {
			switch strings.ToLower(parsed.Scheme) {
			case "libsql", "libsqls", "https", "http":
				driver = "libsql"
			case "postgres", "postgresql":
				driver = "postgres"
			case "mysql", "mariadb":
				driver = "mysql"
			case "sqlserver", "mssql":
				driver = "mssql"
			}
		}
	}
	if driver != "" {
		cfg.Server.Database.Driver = driver
	}
	if firstRun && databaseURL != "" && cacheURLHasCredential(databaseURL) {
		settings := map[string]any{}
		if driver != "" {
			settings["driver"] = driver
		}
		if err := persistServerConnectionSettings(configPath, "database", settings); err != nil {
			return fmt.Errorf("persist first-run database driver: %w", err)
		}
	}
	if normalizeDatabaseDriver(driver) == "libsql" && databaseURL != "" {
		if strings.TrimSpace(cfg.Server.Database.SSLCA) != "" {
			warnConfigOnce("server.database.ssl_ca.libsql", "WARN: server.database.ssl_ca does not apply to libSQL; use the host system trust store for private CAs")
		}
		normalizedURL, token, err := normalizeLibSQLConnection(cfg.Server.Database)
		if err != nil {
			return err
		}
		cfg.Server.Database.URL = normalizedURL
		databaseURL = normalizedURL
		cfg.Server.Database.Token = token
		if err := persistNormalizedLibSQLConfig(configPath, secretsPath, normalizedURL, token); err != nil {
			return fmt.Errorf("persist normalized libSQL configuration: %w", err)
		}
	}
	if databaseURL != "" && !cacheURLHasCredential(databaseURL) && firstRun && len(settingsToPersist) == 0 {
		if err := persistServerDatabaseConfig(configPath, driver, databaseURL); err != nil {
			return fmt.Errorf("persist first-run database settings: %w", err)
		}
	}
	if firstRun && databaseURL == "" && driver != "" && len(settingsToPersist) == 0 {
		if err := persistServerDatabaseConfig(configPath, driver, databaseURL); err != nil {
			return fmt.Errorf("persist first-run database settings: %w", err)
		}
	}
	return nil
}

func normalizeLibSQLConnection(database Database) (string, string, error) {
	parsed, err := url.Parse(strings.TrimSpace(database.URL))
	if err != nil || parsed == nil {
		return "", "", errors.New("server.database.url is invalid; use the URL form")
	}
	query := parsed.Query()
	token := strings.TrimSpace(database.Token)
	urlToken := ""
	for _, key := range []string{"authToken", "auth_token", "jwt", "token"} {
		values, exists := query[key]
		if !exists {
			continue
		}
		if len(values) != 1 || strings.TrimSpace(values[0]) == "" {
			return "", "", errors.New("server.database.url contains an invalid libSQL token parameter")
		}
		if urlToken != "" && urlToken != values[0] {
			return "", "", errors.New("server.database.url contains conflicting libSQL token parameters")
		}
		urlToken = values[0]
		query.Del(key)
	}
	if token == "" {
		token = urlToken
	} else if urlToken != "" && token != urlToken {
		warnConfigOnce("server.database.token.conflict", "WARN: server.database.token differs from the token in server.database.url; keeping the separate key and removing the URL token")
	}
	parsed.RawQuery = query.Encode()
	parsed.ForceQuery = false
	return parsed.String(), token, nil
}

func persistNormalizedLibSQLConfig(configPath, secretsPath, databaseURL, token string) error {
	values := map[string]any{}
	if data, err := os.ReadFile(configPath); err == nil {
		if err := yaml.Unmarshal(data, &values); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	server, ok := values["server"].(map[string]any)
	if !ok {
		server = map[string]any{}
		values["server"] = server
	}
	database, ok := server["database"].(map[string]any)
	if !ok {
		database = map[string]any{}
		server["database"] = database
	}
	configChanged := false
	if database["driver"] != "libsql" {
		database["driver"] = "libsql"
		configChanged = true
	}
	if database["url"] != databaseURL {
		database["url"] = databaseURL
		configChanged = true
	}
	if _, exists := database["token"]; exists {
		delete(database, "token")
		configChanged = true
	}
	if configChanged {
		data, err := yaml.Marshal(values)
		if err != nil {
			return err
		}
		if err := atomicConfigWrite(configPath, data); err != nil {
			return err
		}
	}
	secretValues := map[string]any{}
	if data, err := os.ReadFile(secretsPath); err == nil {
		if err := yaml.Unmarshal(data, &secretValues); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	secretServer, ok := secretValues["server"].(map[string]any)
	if !ok {
		secretServer = map[string]any{}
		secretValues["server"] = secretServer
	}
	secretDatabase, ok := secretServer["database"].(map[string]any)
	if !ok {
		secretDatabase = map[string]any{}
		secretServer["database"] = secretDatabase
	}
	secretChanged := false
	if _, exists := secretDatabase["url"]; exists {
		delete(secretDatabase, "url")
		secretChanged = true
	}
	if token != "" && secretDatabase["token"] != token {
		secretDatabase["token"] = token
		secretChanged = true
	}
	if !secretChanged {
		return nil
	}
	return writeSecretsAtomic(secretsPath, secretValues)
}

func persistServerDatabaseConfig(path, driver, databaseURL string) error {
	settings := make(map[string]any, 2)
	if driver != "" {
		settings["server.database.driver"] = driver
	}
	if databaseURL != "" {
		settings["server.database.url"] = databaseURL
	}
	return writeConfigSettings(path, settings)
}

func persistSecretDatabaseURL(path, databaseURL string) error {
	values := map[string]any{}
	if data, err := os.ReadFile(path); err == nil {
		if err := yaml.Unmarshal(data, &values); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	server, ok := values["server"].(map[string]any)
	if !ok {
		server = map[string]any{}
		values["server"] = server
	}
	database, ok := server["database"].(map[string]any)
	if !ok {
		database = map[string]any{}
		server["database"] = database
	}
	if existing, ok := database["url"].(string); ok && strings.TrimSpace(existing) != "" {
		return nil
	}
	database["url"] = databaseURL
	data, err := yaml.Marshal(values)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	temporary, err := os.CreateTemp(filepath.Dir(path), ".secrets-*")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := temporary.Write(data); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(temporaryPath, path)
}

func cacheURLHasCredential(raw string) bool {
	parsed, err := url.Parse(raw)
	if err != nil {
		return false
	}
	if parsed.User != nil {
		if _, ok := parsed.User.Password(); ok {
			return true
		}
	}
	query := parsed.Query()
	for _, key := range []string{"password", "pwd", "token", "authToken"} {
		if query.Get(key) != "" {
			return true
		}
	}
	return false
}

func persistSecretCacheURL(path, cacheURL string) error {
	values := map[string]any{}
	if data, err := os.ReadFile(path); err == nil {
		if err := yaml.Unmarshal(data, &values); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	server, ok := values["server"].(map[string]any)
	if !ok {
		server = map[string]any{}
		values["server"] = server
	}
	cache, ok := server["cache"].(map[string]any)
	if !ok {
		cache = map[string]any{}
		server["cache"] = cache
	}
	if existing, ok := cache["url"].(string); ok && existing != "" {
		return nil
	}
	cache["url"] = cacheURL
	data, err := yaml.Marshal(values)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	temporary, err := os.CreateTemp(filepath.Dir(path), ".secrets-*")
	if err != nil {
		return err
	}
	name := temporary.Name()
	defer func() { _ = os.Remove(name) }()
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := temporary.Write(data); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

func applySMTPEnvironment(cfg *Config) {
	smtp := &cfg.Server.Notifications.Email.SMTP
	from := &cfg.Server.Notifications.Email.From
	if value := os.Getenv("SMTP_HOST"); value != "" {
		smtp.Host = value
	}
	if value := os.Getenv("SMTP_PORT"); value != "" {
		if port, err := strconv.Atoi(value); err == nil && port > 0 && port <= 65535 {
			smtp.Port = port
		}
	}
	if value := os.Getenv("SMTP_USERNAME"); value != "" {
		smtp.Username = value
	}
	if value := os.Getenv("SMTP_PASSWORD"); value != "" {
		smtp.Password = value
	}
	if value := os.Getenv("SMTP_TLS"); value != "" {
		smtp.TLS = value
	}
	if value := os.Getenv("SMTP_FROM_NAME"); value != "" {
		from.Name = value
	}
	if value := os.Getenv("SMTP_FROM_EMAIL"); value != "" {
		from.Email = value
	}
}

// Save writes configuration to file
func Save(cfg *Config, path string) error {
	return save(cfg, path, true)
}

// SavePreservingSecrets persists ordinary settings without rewriting secrets.yml.
func SavePreservingSecrets(cfg *Config, path string) error {
	return save(cfg, path, false)
}

func save(cfg *Config, path string, persistSecrets bool) error {
	previousConfig, loadErr := Load(path)
	if loadErr != nil {
		return fmt.Errorf("load configuration before save: %w", loadErr)
	}
	_, statErr := os.Stat(path)
	firstWrite := os.IsNotExist(statErr)
	if statErr != nil && !firstWrite {
		return fmt.Errorf("inspect configuration before save: %w", statErr)
	}
	if firstWrite {
		previousConfig = Default()
	}
	if err := SaveSharedConfig(cfg); err != nil {
		if cfg != nil {
			if persisted, loadErr := Load(path); loadErr == nil {
				runtime := cfg.Runtime
				*cfg = *persisted
				cfg.Runtime = runtime
			}
		}
		return err
	}
	// Ensure directory exists
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("failed to create config directory: %w", err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		return fmt.Errorf("failed to secure config directory: %w", err)
	}

	safeConfig := *cfg
	data, err := yaml.Marshal(&safeConfig)
	if err != nil {
		return fmt.Errorf("failed to marshal config: %w", err)
	}
	var savedConfig map[string]any
	if err := yaml.Unmarshal(data, &savedConfig); err != nil {
		return fmt.Errorf("failed to prepare config secrets: %w", err)
	}
	if persistSecrets {
		if err := persistConfigSecrets(filepath.Join(dir, "secrets.yml"), savedConfig); err != nil {
			return fmt.Errorf("persist config secrets: %w", err)
		}
	}
	if serverConfig, ok := savedConfig["server"].(map[string]any); ok {
		if sslConfig, ok := serverConfig["ssl"].(map[string]any); ok {
			if letsencryptConfig, ok := sslConfig["letsencrypt"].(map[string]any); ok {
				delete(letsencryptConfig, "dns_credentials")
			}
		}
		if cacheConfig, ok := serverConfig["cache"].(map[string]any); ok {
			delete(cacheConfig, "password")
			if cacheURL, ok := cacheConfig["url"].(string); ok && cacheURLHasCredential(cacheURL) {
				delete(cacheConfig, "url")
			}
		}
		if databaseConfig, ok := serverConfig["database"].(map[string]any); ok {
			delete(databaseConfig, "password")
			delete(databaseConfig, "token")
		}
		if notificationsConfig, ok := serverConfig["notifications"].(map[string]any); ok {
			if emailConfig, ok := notificationsConfig["email"].(map[string]any); ok {
				if smtpConfig, ok := emailConfig["smtp"].(map[string]any); ok {
					delete(smtpConfig, "password")
				}
			}
		}
		if contactConfig, ok := serverConfig["contact"].(map[string]any); ok {
			for _, role := range []string{"admin", "security", "abuse", "general", "dpo"} {
				if roleConfig, ok := contactConfig[role].(map[string]any); ok {
					delete(roleConfig, "webhooks")
				}
			}
		}
	}
	data, err = yaml.Marshal(savedConfig)
	if err != nil {
		return fmt.Errorf("failed to remove secrets from config: %w", err)
	}
	var desired map[string]any
	if err := yaml.Unmarshal(data, &desired); err != nil {
		return fmt.Errorf("decode saved configuration: %w", err)
	}
	previousData, err := yaml.Marshal(previousConfig)
	if err != nil {
		return fmt.Errorf("encode previous configuration: %w", err)
	}
	var previous map[string]any
	if err := yaml.Unmarshal(previousData, &previous); err != nil {
		return fmt.Errorf("decode previous configuration: %w", err)
	}
	previousLeaves := make(map[string]any)
	flattenConfigLeaves(previousLeaves, "", previous)
	desiredLeaves := make(map[string]any)
	flattenConfigLeaves(desiredLeaves, "", desired)
	different := make(map[string]any)
	for key, value := range desiredLeaves {
		oldValue, exists := previousLeaves[key]
		if !exists || !reflect.DeepEqual(oldValue, value) {
			different[key] = value
		}
	}
	byFile := make(map[string]map[string]any)
	for key, value := range different {
		if configSecretPath(key) || configURLHasSecret(key, []*Config{cfg}) {
			continue
		}
		owner := ConfigOwnerFile(dir, key, cfg)
		if owner == filepath.Join(dir, "secrets.yml") {
			continue
		}
		if byFile[owner] == nil {
			byFile[owner] = make(map[string]any)
		}
		byFile[owner][key] = value
	}
	if firstWrite && len(byFile) == 0 {
		byFile[path] = map[string]any{}
	}
	for destination, settings := range byFile {
		if err := writeConfigSettings(destination, settings); err != nil {
			return fmt.Errorf("save configuration settings to %s: %w", destination, err)
		}
	}
	return nil
}

func flattenConfigLeaves(destination map[string]any, prefix string, values map[string]any) {
	for key, value := range values {
		path := key
		if prefix != "" {
			path = prefix + "." + key
		}
		if nested, ok := value.(map[string]any); ok && len(nested) > 0 {
			flattenConfigLeaves(destination, path, nested)
			continue
		}
		destination[path] = value
	}
}

func writeConfigSettings(path string, settings map[string]any) error {
	if filepath.Base(filepath.Dir(path)) == "server.d" {
		if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("configuration drop-in %s is a read-only symlink", path)
		} else if err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("inspect configuration drop-in %s: %w", path, err)
		}
	}
	var document yaml.Node
	data, err := os.ReadFile(path)
	if err == nil {
		if err := yaml.Unmarshal(data, &document); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	newFile := os.IsNotExist(err)
	if len(document.Content) == 0 {
		document = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	}
	if document.Content[0].Kind != yaml.MappingNode {
		return errors.New("configuration root must be a YAML mapping")
	}
	root := document.Content[0]
	for dottedPath, value := range settings {
		parts := strings.Split(dottedPath, ".")
		if err := setYAMLNodePath(root, parts, value); err != nil {
			return fmt.Errorf("set %s: %w", dottedPath, err)
		}
	}
	encoded, err := yaml.Marshal(&document)
	if err != nil {
		return err
	}
	if newFile {
		encoded = append([]byte("# Base configuration. Files in server.d/ override it, credentials are in secrets.yml; see docs/configuration.md.\n"), encoded...)
	}
	return atomicConfigWrite(path, encoded)
}

func setYAMLNodePath(node *yaml.Node, path []string, value any) error {
	if len(path) == 0 {
		return nil
	}
	key := path[0]
	if key == "" || strings.ContainsAny(key, "/\\") {
		return fmt.Errorf("invalid key %q", key)
	}
	index := -1
	for offset := 0; offset+1 < len(node.Content); offset += 2 {
		if node.Content[offset].Value == key {
			index = offset + 1
			break
		}
	}
	if len(path) > 1 {
		if index < 0 {
			keyNode := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}
			child := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			node.Content = append(node.Content, keyNode, child)
			index = len(node.Content) - 1
		}
		if node.Content[index].Kind != yaml.MappingNode {
			return fmt.Errorf("%s is not a mapping", key)
		}
		return setYAMLNodePath(node.Content[index], path[1:], value)
	}
	encoded, err := yaml.Marshal(value)
	if err != nil {
		return err
	}
	var replacement yaml.Node
	if err := yaml.Unmarshal(encoded, &replacement); err != nil {
		return err
	}
	if len(replacement.Content) == 0 {
		return errors.New("unable to encode value")
	}
	newNode := replacement.Content[0]
	if index < 0 {
		node.Content = append(node.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, newNode)
	} else {
		oldNode := node.Content[index]
		newNode.HeadComment, newNode.LineComment, newNode.FootComment = oldNode.HeadComment, oldNode.LineComment, oldNode.FootComment
		node.Content[index] = newNode
	}
	return nil
}

func SaveSharedConfig(cfg *Config) error {
	if cfg == nil || cfg.Runtime.SharedConfigSave == nil {
		return nil
	}
	values, err := SharedConfigValues(cfg)
	if err != nil {
		return fmt.Errorf("prepare shared configuration: %w", err)
	}
	if err := cfg.Runtime.SharedConfigSave(values); err != nil {
		return fmt.Errorf("save shared configuration: %w", err)
	}
	return nil
}

// NormalizeUpdateBranch returns the canonical server release channel.
func NormalizeUpdateBranch(branch string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(branch)) {
	case "stable":
		return "stable", nil
	case "beta":
		return "beta", nil
	case "devel", "daily", "rolling", "dev", "development":
		return "devel", nil
	default:
		return "", fmt.Errorf("invalid update branch %q; use stable, beta, or devel", branch)
	}
}

// SaveUpdateBranch writes the canonical server release channel to its owning
// maintenance area file without replacing other settings in that file.
func SaveUpdateBranch(configDir, branch string) error {
	canonical, err := NormalizeUpdateBranch(branch)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(configDir, 0700); err != nil {
		return fmt.Errorf("create config directory: %w", err)
	}
	if err := os.Chmod(configDir, 0700); err != nil {
		return fmt.Errorf("secure config directory: %w", err)
	}
	dropInDir := filepath.Join(configDir, "server.d")
	if err := os.MkdirAll(dropInDir, 0700); err != nil {
		return fmt.Errorf("create maintenance config directory: %w", err)
	}
	dropInInfo, err := os.Lstat(dropInDir)
	if err != nil {
		return fmt.Errorf("inspect maintenance config directory: %w", err)
	}
	if !dropInInfo.IsDir() || dropInInfo.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("maintenance config directory must be a regular directory")
	}
	if err := os.Chmod(dropInDir, 0700); err != nil {
		return fmt.Errorf("secure maintenance config directory: %w", err)
	}
	path := filepath.Join(dropInDir, "maintenance.yml")
	values := map[string]any{}
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return fmt.Errorf("maintenance config file must be a regular file")
		}
		if err := os.Chmod(path, 0600); err != nil {
			return fmt.Errorf("secure maintenance config file: %w", err)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read maintenance config file: %w", err)
		}
		if err := yaml.Unmarshal(data, &values); err != nil {
			return fmt.Errorf("parse maintenance config file: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect maintenance config file: %w", err)
	}
	server, ok := values["server"].(map[string]any)
	if !ok {
		server = map[string]any{}
		values["server"] = server
	}
	updateConfig, ok := server["update"].(map[string]any)
	if !ok {
		updateConfig = map[string]any{}
		server["update"] = updateConfig
	}
	updateConfig["branch"] = canonical
	data, err := yaml.Marshal(values)
	if err != nil {
		return fmt.Errorf("encode maintenance config: %w", err)
	}
	temporary, err := os.CreateTemp(dropInDir, ".maintenance-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary maintenance config: %w", err)
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := temporary.Chmod(0600); err != nil {
		return errors.Join(fmt.Errorf("secure temporary maintenance config: %w", err), temporary.Close())
	}
	if _, err := temporary.Write(data); err != nil {
		return errors.Join(fmt.Errorf("write temporary maintenance config: %w", err), temporary.Close())
	}
	if err := temporary.Sync(); err != nil {
		return errors.Join(fmt.Errorf("sync temporary maintenance config: %w", err), temporary.Close())
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close temporary maintenance config: %w", err)
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return fmt.Errorf("replace maintenance config: %w", err)
	}
	if directory, err := os.Open(dropInDir); err == nil {
		_ = directory.Sync()
		_ = directory.Close()
	}
	return nil
}

// Secrets contains generated installation secrets kept outside server.yml.
type Secrets struct {
	EncryptionKey            []byte
	EncryptionKeyVersion     int
	ServerToken              string
	BackupEncryptionPassword string
	BackupPasswordUnreadable bool
	MetricsTokens            map[string]string
	ServerTokenGenerated     bool
	ServerTokenInvalid       bool
	EncryptionKeyGenerated   bool
	MetricsTokensGenerated   []string
	SecretsUnreadable        bool
	SecretsUnreadableLine    int
	SecretsFilePresent       bool
}

// LoadOrCreateSecrets loads secrets.yml and atomically creates its AES key when absent.
func LoadOrCreateSecrets(path string) (*Secrets, error) {
	values := map[string]any{}
	data, err := os.ReadFile(path)
	changed := false
	if err == nil {
		if err := yaml.Unmarshal(data, &values); err != nil {
			line := 0
			if match := secretsParseLinePattern.FindStringSubmatch(err.Error()); len(match) == 2 {
				line, _ = strconv.Atoi(match[1])
			}
			return &Secrets{SecretsUnreadable: true, SecretsUnreadableLine: line}, nil
		}
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("read secrets file: %w", err)
	}
	serverConfig, ok := values["server"].(map[string]any)
	if !ok {
		serverConfig = map[string]any{}
		values["server"] = serverConfig
	}
	serverToken, _ := serverConfig["token"].(string)
	generatedToken := false
	if serverToken == "" {
		const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
		limit := big.NewInt(int64(len(alphabet)))
		var token strings.Builder
		token.WriteString("adm_")
		for range 32 {
			index, err := rand.Int(rand.Reader, limit)
			if err != nil {
				return nil, fmt.Errorf("generate operator token: %w", err)
			}
			token.WriteByte(alphabet[index.Int64()])
		}
		serverToken = token.String()
		serverConfig["token"] = serverToken
		changed = true
		generatedToken = true
	}
	serverTokenInvalid := !validOperatorToken(serverToken)
	metricsConfig, ok := serverConfig["metrics"].(map[string]any)
	if !ok {
		metricsConfig = map[string]any{}
		serverConfig["metrics"] = metricsConfig
	}
	metricsAuth, ok := metricsConfig["auth"].(map[string]any)
	if !ok {
		metricsAuth = map[string]any{}
		metricsConfig["auth"] = metricsAuth
	}
	metricsTokens, ok := metricsAuth["tokens"].(map[string]any)
	if !ok {
		metricsTokens = map[string]any{}
		metricsAuth["tokens"] = metricsTokens
	}
	resolvedMetricsTokens := make(map[string]string, 3)
	generatedMetricsTokens := make([]string, 0, 3)
	for _, name := range []string{"prometheus", "grafana", "loki"} {
		token, _ := metricsTokens[name].(string)
		if token == "" {
			var tokenErr error
			token, tokenErr = generatePrefixedToken("mtr_")
			if tokenErr != nil {
				return nil, fmt.Errorf("generate metrics %s token: %w", name, tokenErr)
			}
			metricsTokens[name] = token
			changed = true
			generatedMetricsTokens = append(generatedMetricsTokens, name)
		} else if !validMetricsToken(token) {
			return nil, fmt.Errorf("secrets file contains an invalid server.metrics.auth.tokens.%s", name)
		}
		resolvedMetricsTokens[name] = token
	}
	security, ok := serverConfig["security"].(map[string]any)
	if !ok {
		security = map[string]any{}
		serverConfig["security"] = security
	}
	if legacySecurity, exists := values["security"].(map[string]any); exists {
		for name, value := range legacySecurity {
			if _, present := security[name]; !present {
				security[name] = value
			}
		}
		delete(values, "security")
		changed = true
	}
	encoded, _ := security["encryption_key"].(string)
	key, decodeErr := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	keyGenerated := false
	if encoded != "" && (decodeErr != nil || len(key) != 32) {
		return nil, fmt.Errorf("secrets file contains an invalid security.encryption_key")
	}
	if encoded == "" {
		key = make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, fmt.Errorf("generate encryption key: %w", err)
		}
		security["encryption_key"] = base64.StdEncoding.EncodeToString(key)
		changed = true
		keyGenerated = true
	}
	backupConfig, ok := serverConfig["backup"].(map[string]any)
	if !ok {
		backupConfig = map[string]any{}
		serverConfig["backup"] = backupConfig
	}
	backupPassword, _ := backupConfig["encryption_password"].(string)
	resolvedBackupPassword := ""
	backupPasswordUnreadable := false
	if backupPassword != "" {
		if strings.HasPrefix(backupPassword, "enc:v1:") {
			resolvedBackupPassword, err = decryptSecretValue(key, backupPassword)
			if err != nil {
				backupPasswordUnreadable = true
				resolvedBackupPassword = ""
			}
		} else {
			resolvedBackupPassword = backupPassword
			backupPassword, err = encryptSecretValue(key, backupPassword)
			if err != nil {
				return nil, fmt.Errorf("encrypt backup encryption password: %w", err)
			}
			backupConfig["encryption_password"] = backupPassword
			changed = true
		}
	}
	version := 1
	if configured, ok := security["encryption_key_version"].(int); ok && configured > 0 {
		version = configured
	} else if configured, ok := security["encryption_key_version"].(uint64); ok && configured > 0 {
		version = int(configured)
	} else {
		security["encryption_key_version"] = version
		changed = true
	}
	if changed {
		if err := writeSecretsAtomic(path, values); err != nil {
			return nil, err
		}
	} else if err := os.Chmod(path, 0600); err != nil {
		return nil, fmt.Errorf("secure secrets file permissions: %w", err)
	}
	return &Secrets{EncryptionKey: key, EncryptionKeyVersion: version, ServerToken: serverToken, BackupEncryptionPassword: resolvedBackupPassword, BackupPasswordUnreadable: backupPasswordUnreadable, MetricsTokens: resolvedMetricsTokens, ServerTokenGenerated: generatedToken, ServerTokenInvalid: serverTokenInvalid, EncryptionKeyGenerated: keyGenerated, MetricsTokensGenerated: generatedMetricsTokens}, nil
}

// ReadSecrets loads existing credentials without generating or persisting any values.
func ReadSecrets(path string) (*Secrets, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return &Secrets{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read secrets file: %w", err)
	}
	var values map[string]any
	if err := yaml.Unmarshal(data, &values); err != nil {
		line := 0
		if match := secretsParseLinePattern.FindStringSubmatch(err.Error()); len(match) == 2 {
			line, _ = strconv.Atoi(match[1])
		}
		return &Secrets{SecretsUnreadable: true, SecretsUnreadableLine: line}, nil
	}
	serverConfig, _ := values["server"].(map[string]any)
	security, _ := serverConfig["security"].(map[string]any)
	encodedKey, _ := security["encryption_key"].(string)
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encodedKey))
	if encodedKey == "" {
		key = nil
	} else if err != nil || len(key) != 32 {
		return nil, fmt.Errorf("secrets file contains an invalid server.security.encryption_key")
	}
	token, _ := serverConfig["token"].(string)
	metrics := map[string]string{}
	if metricsConfig, ok := serverConfig["metrics"].(map[string]any); ok {
		if auth, ok := metricsConfig["auth"].(map[string]any); ok {
			if tokens, ok := auth["tokens"].(map[string]any); ok {
				for _, name := range []string{"prometheus", "grafana", "loki"} {
					metrics[name], _ = tokens[name].(string)
					if metrics[name] != "" && !validMetricsToken(metrics[name]) {
						return nil, fmt.Errorf("secrets file contains an invalid server.metrics.auth.tokens.%s", name)
					}
				}
			}
		}
	}
	backupPassword := ""
	backupPasswordUnreadable := false
	if backup, ok := serverConfig["backup"].(map[string]any); ok {
		if stored, ok := backup["encryption_password"].(string); ok && stored != "" {
			if strings.HasPrefix(stored, "enc:v1:") {
				backupPassword, err = decryptSecretValue(key, stored)
				backupPasswordUnreadable = err != nil
			} else {
				backupPassword = stored
			}
		}
	}
	version := 0
	if value, ok := security["encryption_key_version"].(int); ok {
		version = value
	}
	return &Secrets{
		EncryptionKey: key, EncryptionKeyVersion: version, ServerToken: token, ServerTokenInvalid: token != "" && !validOperatorToken(token),
		BackupEncryptionPassword: backupPassword, BackupPasswordUnreadable: backupPasswordUnreadable, MetricsTokens: metrics,
		SecretsFilePresent: true,
	}, nil
}

// SaveBackupEncryptionPassword stores an unattended-backup password encrypted under the installation encryption key.
func SaveBackupEncryptionPassword(path string, key []byte, password string) error {
	if len(key) != 32 {
		return fmt.Errorf("server.security.encryption_key must be 32 bytes")
	}
	values := map[string]any{}
	if data, err := os.ReadFile(path); err == nil {
		if err := yaml.Unmarshal(data, &values); err != nil {
			return fmt.Errorf("parse secrets file: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("read secrets file: %w", err)
	}
	serverConfig, ok := values["server"].(map[string]any)
	if !ok {
		serverConfig = map[string]any{}
		values["server"] = serverConfig
	}
	backupConfig, ok := serverConfig["backup"].(map[string]any)
	if !ok {
		backupConfig = map[string]any{}
		serverConfig["backup"] = backupConfig
	}
	if password == "" {
		delete(backupConfig, "encryption_password")
	} else {
		encoded, err := encryptSecretValue(key, password)
		if err != nil {
			return err
		}
		backupConfig["encryption_password"] = encoded
	}
	if len(backupConfig) == 0 {
		delete(serverConfig, "backup")
	}
	return writeSecretsAtomic(path, values)
}

// LoadEncryptedACMEDNSCredentials returns DNS credentials in their encrypted storage form.
func LoadEncryptedACMEDNSCredentials(path string, key []byte) (map[string]string, error) {
	values := map[string]any{}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return map[string]string{}, nil
		}
		return nil, fmt.Errorf("read secrets file: %w", err)
	}
	if err := yaml.Unmarshal(data, &values); err != nil {
		return nil, fmt.Errorf("parse secrets file: %w", err)
	}
	serverConfig, _ := values["server"].(map[string]any)
	sslConfig, _ := serverConfig["ssl"].(map[string]any)
	letsencryptConfig, _ := sslConfig["letsencrypt"].(map[string]any)
	stored, _ := letsencryptConfig["dns_credentials"].(map[string]any)
	credentials := make(map[string]string, len(stored))
	changed := false
	for name, value := range stored {
		plain, ok := value.(string)
		if !ok || plain == "" {
			return nil, fmt.Errorf("DNS credential %s is invalid", name)
		}
		if strings.HasPrefix(plain, "enc:v1:") {
			if _, err := decryptSecretValue(key, plain); err != nil {
				return nil, fmt.Errorf("DNS credential %s cannot be decrypted", name)
			}
			credentials[name] = plain
			continue
		}
		encrypted, err := encryptSecretValue(key, plain)
		if err != nil {
			return nil, fmt.Errorf("encrypt DNS credential %s: %w", name, err)
		}
		credentials[name] = encrypted
		stored[name] = encrypted
		changed = true
	}
	if changed {
		if err := writeSecretsAtomic(path, values); err != nil {
			return nil, fmt.Errorf("persist encrypted DNS credentials: %w", err)
		}
	} else if err := os.Chmod(path, 0600); err != nil {
		return nil, fmt.Errorf("secure secrets file permissions: %w", err)
	}
	return credentials, nil
}

// SaveEncryptedACMEDNSCredentials stores the flat DNS provider map in secrets.yml.
func SaveEncryptedACMEDNSCredentials(path string, key []byte, credentials map[string]string) error {
	if len(key) != 32 {
		return fmt.Errorf("server.security.encryption_key must be 32 bytes")
	}
	values := map[string]any{}
	if data, err := os.ReadFile(path); err == nil {
		if err := yaml.Unmarshal(data, &values); err != nil {
			return fmt.Errorf("parse secrets file: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("read secrets file: %w", err)
	}
	serverConfig := secretSection(values, "server")
	sslConfig := secretSection(serverConfig, "ssl")
	letsencryptConfig := secretSection(sslConfig, "letsencrypt")
	if len(credentials) == 0 {
		delete(letsencryptConfig, "dns_credentials")
	} else {
		stored := make(map[string]string, len(credentials))
		for name, value := range credentials {
			if strings.TrimSpace(name) == "" || value == "" {
				return fmt.Errorf("DNS credential names and values are required")
			}
			if strings.HasPrefix(value, "enc:v1:") {
				if _, err := decryptSecretValue(key, value); err != nil {
					return fmt.Errorf("DNS credential %s cannot be decrypted", name)
				}
				stored[name] = value
				continue
			}
			encrypted, err := encryptSecretValue(key, value)
			if err != nil {
				return fmt.Errorf("encrypt DNS credential %s: %w", name, err)
			}
			stored[name] = encrypted
		}
		letsencryptConfig["dns_credentials"] = stored
	}
	if len(letsencryptConfig) == 0 {
		delete(sslConfig, "letsencrypt")
	}
	if len(sslConfig) == 0 {
		delete(serverConfig, "ssl")
	}
	if len(serverConfig) == 0 {
		delete(values, "server")
	}
	return writeSecretsAtomic(path, values)
}

func secretSection(parent map[string]any, name string) map[string]any {
	section, ok := parent[name].(map[string]any)
	if !ok {
		section = map[string]any{}
		parent[name] = section
	}
	return section
}

func persistConfigSecrets(path string, configValues map[string]any) error {
	secrets := map[string]any{}
	if data, err := os.ReadFile(path); err == nil {
		if err := yaml.Unmarshal(data, &secrets); err != nil {
			return fmt.Errorf("parse secrets file: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("read secrets file: %w", err)
	}
	changed := false
	move := func(dottedPath string) error {
		value, exists := takeYAMLPath(configValues, strings.Split(dottedPath, ".")...)
		if !exists {
			return nil
		}
		setYAMLPath(secrets, value, strings.Split(dottedPath, ".")...)
		changed = true
		return nil
	}
	for _, dottedPath := range []string{
		"server.notifications.email.smtp.password",
		"server.cache.password",
		"server.database.password",
		"server.database.token",
		"server.pages.contact.captcha_secret_key",
	} {
		if err := move(dottedPath); err != nil {
			return err
		}
	}
	if cache, ok := yamlPath(configValues, "server", "cache").(map[string]any); ok {
		if cacheURL, ok := cache["url"].(string); ok && cacheURLHasCredential(cacheURL) {
			setYAMLPath(secrets, cacheURL, "server", "cache", "url")
			delete(cache, "url")
			changed = true
		}
	}
	if contact, ok := yamlPath(configValues, "server", "contact").(map[string]any); ok {
		for _, role := range []string{"admin", "security", "abuse", "general", "dpo"} {
			roleConfig, ok := contact[role].(map[string]any)
			if !ok {
				continue
			}
			if webhooks, exists := roleConfig["webhooks"]; exists {
				setYAMLPath(secrets, webhooks, "server", "contact", role, "webhooks")
				delete(roleConfig, "webhooks")
				changed = true
			}
		}
	}
	if credentials, exists := takeYAMLPath(configValues, "server", "ssl", "letsencrypt", "dns_credentials"); exists {
		credentialMap, ok := credentials.(map[string]any)
		if !ok {
			return fmt.Errorf("DNS credentials must be a flat map")
		}
		if len(credentialMap) == 0 {
			// An empty config map can mean that secrets.yml supplied the value.
			// Explicit clearing is handled by SaveEncryptedACMEDNSCredentials.
		} else {
			key, err := encryptionKeyFromSecrets(secrets)
			if err != nil {
				return err
			}
			stored := make(map[string]string, len(credentialMap))
			for name, raw := range credentialMap {
				value, ok := raw.(string)
				if !ok || value == "" {
					return fmt.Errorf("DNS credential %s is invalid", name)
				}
				if !strings.HasPrefix(value, "enc:v1:") {
					value, err = encryptSecretValue(key, value)
					if err != nil {
						return fmt.Errorf("encrypt DNS credential %s: %w", name, err)
					}
				} else if _, err := decryptSecretValue(key, value); err != nil {
					return fmt.Errorf("DNS credential %s cannot be decrypted", name)
				}
				stored[name] = value
			}
			setYAMLPath(secrets, stored, "server", "ssl", "letsencrypt", "dns_credentials")
			changed = true
		}
	}
	if !changed {
		return nil
	}
	return writeSecretsAtomic(path, secrets)
}

func yamlPath(values map[string]any, path ...string) any {
	var current any = values
	for _, part := range path {
		section, ok := current.(map[string]any)
		if !ok {
			return nil
		}
		current = section[part]
	}
	return current
}

func takeYAMLPath(values map[string]any, path ...string) (any, bool) {
	if len(path) == 0 {
		return nil, false
	}
	current := values
	for _, part := range path[:len(path)-1] {
		section, ok := current[part].(map[string]any)
		if !ok {
			return nil, false
		}
		current = section
	}
	value, exists := current[path[len(path)-1]]
	delete(current, path[len(path)-1])
	return value, exists
}

func setYAMLPath(values map[string]any, value any, path ...string) {
	if len(path) == 0 {
		return
	}
	current := values
	for _, part := range path[:len(path)-1] {
		current = secretSection(current, part)
	}
	current[path[len(path)-1]] = value
}

func encryptionKeyFromSecrets(values map[string]any) ([]byte, error) {
	encoded, _ := yamlPath(values, "server", "security", "encryption_key").(string)
	key, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(key) != 32 {
		return nil, fmt.Errorf("server.security.encryption_key must be available to persist DNS credentials")
	}
	return key, nil
}

func encryptSecretValue(key []byte, value string) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := aead.Seal(nonce, nonce, []byte(value), nil)
	return "enc:v1:" + base64.StdEncoding.EncodeToString(sealed), nil
}

func decryptSecretValue(key []byte, value string) (string, error) {
	if !strings.HasPrefix(value, "enc:v1:") {
		return "", fmt.Errorf("unsupported encrypted secret version")
	}
	sealed, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(value, "enc:v1:"))
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(sealed) < aead.NonceSize()+aead.Overhead() {
		return "", fmt.Errorf("encrypted secret is truncated")
	}
	nonce, ciphertext := sealed[:aead.NonceSize()], sealed[aead.NonceSize():]
	plaintext, err := aead.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", err
	}
	return string(plaintext), nil
}

func generatePrefixedToken(prefix string) (string, error) {
	const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	limit := big.NewInt(int64(len(alphabet)))
	var token strings.Builder
	token.WriteString(prefix)
	for range 32 {
		index, err := rand.Int(rand.Reader, limit)
		if err != nil {
			return "", err
		}
		token.WriteByte(alphabet[index.Int64()])
	}
	return token.String(), nil
}

func validMetricsToken(token string) bool {
	if len(token) != len("mtr_")+32 || !strings.HasPrefix(token, "mtr_") {
		return false
	}
	for _, char := range token[len("mtr_"):] {
		if !strings.ContainsRune("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", char) {
			return false
		}
	}
	return true
}

// UpdateMetricsToken persists one service token in secrets.yml. An empty value
// generates a replacement; an existing value is never returned to callers.
func UpdateMetricsToken(path, service, token string) (string, error) {
	updated, err := UpdateMetricsTokens(path, map[string]string{service: token})
	if err != nil {
		return "", err
	}
	return updated[service], nil
}

// UpdateMetricsTokens persists multiple service tokens in one atomic secrets
// file update. Empty values generate replacements.
func UpdateMetricsTokens(path string, replacements map[string]string) (map[string]string, error) {
	for service := range replacements {
		if service != "prometheus" && service != "grafana" && service != "loki" {
			return nil, fmt.Errorf("unsupported metrics service")
		}
	}
	values := map[string]any{}
	data, err := os.ReadFile(path)
	if err == nil {
		if err := yaml.Unmarshal(data, &values); err != nil {
			return nil, fmt.Errorf("parse secrets file: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("read secrets file: %w", err)
	}
	server, _ := values["server"].(map[string]any)
	if server == nil {
		server = map[string]any{}
		values["server"] = server
	}
	metrics, _ := server["metrics"].(map[string]any)
	if metrics == nil {
		metrics = map[string]any{}
		server["metrics"] = metrics
	}
	auth, _ := metrics["auth"].(map[string]any)
	if auth == nil {
		auth = map[string]any{}
		metrics["auth"] = auth
	}
	tokens, _ := auth["tokens"].(map[string]any)
	if tokens == nil {
		tokens = map[string]any{}
		auth["tokens"] = tokens
	}
	updated := make(map[string]string, len(replacements))
	for service, token := range replacements {
		if token == "" {
			token, err = generatePrefixedToken("mtr_")
			if err != nil {
				return nil, fmt.Errorf("generate metrics token: %w", err)
			}
		} else if !validMetricsToken(token) {
			return nil, fmt.Errorf("invalid metrics token")
		}
		tokens[service] = token
		updated[service] = token
	}
	if err := writeSecretsAtomic(path, values); err != nil {
		return nil, err
	}
	return updated, nil
}

func validOperatorToken(token string) bool {
	if len(token) != len("adm_")+32 || !strings.HasPrefix(token, "adm_") {
		return false
	}
	for _, char := range token[len("adm_"):] {
		if !strings.ContainsRune("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", char) {
			return false
		}
	}
	return true
}

// RotateOperatorToken atomically stores a new operator token and returns it once.
func RotateOperatorToken(path string) (string, error) {
	token, err := generatePrefixedToken("adm_")
	if err != nil {
		return "", fmt.Errorf("generate operator token: %w", err)
	}
	values := map[string]any{}
	data, err := os.ReadFile(path)
	if err == nil {
		if err := yaml.Unmarshal(data, &values); err != nil {
			return "", fmt.Errorf("parse secrets file: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return "", fmt.Errorf("read secrets file: %w", err)
	}
	serverConfig, ok := values["server"].(map[string]any)
	if !ok {
		serverConfig = map[string]any{}
		values["server"] = serverConfig
	}
	serverConfig["token"] = token
	if err := writeSecretsAtomic(path, values); err != nil {
		return "", err
	}
	return token, nil
}

func writeSecretsAtomic(path string, values map[string]any) error {
	resolved, err := resolveAtomicWritePath(path)
	if err != nil {
		return err
	}
	path = resolved
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("create secrets directory: %w", err)
	}
	data, err := yaml.Marshal(values)
	if err != nil {
		return fmt.Errorf("encode secrets file: %w", err)
	}
	temporary, err := os.CreateTemp(dir, ".secrets-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary secrets file: %w", err)
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := temporary.Chmod(0600); err != nil {
		return errors.Join(fmt.Errorf("secure temporary secrets file: %w", err), temporary.Close())
	}
	if _, err := temporary.Write(data); err != nil {
		return errors.Join(fmt.Errorf("write secrets file: %w", err), temporary.Close())
	}
	if err := temporary.Sync(); err != nil {
		return errors.Join(fmt.Errorf("sync secrets file: %w", err), temporary.Close())
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close secrets file: %w", err)
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return fmt.Errorf("install secrets file: %w", err)
	}
	return nil
}

func parsePositiveSessionDuration(value string) (time.Duration, error) {
	value = strings.TrimSpace(value)
	if strings.HasSuffix(value, "d") {
		days, err := strconv.Atoi(strings.TrimSuffix(value, "d"))
		if err != nil || days <= 0 {
			return 0, fmt.Errorf("invalid duration")
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	duration, err := time.ParseDuration(value)
	if err != nil || duration <= 0 {
		return 0, fmt.Errorf("invalid duration")
	}
	return duration, nil
}

var logRotatePattern = regexp.MustCompile(`(?i)^(?:never|daily|weekly|monthly|yearly|\d+(?:mb|gb)|(?:daily|weekly|monthly|yearly),\d+(?:mb|gb))$`)
var logKeepPattern = regexp.MustCompile(`(?i)^(?:none|forever|\d+|\d+[dwm])$`)

func validateLogsConfig(cfg *LogsConfig, mode string) error {
	defaults := defaultLogsConfig()
	switch strings.ToLower(strings.TrimSpace(cfg.Level)) {
	case "":
	case "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("server.logs.level must be debug, info, warn, or error")
	}
	if cfg.Defaults.Rotate == "" {
		cfg.Defaults.Rotate = defaults.Defaults.Rotate
	}
	if cfg.Defaults.Keep == "" {
		cfg.Defaults.Keep = defaults.Defaults.Keep
	}
	if !logRotatePattern.MatchString(cfg.Defaults.Rotate) {
		return fmt.Errorf("server.logs.defaults.rotate is invalid")
	}
	if !logKeepPattern.MatchString(cfg.Defaults.Keep) {
		return fmt.Errorf("server.logs.defaults.keep is invalid")
	}
	if mode != "production" && mode != "development" && mode != "debug" {
		mode = "production"
	}
	if cfg.Level == "" {
		cfg.Level = "info"
		if mode == "development" || mode == "debug" {
			cfg.Level = "debug"
		}
	}
	for _, item := range []struct {
		name          string
		kind          *LogKindConfig
		formats       []string
		defaultFormat string
	}{
		{"access", &cfg.Access, []string{"apache", "nginx", "json", "custom"}, "apache"},
		{"server", &cfg.ServerLog, []string{"text", "json"}, "text"},
		{"error", &cfg.Error, []string{"text", "json"}, "text"},
		{"security", &cfg.Security, []string{"fail2ban", "syslog", "cef", "json", "text"}, "fail2ban"},
		{"debug", &cfg.Debug, []string{"text", "json"}, "text"},
	} {
		if item.kind.Filename == "" {
			item.kind.Filename = item.name + ".log"
		}
		if filepath.Base(item.kind.Filename) != item.kind.Filename || item.kind.Filename == "." || item.kind.Filename == ".." || strings.ContainsAny(item.kind.Filename, "\\/\x00") {
			return fmt.Errorf("server.logs.%s.filename must be a file name inside the log directory", item.name)
		}
		if item.kind.Format == "" {
			item.kind.Format = item.defaultFormat
		}
		valid := false
		for _, format := range item.formats {
			if item.kind.Format == format {
				valid = true
				break
			}
		}
		if !valid {
			return fmt.Errorf("server.logs.%s.format is invalid", item.name)
		}
		if item.kind.Rotate != "" && !logRotatePattern.MatchString(item.kind.Rotate) {
			return fmt.Errorf("server.logs.%s.rotate is invalid", item.name)
		}
		if item.kind.Keep != "" && !logKeepPattern.MatchString(item.kind.Keep) {
			return fmt.Errorf("server.logs.%s.keep is invalid", item.name)
		}
		if item.kind.Format == "custom" && strings.TrimSpace(item.kind.Custom) == "" && strings.TrimSpace(cfg.Defaults.Custom) == "" {
			return fmt.Errorf("server.logs.%s custom format requires a format string", item.name)
		}
	}
	if cfg.Audit.Filename == "" {
		cfg.Audit.Filename = "audit.log"
	}
	if filepath.Base(cfg.Audit.Filename) != cfg.Audit.Filename || strings.ContainsAny(cfg.Audit.Filename, "\\/\x00") {
		return fmt.Errorf("server.logs.audit.filename must be a file name inside the log directory")
	}
	if cfg.Audit.Format == "" {
		cfg.Audit.Format = "json"
	}
	if cfg.Audit.Format != "json" {
		return fmt.Errorf("server.logs.audit.format must be json")
	}
	if cfg.Audit.Rotate == "" {
		cfg.Audit.Rotate = "daily"
	}
	if cfg.Audit.Keep == "" {
		cfg.Audit.Keep = "none"
	}
	if !logRotatePattern.MatchString(cfg.Audit.Rotate) || !logKeepPattern.MatchString(cfg.Audit.Keep) {
		return fmt.Errorf("server.logs.audit rotation or retention policy is invalid")
	}
	loki := &cfg.Remote.Loki
	if loki.Auth.Type == "" {
		loki.Auth.Type = "none"
	}
	switch loki.Auth.Type {
	case "none":
		if loki.Auth.BearerToken != "" || loki.Auth.Username != "" || loki.Auth.Password != "" {
			return fmt.Errorf("server.logs.remote.loki.auth credentials require bearer or basic type")
		}
	case "bearer":
		if loki.Auth.BearerToken == "" || loki.Auth.Username != "" || loki.Auth.Password != "" {
			return fmt.Errorf("server.logs.remote.loki.auth bearer requires only bearer_token")
		}
	case "basic":
		if loki.Auth.Username == "" || loki.Auth.Password == "" || loki.Auth.BearerToken != "" {
			return fmt.Errorf("server.logs.remote.loki.auth basic requires username and password")
		}
	default:
		return fmt.Errorf("server.logs.remote.loki.auth.type must be none, bearer, or basic")
	}
	if loki.Enabled {
		u, err := url.ParseRequestURI(loki.PushURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || !strings.HasSuffix(strings.TrimRight(u.Path, "/"), "/loki/api/v1/push") || u.User != nil {
			return fmt.Errorf("server.logs.remote.loki.push_url must be an HTTP(S) URL ending in /loki/api/v1/push without credentials")
		}
	}
	if loki.BatchSize <= 0 || loki.QueueCapacity <= 0 {
		return fmt.Errorf("server.logs.remote.loki batch_size and queue_capacity must be positive")
	}
	if _, err := time.ParseDuration(loki.FlushInterval); err != nil || mustDuration(loki.FlushInterval) <= 0 {
		return fmt.Errorf("server.logs.remote.loki.flush_interval must be a positive duration")
	}
	syslog := &cfg.Remote.Syslog
	if syslog.Transport == "" {
		syslog.Transport = "udp"
	}
	if syslog.Transport != "udp" && syslog.Transport != "tcp" && syslog.Transport != "tls" {
		return fmt.Errorf("server.logs.remote.syslog.transport must be udp, tcp, or tls")
	}
	if syslog.Enabled {
		if strings.TrimSpace(syslog.Address) == "" {
			return fmt.Errorf("server.logs.remote.syslog.address is required when enabled")
		}
		if _, _, err := net.SplitHostPort(syslog.Address); err != nil {
			if strings.Contains(err.Error(), "missing port") {
				syslog.Address = net.JoinHostPort(syslog.Address, defaultSyslogPort(syslog.Transport))
			} else {
				return fmt.Errorf("server.logs.remote.syslog.address must be host[:port]")
			}
		}
	}
	if syslog.AppName == "" {
		syslog.AppName = "casspeed"
	}
	if syslog.Facility == "" {
		syslog.Facility = "user"
	}
	if !validSyslogFacility(syslog.Facility) {
		return fmt.Errorf("server.logs.remote.syslog.facility is invalid")
	}
	for _, file := range []string{syslog.TLS.CAFile, syslog.TLS.ClientCertFile, syslog.TLS.ClientKeyFile} {
		if file != "" && (filepath.IsAbs(file) || filepath.Clean(file) != file || file == ".." || strings.HasPrefix(file, ".."+string(filepath.Separator))) {
			return fmt.Errorf("server.logs.remote.syslog.tls file paths must stay inside config_dir/ssl")
		}
	}
	if (syslog.TLS.ClientCertFile == "") != (syslog.TLS.ClientKeyFile == "") {
		return fmt.Errorf("server.logs.remote.syslog.tls client_cert_file and client_key_file must be configured together")
	}
	return nil
}

func mustDuration(value string) time.Duration {
	duration, _ := time.ParseDuration(value)
	return duration
}

func normalizeLoadedConfigValues(cfg *Config, warn func(string)) {
	defaults := Default()
	if duration, ok := parseClusterPruneAfter(cfg.Server.Cluster.PruneAfter); !ok {
		warn("server.cluster.prune_after")
		cfg.Server.Cluster.PruneAfter = defaults.Server.Cluster.PruneAfter
	} else {
		if duration == 0 {
			cfg.Server.Cluster.PruneAfter = "0"
		} else {
			cfg.Server.Cluster.PruneAfter = duration.String()
		}
	}
	normalizeLoadedLogsConfig(&cfg.Server.Logs, cfg.Server.Mode, &defaults.Server.Logs, warn)
	for _, setting := range []struct {
		key   string
		value *string
		def   string
	}{
		{key: "server.geoip.unknown_behavior", value: &cfg.Server.GeoIP.UnknownBehavior, def: defaults.Server.GeoIP.UnknownBehavior},
		{key: "server.geoip.tor_behavior", value: &cfg.Server.GeoIP.TorBehavior, def: defaults.Server.GeoIP.TorBehavior},
	} {
		*setting.value = strings.ToLower(strings.TrimSpace(*setting.value))
		if *setting.value != "allow" && *setting.value != "block" {
			warn(setting.key)
			*setting.value = setting.def
		}
	}
	normalizeLoadedGeoIPConfig(&cfg.Server.GeoIP, &defaults.Server.GeoIP, warn)
	for _, role := range []struct {
		name  string
		value *SessionRoleConfig
		def   SessionRoleConfig
	}{
		{name: "admin", value: &cfg.Server.Session.Admin, def: defaults.Server.Session.Admin},
		{name: "user", value: &cfg.Server.Session.User, def: defaults.Server.Session.User},
	} {
		for _, duration := range []struct {
			field string
			value *string
			def   string
		}{{"max_age", &role.value.MaxAge, role.def.MaxAge}, {"idle_timeout", &role.value.IdleTimeout, role.def.IdleTimeout}} {
			if _, err := parsePositiveSessionDuration(*duration.value); err != nil {
				warn("server.session." + role.name + "." + duration.field)
				*duration.value = duration.def
			}
		}
		if strings.TrimSpace(role.value.CookieName) == "" || strings.ContainsAny(role.value.CookieName, " \t\r\n;,") {
			warn("server.session." + role.name + ".cookie_name")
			role.value.CookieName = role.def.CookieName
		}
	}
	if strings.EqualFold(cfg.Server.Session.Admin.CookieName, cfg.Server.Session.User.CookieName) {
		warn("server.session.user.cookie_name")
		cfg.Server.Session.User.CookieName = defaults.Server.Session.User.CookieName
		if strings.EqualFold(cfg.Server.Session.Admin.CookieName, cfg.Server.Session.User.CookieName) {
			warn("server.session.admin.cookie_name")
			cfg.Server.Session.Admin.CookieName = defaults.Server.Session.Admin.CookieName
		}
	}
	cfg.Server.Session.Secure = strings.ToLower(strings.TrimSpace(cfg.Server.Session.Secure))
	if cfg.Server.Session.Secure != "auto" && cfg.Server.Session.Secure != "true" && cfg.Server.Session.Secure != "false" {
		warn("server.session.secure")
		cfg.Server.Session.Secure = defaults.Server.Session.Secure
	}
	cfg.Server.Session.SameSite = strings.ToLower(strings.TrimSpace(cfg.Server.Session.SameSite))
	switch cfg.Server.Session.SameSite {
	case "strict", "lax", "none":
	default:
		warn("server.session.same_site")
		cfg.Server.Session.SameSite = defaults.Server.Session.SameSite
	}
	if cfg.Server.Notifications.RetentionDays < 1 || cfg.Server.Notifications.RetentionDays > 3650 {
		warn("server.notifications.retention_days")
		cfg.Server.Notifications.RetentionDays = defaults.Server.Notifications.RetentionDays
	}
	if cfg.Server.Notifications.WebUI.Position == "" {
		cfg.Server.Notifications.WebUI.Position = defaults.Server.Notifications.WebUI.Position
	}
	switch cfg.Server.Notifications.WebUI.Position {
	case "top-right", "top-left", "bottom-right", "bottom-left":
	default:
		warn("server.notifications.webui.position")
		cfg.Server.Notifications.WebUI.Position = defaults.Server.Notifications.WebUI.Position
	}
	if cfg.Server.Notifications.WebUI.Duration < 0 {
		warn("server.notifications.webui.duration")
		cfg.Server.Notifications.WebUI.Duration = defaults.Server.Notifications.WebUI.Duration
	}
	if cfg.Server.Notifications.WebUI.WarningDuration < 0 {
		warn("server.notifications.webui.warning_duration")
		cfg.Server.Notifications.WebUI.WarningDuration = defaults.Server.Notifications.WebUI.WarningDuration
	}
	if !ValidSSLExpiringDays(cfg.Server.Notifications.SSLExpiringDays) {
		warn("server.notifications.ssl_expiring_days")
		cfg.Server.Notifications.SSLExpiringDays = defaults.Server.Notifications.SSLExpiringDays
	}
	if cfg.Server.Notifications.Email.SMTP.Port < 1 || cfg.Server.Notifications.Email.SMTP.Port > 65535 {
		warn("server.notifications.email.smtp.port")
		cfg.Server.Notifications.Email.SMTP.Port = defaults.Server.Notifications.Email.SMTP.Port
	}
	database := &cfg.Server.Database
	database.Driver = strings.ToLower(strings.TrimSpace(database.Driver))
	switch database.Driver {
	case "", "file", "sqlite", "sqlite2", "sqlite3", "postgres", "pgsql", "postgresql", "mysql", "mariadb", "mssql", "sqlserver", "libsql", "turso":
	default:
		warn("server.database.driver")
		database.Driver = defaults.Server.Database.Driver
	}
	if database.Port < 0 || database.Port > 65535 {
		warn("server.database.port")
		database.Port = defaults.Server.Database.Port
	}
	if database.MaxOpen < 0 {
		warn("server.database.max_open")
		database.MaxOpen = defaults.Server.Database.MaxOpen
	}
	if database.MaxIdle < 0 {
		warn("server.database.max_idle")
		database.MaxIdle = defaults.Server.Database.MaxIdle
	}
	if database.MaxOpen > 0 && database.MaxIdle > database.MaxOpen {
		warn("server.database.max_open")
		warn("server.database.max_idle")
		database.MaxOpen = defaults.Server.Database.MaxOpen
		database.MaxIdle = defaults.Server.Database.MaxIdle
	}
	if database.MaxLife != "" {
		if lifetime, err := time.ParseDuration(database.MaxLife); err != nil || lifetime <= 0 {
			warn("server.database.max_lifetime")
			database.MaxLife = defaults.Server.Database.MaxLife
		}
	}
	tokens := &cfg.Server.Security.Tokens
	tokenDefaults := defaults.Server.Security.Tokens
	tokens.DefaultExpiry = strings.TrimSpace(tokens.DefaultExpiry)
	if tokens.DefaultExpiry == "" {
		tokens.DefaultExpiry = "0"
	}
	defaultExpiry := time.Duration(0)
	if tokens.DefaultExpiry != "0" {
		parsed, err := ParseDuration(tokens.DefaultExpiry)
		if err != nil || parsed <= 0 {
			warn("server.security.tokens.default_expiry")
			tokens.DefaultExpiry = tokenDefaults.DefaultExpiry
		} else {
			defaultExpiry = parsed
		}
	}
	tokens.MaxExpiry = strings.TrimSpace(tokens.MaxExpiry)
	maxExpiry, maxExpiryErr := ParseDuration(tokens.MaxExpiry)
	if tokens.MaxExpiry == "" || maxExpiryErr != nil || maxExpiry <= 0 {
		warn("server.security.tokens.max_expiry")
		tokens.MaxExpiry = tokenDefaults.MaxExpiry
		maxExpiry, _ = ParseDuration(tokens.MaxExpiry)
	}
	tokens.RotationReminder = strings.TrimSpace(tokens.RotationReminder)
	rotationReminder, rotationReminderErr := ParseDuration(tokens.RotationReminder)
	if tokens.RotationReminder == "" || rotationReminderErr != nil || rotationReminder <= 0 {
		warn("server.security.tokens.rotation_reminder")
		tokens.RotationReminder = tokenDefaults.RotationReminder
	}
	if defaultExpiry > maxExpiry {
		warn("server.security.tokens.default_expiry")
		tokens.DefaultExpiry = tokenDefaults.DefaultExpiry
	}
	cfg.Data.CVE.Source = strings.TrimSpace(cfg.Data.CVE.Source)
	cveURL, cveURLErr := url.Parse(cfg.Data.CVE.Source)
	if cveURLErr != nil || cveURL == nil || !strings.EqualFold(cveURL.Scheme, "https") || strings.TrimSpace(cveURL.Host) == "" {
		warn("data.cve.source")
		cfg.Data.CVE.Source = defaults.Data.CVE.Source
	}
	smtpTLS := strings.ToLower(strings.TrimSpace(cfg.Server.Notifications.Email.SMTP.TLS))
	switch smtpTLS {
	case "auto", "starttls", "tls", "none":
		cfg.Server.Notifications.Email.SMTP.TLS = smtpTLS
	default:
		warn("server.notifications.email.smtp.tls")
		cfg.Server.Notifications.Email.SMTP.TLS = defaults.Server.Notifications.Email.SMTP.TLS
	}
	if cfg.Server.Notifications.Email.Events != nil {
		eventDefaults := DefaultEmailEventPolicies()
		for event := range cfg.Server.Notifications.Email.Events {
			if _, supported := eventDefaults[event]; !supported {
				warn("server.notifications.email.events." + event)
				delete(cfg.Server.Notifications.Email.Events, event)
			}
		}
	}
}

func normalizeLoadedGeoIPConfig(configuration, defaults *GeoIPConfig, warn func(string)) {
	if configuration == nil || defaults == nil || warn == nil {
		return
	}
	normalizeCountries := func(key string, values *[]string, fallback []string) {
		seen := make(map[string]struct{}, len(*values))
		normalized := make([]string, 0, len(*values))
		for _, value := range *values {
			country := strings.ToUpper(strings.TrimSpace(value))
			if len(country) != 2 || country[0] < 'A' || country[0] > 'Z' || country[1] < 'A' || country[1] > 'Z' {
				warn(key)
				*values = append([]string(nil), fallback...)
				return
			}
			if _, exists := seen[country]; !exists {
				normalized = append(normalized, country)
				seen[country] = struct{}{}
			}
		}
		*values = normalized
	}
	normalizeCountries("server.geoip.deny_countries", &configuration.DenyCountries, defaults.DenyCountries)
	normalizeCountries("server.geoip.allow_countries", &configuration.AllowCountries, defaults.AllowCountries)

	presetNames := make([]string, 0, len(configuration.Presets))
	for name := range configuration.Presets {
		presetNames = append(presetNames, name)
	}
	sort.Strings(presetNames)
	for _, name := range presetNames {
		values := configuration.Presets[name]
		key := "server.geoip.presets." + name
		if !validGeoIPPresetNamePattern.MatchString(name) || values == nil || len(values) > 250 {
			warn(key)
			if fallback, exists := defaults.Presets[name]; exists {
				configuration.Presets[name] = append([]string(nil), fallback...)
			} else {
				delete(configuration.Presets, name)
			}
			continue
		}
		presetCountries := configuration.Presets[name]
		normalizeCountries(key, &presetCountries, defaults.Presets[name])
		if presetCountries == nil && defaults.Presets[name] == nil {
			delete(configuration.Presets, name)
		} else {
			configuration.Presets[name] = presetCountries
		}
	}

	restrictionCountries := make([]string, 0, len(configuration.ContentRestrictions))
	for country := range configuration.ContentRestrictions {
		restrictionCountries = append(restrictionCountries, country)
	}
	sort.Strings(restrictionCountries)
	for _, originalCountry := range restrictionCountries {
		country := strings.ToUpper(strings.TrimSpace(originalCountry))
		key := "server.geoip.content_restrictions." + originalCountry
		if country != "UNKNOWN" && country != "TOR" && (len(country) != 2 || country[0] < 'A' || country[0] > 'Z' || country[1] < 'A' || country[1] > 'Z') {
			warn(key)
			delete(configuration.ContentRestrictions, originalCountry)
			continue
		}
		resources := configuration.ContentRestrictions[originalCountry]
		valid := true
		for _, resource := range resources {
			resourceType, resourceID, found := strings.Cut(strings.TrimSpace(resource), ":")
			if !found || resourceType != "speedtest" || resourceID == "" || strings.ContainsAny(resourceType+resourceID, " /\\\x00") {
				valid = false
				break
			}
		}
		if !valid {
			warn(key)
			delete(configuration.ContentRestrictions, originalCountry)
			continue
		}
		if country != originalCountry {
			delete(configuration.ContentRestrictions, originalCountry)
			configuration.ContentRestrictions[country] = resources
		}
	}
}

func parseClusterPruneAfter(raw string) (time.Duration, bool) {
	value := strings.TrimSpace(strings.ToLower(raw))
	if value == "0" {
		return 0, true
	}
	unit := "h"
	if len(value) > 0 {
		last := value[len(value)-1:]
		if last == "m" || last == "h" || last == "d" {
			unit, value = last, value[:len(value)-1]
		}
	}
	amount, err := strconv.ParseFloat(value, 64)
	if err != nil || amount <= 0 {
		return time.Hour, false
	}
	var duration time.Duration
	switch unit {
	case "m":
		duration = time.Duration(amount * float64(time.Minute))
	case "h":
		duration = time.Duration(amount * float64(time.Hour))
	case "d":
		duration = time.Duration(amount * float64(24*time.Hour))
	default:
		return time.Hour, false
	}
	if duration < time.Minute {
		return time.Hour, false
	}
	return duration, true
}

func normalizeLoadedConfigMap(values map[string]any, warn func(string)) {
	server, ok := values["server"].(map[string]any)
	if !ok {
		return
	}
	notifications, ok := server["notifications"].(map[string]any)
	if !ok {
		return
	}
	email, ok := notifications["email"].(map[string]any)
	if !ok {
		return
	}
	smtp, ok := email["smtp"].(map[string]any)
	if !ok {
		return
	}
	port, exists := smtp["port"]
	if !exists {
		return
	}
	var parsed int
	valid := false
	switch typed := port.(type) {
	case int:
		parsed, valid = typed, typed >= 1 && typed <= 65535
	case int64:
		parsed, valid = int(typed), typed >= 1 && typed <= 65535
	case uint64:
		if typed <= 65535 {
			parsed, valid = int(typed), typed >= 1
		}
	case string:
		if number, err := strconv.Atoi(strings.TrimSpace(typed)); err == nil && number >= 1 && number <= 65535 {
			parsed, valid = number, true
		}
	}
	if !valid {
		warn("server.notifications.email.smtp.port")
		smtp["port"] = 587
		return
	}
	smtp["port"] = parsed
}

func normalizeLoadedLogsConfig(configuration *LogsConfig, mode string, defaults *LogsConfig, warn func(string)) {
	mode = strings.ToLower(strings.TrimSpace(mode))
	defaultLevel := defaults.Level
	if mode == "development" || mode == "debug" {
		defaultLevel = "debug"
	}
	level := strings.ToLower(strings.TrimSpace(configuration.Level))
	if level != "" && level != "debug" && level != "info" && level != "warn" && level != "error" {
		warn("server.logs.level")
		configuration.Level = defaultLevel
	}
	if configuration.Defaults.Rotate != "" && !logRotatePattern.MatchString(configuration.Defaults.Rotate) {
		warn("server.logs.defaults.rotate")
		configuration.Defaults.Rotate = defaults.Defaults.Rotate
	}
	if configuration.Defaults.Keep != "" && !logKeepPattern.MatchString(configuration.Defaults.Keep) {
		warn("server.logs.defaults.keep")
		configuration.Defaults.Keep = defaults.Defaults.Keep
	}
	for _, item := range []struct {
		name          string
		kind          *LogKindConfig
		defaultKind   LogKindConfig
		formats       []string
		defaultFormat string
	}{
		{"access", &configuration.Access, defaults.Access, []string{"apache", "nginx", "json", "custom"}, "apache"},
		{"server", &configuration.ServerLog, defaults.ServerLog, []string{"text", "json"}, "text"},
		{"error", &configuration.Error, defaults.Error, []string{"text", "json"}, "text"},
		{"security", &configuration.Security, defaults.Security, []string{"fail2ban", "syslog", "cef", "json", "text"}, "fail2ban"},
		{"debug", &configuration.Debug, defaults.Debug, []string{"text", "json"}, "text"},
	} {
		if item.kind.Filename != "" && (filepath.Base(item.kind.Filename) != item.kind.Filename || strings.ContainsAny(item.kind.Filename, "\\/\x00")) {
			warn("server.logs." + item.name + ".filename")
			item.kind.Filename = item.defaultKind.Filename
		}
		if item.kind.Format != "" {
			valid := false
			for _, format := range item.formats {
				if item.kind.Format == format {
					valid = true
					break
				}
			}
			if !valid {
				warn("server.logs." + item.name + ".format")
				item.kind.Format = item.defaultFormat
			}
		}
		if item.kind.Format == "custom" && strings.TrimSpace(item.kind.Custom) == "" && strings.TrimSpace(configuration.Defaults.Custom) == "" {
			warn("server.logs." + item.name + ".format")
			item.kind.Format = item.defaultFormat
		}
		if item.kind.Rotate != "" && !logRotatePattern.MatchString(item.kind.Rotate) {
			warn("server.logs." + item.name + ".rotate")
			item.kind.Rotate = item.defaultKind.Rotate
		}
		if item.kind.Keep != "" && !logKeepPattern.MatchString(item.kind.Keep) {
			warn("server.logs." + item.name + ".keep")
			item.kind.Keep = item.defaultKind.Keep
		}
	}
	if configuration.Audit.Filename != "" && (filepath.Base(configuration.Audit.Filename) != configuration.Audit.Filename || strings.ContainsAny(configuration.Audit.Filename, "\\/\x00")) {
		warn("server.logs.audit.filename")
		configuration.Audit.Filename = defaults.Audit.Filename
	}
	if configuration.Audit.Format != "" && configuration.Audit.Format != "json" {
		warn("server.logs.audit.format")
		configuration.Audit.Format = defaults.Audit.Format
	}
	if configuration.Audit.Rotate != "" && !logRotatePattern.MatchString(configuration.Audit.Rotate) {
		warn("server.logs.audit.rotate")
		configuration.Audit.Rotate = defaults.Audit.Rotate
	}
	if configuration.Audit.Keep != "" && !logKeepPattern.MatchString(configuration.Audit.Keep) {
		warn("server.logs.audit.keep")
		configuration.Audit.Keep = defaults.Audit.Keep
	}
	loki := &configuration.Remote.Loki
	defaultLoki := defaults.Remote.Loki
	if loki.Auth.Type == "" {
		loki.Auth.Type = defaultLoki.Auth.Type
	}
	if loki.Auth.Type != "" && loki.Auth.Type != "none" && loki.Auth.Type != "bearer" && loki.Auth.Type != "basic" {
		warn("server.logs.remote.loki.auth.type")
		loki.Auth = defaultLoki.Auth
	}
	if loki.Auth.Type == "none" && (loki.Auth.BearerToken != "" || loki.Auth.Username != "" || loki.Auth.Password != "") ||
		loki.Auth.Type == "bearer" && (loki.Auth.BearerToken == "" || loki.Auth.Username != "" || loki.Auth.Password != "") ||
		loki.Auth.Type == "basic" && (loki.Auth.Username == "" || loki.Auth.Password == "" || loki.Auth.BearerToken != "") {
		warn("server.logs.remote.loki.auth.type")
		loki.Auth = defaultLoki.Auth
	}
	if loki.Enabled {
		u, err := url.ParseRequestURI(loki.PushURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || !strings.HasSuffix(strings.TrimRight(u.Path, "/"), "/loki/api/v1/push") || u.User != nil {
			warn("server.logs.remote.loki.push_url")
			loki.Enabled = false
		}
	}
	if loki.BatchSize <= 0 {
		warn("server.logs.remote.loki.batch_size")
		loki.BatchSize = defaultLoki.BatchSize
	}
	if loki.QueueCapacity <= 0 {
		warn("server.logs.remote.loki.queue_capacity")
		loki.QueueCapacity = defaultLoki.QueueCapacity
	}
	if interval, err := time.ParseDuration(loki.FlushInterval); err != nil || interval <= 0 {
		warn("server.logs.remote.loki.flush_interval")
		loki.FlushInterval = defaultLoki.FlushInterval
	}
	syslog := &configuration.Remote.Syslog
	defaultSyslog := defaults.Remote.Syslog
	if syslog.Transport != "" && syslog.Transport != "udp" && syslog.Transport != "tcp" && syslog.Transport != "tls" {
		warn("server.logs.remote.syslog.transport")
		syslog.Transport = defaultSyslog.Transport
	}
	if syslog.Enabled {
		if strings.TrimSpace(syslog.Address) == "" {
			warn("server.logs.remote.syslog.address")
			syslog.Enabled = false
		} else if _, _, err := net.SplitHostPort(syslog.Address); err != nil && !strings.Contains(err.Error(), "missing port") {
			warn("server.logs.remote.syslog.address")
			syslog.Enabled = false
		}
	}
	if syslog.Facility != "" && !validSyslogFacility(syslog.Facility) {
		warn("server.logs.remote.syslog.facility")
		syslog.Facility = defaultSyslog.Facility
	}
	for _, item := range []struct {
		key   string
		value *string
	}{
		{"ca_file", &syslog.TLS.CAFile},
		{"client_cert_file", &syslog.TLS.ClientCertFile},
		{"client_key_file", &syslog.TLS.ClientKeyFile},
	} {
		if *item.value != "" && (filepath.IsAbs(*item.value) || filepath.Clean(*item.value) != *item.value || *item.value == ".." || strings.HasPrefix(*item.value, ".."+string(filepath.Separator))) {
			warn("server.logs.remote.syslog.tls." + item.key)
			*item.value = ""
		}
	}
	if (syslog.TLS.ClientCertFile == "") != (syslog.TLS.ClientKeyFile == "") {
		warn("server.logs.remote.syslog.tls.client_cert_file")
		warn("server.logs.remote.syslog.tls.client_key_file")
		syslog.TLS.ClientCertFile = defaultSyslog.TLS.ClientCertFile
		syslog.TLS.ClientKeyFile = defaultSyslog.TLS.ClientKeyFile
	}
}

func defaultSyslogPort(transport string) string {
	if transport == "tls" {
		return "6514"
	}
	return "514"
}

func validSyslogFacility(value string) bool {
	switch value {
	case "kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron", "authpriv", "ftp", "ntp", "audit", "alert", "clock", "local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7":
		return true
	}
	return false
}

// Validate checks configuration for errors
func (c *Config) Validate() error {
	return c.validate(true)
}

// ValidateDatabase checks the saved database connection settings without
// applying defaults or changing unrelated configuration.
func (c *Config) ValidateDatabase() error {
	if err := validateDatabaseConfig(&c.Server.Database); err != nil {
		return err
	}
	return resolveDatabaseTLSFiles(&c.Server.Database, c.Runtime.ConfigDir)
}

// ValidateStartup checks the application configuration while allowing the
// database connection settings to fail into the server's maintenance mode.
func (c *Config) ValidateStartup() error {
	database := c.Server.Database
	if err := c.ValidateDatabase(); err != nil {
		log.Printf("ERROR: database connection configuration is invalid (%v); continuing startup in maintenance mode", err)
		c.Server.Database = Default().Server.Database
		validationErr := c.validate(false)
		c.Server.Database = database
		return validationErr
	}
	return c.validate(true)
}

func (c *Config) validate(validateDatabase bool) error {
	if validateDatabase {
		if err := c.ValidateDatabase(); err != nil {
			return err
		}
	}
	if validateDatabase && normalizeDatabaseDriver(c.Server.Database.Driver) == "libsql" && (strings.TrimSpace(c.Server.Cluster.NodeID) != "" || c.Server.Cache.Cluster) {
		return errors.New("libSQL is not supported for cluster mode")
	}
	if err := normalizeEmailEventPolicies(&c.Server.Notifications.Email.Events); err != nil {
		return err
	}
	normalizePublicOrigin(&c.Server.PublicOrigin, c)
	normalizeURLDetection(&c.Server.URLDetection, c)
	if err := validateLogsConfig(&c.Server.Logs, c.Server.Mode); err != nil {
		return err
	}
	validateBackupRetention(&c.Server.Backup.Retention, c)
	normalizeRestoreConfig(&c.Server.Restore, c)
	normalizeServerUpdateConfig(&c.Server.Update, c)
	normalizeRequestLimits(&c.Server.Limits, c)
	if interval, err := time.ParseDuration(strings.TrimSpace(c.Server.Maintenance.SelfHealing.RetryInterval)); err != nil || interval < time.Second || interval > 24*time.Hour {
		c.WarnInvalidConfigKey("server.maintenance.self_healing.retry_interval")
		c.Server.Maintenance.SelfHealing.RetryInterval = "30s"
	}
	if c.Server.Maintenance.SelfHealing.MaxAttempts < 0 {
		c.WarnInvalidConfigKey("server.maintenance.self_healing.max_attempts")
		c.Server.Maintenance.SelfHealing.MaxAttempts = 0
	}
	if c.Server.Maintenance.Cleanup.DiskThreshold < 1 || c.Server.Maintenance.Cleanup.DiskThreshold > 100 {
		c.WarnInvalidConfigKey("server.maintenance.cleanup.disk_threshold")
		c.Server.Maintenance.Cleanup.DiskThreshold = 90
	}
	if c.Server.Maintenance.Cleanup.LogRetentionDays < 1 {
		c.WarnInvalidConfigKey("server.maintenance.cleanup.log_retention_days")
		c.Server.Maintenance.Cleanup.LogRetentionDays = 7
	}
	if err := validateGeoIPConfig(&c.Server.GeoIP); err != nil {
		return err
	}
	if strings.TrimSpace(c.Data.CVE.Source) == "" {
		c.Data.CVE.Source = "https://nvd.nist.gov/feeds/json/cve/2.0"
	}
	nvdURL, nvdErr := url.Parse(c.Data.CVE.Source)
	if nvdErr != nil || nvdURL.Scheme != "https" || nvdURL.Host == "" {
		return fmt.Errorf("data.cve.source must be an HTTPS URL")
	}
	if strings.TrimSpace(c.Data.Trivy.Source) == "" {
		c.Data.Trivy.Source = "ghcr.io/aquasecurity/trivy-db:2"
	}
	c.Output.Color = strings.ToLower(strings.TrimSpace(c.Output.Color))
	if c.Output.Color == "" {
		c.Output.Color = "auto"
	} else if c.Output.Color != "auto" {
		if _, err := ParseBool(c.Output.Color, false); err != nil {
			c.WarnInvalidConfigKey("output.color")
			c.Output.Color = "auto"
		}
	}
	c.normalizeI18n()
	normalizeConfiguredBaseURL(&c.Server.BaseURL, "", c)
	if c.Server.Notifications.RetentionDays == 0 {
		c.Server.Notifications.RetentionDays = 30
	}
	if !ValidSSLExpiringDays(c.Server.Notifications.SSLExpiringDays) {
		c.WarnInvalidConfigKey("server.notifications.ssl_expiring_days")
		c.Server.Notifications.SSLExpiringDays = 7
	}
	if c.Server.Notifications.RetentionDays < 1 || c.Server.Notifications.RetentionDays > 3650 {
		return fmt.Errorf("server.notifications.retention_days must be between 1 and 3650")
	}
	if c.Server.Notifications.WebUI.Position == "" {
		c.Server.Notifications.WebUI.Position = "top-right"
	}
	switch c.Server.Notifications.WebUI.Position {
	case "top-right", "top-left", "bottom-right", "bottom-left":
	default:
		return fmt.Errorf("server.notifications.webui.position must be top-right, top-left, bottom-right, or bottom-left")
	}
	if c.Server.Notifications.WebUI.Duration < 0 || c.Server.Notifications.WebUI.WarningDuration < 0 {
		return fmt.Errorf("server.notifications.webui durations cannot be negative")
	}
	for role, session := range map[string]SessionRoleConfig{"admin": c.Server.Session.Admin, "user": c.Server.Session.User} {
		if _, err := parsePositiveSessionDuration(session.MaxAge); err != nil {
			return fmt.Errorf("server.session.%s.max_age must be a positive duration", role)
		}
		if _, err := parsePositiveSessionDuration(session.IdleTimeout); err != nil {
			return fmt.Errorf("server.session.%s.idle_timeout must be a positive duration", role)
		}
		if strings.TrimSpace(session.CookieName) == "" || strings.ContainsAny(session.CookieName, " \t\r\n;,") {
			return fmt.Errorf("server.session.%s.cookie_name must be a valid cookie name", role)
		}
	}
	if strings.EqualFold(c.Server.Session.Admin.CookieName, c.Server.Session.User.CookieName) {
		return fmt.Errorf("server.session.admin.cookie_name and server.session.user.cookie_name must differ")
	}
	if secure := strings.ToLower(strings.TrimSpace(c.Server.Session.Secure)); secure != "auto" && secure != "true" && secure != "false" {
		return fmt.Errorf("server.session.secure must be auto, true, or false")
	}
	switch strings.ToLower(strings.TrimSpace(c.Server.Session.SameSite)) {
	case "strict", "lax", "none":
	default:
		return fmt.Errorf("server.session.same_site must be strict, lax, or none")
	}
	if c.Server.APIVersion == "" {
		c.Server.APIVersion = "v1"
	}
	if c.Server.APIVersion != "v1" && c.Server.APIVersion != "v2" {
		return fmt.Errorf("server.api_version must be v1 or v2")
	}
	if err := ValidateTracking(&c.Server.Tracking); err != nil {
		return err
	}
	if c.Web.Reports.RateLimitPerMinute == 0 {
		c.Web.Reports.RateLimitPerMinute = 60
	}
	if c.Web.Reports.RateLimitPerIPBurst == 0 {
		c.Web.Reports.RateLimitPerIPBurst = 10
	}
	if c.Web.CSP.ReportsSampleRate == 0 {
		c.Web.CSP.ReportsSampleRate = 100
	}
	if c.Web.Reports.RateLimitPerMinute < 1 || c.Web.Reports.RateLimitPerIPBurst < 1 || c.Web.Reports.RateLimitPerIPBurst > c.Web.Reports.RateLimitPerMinute {
		return fmt.Errorf("web.reports rate limits must be positive and per-IP burst cannot exceed the per-minute limit")
	}
	if c.Web.CSP.ReportsSampleRate < 0 || c.Web.CSP.ReportsSampleRate > 100 {
		return fmt.Errorf("web.csp.reports_sample_rate must be between 0 and 100")
	}
	security := &c.Server.Security
	if err := validateSecurityTokensConfig(&security.Tokens); err != nil {
		return err
	}
	lockout := security.AccountLockout
	if lockout.SoftLockAttempts < 1 || lockout.HardLockAttempts <= lockout.SoftLockAttempts || lockout.PermanentLockAttempts <= lockout.HardLockAttempts {
		return fmt.Errorf("server.security.account_lockout attempt thresholds must be positive and strictly increasing")
	}
	for name, raw := range map[string]string{
		"soft_lock_window": lockout.SoftLockWindow, "soft_lock_duration": lockout.SoftLockDuration,
		"hard_lock_window": lockout.HardLockWindow, "hard_lock_duration": lockout.HardLockDuration,
		"permanent_lock_window": lockout.PermanentLockWindow,
	} {
		duration, err := time.ParseDuration(raw)
		if err != nil || duration <= 0 {
			return fmt.Errorf("server.security.account_lockout.%s must be a positive duration", name)
		}
	}
	firstBlock, firstErr := time.ParseDuration(security.IPBlock.FirstDuration)
	maxBlock, maxErr := time.ParseDuration(security.IPBlock.MaxDuration)
	if firstErr != nil || maxErr != nil || firstBlock <= 0 || maxBlock < firstBlock {
		return fmt.Errorf("server.security.ip_blocks durations must be positive and max_duration must be at least first_duration")
	}
	if security.IPBlock.HistoryRetentionDays < 1 || security.IPBlock.HistoryRetentionDays > 3650 {
		return fmt.Errorf("server.security.ip_blocks.history_retention_days must be between 1 and 3650")
	}
	for index, entry := range security.Allowlist {
		if _, err := netip.ParsePrefix(entry.CIDR); err != nil {
			if _, addressErr := netip.ParseAddr(entry.CIDR); addressErr != nil {
				return fmt.Errorf("server.security.allowlist[%d].cidr must be an IP address or CIDR", index)
			}
		}
	}
	if security.Blocklists.Action != "reject" && security.Blocklists.Action != "drop" {
		return fmt.Errorf("server.security.blocklists.action must be reject or drop")
	}
	if len(security.Blocklists.RejectMessage) > 512 || !utf8.ValidString(security.Blocklists.RejectMessage) {
		return fmt.Errorf("server.security.blocklists.reject_message must be valid UTF-8 and at most 512 bytes")
	}
	seenBlocklists := map[string]struct{}{}
	for index, source := range security.Blocklists.ExtraSources {
		if source.Format == "" {
			security.Blocklists.ExtraSources[index].Format = "auto"
			source.Format = "auto"
		}
		if !validBlocklistIDPattern.MatchString(source.ID) || source.ID == "firehol_level1" {
			return fmt.Errorf("server.security.blocklists.extra_sources[%d].id is invalid or reserved", index)
		}
		if _, exists := seenBlocklists[source.ID]; exists {
			return fmt.Errorf("duplicate server.security.blocklists source id: %s", source.ID)
		}
		seenBlocklists[source.ID] = struct{}{}
		if source.Type != "ip" && source.Type != "domain" {
			return fmt.Errorf("server.security.blocklists.extra_sources[%d].type must be ip or domain", index)
		}
		if source.Format != "auto" && source.Format != "plain" && source.Format != "cidr" && source.Format != "hosts" {
			return fmt.Errorf("server.security.blocklists.extra_sources[%d].format is invalid", index)
		}
		if (source.Format == "cidr" || source.Format == "hosts") && source.Type != "ip" {
			return fmt.Errorf("server.security.blocklists.extra_sources[%d].format %q requires type ip", index, source.Format)
		}
		parsed, err := url.Parse(source.URL)
		if err != nil || parsed.Opaque != "" || !strings.EqualFold(parsed.Scheme, "https") || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" {
			return fmt.Errorf("server.security.blocklists.extra_sources[%d].url must be an HTTPS URL", index)
		}
	}
	i2p := c.Server.I2P
	if i2p.VirtualPort < 1 || i2p.VirtualPort > 65535 {
		return fmt.Errorf("server.i2p.virtual_port must be between 1 and 65535")
	}
	if i2p.InboundLength < 0 || i2p.InboundLength > 7 || i2p.OutboundLength < 0 || i2p.OutboundLength > 7 {
		return fmt.Errorf("server.i2p inbound and outbound lengths must be between 0 and 7")
	}
	if i2p.InboundQuantity < 1 || i2p.InboundQuantity > 16 || i2p.OutboundQuantity < 1 || i2p.OutboundQuantity > 16 {
		return fmt.Errorf("server.i2p inbound and outbound quantities must be between 1 and 16")
	}
	if i2p.SignatureType != 0 && i2p.SignatureType != 7 {
		return fmt.Errorf("server.i2p.signature_type must be 0 or 7")
	}
	if i2p.BootstrapTimeout < 30 || i2p.BootstrapTimeout > 600 {
		return fmt.Errorf("server.i2p.bootstrap_timeout must be between 30 and 600 seconds")
	}
	if host, port, err := net.SplitHostPort(i2p.SAMAddress); err != nil || host == "" {
		return fmt.Errorf("server.i2p.sam_address must be a host:port address")
	} else if portNumber, err := strconv.Atoi(port); err != nil || portNumber < 1 || portNumber > 65535 {
		return fmt.Errorf("server.i2p.sam_address port must be between 1 and 65535")
	}
	privacy := &c.Server.Privacy
	if privacy.Consent.Position != "top" && privacy.Consent.Position != "bottom" {
		return fmt.Errorf("server.privacy.consent.position must be top or bottom")
	}
	privacy.Cookies.Essential.Enabled = true
	if privacy.Consent.Policy.URL == "" {
		privacy.Consent.Policy.URL = "/server/privacy"
	}
	policyURL, policyErr := url.Parse(privacy.Consent.Policy.URL)
	if policyErr != nil || (policyURL.IsAbs() && policyURL.Scheme != "https" && policyURL.Scheme != "http") || (!policyURL.IsAbs() && !strings.HasPrefix(policyURL.Path, "/")) {
		return fmt.Errorf("server.privacy.consent.policy.url must be an absolute HTTP(S) URL or an absolute site path")
	}
	for index, service := range privacy.ThirdParty.Services {
		if strings.TrimSpace(service.Name) == "" || strings.TrimSpace(service.Purpose) == "" {
			return fmt.Errorf("server.privacy.third_party.services[%d] requires a name and purpose", index)
		}
		if service.PolicyURL != "" {
			serviceURL, err := url.Parse(service.PolicyURL)
			if err != nil || !serviceURL.IsAbs() || (serviceURL.Scheme != "https" && serviceURL.Scheme != "http") || serviceURL.Host == "" {
				return fmt.Errorf("server.privacy.third_party.services[%d].policy_url must be an absolute HTTP(S) URL", index)
			}
		}
	}
	if c.Server.Users.Registration.Mode != "open" && c.Server.Users.Registration.Mode != "private" {
		return fmt.Errorf("server.users.registration.mode must be open or private")
	}
	if strings.TrimSpace(c.Server.Users.PasswordResetTTL) == "" {
		c.Server.Users.PasswordResetTTL = "1h"
	}
	passwordResetTTL, err := time.ParseDuration(strings.TrimSpace(c.Server.Users.PasswordResetTTL))
	if err != nil || passwordResetTTL <= 0 {
		return fmt.Errorf("server.users.password_reset_ttl must be a positive duration")
	}
	if c.Server.Users.Registration.InviteExpiration == "" {
		c.Server.Users.Registration.InviteExpiration = "7d"
	}
	switch c.Server.Users.Registration.InviteExpiration {
	case "1h", "6h", "24h", "48h", "7d":
	default:
		return fmt.Errorf("server.users.registration.invite_expiration must be one of 1h, 6h, 24h, 48h, or 7d")
	}
	if len(c.Server.Users.Roles.Available) == 0 {
		c.Server.Users.Roles.Available = []string{"admin", "moderator", "user"}
	}
	for _, builtin := range []string{"admin", "moderator", "user"} {
		found := false
		for _, role := range c.Server.Users.Roles.Available {
			if role == builtin {
				found = true
				break
			}
		}
		if !found {
			c.Server.Users.Roles.Available = append(c.Server.Users.Roles.Available, builtin)
		}
	}
	if c.Server.Users.Roles.Default == "" {
		c.Server.Users.Roles.Default = "user"
	}
	roles := make(map[string]struct{}, len(c.Server.Users.Roles.Available))
	for _, role := range c.Server.Users.Roles.Available {
		if role == "" || role != strings.ToLower(role) || strings.Trim(role, "abcdefghijklmnopqrstuvwxyz0123456789_-.") != "" {
			return fmt.Errorf("invalid server.users.roles.available value: %q", role)
		}
		if _, exists := roles[role]; exists {
			return fmt.Errorf("duplicate server.users.roles.available value: %q", role)
		}
		roles[role] = struct{}{}
	}
	if _, ok := roles[c.Server.Users.Roles.Default]; !ok {
		return fmt.Errorf("server.users.roles.default must be listed in available")
	}
	for role := range c.Server.Users.Roles.Permissions {
		if _, ok := roles[role]; !ok {
			return fmt.Errorf("permissions reference undefined user role: %q", role)
		}
		if role == "admin" || role == "moderator" || role == "user" {
			continue
		}
		permissions := c.Server.Users.Roles.Permissions[role]
		if len(permissions) == 0 {
			return fmt.Errorf("custom user role %q must define at least one permission", role)
		}
		for _, permission := range permissions {
			if permission != "read" && permission != "write" && permission != "delete" && permission != "moderate" {
				return fmt.Errorf("custom user role %q has unsupported permission %q", role, permission)
			}
		}
	}
	if c.Server.Users.Auth.PasswordMinLength == 0 {
		c.Server.Users.Auth.PasswordMinLength = 8
	}
	if c.Server.Users.Auth.PasswordMinLength < 8 || c.Server.Users.Auth.PasswordMinLength > 1024 {
		return fmt.Errorf("server.users.auth.password_min_length must be between 8 and 1024")
	}
	if c.Server.Security.Password.MinLength == 0 {
		c.Server.Security.Password.MinLength = 8
	}
	policy := &c.Server.Security.Password
	if policy.MinLength < 8 || policy.MinLength > 1024 || policy.MaxAgeDays < 0 || policy.MaxAgeDays > 36500 || policy.HistoryCount < 0 || policy.HistoryCount > 100 {
		return fmt.Errorf("server.security.password values are outside the supported range")
	}
	if c.Server.Compliance["hipaa"] || c.Server.Compliance["soc2"] || c.Server.Compliance["pci_dss"] {
		if policy.MinLength < 12 {
			policy.MinLength = 12
		}
		policy.RequireUppercase = true
		policy.RequireNumber = true
		policy.RequireSpecial = true
		if policy.MaxAgeDays == 0 || policy.MaxAgeDays > 90 {
			policy.MaxAgeDays = 90
		}
		if policy.HistoryCount < 12 {
			policy.HistoryCount = 12
		}
	}
	// Validate mode
	if c.Server.Mode != "production" && c.Server.Mode != "development" && c.Server.Mode != "debug" {
		return fmt.Errorf("invalid mode: %s (must be 'production', 'development', or 'debug')", c.Server.Mode)
	}
	cache := c.Server.Cache
	if cache.Type != "none" && cache.Type != "memory" && cache.Type != "valkey" && cache.Type != "redis" {
		return fmt.Errorf("invalid server.cache.type: %s", cache.Type)
	}
	if cache.URL != "" {
		parsed, err := url.Parse(cache.URL)
		if err != nil {
			return fmt.Errorf("invalid server.cache.url: use the URL form")
		}
		scheme := strings.ToLower(parsed.Scheme)
		if scheme == "unix" {
			if parsed.Path == "" || !filepath.IsAbs(parsed.Path) || parsed.Host != "" {
				return fmt.Errorf("invalid server.cache.url: unix socket path must be absolute")
			}
			if c.Server.Cache.Cluster {
				return fmt.Errorf("invalid server.cache.url: Unix sockets cannot be used for cluster cache")
			}
		} else if parsed.Host == "" {
			return fmt.Errorf("invalid server.cache.url: use the URL form")
		} else if scheme != "valkey" && scheme != "redis" && scheme != "valkeys" && scheme != "rediss" {
			return fmt.Errorf("invalid server.cache.url: use valkey://, redis://, valkeys://, rediss://, or unix://")
		}
		if (scheme == "valkeys" || scheme == "rediss") && !cache.TLS {
			c.Server.Cache.TLS = true
		}
	}
	if cache.Port < 1 || cache.Port > 65535 {
		return fmt.Errorf("server.cache.port must be between 1 and 65535")
	}
	if cache.DB < 0 || cache.PoolSize < 1 || cache.MinIdle < 0 || cache.MinIdle > cache.PoolSize {
		return fmt.Errorf("invalid server.cache pool or database settings")
	}
	if cache.Cluster && cache.DB != 0 {
		return fmt.Errorf("server.cache.db must be zero in cluster mode")
	}

	// Validate SSL min version
	if c.Server.SSL.MinVersion != "TLS1.2" && c.Server.SSL.MinVersion != "TLS1.3" {
		return fmt.Errorf("invalid ssl.min_version: %s (must be 'TLS1.2' or 'TLS1.3')", c.Server.SSL.MinVersion)
	}

	// Validate Let's Encrypt challenge
	validChallenges := map[string]bool{
		"http-01":     true,
		"tls-alpn-01": true,
		"dns-01":      true,
	}
	if !validChallenges[c.Server.SSL.LetsEncrypt.Challenge] {
		return fmt.Errorf("invalid letsencrypt.challenge: %s", c.Server.SSL.LetsEncrypt.Challenge)
	}

	// Validate test configuration
	if c.Test.MaxConcurrent < 1 {
		return fmt.Errorf("test.max_concurrent must be >= 1")
	}
	if c.Test.MinInterval < 0 {
		return fmt.Errorf("test.min_interval must be >= 0")
	}
	if c.Test.DefaultDuration < 1 {
		return fmt.Errorf("test.default_duration must be >= 1")
	}
	if c.Test.MaxThreads < 1 || c.Test.MaxThreads > 16 {
		return fmt.Errorf("test.max_threads must be between 1 and 16")
	}
	if c.Test.ChunkSize < 65536 || c.Test.ChunkSize > 10485760 {
		return fmt.Errorf("test.chunk_size must be between 64KB (65536) and 10MB (10485760)")
	}
	if c.Test.Timeout < 10 {
		return fmt.Errorf("test.timeout must be >= 10 seconds")
	}

	return nil
}

func validateSecurityTokensConfig(tokens *SecurityTokensConfig) error {
	if strings.TrimSpace(tokens.DefaultExpiry) == "" {
		tokens.DefaultExpiry = "0"
	}
	if strings.TrimSpace(tokens.MaxExpiry) == "" {
		tokens.MaxExpiry = "365d"
	}
	if strings.TrimSpace(tokens.RotationReminder) == "" {
		tokens.RotationReminder = "90d"
	}
	tokens.DefaultExpiry = strings.TrimSpace(tokens.DefaultExpiry)
	tokens.MaxExpiry = strings.TrimSpace(tokens.MaxExpiry)
	tokens.RotationReminder = strings.TrimSpace(tokens.RotationReminder)
	defaultExpiry := time.Duration(0)
	if tokens.DefaultExpiry != "0" {
		var err error
		defaultExpiry, err = ParseDuration(tokens.DefaultExpiry)
		if err != nil || defaultExpiry <= 0 {
			return fmt.Errorf("server.security.tokens.default_expiry must be 0 or a positive duration")
		}
	}
	maxExpiry, err := ParseDuration(tokens.MaxExpiry)
	if err != nil || maxExpiry <= 0 {
		return fmt.Errorf("server.security.tokens.max_expiry must be a positive duration")
	}
	if defaultExpiry > maxExpiry {
		return fmt.Errorf("server.security.tokens.default_expiry cannot exceed max_expiry")
	}
	rotationReminder, err := ParseDuration(tokens.RotationReminder)
	if err != nil || rotationReminder <= 0 {
		return fmt.Errorf("server.security.tokens.rotation_reminder must be a positive duration")
	}
	return nil
}

func normalizePublicOrigin(value *string, cfg *Config) {
	if value == nil {
		return
	}
	normalized, err := NormalizePublicOrigin(*value)
	if err != nil {
		cfg.WarnInvalidConfigKey("server.public_origin")
		*value = ""
		return
	}
	*value = normalized
}

// NormalizePublicOrigin validates and canonicalizes an absolute public origin.
func NormalizePublicOrigin(value string) (string, error) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return "", nil
	}
	parsed, err := url.Parse(trimmed)
	scheme := ""
	if parsed != nil {
		scheme = strings.ToLower(parsed.Scheme)
	}
	if err != nil || parsed.User != nil || parsed.Host == "" || scheme != "http" && scheme != "https" || parsed.Path != "" || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" || parsed.RawFragment != "" {
		return "", errors.New("server.public_origin must be an absolute origin without path, query, fragment, or userinfo")
	}
	host := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
	if !validConfigHostname(host) {
		return "", errors.New("server.public_origin has an invalid host")
	}
	private := isPrivateOriginHost(host)
	if scheme == "http" && !private {
		return "", errors.New("server.public_origin requires HTTPS for clearnet hosts")
	}
	port := parsed.Port()
	if port != "" {
		if _, err := strconv.Atoi(port); err != nil {
			return "", errors.New("server.public_origin has an invalid port")
		}
		portNumber, _ := strconv.Atoi(port)
		if portNumber < 1 || portNumber > 65535 {
			return "", errors.New("server.public_origin has an invalid port")
		}
	}
	if port == "80" && scheme == "http" || port == "443" && scheme == "https" {
		port = ""
	}
	if port != "" {
		host = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return scheme + "://" + host, nil
}

func validConfigHostname(host string) bool {
	if net.ParseIP(host) != nil {
		return true
	}
	if host == "" || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, character := range label {
			if (character < 'a' || character > 'z') && (character < '0' || character > '9') && character != '-' {
				return false
			}
		}
	}
	return true
}

func isPrivateOriginHost(host string) bool {
	if strings.EqualFold(host, "localhost") || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".onion") || strings.HasSuffix(host, ".i2p") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && (ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified())
}

func normalizeURLDetection(value *URLDetectionConfig, cfg *Config) {
	if value.MinSamples < 1 || value.MinSamples > 1000 {
		cfg.WarnInvalidConfigKey("server.url_detection.min_samples")
		value.MinSamples = 3
	}
	window, err := time.ParseDuration(strings.TrimSpace(value.SampleWindow))
	if err != nil || window < time.Second || window > 24*time.Hour {
		cfg.WarnInvalidConfigKey("server.url_detection.sample_window")
		value.SampleWindow = "5m"
	} else {
		value.SampleWindow = window.String()
	}
}

func validateDatabaseConfig(database *Database) error {
	driver := strings.ToLower(strings.TrimSpace(database.Driver))
	switch driver {
	case "", "file", "sqlite", "sqlite2", "sqlite3", "postgres", "pgsql", "postgresql", "mysql", "mariadb", "mssql", "sqlserver", "libsql", "turso":
	default:
		return fmt.Errorf("server.database.driver %q is not supported", database.Driver)
	}
	database.URL = strings.TrimSpace(database.URL)
	if database.URL != "" {
		if _, sqlitePath, pathErr := SQLiteDatabasePath(database.URL); pathErr != nil {
			return fmt.Errorf("server.database.url: %w", pathErr)
		} else if sqlitePath {
			if driver != "" && driver != "file" && driver != "sqlite" && driver != "sqlite2" && driver != "sqlite3" {
				return errors.New("SQLite file URL requires the sqlite driver")
			}
			database.Driver = "file"
			return validateDatabasePoolSettings(database)
		}
		parsed, err := url.Parse(database.URL)
		if err != nil || parsed == nil {
			return errors.New("server.database.url is invalid; use the URL form")
		}
		scheme := strings.ToLower(parsed.Scheme)
		inferredDriver := map[string]string{
			"libsql": "libsql", "libsqls": "libsql", "https": "libsql", "http": "libsql",
			"postgres": "postgres", "postgresql": "postgres",
			"mysql": "mysql", "mariadb": "mysql",
			"sqlserver": "mssql", "mssql": "mssql",
		}[scheme]
		if inferredDriver != "" {
			if driver != "" && driver != "file" && driver != "sqlite" && driver != "sqlite2" && driver != "sqlite3" && normalizeDatabaseDriver(driver) != inferredDriver {
				log.Printf("WARN: server.database.driver does not match server.database.url scheme; using the scheme driver")
			}
			driver = inferredDriver
			database.Driver = inferredDriver
		}
		if driver == "file" || driver == "sqlite" || driver == "sqlite2" || driver == "sqlite3" {
			return errors.New("server.database.url requires a remote database driver")
		}
		if parsed.Hostname() == "" && !validPostgresSocketURL(parsed) {
			return errors.New("server.database.url must be an absolute database URL with a host")
		}
		databaseName := strings.Trim(parsed.Path, "/")
		if databaseName == "" {
			databaseName = strings.TrimSpace(parsed.Query().Get("database"))
		}
		allowed := map[string]map[string]bool{
			"postgres":   {"postgres": true, "postgresql": true},
			"pgsql":      {"postgres": true, "postgresql": true},
			"postgresql": {"postgres": true, "postgresql": true},
			"mysql":      {"mysql": true, "mariadb": true},
			"mariadb":    {"mysql": true, "mariadb": true},
			"mssql":      {"sqlserver": true, "mssql": true},
			"sqlserver":  {"sqlserver": true, "mssql": true},
			"libsql":     {"libsql": true, "libsqls": true, "https": true, "http": true},
			"turso":      {"libsql": true, "libsqls": true, "https": true, "http": true},
		}
		if driver != "" && driver != "file" && driver != "sqlite" && driver != "sqlite2" && driver != "sqlite3" && !allowed[driver][scheme] {
			return fmt.Errorf("server.database.url scheme %q does not match driver %q", scheme, driver)
		}
		if driver == "libsql" || driver == "turso" {
			for _, key := range []string{"authToken", "auth_token", "jwt", "token", "tls"} {
				if parsed.Query().Has(key) {
					return fmt.Errorf("server.database.url must not contain the %s query parameter", key)
				}
			}
			if scheme == "http" {
				if err := validatePrivateLibSQLHost(parsed.Hostname()); err != nil {
					return err
				}
			}
			if database.Token == "" {
				return errors.New("server.database.token is required for libsql")
			}
		} else if databaseName == "" {
			return errors.New("server.database.url must include a database name")
		}
		if database.Host != "" || database.Port != 0 || database.Name != "" || database.Username != "" || database.Password != "" {
			log.Printf("WARN: server.database.url is configured with individual connection fields; using the URL and ignoring the individual fields")
		}
		return nil
	}
	if driver == "libsql" || driver == "turso" {
		return errors.New("server.database.url is required for the remote-only libsql driver")
	}
	return validateDatabasePoolSettings(database)
}

func resolveDatabaseTLSFiles(database *Database, configDir string) error {
	if database == nil || normalizeDatabaseDriver(database.Driver) == "libsql" || strings.TrimSpace(configDir) == "" {
		return nil
	}
	parameterNames := []string{"sslrootcert", "sslcert", "sslkey", "ssl_ca", "ssl_cert", "ssl_key", "certificate", "casspeed_client_cert", "casspeed_client_key"}
	hasPath := strings.TrimSpace(database.SSLCA) != "" || strings.TrimSpace(database.SSLCert) != "" || strings.TrimSpace(database.SSLKey) != ""
	if database.URL != "" {
		if connection, err := url.Parse(database.URL); err == nil && connection != nil {
			query := connection.Query()
			for _, name := range parameterNames {
				if len(query[name]) > 0 {
					hasPath = true
					break
				}
			}
		}
	}
	if !hasPath {
		return nil
	}
	base := filepath.Join(configDir, "ssl")
	resolvedBase, err := filepath.EvalSymlinks(base)
	if err != nil {
		return errors.New("server.database TLS files require an existing config_dir/ssl directory")
	}
	resolve := func(key, raw string) (string, error) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return "", nil
		}
		path := raw
		if !filepath.IsAbs(path) {
			if filepath.Clean(path) != path || path == ".." || strings.HasPrefix(path, ".."+string(filepath.Separator)) {
				return "", fmt.Errorf("server.database.%s must stay inside config_dir/ssl", key)
			}
			path = filepath.Join(base, path)
		}
		resolvedPath, err := filepath.EvalSymlinks(path)
		if err != nil {
			return "", fmt.Errorf("server.database.%s must reference a file inside config_dir/ssl", key)
		}
		relative, err := filepath.Rel(resolvedBase, resolvedPath)
		if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			return "", fmt.Errorf("server.database.%s must stay inside config_dir/ssl", key)
		}
		info, err := os.Lstat(resolvedPath)
		if err != nil || !info.Mode().IsRegular() {
			return "", fmt.Errorf("server.database.%s must reference a regular file", key)
		}
		if key == "ssl_key" && runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
			return "", errors.New("server.database.ssl_key must be a mode-0600 file")
		}
		return resolvedPath, nil
	}
	for _, item := range []struct {
		key   string
		value *string
	}{{"ssl_ca", &database.SSLCA}, {"ssl_cert", &database.SSLCert}, {"ssl_key", &database.SSLKey}} {
		resolved, err := resolve(item.key, *item.value)
		if err != nil {
			return err
		}
		*item.value = resolved
	}
	if database.URL == "" {
		return nil
	}
	connection, err := url.Parse(database.URL)
	if err != nil || connection == nil || connection.Scheme == "" {
		return nil
	}
	query := connection.Query()
	parameters := []struct{ name, key string }{
		{"sslrootcert", "ssl_ca"}, {"sslcert", "ssl_cert"}, {"sslkey", "ssl_key"},
		{"ssl_ca", "ssl_ca"}, {"ssl_cert", "ssl_cert"}, {"ssl_key", "ssl_key"},
		{"certificate", "ssl_ca"}, {"casspeed_client_cert", "ssl_cert"}, {"casspeed_client_key", "ssl_key"},
	}
	for _, item := range parameters {
		values, ok := query[item.name]
		if !ok {
			continue
		}
		if len(values) != 1 {
			return fmt.Errorf("server.database.url %s must be specified once", item.name)
		}
		resolved, err := resolve(item.key, values[0])
		if err != nil {
			return err
		}
		query.Set(item.name, resolved)
	}
	connection.RawQuery = query.Encode()
	database.URL = connection.String()
	return nil
}

func validPostgresSocketURL(connection *url.URL) bool {
	if connection == nil || (strings.ToLower(connection.Scheme) != "postgres" && strings.ToLower(connection.Scheme) != "postgresql") {
		return false
	}
	query, err := url.ParseQuery(connection.RawQuery)
	if err != nil {
		return false
	}
	paths := query["host"]
	return len(paths) == 1 && filepath.IsAbs(paths[0]) && filepath.Clean(paths[0]) == paths[0]
}

func validateDatabasePoolSettings(database *Database) error {
	if database.Port < 0 || database.Port > 65535 {
		return errors.New("server.database.port must be between 0 and 65535")
	}
	if database.MaxOpen < 0 || database.MaxIdle < 0 || database.MaxIdle > database.MaxOpen && database.MaxOpen > 0 {
		return errors.New("server.database pool limits are invalid")
	}
	if database.MaxLife != "" {
		lifetime, err := time.ParseDuration(database.MaxLife)
		if err != nil || lifetime <= 0 {
			return errors.New("server.database.max_lifetime must be a positive duration")
		}
	}
	return nil
}

func normalizeDatabaseDriver(driver string) string {
	switch strings.ToLower(strings.TrimSpace(driver)) {
	case "file", "sqlite", "sqlite2", "sqlite3":
		return "sqlite"
	case "libsql", "turso":
		return "libsql"
	case "postgres", "pgsql", "postgresql":
		return "postgres"
	case "mysql", "mariadb":
		return "mysql"
	case "mssql", "sqlserver":
		return "mssql"
	default:
		return strings.ToLower(strings.TrimSpace(driver))
	}
}

// NormalizeDatabaseDriver returns the canonical database driver name.
func NormalizeDatabaseDriver(driver string) string {
	return normalizeDatabaseDriver(driver)
}

func validatePrivateLibSQLHost(host string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(addresses) == 0 {
		return errors.New("server.database.url with http requires a host that resolves only to loopback or private addresses")
	}
	for _, address := range addresses {
		parsed := address.Unmap()
		if parsed.IsLoopback() {
			continue
		}
		if parsed.Is4() && (netip.MustParsePrefix("10.0.0.0/8").Contains(parsed) || netip.MustParsePrefix("172.16.0.0/12").Contains(parsed) || netip.MustParsePrefix("192.168.0.0/16").Contains(parsed)) {
			continue
		}
		if parsed.Is6() && netip.MustParsePrefix("fc00::/7").Contains(parsed) {
			continue
		}
		return errors.New("server.database.url with http requires a host that resolves only to loopback or private addresses")
	}
	return nil
}

// ValidSSLExpiringDays reports whether days selects a supported urgent reminder rung.
func ValidSSLExpiringDays(days int) bool {
	return days == 1 || days == 3 || days == 7
}

func normalizeRestoreConfig(configuration *RestoreConfig, cfg *Config) {
	for _, field := range []struct {
		name     string
		value    *string
		fallback string
	}{
		{name: "max_archive_size", value: &configuration.MaxArchiveSize, fallback: "20GB"},
		{name: "max_expanded_size", value: &configuration.MaxExpandedSize, fallback: "50GB"},
	} {
		if _, err := ParseRestoreSize(*field.value); err != nil {
			cfg.WarnInvalidConfigKey("server.restore." + field.name)
			*field.value = field.fallback
		}
	}
	if configuration.MaxFiles < 1 {
		cfg.WarnInvalidConfigKey("server.restore.max_files")
		configuration.MaxFiles = 1_000_000
	}
	if configuration.MaxPathLength < 1 {
		cfg.WarnInvalidConfigKey("server.restore.max_path_length")
		configuration.MaxPathLength = 4096
	}
}

func ParseRestoreSize(value string) (int64, error) {
	value = strings.TrimSpace(strings.ToUpper(value))
	multiplier := int64(1)
	for _, unit := range []struct {
		suffix string
		factor int64
	}{{"TB", 1 << 40}, {"GB", 1 << 30}, {"MB", 1 << 20}, {"KB", 1 << 10}} {
		if strings.HasSuffix(value, unit.suffix) {
			value = strings.TrimSpace(strings.TrimSuffix(value, unit.suffix))
			multiplier = unit.factor
			break
		}
	}
	amount, err := strconv.ParseInt(value, 10, 64)
	if err != nil || amount <= 0 || amount > int64(^uint64(0)>>1)/multiplier {
		return 0, fmt.Errorf("size must be a positive byte count or use KB, MB, GB, or TB")
	}
	return amount * multiplier, nil
}

func normalizeServerUpdateConfig(configuration *ServerUpdateConfig, cfg *Config) {
	branch := strings.TrimSpace(configuration.Branch)
	if branch == "" {
		configuration.Branch = "stable"
	} else if canonical, err := NormalizeUpdateBranch(branch); err == nil {
		configuration.Branch = canonical
	} else {
		cfg.WarnInvalidConfigKey("server.update.branch")
		configuration.Branch = "stable"
	}
	if configuration.DeferDays < 0 || configuration.DeferDays > 365 {
		cfg.WarnInvalidConfigKey("server.update.defer_days")
		configuration.DeferDays = 0
	}
}

func normalizeRequestLimits(limits *RequestLimitsConfig, cfg *Config) {
	if limits.MaxBodySize == "" {
		limits.MaxBodySize = "10MB"
	} else if _, err := ParseRestoreSize(limits.MaxBodySize); err != nil {
		cfg.WarnInvalidConfigKey("server.limits.max_body_size")
		limits.MaxBodySize = "10MB"
	}
	for _, setting := range []struct {
		name     string
		value    *string
		fallback string
	}{
		{name: "read_timeout", value: &limits.ReadTimeout, fallback: "30s"},
		{name: "write_timeout", value: &limits.WriteTimeout, fallback: "30s"},
		{name: "idle_timeout", value: &limits.IdleTimeout, fallback: "120s"},
	} {
		if strings.TrimSpace(*setting.value) == "" {
			*setting.value = setting.fallback
			continue
		}
		duration, err := time.ParseDuration(strings.TrimSpace(*setting.value))
		if err == nil && duration > 0 {
			*setting.value = duration.String()
			continue
		}
		cfg.WarnInvalidConfigKey("server.limits." + setting.name)
		*setting.value = setting.fallback
	}
	if limits.MaxActiveRequests == nil {
		return
	}
	if *limits.MaxActiveRequests >= 1 && *limits.MaxActiveRequests <= 65536 {
		return
	}
	cfg.WarnInvalidConfigKey("server.limits.max_active_requests")
	limits.MaxActiveRequests = nil
}

func validateBackupRetention(retention *BackupRetentionConfig, cfg *Config) {
	if retention.MaxBackups < 1 || retention.MaxBackups > 365 {
		cfg.WarnInvalidConfigKey("server.backup.retention.max_backups")
		retention.MaxBackups = 1
	}
	for _, field := range []struct {
		name  string
		value *int
		max   int
	}{
		{name: "keep_weekly", value: &retention.KeepWeekly, max: 52},
		{name: "keep_monthly", value: &retention.KeepMonthly, max: 12},
		{name: "keep_yearly", value: &retention.KeepYearly, max: 10},
	} {
		if *field.value < 0 || *field.value > field.max {
			cfg.WarnInvalidConfigKey("server.backup.retention." + field.name)
			*field.value = 0
		}
	}
	value := strings.TrimSpace(retention.MaxTotalSize)
	if isDisabledValue(value) {
		retention.MaxTotalSize = "0"
	} else if !validBackupSizePattern.MatchString(value) {
		cfg.WarnInvalidConfigKey("server.backup.retention.max_total_size")
		retention.MaxTotalSize = "10%"
	} else {
		retention.MaxTotalSize = value
	}
}

func validateGeoIPConfig(configuration *GeoIPConfig) error {
	if configuration.UnknownBehavior == "" {
		configuration.UnknownBehavior = "allow"
	}
	if configuration.TorBehavior == "" {
		configuration.TorBehavior = "allow"
	}
	for name, behavior := range map[string]*string{"unknown_behavior": &configuration.UnknownBehavior, "tor_behavior": &configuration.TorBehavior} {
		*behavior = strings.ToLower(strings.TrimSpace(*behavior))
		if *behavior != "allow" && *behavior != "block" {
			return fmt.Errorf("server.geoip.%s must be allow or block", name)
		}
	}
	normalize := func(name string, values []string) ([]string, error) {
		seen := make(map[string]struct{}, len(values))
		result := make([]string, 0, len(values))
		for _, value := range values {
			code := strings.ToUpper(strings.TrimSpace(value))
			if len(code) != 2 || code[0] < 'A' || code[0] > 'Z' || code[1] < 'A' || code[1] > 'Z' {
				return nil, fmt.Errorf("server.geoip.%s contains invalid country code %q", name, value)
			}
			if _, exists := seen[code]; !exists {
				result = append(result, code)
				seen[code] = struct{}{}
			}
		}
		return result, nil
	}
	var err error
	if configuration.DenyCountries, err = normalize("deny_countries", configuration.DenyCountries); err != nil {
		return err
	}
	if configuration.AllowCountries, err = normalize("allow_countries", configuration.AllowCountries); err != nil {
		return err
	}
	for name, values := range configuration.Presets {
		if !validGeoIPPresetNamePattern.MatchString(name) {
			return fmt.Errorf("server.geoip.presets contains an invalid preset name %q", name)
		}
		if values == nil {
			return fmt.Errorf("server.geoip.presets.%s must be a country-code list", name)
		}
		if len(values) > 250 {
			return fmt.Errorf("server.geoip.presets.%s contains more than 250 country codes", name)
		}
		codes, err := normalize("presets."+name, values)
		if err != nil {
			return err
		}
		configuration.Presets[name] = codes
	}
	for country, resources := range configuration.ContentRestrictions {
		key := strings.ToUpper(strings.TrimSpace(country))
		if key != "UNKNOWN" && key != "TOR" {
			if _, err := normalize("content_restrictions", []string{key}); err != nil {
				return err
			}
		}
		for _, resource := range resources {
			resourceType, resourceID, found := strings.Cut(strings.TrimSpace(resource), ":")
			if !found || resourceType == "" || resourceID == "" || resourceType != strings.ToLower(resourceType) || strings.ContainsAny(resourceType, " /\\") || resourceType != "speedtest" {
				return fmt.Errorf("server.geoip.content_restrictions.%s contains invalid resource ID %q", key, resource)
			}
		}
		if key != country {
			delete(configuration.ContentRestrictions, country)
			configuration.ContentRestrictions[key] = resources
		}
	}
	return nil
}

func validConfiguredBaseURL(value string) bool {
	if value == "/" {
		return true
	}
	if len(value) > 256 || !strings.HasPrefix(value, "/") || strings.HasPrefix(value, "//") || strings.ContainsAny(value, "?#\\\r\n") {
		return false
	}
	for index, segment := range strings.Split(value, "/") {
		if index == 0 {
			continue
		}
		if segment == ".." || segment == "." || segment == "" {
			return false
		}
	}
	return true
}

func normalizeConfiguredBaseURL(value *string, configPath string, current ...*Config) {
	if value == nil {
		return
	}
	*value = strings.TrimSpace(*value)
	if *value == "" {
		*value = "/"
		return
	}
	if *value != "/" {
		*value = strings.TrimRight(*value, "/")
	}
	if *value == "" {
		*value = "/"
	}
	if validConfiguredBaseURL(*value) {
		return
	}
	if len(current) > 0 && current[0] != nil {
		current[0].WarnInvalidConfigKey("server.baseurl")
	} else if configPath != "" {
		log.Printf("WARN: invalid config %s server.baseurl; using default", configPath)
	} else {
		log.Printf("WARN: invalid config server.baseurl; using default")
	}
	*value = "/"
}

// ValidateTracking checks provider-specific analytics settings.
func ValidateTracking(cfg *TrackingConfig) error {
	if cfg.Type == "" || cfg.Type == "none" {
		cfg.Type = "none"
		return nil
	}
	switch cfg.Type {
	case "google":
		if !regexp.MustCompile(`^(UA-[0-9]+-[0-9]+|G-[A-Z0-9]+)$`).MatchString(cfg.ID) {
			return fmt.Errorf("invalid Google Analytics ID format")
		}
	case "matomo", "piwik":
		if _, err := strconv.Atoi(cfg.ID); err != nil {
			return fmt.Errorf("matomo/piwik ID must be an integer")
		}
		if cfg.URL == "" {
			return fmt.Errorf("matomo/piwik requires URL")
		}
	case "owa":
		if cfg.ID == "" || cfg.URL == "" {
			return fmt.Errorf("OWA requires site ID and URL")
		}
	case "fathom", "plausible":
		if cfg.ID == "" {
			return fmt.Errorf("%s requires an ID", cfg.Type)
		}
	case "umami":
		if !regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`).MatchString(cfg.ID) {
			return fmt.Errorf("invalid Umami website UUID")
		}
		if cfg.URL == "" {
			return fmt.Errorf("umami requires URL")
		}
	case "simple":
	case "cloudflare":
		if cfg.ID == "" {
			return fmt.Errorf("cloudflare Web Analytics requires beacon token")
		}
	default:
		return fmt.Errorf("unsupported tracking type %q", cfg.Type)
	}
	if cfg.URL != "" {
		parsed, err := url.Parse(cfg.URL)
		if err != nil || parsed.Host == "" || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.User != nil {
			return fmt.Errorf("tracking URL must be an absolute HTTP(S) URL without credentials")
		}
	}
	return nil
}

func (c *Config) normalizeI18n() {
	locales, err := i18n.Supported()
	if err != nil {
		return
	}
	all := make([]string, 0, len(locales))
	known := make(map[string]bool, len(locales))
	for _, locale := range locales {
		all = append(all, locale.Language)
		known[locale.Language] = true
	}
	minimum := map[string]bool{"en": true, "es": true, "fr": true, "de": true, "it": true, "ar": true}
	filtered := make([]string, 0, len(c.Server.I18n.AvailableLanguages))
	seen := make(map[string]bool)
	for _, language := range c.Server.I18n.AvailableLanguages {
		if known[language] && !seen[language] {
			filtered = append(filtered, language)
			seen[language] = true
		}
	}
	valid := len(filtered) >= len(minimum)
	for language := range minimum {
		if !seen[language] {
			valid = false
		}
	}
	if !valid {
		c.WarnInvalidConfigKey("server.i18n.available_languages")
		filtered = all
	}
	defaultLanguage := strings.ToLower(strings.TrimSpace(c.Server.I18n.DefaultLanguage))
	if !seen[defaultLanguage] || !known[defaultLanguage] {
		c.WarnInvalidConfigKey("server.i18n.default_language")
		defaultLanguage = "en"
	}
	c.Server.I18n.AvailableLanguages = filtered
	c.Server.I18n.DefaultLanguage = defaultLanguage
}

// ParseDuration parses duration strings like "30d", "2h", "15m"
func ParseDuration(s string) (time.Duration, error) {
	if len(s) < 2 {
		return 0, fmt.Errorf("invalid duration: %s", s)
	}

	unit := s[len(s)-1]
	value := s[:len(s)-1]

	var duration time.Duration
	switch unit {
	case 'd':
		days, err := time.ParseDuration(value + "h")
		if err != nil {
			return 0, err
		}
		duration = days * 24
	case 'h', 'm', 's':
		var err error
		duration, err = time.ParseDuration(s)
		if err != nil {
			return 0, err
		}
	default:
		return 0, fmt.Errorf("invalid duration unit: %c", unit)
	}

	return duration, nil
}
