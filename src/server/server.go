package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"embed"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/casapps/casspeed/src/admin"
	"github.com/casapps/casspeed/src/auth"
	"github.com/casapps/casspeed/src/cache"
	requestutil "github.com/casapps/casspeed/src/common/httputil"
	"github.com/casapps/casspeed/src/common/i18n"
	outputprefs "github.com/casapps/casspeed/src/common/output"
	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/email"
	"github.com/casapps/casspeed/src/graphql"
	"github.com/casapps/casspeed/src/i2p"
	"github.com/casapps/casspeed/src/logging"
	"github.com/casapps/casspeed/src/metrics"
	srcMiddleware "github.com/casapps/casspeed/src/middleware"
	"github.com/casapps/casspeed/src/mode"
	"github.com/casapps/casspeed/src/scheduler"
	"github.com/casapps/casspeed/src/securitydata"
	serverbanner "github.com/casapps/casspeed/src/server/banner"
	"github.com/casapps/casspeed/src/server/handler"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/service"
	"github.com/casapps/casspeed/src/server/store"
	signalHandler "github.com/casapps/casspeed/src/signal"
	"github.com/casapps/casspeed/src/swagger"
	"github.com/casapps/casspeed/src/tor"
	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/google/uuid"
	"github.com/gorilla/websocket"
	"golang.org/x/term"
)

//go:embed template
var templateFS embed.FS

//go:embed static/*
var staticFS embed.FS

var staticAssetRoute = swagger.Route{
	Method: http.MethodGet, Kind: "page", Path: "/static/*",
	OperationID: "getStaticAsset", Summary: "Serve an embedded static asset",
	Auth: "none", Listed: false,
}

func (s *Server) resetRouteRegistry(cfg *config.Config) {
	s.routeRegistry = &routeRegistry{apiBasePath: cfg.APIBasePath(), adminPath: configuredAdminPath(cfg)}
	s.Router = newRouteRecorder(chi.NewRouter(), s.routeRegistry, "")
}

func (s *Server) mountStaticAssets(handler http.Handler) {
	s.routeRegistry.Mount(s.Router, staticAssetRoute, handler)
}

func timeoutUnlessWebSocket(timeout time.Duration) func(http.Handler) http.Handler {
	withTimeout := middleware.Timeout(timeout)
	return func(next http.Handler) http.Handler {
		timed := withTimeout(next)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if websocket.IsWebSocketUpgrade(r) {
				next.ServeHTTP(w, r)
				return
			}
			timed.ServeHTTP(w, r)
		})
	}
}

func redactOneTimeTokenInAccessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		logged := *r
		requestURI := r.RequestURI
		for _, prefix := range []string{"/server/auth/verify/", "/server/auth/invite/user/", "/server/auth/invite/server/", "/server/auth/password/reset/", "/server/auth/activate/", "/api/v1/server/auth/invite/user/", "/api/v1/server/auth/invite/server/", "/api/v1/server/auth/activate/"} {
			if strings.HasPrefix(requestURI, prefix) {
				remainder := requestURI[len(prefix):]
				if end := strings.IndexAny(remainder, "?/"); end >= 0 {
					remainder = remainder[:end]
				}
				if remainder != "" {
					requestURI = strings.Replace(requestURI, prefix+remainder, prefix+"[REDACTED]", 1)
				}
			}
		}
		if parsed, err := url.ParseRequestURI(requestURI); err == nil {
			query := parsed.Query()
			changed := false
			for _, key := range []string{"token", "verification_token", "invite_token"} {
				if query.Has(key) {
					query.Set(key, "[REDACTED]")
					changed = true
				}
			}
			if changed {
				parsed.RawQuery = query.Encode()
				requestURI = parsed.RequestURI()
			}
		}
		logged.RequestURI = requestURI
		next.ServeHTTP(w, &logged)
	})
}

func accessLogMiddleware(accessLog *log.Logger, policies ...config.LogKindConfig) func(http.Handler) http.Handler {
	policy := config.LogKindConfig{Format: "apache"}
	defaults := ""
	if len(policies) > 0 {
		policy = policies[0]
	}
	if len(policies) > 1 {
		defaults = policies[1].Custom
	}
	return accessLogMiddlewareWithConfig(accessLog, func() (config.LogKindConfig, string) {
		return policy, defaults
	})
}

func (s *Server) configuredAccessLogMiddleware() func(http.Handler) http.Handler {
	return accessLogMiddlewareWithConfig(s.Logger.Access, func() (config.LogKindConfig, string) {
		s.configMu.RLock()
		defer s.configMu.RUnlock()
		return s.Config.Server.Logs.Access, s.Config.Server.Logs.Defaults.Custom
	})
}

func accessLogMiddlewareWithConfig(accessLog *log.Logger, settings func() (config.LogKindConfig, string)) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			started := time.Now()
			wrapped := middleware.NewWrapResponseWriter(w, r.ProtoMajor)
			next.ServeHTTP(wrapped, r)
			status := wrapped.Status()
			if status == 0 {
				status = http.StatusOK
			}
			path := r.URL.Path
			healthRequest := r.Method == http.MethodGet && (path == "/server/healthz" || path == "/healthz" || path == "/api/healthz" || strings.HasSuffix(path, "/server/healthz") || strings.HasSuffix(path, "/server/healthz.txt"))
			if healthRequest && status >= http.StatusOK && status < http.StatusMultipleChoices {
				return
			}
			requestID := middleware.GetReqID(r.Context())
			requestURI := r.RequestURI
			if requestURI == "" {
				requestURI = r.URL.RequestURI()
			}
			policy, defaults := settings()
			custom := policy.Custom
			if custom == "" {
				custom = defaults
			}
			line := formatAccessLog(policy.Format, custom, r, requestID, requestURI, status, wrapped.BytesWritten(), time.Since(started))
			accessLog.Print(line)
		})
	}
}

func formatAccessLog(format, custom string, r *http.Request, requestID, requestURI string, status, size int, latency time.Duration) string {
	parsed, err := url.ParseRequestURI(requestURI)
	if err != nil {
		parsed = &url.URL{Path: r.URL.Path}
	}
	if parsed.Path == "" {
		parsed.Path = "/"
	}
	requestURI = cleanLogField(parsed.RequestURI())
	remoteIP := peerIP(r.RemoteAddr)
	userAgent := cleanLogField(r.UserAgent())
	path := cleanLogField(parsed.Path)
	query := cleanLogField(parsed.RawQuery)
	protocol := cleanLogField(r.Proto)
	switch format {
	case "nginx":
		return fmt.Sprintf("%s - - [%s] %q %d %d request_id=%s", remoteIP, time.Now().Format("02/Jan/2006:15:04:05 -0700"), cleanLogField(r.Method+" "+requestURI+" "+protocol), status, size, cleanLogField(requestID))
	case "json":
		encoded, _ := json.Marshal(map[string]any{"ip": remoteIP, "time": time.Now().UTC().Format(time.RFC3339Nano), "method": r.Method, "path": path, "status": status, "size": size, "ua": userAgent, "request_id": cleanLogField(requestID)})
		return string(encoded)
	case "custom":
		if custom == "" {
			custom = "{remote_ip} - - [{datetime}] \"{method} {path}{query_part} {protocol}\" {status} {bytes} {latency}"
		}
		queryPart := ""
		if query != "" {
			queryPart = "?" + query
		}
		tlsVersion := ""
		if r.TLS != nil {
			tlsVersion = tls.VersionName(r.TLS.Version)
		}
		country, asn := "", ""
		if signal, ok := GeoIPRiskSignalFromContext(r.Context()); ok {
			country = signal.CountryCode
			if signal.ASN != 0 {
				asn = strconv.FormatUint(uint64(signal.ASN), 10)
			}
		}
		values := map[string]string{
			"time": time.Now().Format("15:04:05"), "date": time.Now().Format("2006-01-02"), "datetime": time.Now().Format(time.RFC3339),
			"remote_ip": remoteIP, "method": cleanLogField(r.Method), "path": path, "query": query, "query_part": queryPart,
			"status": strconv.Itoa(status), "bytes": strconv.Itoa(size), "latency": latency.String(), "latency_ms": strconv.FormatFloat(float64(latency)/float64(time.Millisecond), 'f', 3, 64),
			"user_agent": userAgent, "referer": cleanLogField(r.Referer()), "request_id": cleanLogField(requestID), "fqdn": cleanLogField(r.Host),
			"protocol": protocol, "tls_version": tlsVersion, "country": cleanLogField(country), "asn": asn,
		}
		replacements := make([]string, 0, len(values)*2)
		for _, key := range []string{"time", "date", "datetime", "remote_ip", "method", "path", "query", "query_part", "status", "bytes", "latency", "latency_ms", "user_agent", "referer", "request_id", "fqdn", "protocol", "tls_version", "country", "asn"} {
			replacements = append(replacements, "{"+key+"}", values[key])
		}
		custom = strings.NewReplacer(replacements...).Replace(custom)
		return cleanLogField(custom)
	default:
		return fmt.Sprintf("%s - - [%s] %q %d %d %q %q request_id=%q", remoteIP, time.Now().Format("02/Jan/2006:15:04:05 -0700"), cleanLogField(r.Method+" "+requestURI+" "+protocol), status, size, cleanLogField(r.Referer()), userAgent, cleanLogField(requestID))
	}
}

func cleanLogField(value string) string {
	var cleaned strings.Builder
	cleaned.Grow(len(value))
	for _, char := range value {
		if char < 0x20 || char > 0x7e {
			cleaned.WriteByte(' ')
			continue
		}
		cleaned.WriteByte(byte(char))
	}
	return cleaned.String()
}

type Server struct {
	Config                         *config.Config
	ConfigPath                     string
	SecretsPath                    string
	DataDir                        string
	LogDir                         string
	configMu                       sync.RWMutex
	samlServiceMu                  sync.Mutex
	samlServices                   map[string]cachedSAMLServiceProvider
	submitMu                       sync.Mutex
	submitGuard                    map[string]*submitGuardEntry
	userNotificationMu             sync.Mutex
	userNotificationHub            *userNotificationWSHub
	manualBackupMu                 sync.Mutex
	manualBackupRunning            bool
	manualBackupShuttingDown       bool
	manualBackupDone               chan struct{}
	overlayStart                   sync.Once
	overlayStartErr                error
	routeMu                        sync.RWMutex
	Cache                          cache.Client
	Mode                           *mode.State
	Router                         chi.Router
	routeRegistry                  *routeRegistry
	HTTP                           *http.Server
	HTTPS                          *http.Server
	listenerMu                     sync.Mutex
	listenerState                  *listenerReloadState
	nextGeneration                 atomic.Uint64
	Store                          store.Store
	SchedulerStore                 *store.SchedulerSQLiteStore
	Handler                        *handler.SpeedTestHandler
	ImageHandler                   *handler.ShareImageHandler
	UserHandler                    *handler.UserHandler
	ContactHandler                 *ContactHandler
	EmailService                   *email.Service
	SecurityReports                *SecurityReportService
	SecurityKeypair                *SecurityKeypairManager
	ldapPools                      *LDAPServicePoolManager
	encryptionKey                  []byte
	previousEncryptionKey          []byte
	previousEncryptionKeyUntil     time.Time
	encryptionKeyMu                sync.RWMutex
	keyRotationMu                  sync.Mutex
	clusterEncryptionKeySyncCancel context.CancelFunc
	AdminHandler                   *admin.Handler
	Scheduler                      *scheduler.Scheduler
	GeoIP                          *securitydata.GeoIPService
	geoIPCountryLookup             func(net.IP) (string, bool, bool)
	geoIPUnavailableLogMu          sync.Mutex
	geoIPUnavailableLoggedAt       time.Time
	Logger                         *logging.Logger
	ipTestCount                    map[string]*ipRateLimit
	fallbackRates                  map[string][]time.Time
	rateFlushMu                    sync.Mutex
	breachNotificationWorkerMu     sync.Mutex
	securityBreaches               securityBreachDetector
	rateFlushCancel                context.CancelFunc
	rateFlushDone                  chan struct{}
	ipMutex                        sync.RWMutex
	learnedOrigins                 map[string]struct{}
	learnedProxyScheme             string
	learnedOriginSamples           []learnedOriginSample
	originMutex                    sync.RWMutex
	startTime                      time.Time
	restartBaseline                map[string]string
	restartRequested               sync.Once
	restartStarted                 atomic.Bool
	shutdownStarted                atomic.Bool
	adminRestart                   atomic.Bool
	updateRestart                  atomic.Bool
	restartDone                    chan struct{}
	clusterBootstrapHTTPClient     func() *http.Client
	clusterBootstrapStoreFactory   func(config.Database) (store.Store, error)
	clusterBootstrapURLVerifier    func(context.Context, string) error
	clusterBootstrapFileWriter     func(string, []byte) error
	restoreInProgress              atomic.Bool
	activeRequests                 atomic.Int64
	restartProcess                 func() error
	shutdownServer                 func() error
	startupBannerPrinted           atomic.Bool
	startupSetupToken              string
	version                        string
	instanceID                     string
	instanceIDMu                   sync.Mutex
	commitID                       string
	buildDate                      string
	operatorTokenHash              [32]byte
	operatorTokenInvalid           bool
	operatorTokenMu                sync.RWMutex
	metricsTokenHashes             map[string][32]byte
	metricsTokenMu                 sync.RWMutex
	metricsLogDir                  string
	overlayMu                      sync.RWMutex
	i2pManager                     *i2p.Manager
	i2pHTTP                        *http.Server
	i2pState                       i2p.State
	torManager                     *tor.Manager
	torVanity                      *tor.VanityManager
	torHTTP                        *http.Server
	torState                       tor.State
	cacheHealthMu                  sync.Mutex
	cacheHealthStatus              string
	cacheHealthNext                time.Time
	healthSnapshotMu               sync.RWMutex
	healthSnapshot                 healthResponse
	healthSnapshotAt               time.Time
	maintenanceMu                  sync.Mutex
	maintenanceSince               time.Time
	maintenanceReason              string
	maintenanceEpisodeID           string
	maintenanceEpisodePhase        string
	maintenanceRecoveryCause       string
	maintenanceEntryRecorded       bool
	maintenanceAttempts            int
	maintenanceLastTry             time.Time
	maintenanceNextTry             time.Time
	maintenanceExhausted           bool
	maintenanceNotified            bool
	maintenanceCleanupAt           time.Time
	clusterRemoved                 atomic.Bool
	clusterJoinPending             atomic.Bool
	clusterConfigDegraded          atomic.Bool
	clusterSecretsDegraded         atomic.Bool
	clusterConfigMu                sync.Mutex
	clusterConfigVersion           int64
	clusterConfigLastFileSync      time.Time
	clusterSecretsMu               sync.Mutex
	clusterSecretsInitialized      bool
	clusterSecretsVersion          int64
	clusterSecretDriftSince        map[string]time.Time
	clusterSecretValues            map[string]string
	clusterSecretVersions          map[string]int64
	appSecretVersions              map[string]int
	maintenanceOnly                bool
	startupReadOnlyFallback        bool
	startupSharedConfig            map[string]string
	startupRecovery                func(context.Context) error
	startupRecoveryDone            chan struct{}
	startupRestartFailed           atomic.Bool
	maintenanceMonitor             sync.Once
	maintenanceCancel              context.CancelFunc
}

// RequestUpdateRestart gracefully stops this process so its supervisor can
// restart it and apply the staged update during elevated startup.
func (s *Server) RequestUpdateRestart() {
	if !s.updateRestart.CompareAndSwap(false, true) {
		return
	}
	go func() {
		_ = s.Shutdown()
	}()
}

// RequestAdminRestart gracefully stops this process so its configured service
// manager can restart it with the updated settings.
func (s *Server) RequestAdminRestart() bool {
	started := false
	s.restartRequested.Do(func() {
		started = true
		s.adminRestart.Store(true)
		s.restartStarted.Store(true)
		go func() {
			if s.restartDone != nil {
				defer close(s.restartDone)
			}
			time.Sleep(250 * time.Millisecond)
			shutdown := s.shutdownServer
			if shutdown == nil {
				shutdown = s.Shutdown
			}
			if err := shutdown(); err != nil && s.Logger != nil && s.Logger.Error != nil {
				s.Logger.Error.Printf("server restart shutdown failed: %v", err)
			}
		}()
	})
	return started
}

// ErrUpdateRestart signals the supervisor to restart after a staged update.
var ErrUpdateRestart = errors.New("staged update requires supervisor restart")
var ErrDatabaseRecoveryRestart = errors.New("database recovery requires normal server restart")
var ErrAdminRestart = errors.New("administrator requested supervisor restart")

type ipRateLimit struct {
	activeTests int
	lastTest    time.Time
}

func New(cfg *config.Config, appMode *mode.State, configDir string, dataDir string, logDir string, version string, commitID string, buildDate string) (*Server, error) {
	cfg.Runtime.ConfigDir = configDir
	cfg.Runtime.DataDir = dataDir
	sizeBuckets := make([]float64, len(cfg.Server.Metrics.SizeBuckets))
	for index, value := range cfg.Server.Metrics.SizeBuckets {
		sizeBuckets[index] = float64(value)
	}
	metrics.ConfigurePrometheus(metrics.PrometheusConfig{
		IncludeSystem: cfg.Server.Metrics.IncludeSystem, IncludeRuntime: cfg.Server.Metrics.IncludeRuntime,
		DurationBuckets: cfg.Server.Metrics.DurationBuckets, SizeBuckets: sizeBuckets,
	})
	metrics.InitPrometheusAppInfo(version, commitID, buildDate)
	// Initialize logging
	logSecrets := []string{
		cfg.Server.Logs.Remote.Loki.Auth.BearerToken,
		cfg.Server.Logs.Remote.Loki.Auth.Username,
		cfg.Server.Logs.Remote.Loki.Auth.Password,
	}
	for _, secret := range cfg.Runtime.LegacyAppSecrets {
		logSecrets = append(logSecrets, secret)
	}
	logger, err := logging.NewWithConfig(logDir, configDir, cfg.Server.Logs, logSecrets, appMode.IsDebugEnabled())
	if err != nil {
		return nil, fmt.Errorf("initializing logger: %w", err)
	}

	dbDir := cfg.Runtime.DBDir
	if dbDir == "" {
		dbDir = filepath.Join(dataDir, "db")
	}
	databaseDriver := strings.ToLower(strings.TrimSpace(cfg.Server.Database.Driver))
	var dbStore *store.SQLiteStore
	var runtimeStore store.Store
	err = cfg.ValidateDatabase()
	if err == nil {
		switch databaseDriver {
		case "", "file", "sqlite", "sqlite2", "sqlite3":
			configuredServerPath, configured, pathErr := config.SQLiteDatabasePath(cfg.Server.Database.URL)
			if pathErr != nil {
				err = pathErr
				break
			}
			serverPath := configuredServerPath
			if !configured {
				serverPath = filepath.Join(dbDir, "server.db")
			}
			userPath := filepath.Join(dbDir, "users.db")
			if err := migrateLegacySpeedtestDatabase(dbDir, userPath); err != nil {
				return nil, fmt.Errorf("migrating legacy speed-test database: %w", err)
			}
			dbStore, err = store.NewSQLiteStoreWithPathsAndBackupDir(serverPath, userPath, cfg.Runtime.BackupDir, cfg.Server.Database.MaxOpen)
			runtimeStore = dbStore
		case "postgres", "pgsql", "postgresql":
			databaseConfig := cfg.Server.Database
			databaseConfig.Driver = "postgres"
			postgresStore, openErr := store.NewPostgresStoreFromConfig(databaseConfig)
			err = openErr
			if postgresStore != nil {
				dbStore = postgresStore.SQLiteStore
				runtimeStore = postgresStore
			}
		case "mysql", "mariadb":
			databaseConfig := cfg.Server.Database
			if databaseDriver == "mariadb" {
				databaseConfig.Driver = "mariadb"
			} else {
				databaseConfig.Driver = "mysql"
			}
			mysqlStore, openErr := store.NewMySQLStoreFromConfig(databaseConfig)
			err = openErr
			if mysqlStore != nil {
				dbStore = mysqlStore.SQLiteStore
				runtimeStore = mysqlStore
			}
		case "mssql", "sqlserver":
			databaseConfig := cfg.Server.Database
			databaseConfig.Driver = "mssql"
			mssqlStore, openErr := store.NewMSSQLStoreFromConfig(databaseConfig)
			err = openErr
			if mssqlStore != nil {
				dbStore = mssqlStore.SQLiteStore
				runtimeStore = mssqlStore
			}
		case "libsql", "turso":
			databaseConfig := cfg.Server.Database
			databaseConfig.Driver = "libsql"
			libSQLStore, openErr := store.NewLibSQLStoreFromConfig(databaseConfig)
			err = openErr
			if libSQLStore != nil {
				dbStore = libSQLStore.SQLiteStore
				runtimeStore = libSQLStore
			}
		default:
			err = fmt.Errorf("database driver %q is not implemented", cfg.Server.Database.Driver)
		}
	}
	if err != nil {
		if logger.Error != nil {
			logger.Error.Printf("database initialization failed; serving cached public content read-only: %s", safeDatabaseInitializationError(err, cfg.Server.Database))
		}
		fallback := newStartupReadOnlyServer(cfg, appMode, configDir, dataDir, logDir, version, commitID, buildDate, logger)
		fallback.startupRecovery = fallback.recoverStartupDatabase
		if errors.Is(err, store.ErrDatabaseSchemaAnomaly) {
			fallback.maintenanceSince = time.Now().UTC()
			fallback.maintenanceReason = "database_anomaly"
			logger.AuditLog("security.breach_detected", map[string]any{"detection_type": "database_anomaly", "severity": "critical", "signal": "post_migration_schema_check_failed"})
			logger.AuditLog("security.anomaly_detected", map[string]any{"anomaly_type": "database_schema_integrity", "score": 100, "signal": "post_migration_schema_check_failed"})
			logger.AuditLog("security.breach_auto_action", map[string]any{"action": "reject_write_and_enter_maintenance", "reason": "database_anomaly"})
			logger.AuditLog("security.threat_blocked", map[string]any{"threat_type": "database_anomaly", "target": "active_database"})
			fallback.notifyMaintenance("Database integrity anomaly detected", "A required database table or column is missing. The application is serving in read-only maintenance mode.")
		}
		return fallback, nil
	}
	if err := syncClusterConfigurationAtStartup(context.Background(), runtimeStore, cfg, configDir, dataDir); err != nil {
		_ = dbStore.Close()
		return nil, fmt.Errorf("synchronizing cluster configuration: %w", err)
	}
	if err := installSharedConfigSaveHook(runtimeStore, cfg); err != nil {
		_ = dbStore.Close()
		return nil, fmt.Errorf("initialize shared configuration writes: %w", err)
	}
	roleStore, ok := any(dbStore).(store.UserRoleStore)
	if !ok {
		_ = dbStore.Close()
		return nil, fmt.Errorf("database does not support user-role persistence")
	}
	configuredRoles := make([]model.ServerRole, 0, len(cfg.Server.Users.Roles.Available))
	for _, name := range cfg.Server.Users.Roles.Available {
		configuredRoles = append(configuredRoles, model.ServerRole{Name: name, Permissions: append([]string(nil), cfg.Server.Users.Roles.Permissions[name]...)})
	}
	if err := roleStore.InitializeUserRoles(context.Background(), configuredRoles); err != nil {
		_ = dbStore.Close()
		return nil, fmt.Errorf("initializing persisted user roles: %w", err)
	}
	persistedRoles, err := roleStore.ListUserRoles(context.Background())
	if err != nil {
		_ = dbStore.Close()
		return nil, fmt.Errorf("loading persisted user roles: %w", err)
	}
	cfg.Server.Users.Roles.Available = make([]string, 0, len(persistedRoles))
	cfg.Server.Users.Roles.Permissions = make(map[string][]string, len(persistedRoles))
	for _, role := range persistedRoles {
		cfg.Server.Users.Roles.Available = append(cfg.Server.Users.Roles.Available, role.Name)
		if !role.BuiltIn {
			cfg.Server.Users.Roles.Permissions[role.Name] = append([]string(nil), role.Permissions...)
		}
	}
	if len(cfg.Runtime.LegacyAppSecrets) > 0 {
		importer, ok := any(dbStore).(store.LegacyAppSecretImporter)
		if !ok {
			_ = dbStore.Close()
			return nil, fmt.Errorf("database does not support legacy app-secret migration")
		}
		if err := importer.ImportLegacyAppSecrets(context.Background(), cfg.Runtime.LegacyAppSecrets); err != nil {
			_ = dbStore.Close()
			return nil, fmt.Errorf("importing legacy app secrets: %w", err)
		}
		if err := config.FinalizeLegacyAppSecrets(filepath.Join(configDir, "server.yml")); err != nil {
			_ = dbStore.Close()
			return nil, fmt.Errorf("finalizing legacy app-secret migration: %w", err)
		}
		cfg.Runtime.LegacyAppSecrets = nil
	}
	dbStore.SetAdminNotificationRetentionDays(cfg.Server.Notifications.RetentionDays)
	secretsPath := filepath.Join(configDir, "secrets.yml")
	secrets, err := config.LoadOrCreateSecrets(secretsPath)
	if err != nil {
		return nil, fmt.Errorf("loading server secrets: %w", err)
	}
	var previousEncryptionKey []byte
	var previousEncryptionKeyUntil time.Time
	var clusterSecretSnapshot *clusterSecretsSnapshot
	if secrets.SecretsUnreadable {
		cfg.Runtime.SecretsUnreadable = true
		if logger.Error != nil {
			logger.Error.Printf("secrets file %s is unreadable at line %d; credentials are unavailable", secretsPath, secrets.SecretsUnreadableLine)
		}
	} else {
		rotationStore, ok := any(dbStore).(store.EncryptionKeyRotationStore)
		if !ok {
			_ = dbStore.Close()
			return nil, fmt.Errorf("database does not support encryption-key rotation recovery")
		}
		if _, _, err := convergeSharedEncryptionKeyRotation(context.Background(), dbStore, secretsPath, dataDir); err != nil {
			_ = dbStore.Close()
			return nil, fmt.Errorf("synchronizing shared encryption-key rotation: %w", err)
		}
		previousEncryptionKey, previousEncryptionKeyUntil, err = recoverEncryptionKeyRotation(context.Background(), secretsPath, dataDir, rotationStore, logger)
		if err != nil {
			_ = dbStore.Close()
			return nil, fmt.Errorf("recovering encryption-key rotation: %w", err)
		}
		secrets, err = config.LoadOrCreateSecrets(secretsPath)
		if err != nil {
			_ = dbStore.Close()
			return nil, fmt.Errorf("reloading server secrets after key rotation recovery: %w", err)
		}
		var changed bool
		var syncErr error
		clusterSecretSnapshot, changed, syncErr = initializeClusterSecrets(context.Background(), runtimeStore, secretsPath, clusterSecretsNodeID(cfg.Server.Cluster.NodeID), secrets.EncryptionKey)
		if syncErr != nil {
			_ = dbStore.Close()
			return nil, fmt.Errorf("synchronizing shared cluster secrets: %w", syncErr)
		}
		if changed {
			secrets, err = config.LoadOrCreateSecrets(secretsPath)
			if err != nil {
				_ = dbStore.Close()
				return nil, fmt.Errorf("reload shared cluster secrets: %w", err)
			}
			loaded, loadErr := config.Load(filepath.Join(configDir, "server.yml"))
			if loadErr != nil {
				_ = dbStore.Close()
				return nil, fmt.Errorf("reload configuration after shared cluster secret sync: %w", loadErr)
			}
			runtime := cfg.Runtime
			*cfg = *loaded
			cfg.Runtime = runtime
		}
	}
	if secrets.ServerTokenInvalid && logger.Error != nil {
		logger.Error.Printf("invalid configuration value server.token; operator authentication is disabled")
	}
	if !secrets.SecretsUnreadable {
		if err := config.LoadExternalAuthSecrets(cfg, secretsPath, secrets.EncryptionKey); err != nil {
			_ = dbStore.Close()
			return nil, fmt.Errorf("loading external authentication secrets: %w", err)
		}
		if err := prepareACMEDNSCredentials(cfg, filepath.Join(configDir, "server.yml"), secrets.EncryptionKey, previousEncryptionKey); err != nil {
			_ = dbStore.Close()
			return nil, fmt.Errorf("loading Let's Encrypt DNS credentials: %w", err)
		}
	}
	cfg.Server.Backup.Encryption.Password = secrets.BackupEncryptionPassword
	cfg.Server.Backup.Encryption.PasswordUnreadable = secrets.BackupPasswordUnreadable
	cfg.Server.Backup.Encryption.Enabled = secrets.BackupEncryptionPassword != "" || secrets.BackupPasswordUnreadable
	if secrets.ServerTokenGenerated {
		fmt.Printf("Operator token (save it now): %s\n", secrets.ServerToken)
	}
	for _, generated := range []struct {
		key       string
		generated bool
	}{{"server.token", secrets.ServerTokenGenerated}, {"server.security.encryption_key", secrets.EncryptionKeyGenerated}} {
		if generated.generated && logger.Audit != nil {
			entry, _ := json.Marshal(map[string]string{"event": "config.secret_generated", "key": generated.key, "timestamp": time.Now().UTC().Format(time.RFC3339Nano)})
			logger.Audit.Printf("%s\n", entry)
		}
	}
	for _, serviceName := range secrets.MetricsTokensGenerated {
		if logger.Audit != nil {
			entry, _ := json.Marshal(map[string]string{"event": "config.secret_generated", "key": "server.metrics.auth.tokens." + serviceName, "timestamp": time.Now().UTC().Format(time.RFC3339Nano)})
			logger.Audit.Printf("%s\n", entry)
		}
	}
	appSecrets, err := dbStore.InitializeAppSecrets(context.Background())
	if err != nil {
		return nil, fmt.Errorf("initializing application secrets: %w", err)
	}
	installationSecret := appSecrets["installation_secret"]
	csrfSecret := appSecrets["csrf_token_secret"]
	appSecretMetadata, ok := any(dbStore).(store.ClusterMetadataStore)
	if !ok {
		_ = dbStore.Close()
		return nil, errors.New("database does not support application secret version tracking")
	}
	appSecretVersions := make(map[string]int, 3)
	for _, name := range []string{"installation_secret", "cookie_signing_key", "csrf_token_secret"} {
		version, versionErr := appSecretMetadata.AppSecretVersion(context.Background(), name)
		if versionErr != nil {
			_ = dbStore.Close()
			return nil, fmt.Errorf("read loaded application secret version %s: %w", name, versionErr)
		}
		appSecretVersions[name] = version
	}
	securityReports, err := NewSecurityReportService(dbStore, installationSecret, secrets.EncryptionKey, cfg.Server.Security.Reports.RetentionDays)
	if err != nil {
		return nil, fmt.Errorf("initializing security reports: %w", err)
	}
	if len(previousEncryptionKey) == 32 {
		securityReports.SetEncryptionKeys(secrets.EncryptionKey, previousEncryptionKey, previousEncryptionKeyUntil)
	}
	if err := securityReports.SetCSRFSecret(csrfSecret); err != nil {
		return nil, fmt.Errorf("configuring security-report CSRF protection: %w", err)
	}
	identityName := strings.TrimSpace(cfg.Server.Branding.Title)
	if identityName == "" {
		identityName = "CasSpeed"
	}
	securityEmail := strings.TrimSpace(cfg.Server.Contact.Security.Email)
	if securityEmail == "" {
		securityEmail = strings.TrimSpace(cfg.Server.Contact.Admin.Email)
	}
	keypairManager, err := NewSecurityKeypairManager(configDir, installationSecret, identityName+" Security", securityEmail, dbStore)
	if err != nil {
		return nil, fmt.Errorf("initializing security keypair: %w", err)
	}
	keypairManager.SetKeyservers(cfg.Web.Security.Keyservers)
	securityReports.SetProjectKeypairManager(keypairManager)

	// Check if setup is complete from database
	ctx := context.Background()
	setupComplete, err := dbStore.GetSetupComplete(ctx)
	if err != nil {
		return nil, fmt.Errorf("checking setup status: %w", err)
	}
	admin.SetSetupComplete(setupComplete)

	speedTestService := service.NewSpeedTestService(cfg.Test.MaxThreads, cfg.Test.ChunkSize, cfg.Test.DefaultDuration)
	speedTestHandler := handler.NewSpeedTestHandler(dbStore, speedTestService)
	speedTestHandler.SetURLBuilder(BuildURL)
	imageHandler := handler.NewShareImageHandler(dbStore)
	userHandler := handler.NewUserHandler(dbStore)
	userHandler.SetRegistrationEmailDomains(cfg.Server.Users.Registration.AllowedDomains, cfg.Server.Users.Registration.BlockedDomains)
	userHandler.SetDefaultRole(cfg.Server.Users.Roles.Default)
	userHandler.SetPasswordValidator(func(password string) error {
		policy := cfg.Server.Users.Auth
		return auth.ValidatePasswordPolicy(password, policy.PasswordMinLength, policy.PasswordRequireUppercase, policy.PasswordRequireNumber, policy.PasswordRequireSpecial)
	})
	adminHandler := admin.NewHandler(dbStore)
	adminHandler.ConfigureSettings(cfg, filepath.Join(configDir, "server.yml"), version, logDir)
	contactHandler, err := NewContactHandler(cfg)
	if err != nil {
		return nil, fmt.Errorf("creating contact handler: %w", err)
	}
	contactHandler.SetCaptchaStore(dbStore)
	contactHandler.SetSecurityReportService(securityReports)
	mailService := serviceFromEmailConfig(cfg.Server.Notifications.Email.SMTP, cfg.Server.Notifications.Email.From, cfg.Server.FQDN)

	adminPath := strings.Trim(cfg.Server.AdminPath, "/")
	if adminPath == "" {
		adminPath = "administration"
	}
	registeredRoutes := &routeRegistry{apiBasePath: cfg.APIBasePath(), adminPath: adminPath}
	var schedulerStore *store.SchedulerSQLiteStore
	switch databaseDriver {
	case "postgres", "pgsql", "postgresql":
		databaseConfig := cfg.Server.Database
		databaseConfig.Driver = "postgres"
		schedulerStore, err = store.NewPostgresSchedulerStoreFromConfig(databaseConfig)
	case "mysql", "mariadb":
		mysqlStore, ok := runtimeStore.(*store.MySQLStore)
		if !ok {
			return nil, errors.New("MySQL scheduler requires the configured shared database store")
		}
		schedulerStore, err = store.NewMySQLSchedulerStoreFromMySQLStore(mysqlStore)
	case "mssql", "sqlserver":
		mssqlStore, ok := runtimeStore.(*store.MSSQLStore)
		if !ok {
			return nil, errors.New("SQL Server scheduler requires the configured shared database store")
		}
		schedulerStore, err = store.NewMSSQLSchedulerStoreFromMSSQLStore(mssqlStore)
	case "libsql", "turso":
		libSQLStore, ok := runtimeStore.(*store.LibSQLStore)
		if !ok {
			return nil, errors.New("libSQL scheduler requires the configured shared database store")
		}
		schedulerStore, err = store.NewLibSQLSchedulerStoreFromLibSQLStore(libSQLStore)
	default:
		schedulerStore, err = store.NewSchedulerSQLiteStoreFromSQLiteStore(dbStore)
	}
	if err != nil {
		_ = dbStore.Close()
		return nil, fmt.Errorf("creating scheduler store: %w", err)
	}
	var instanceID [16]byte
	if _, err := rand.Read(instanceID[:]); err != nil {
		_ = dbStore.Close()
		return nil, fmt.Errorf("generating process instance ID: %w", err)
	}
	s := &Server{
		Config:                     cfg,
		samlServices:               make(map[string]cachedSAMLServiceProvider),
		ConfigPath:                 filepath.Join(configDir, "server.yml"),
		SecretsPath:                filepath.Join(configDir, "secrets.yml"),
		DataDir:                    dataDir,
		LogDir:                     logDir,
		Mode:                       appMode,
		Router:                     newRouteRecorder(chi.NewRouter(), registeredRoutes, ""),
		routeRegistry:              registeredRoutes,
		Store:                      runtimeStore,
		SchedulerStore:             schedulerStore,
		GeoIP:                      securitydata.NewGeoIPService(filepath.Join(dataDir, "security", "geoip")),
		Handler:                    speedTestHandler,
		ImageHandler:               imageHandler,
		UserHandler:                userHandler,
		ContactHandler:             contactHandler,
		EmailService:               mailService,
		SecurityReports:            securityReports,
		previousEncryptionKey:      append([]byte(nil), previousEncryptionKey...),
		previousEncryptionKeyUntil: previousEncryptionKeyUntil,
		SecurityKeypair:            keypairManager,
		ldapPools:                  NewLDAPServicePoolManager(),
		encryptionKey:              append([]byte(nil), secrets.EncryptionKey...),
		AdminHandler:               adminHandler,
		Logger:                     logger,
		ipTestCount:                make(map[string]*ipRateLimit),
		fallbackRates:              make(map[string][]time.Time),
		learnedOrigins:             make(map[string]struct{}),
		startTime:                  time.Now(),
		restartBaseline:            restartRequiredSettings(cfg),
		restartDone:                make(chan struct{}),
		version:                    version,
		instanceID:                 hex.EncodeToString(instanceID[:]),
		commitID:                   commitID,
		buildDate:                  buildDate,
		clusterSecretsInitialized:  clusterSecretSnapshot != nil,
		appSecretVersions:          appSecretVersions,
		operatorTokenHash:          sha256.Sum256([]byte(secrets.ServerToken)),
		operatorTokenInvalid:       secrets.ServerTokenInvalid || secrets.SecretsUnreadable,
		metricsTokenHashes: map[string][32]byte{
			"prometheus": sha256.Sum256([]byte(secrets.MetricsTokens["prometheus"])),
			"grafana":    sha256.Sum256([]byte(secrets.MetricsTokens["grafana"])),
			"loki":       sha256.Sum256([]byte(secrets.MetricsTokens["loki"])),
		},
		metricsLogDir: logDir,
	}
	if episodeErr := restoreMaintenanceEpisode(s, true); episodeErr != nil && logger.Error != nil {
		logger.Error.Printf("maintenance state could not be restored: %v", episodeErr)
	}
	if clusterSecretSnapshot != nil {
		s.clusterSecretsVersion = clusterSecretSnapshot.version
		s.clusterSecretValues = clusterSecretSnapshot.values
		s.clusterSecretVersions = clusterSecretSnapshot.versions
	}
	if observer, ok := s.Store.(criticalWriteFailureObserver); ok {
		observer.SetWriteFailureHandler(func(err error) {
			s.enterDatabaseAnomaly("engine_integrity_failure")
		})
	}
	logger.SetAuditMirror(func(entry logging.AuditRecord) error {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		return schedulerStore.InsertAuditMirror(ctx, store.AuditMirrorEntry{
			AuditID: entry.ID, Timestamp: entry.Timestamp, Level: entry.Level, Category: entry.Category,
			Action: entry.Action, ActorType: entry.ActorType, ActorID: entry.ActorID, ActorIP: entry.ActorIP,
			TargetType: entry.TargetType, TargetID: entry.TargetID, Details: entry.Details, Success: entry.Success,
		})
	})
	s.auditGeneratedWebhookSecrets(cfg)
	if err := s.reconcileBackupMetadata(); err != nil && logger.Error != nil {
		logger.Error.Printf("backup metadata reconciliation failed: %v", err)
	}
	userHandler.SetNotificationPublisher(s.publishUserNotification)
	s.loadLearnedProxyOrigins()
	contactHandler.SetWebhookDelivery(func(role, event, subject, body, severity, trackingID string) error {
		return s.enqueueWebhookEvent(context.Background(), role, event, subject, body, severity, trackingID)
	})
	adminHandler.ConfigureChrome(func(ctx context.Context) (string, error) {
		return s.cachedHealthResponse().Status, nil
	}, func(r *http.Request, path string) string {
		return prefixPagePath(requestPathPrefix(r), path)
	})
	adminHandler.ConfigureRestartNotice(func(context.Context) ([]string, error) {
		s.configMu.RLock()
		defer s.configMu.RUnlock()
		pending, reasons := s.pendingRestartLocked()
		if !pending {
			return nil, nil
		}
		return reasons, nil
	})
	adminHandler.ConfigureSSLExpiryProvider(s.urgentSSLExpiryNotice)
	securityReports.SetAdminPageRenderer(adminHandler.RenderContentPage)
	securityReports.SetPublicPageRenderer(s.renderPageShell)
	securityReports.SetWebhookNotifier(s.enqueueWebhookEvent)
	adminHandler.ConfigureSetupTokenValidator(s.validateFirstRunSetupToken)
	adminHandler.ConfigureSetupStep(func(w http.ResponseWriter, r *http.Request, action string, body []byte) {
		apiRequest := r.Clone(r.Context())
		apiRequest = apiRequest.WithContext(context.WithValue(apiRequest.Context(), setupWebFlowContextKey{}, true))
		apiRequest.URL = new(url.URL)
		*apiRequest.URL = *r.URL
		apiRequest.URL.Path = cfg.APIBasePath() + "/server/" + adminPath + "/setup/" + action
		apiRequest.Method = http.MethodPost
		apiRequest.Header = r.Header.Clone()
		apiRequest.Header.Set("Content-Type", "application/json")
		apiRequest.Body = io.NopCloser(bytes.NewReader(body))
		recorder := httptest.NewRecorder()
		switch action {
		case "totp_setup", "totp_enable", "recovery_ack":
			var input struct {
				Username          string `json:"username"`
				Code              string `json:"code"`
				AcknowledgementID string `json:"acknowledgement_id"`
				Acknowledged      bool   `json:"acknowledged"`
			}
			_ = json.Unmarshal(body, &input)
			routeContext := chi.NewRouteContext()
			routeContext.URLParams.Add("username", input.Username)
			apiRequest = apiRequest.WithContext(context.WithValue(apiRequest.Context(), chi.RouteCtxKey, routeContext))
			apiRequest.URL.Path = cfg.APIBasePath() + "/server/" + adminPath + "/" + url.PathEscape(input.Username) + "/profile/security/"
			switch action {
			case "totp_setup":
				apiRequest.URL.Path += "totp/setup"
				apiRequest.Body = io.NopCloser(bytes.NewReader([]byte("{}")))
				s.handleAdminTOTP(recorder, apiRequest)
			case "totp_enable":
				apiRequest.URL.Path += "totp/verify"
				payload, _ := json.Marshal(map[string]string{"code": input.Code})
				apiRequest.Body = io.NopCloser(bytes.NewReader(payload))
				s.handleAdminTOTP(recorder, apiRequest)
			default:
				apiRequest.URL.Path += "recovery-keys/ack"
				payload, _ := json.Marshal(map[string]any{"acknowledgement_id": input.AcknowledgementID, "acknowledged": input.Acknowledged})
				apiRequest.Body = io.NopCloser(bytes.NewReader(payload))
				s.handleAdminRecoveryKeysAck(recorder, apiRequest)
			}
		default:
			s.handleAdminSetupAPI(recorder, apiRequest)
		}
		for name, values := range recorder.Header() {
			for _, value := range values {
				w.Header().Add(name, value)
			}
		}
		w.WriteHeader(recorder.Code)
		_, _ = w.Write(recorder.Body.Bytes())
	})
	userHandler.SetRegisterPageRenderer(s.renderUserRegistrationPage)
	userHandler.SetURLBuilder(BuildURL)
	userHandler.SetLanguageValidator(s.isLanguageAvailable)
	verificationRequired := cfg.Server.Users.Registration.RequireEmailVerification && mailService.Available()
	userHandler.SetEmailVerification(verificationRequired, func(r *http.Request, recipient, token string) error {
		language, _ := requestLanguage(r)
		catalog, err := i18n.Resolve(language)
		if err != nil {
			return err
		}
		verifyURL := BuildURL(r, "/server/auth/verify/"+url.PathEscape(token))
		body := catalog.T("email.verify_body", map[string]string{"verify_url": verifyURL})
		return mailService.SendMessage(recipient, "", catalog.T("email.verify_subject", nil), body)
	})
	if err := s.initializeScheduler(cfg.Server.Scheduler.Timezone); err != nil {
		_ = s.SchedulerStore.Close()
		_ = s.Store.Close()
		return nil, fmt.Errorf("initializing scheduler: %w", err)
	}
	cacheClient, err := cache.New(cfg.Server.Cache, configDir)
	if err != nil {
		if s.Scheduler != nil {
			s.Scheduler.Stop()
		}
		_ = s.SchedulerStore.Close()
		_ = s.Store.Close()
		return nil, fmt.Errorf("initializing cache: %w", err)
	}
	s.Cache = cacheClient
	s.cacheHealthStatus = "ok"
	if err := s.refreshGeoIPMetadataCache(context.Background()); err != nil && logger.Server != nil {
		logger.Server.Printf("WARN: unable to warm GeoIP metadata cache: %v", err)
	}
	if cfg.Server.Cache.Type == "redis" || cfg.Server.Cache.Type == "valkey" {
		s.refreshCacheHealth(context.Background())
	}
	if counters, ok := s.Store.(store.RateCounterStore); ok {
		loaded, loadErr := counters.LoadRateCounters(context.Background())
		if loadErr != nil {
			if logger.Error != nil {
				logger.Error.Printf("unable to load persisted rate-limit counters: %v", loadErr)
			}
			s.markCacheDegraded()
		} else if loaded != nil {
			s.fallbackRates = pruneRateCounterSnapshot(loaded, time.Now().Add(-time.Hour))
		}
	}
	securityReports.SetSecurityLogger(func(event string, fields map[string]any) {
		fields["event"] = event
		fields["timestamp"] = time.Now().UTC().Format(time.RFC3339Nano)
		if encoded, err := json.Marshal(fields); err == nil && logger.Security != nil {
			logger.Security.Printf("%s\n", encoded)
		}
	})

	s.setupMiddleware()
	s.initializeSAMLProviders(context.Background())
	if err := s.validateACMEDNSAtStartup(); err != nil && logger.Error != nil {
		logger.Error.Printf("Let's Encrypt DNS provider validation failed: %v", err)
	}
	s.setupRoutes()
	s.registerI2PRoutes()
	s.registerTorRoutes()
	s.startRateCounterFlusher()
	s.refreshHealthSnapshot()

	return s, nil
}

func safeDatabaseInitializationError(err error, database config.Database) string {
	if err == nil {
		return "unknown database initialization error"
	}
	message := err.Error()
	secrets := []string{database.URL, database.Password, database.Token}
	if parsed, parseErr := url.Parse(database.URL); parseErr == nil {
		if password, ok := parsed.User.Password(); ok {
			secrets = append(secrets, password, url.QueryEscape(password), url.PathEscape(password))
		}
		for _, key := range []string{"password", "token", "auth_token", "api_key"} {
			if value := parsed.Query().Get(key); value != "" {
				secrets = append(secrets, value, url.QueryEscape(value), url.PathEscape(value))
			}
		}
	}
	for _, secret := range secrets {
		if secret != "" {
			message = strings.ReplaceAll(message, secret, "[redacted]")
		}
	}
	return message
}

func (s *Server) setupMiddleware() {
	s.Router.Use(requestIDHeaderMiddleware(s.Logger.Error))
	s.Router.Use(middleware.RequestID)
	s.Router.Use(s.buildStampMiddleware)
	s.Router.Use(redactOneTimeTokenInAccessLog)
	s.Router.Use(s.configuredAccessLogMiddleware())
	s.Router.Use(srcMiddleware.URLNormalizeMiddleware)
	s.Router.Use(srcMiddleware.PathSecurityMiddleware)
	s.Router.Use(securityHeaders(s))
	s.Router.Use(middleware.Recoverer)

	s.Router.Use(s.publicErrorShellMiddleware)
	s.Router.Use(s.requestLimitsMiddleware)
	s.Router.Use(s.submitIdempotencyMiddleware)
	s.Router.Use(s.headMiddleware)
	proxyConfig := s.Config.Server.TrustedProxies
	proxyConfig.ListenAddress = s.Config.Server.Address
	refreshTrustedProxyDNS(proxyConfig)
	s.Router.Use(trustedProxyMiddleware(proxyConfig))
	s.Router.Use(s.baseURLMiddleware)
	s.Router.Use(s.frontendNegotiationMiddleware)
	s.Router.Use(s.apiTextMiddleware)
	s.Router.Use(s.prometheusMiddleware)
	s.Router.Use(s.apiVersionMiddleware)
	s.Router.Use(s.networkSecurityMiddleware)
	s.Router.Use(s.rateLimitMiddleware)
	s.Router.Use(s.geoIPMiddleware)
	s.Router.Use(s.sessionActivityMiddleware)
	s.Router.Use(s.apiTokenMiddleware)
	s.Router.Use(s.learnProxyOrigins)
	s.Router.Use(s.languageMiddleware)
	s.Router.Use(s.pageIdentityMiddleware)
	s.Router.Use(s.pageAssetMiddleware)
	s.Router.Use(s.offlinePageMiddleware)
	s.Router.Use(s.userPermissionMiddleware)
	s.Router.Use(s.maintenanceWriteMiddleware)

	if s.Mode.IsAppModeDev() || s.Mode.IsDebugEnabled() {
		s.Router.Use(timeoutUnlessWebSocket(60 * time.Second))
	} else {
		s.Router.Use(timeoutUnlessWebSocket(30 * time.Second))
	}

	s.Router.Use(s.corsMiddleware)

	// Debug middleware — no-op unless --debug/DEBUG=true (PART 6)
	s.Router.Use(s.debugMiddleware)
}

func newStartupMaintenanceServer(cfg *config.Config, appMode *mode.State, configDir, dataDir, logDir, version, commitID, buildDate string, logger *logging.Logger) *Server {
	if cfg == nil {
		cfg = config.Default()
	}
	if appMode == nil {
		appMode = &mode.State{Mode: mode.AppModeProduction}
	}
	s := &Server{
		Config: cfg, ConfigPath: filepath.Join(configDir, "server.yml"), SecretsPath: filepath.Join(configDir, "secrets.yml"),
		DataDir: dataDir, LogDir: logDir, Mode: appMode, Logger: logger, startTime: time.Now(),
		version: version, commitID: commitID, buildDate: buildDate, restartDone: make(chan struct{}), maintenanceOnly: true,
		maintenanceSince: time.Now().UTC(), maintenanceReason: "database_connection",
		torState: tor.State{Status: "disabled"}, i2pState: i2p.State{Status: "disabled"},
	}
	if err := restoreMaintenanceEpisode(s, false); err != nil && logger != nil && logger.Error != nil {
		logger.Error.Printf("maintenance state could not be restored: %v", err)
	}
	s.AdminHandler = admin.NewHandler(nil)
	s.AdminHandler.ConfigureSettings(cfg, s.ConfigPath, version, logDir)
	s.AdminHandler.ConfigureChrome(func(context.Context) (string, error) {
		return s.cachedHealthResponse().Status, nil
	}, func(r *http.Request, path string) string {
		return prefixPagePath(requestPathPrefix(r), path)
	})
	s.resetRouteRegistry(cfg)
	s.Router.Use(requestIDHeaderMiddleware(s.Logger.Error))
	s.Router.Use(middleware.RequestID)
	s.Router.Use(s.buildStampMiddleware)
	s.Router.Use(redactOneTimeTokenInAccessLog)
	s.Router.Use(s.configuredAccessLogMiddleware())
	s.Router.Use(srcMiddleware.URLNormalizeMiddleware)
	s.Router.Use(srcMiddleware.PathSecurityMiddleware)
	s.Router.Use(securityHeaders(s))
	s.Router.Use(middleware.Recoverer)
	s.Router.Use(s.baseURLMiddleware)
	s.Router.Use(s.requestLimitsMiddleware)
	s.Router.Use(s.submitIdempotencyMiddleware)
	s.Router.Use(s.maintenanceWriteMiddleware)
	s.routeRegistry.MountOperationID(s.Router, "getHealthAlias", s.handleHealth)
	s.Router.Get("/api/v1/server/healthz", s.handleHealth)
	s.Router.Get("/server/healthz", s.handleHealth)
	s.Router.Get("/server/healthz.json", s.handleHealth)
	s.Router.Get("/server/healthz.txt", s.handleHealth)
	if cfg.Server.Healthz.Root.Enabled {
		s.Router.Get("/healthz", s.handleHealth)
		s.Router.Get("/healthz.json", s.handleHealth)
		s.Router.Get("/healthz.txt", s.handleHealth)
	}
	adminPath := configuredAdminPath(cfg)
	s.Router.Get("/server/"+adminPath+"/maintenance", s.maintenancePageAccess(s.handleAdminMaintenancePage))
	staticHandler := http.FileServer(http.FS(staticFS))
	s.mountStaticAssets(staticHandler)
	s.refreshHealthSnapshot()
	return s
}

func newStartupReadOnlyServer(cfg *config.Config, appMode *mode.State, configDir, dataDir, logDir, version, commitID, buildDate string, logger *logging.Logger) *Server {
	s := newStartupMaintenanceServer(cfg, appMode, configDir, dataDir, logDir, version, commitID, buildDate, logger)
	sharedConfig, err := config.ReadSharedConfig(configDir, dataDir)
	if err != nil {
		if logger != nil && logger.Error != nil {
			logger.Error.Printf("last-synced shared configuration is unavailable; retaining restricted maintenance routes")
		}
		return s
	}
	s.startupReadOnlyFallback = true
	s.Config.Runtime.ConfigDegraded = true
	s.UserHandler = handler.NewUserHandler(nil)
	s.startupSharedConfig = sharedConfig
	s.startupRecoveryDone = make(chan struct{})
	s.resetRouteRegistry(cfg)
	s.Router.Use(requestIDHeaderMiddleware(s.Logger.Error))
	s.Router.Use(middleware.RequestID)
	s.Router.Use(s.buildStampMiddleware)
	s.Router.Use(redactOneTimeTokenInAccessLog)
	s.Router.Use(s.configuredAccessLogMiddleware())
	s.Router.Use(srcMiddleware.URLNormalizeMiddleware)
	s.Router.Use(srcMiddleware.PathSecurityMiddleware)
	s.Router.Use(securityHeaders(s))
	s.Router.Use(middleware.Recoverer)
	s.Router.Use(s.baseURLMiddleware)
	s.Router.Use(s.startupReadOnlyRequestMiddleware)
	s.Router.Use(s.maintenanceWriteMiddleware)
	s.routeRegistry.MountOperationID(s.Router, "getHealthAlias", s.handleHealth)
	s.Router.Get("/api/v1/server/healthz", s.handleHealth)
	s.Router.Get("/server/healthz", s.handleHealth)
	s.Router.Get("/server/healthz.json", s.handleHealth)
	s.Router.Get("/server/healthz.txt", s.handleHealth)
	if cfg.Server.Healthz.Root.Enabled {
		s.Router.Get("/healthz", s.handleHealth)
		s.Router.Get("/healthz.json", s.handleHealth)
		s.Router.Get("/healthz.txt", s.handleHealth)
	}
	adminPath := configuredAdminPath(cfg)
	s.Router.Get("/server/"+adminPath+"/maintenance", s.maintenancePageAccess(s.handleAdminMaintenancePage))
	s.Router.Get("/", s.handleIndex)
	for _, page := range []string{"about", "privacy", "help", "terms", "dpo", "security", "security/policy", "security/thanks", "help/mcp"} {
		path := "/server/" + page
		s.Router.Get(path, s.handlePublicPage)
		s.Router.Get("/api/v1"+path, s.handlePublicPageAPI)
	}
	s.Router.Get("/server/docs/swagger", s.handleSwaggerPage)
	s.Router.Get("/server/docs/graphql", s.handleGraphQLPage)
	s.Router.Get("/static/css/accent.css", s.handleAccentCSS)
	s.Router.Get("/static/css/runtime.css", s.handleRuntimeCSS)
	s.Router.Get("/static/css/graphql-theme.css", graphql.ThemeCSSHandler)
	s.Router.Get("/locales/{lang}.json", s.serveLocale)
	s.Router.Get("/sw.js", s.handleServiceWorker)
	s.Router.Get("/manifest.json", s.handleWebManifest)
	s.Router.Get("/robots.txt", s.handleRobotsTxt)
	s.Router.Get("/sitemap.xml", s.handleSitemap)
	s.Router.Get("/favicon.ico", s.handleFavicon)
	s.Router.Get("/branding-assets/{name}", s.handleBrandingAsset)
	staticRoot, err := fs.Sub(staticFS, "static")
	if err == nil {
		staticHandler := http.FileServer(http.FS(staticRoot))
		s.mountStaticAssets(http.StripPrefix("/static", staticHandler))
	}
	s.Router.NotFound(s.startupUnavailableRoute)
	s.Router.MethodNotAllowed(s.startupUnavailableRoute)
	s.refreshHealthSnapshot()
	return s
}

func (s *Server) startupReadOnlyRequestMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		request := r.Clone(r.Context())
		request.Header = r.Header.Clone()
		request.Header.Del("Authorization")
		request.Header.Del("Proxy-Authorization")
		cookies := r.Cookies()
		request.Header.Del("Cookie")
		for _, cookie := range cookies {
			if cookie.Name == "user_session" || strings.HasPrefix(cookie.Name, "casspeed_admin") {
				continue
			}
			request.AddCookie(cookie)
		}
		next.ServeHTTP(w, request)
	})
}

func (s *Server) startupUnavailableRoute(w http.ResponseWriter, r *http.Request) {
	maintenance := s.observeMaintenance("database_connection")
	s.setMaintenanceHeaders(w, maintenance)
	writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{
		"ok": false, "error": "DATABASE_UNAVAILABLE", "message": localizedHTTPMessage(r, http.StatusServiceUnavailable),
	})
}

func (s *Server) prometheusMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		metrics.HTTPRequestStarted()
		started := time.Now()
		wrapped := middleware.NewWrapResponseWriter(w, r.ProtoMajor)
		next.ServeHTTP(wrapped, r)
		metrics.HTTPRequestFinished()
		requestBytes := float64(0)
		if r.ContentLength > 0 {
			requestBytes = float64(r.ContentLength)
		}
		status := wrapped.Status()
		if status == 0 {
			status = http.StatusOK
		}
		metrics.RecordHTTP(r.Method, r.URL.Path, strconv.Itoa(status), time.Since(started).Seconds(), requestBytes, float64(wrapped.BytesWritten()))
	})
}

type apiTokenContextKey struct{}
type strictRateOwnerContextKey struct{}

func (s *Server) apiVersionMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		configured := s.Config.APIBasePath()
		if configured == "/api/v1" || r.URL.Path == "/api/mcp" {
			next.ServeHTTP(w, r)
			return
		}
		if r.URL.Path == configured || strings.HasPrefix(r.URL.Path, configured+"/") {
			internalRequest := r.Clone(r.Context())
			internalRequest.URL.Path = "/api/v1" + strings.TrimPrefix(r.URL.Path, configured)
			internalRequest.URL.RawPath = ""
			next.ServeHTTP(w, internalRequest)
			return
		}
		if r.URL.Path == "/api/v1" || strings.HasPrefix(r.URL.Path, "/api/v1/") {
			http.NotFound(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

type apiTokenIdentity struct {
	UserID  string
	ID      string
	TokenID string
	Owner   string
	Scope   string
	AgentID string
	Admin   bool
}

func (s *Server) apiTokenMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		apiPrefix := "/api/v1"
		if s.Config != nil {
			apiPrefix = s.Config.APIBasePath()
		}
		if !strings.HasPrefix(r.URL.Path, apiPrefix+"/") || r.URL.Path == apiPrefix+"/server/mcp" {
			next.ServeHTTP(w, r)
			return
		}
		if r.URL.Path == apiPrefix+"/server/cluster/identity" {
			next.ServeHTTP(w, r)
			return
		}
		if r.URL.Path == apiPrefix+"/server/metrics" || strings.HasPrefix(r.URL.Path, apiPrefix+"/server/metrics/") {
			next.ServeHTTP(w, r)
			return
		}
		setupAdminPath := "administration"
		if s.Config != nil && s.Config.Server.AdminPath != "" {
			setupAdminPath = s.Config.Server.AdminPath
		}
		setupPath := apiPrefix + "/server/" + setupAdminPath + "/setup"
		if r.URL.Path == setupPath || strings.HasPrefix(r.URL.Path, setupPath+"/") {
			if _, valid := s.setupAPIKey(r); valid {
				next.ServeHTTP(w, r)
				return
			}
		}
		header := r.Header.Get("Authorization")
		if header == "" {
			next.ServeHTTP(w, r)
			return
		}
		if !strings.HasPrefix(header, "Bearer ") || strings.TrimSpace(strings.TrimPrefix(header, "Bearer ")) == "" {
			s.writeBearerError(w, r, http.StatusUnauthorized, "invalid_token")
			return
		}
		tokenValue := strings.TrimPrefix(header, "Bearer ")
		_, identity, valid := s.validateBearerToken(r.Context(), tokenValue)
		if !valid {
			s.recordFailedAuthentication(r)
			s.writeBearerError(w, r, http.StatusUnauthorized, "invalid_token")
			return
		}
		if s.apiTokenOwnerRequiresPasswordChange(r.Context(), identity) {
			s.writeBearerError(w, r, http.StatusForbidden, "password_change_required")
			return
		}
		if s.requireAPITokenStepUp(w, r, identity) {
			return
		}
		if s.observeAPITokenSession(r, identity) {
			s.writeBearerError(w, r, http.StatusUnauthorized, "session_anomaly")
			return
		}
		adminPath := apiPrefix + "/server/" + s.Config.Server.AdminPath
		if strings.HasSuffix(adminPath, "/") || s.Config.Server.AdminPath == "" {
			adminPath = apiPrefix + "/server/administration"
		}
		if (r.URL.Path == adminPath || strings.HasPrefix(r.URL.Path, adminPath+"/")) && !identity.Admin {
			s.recordPrivilegeEscalation(r, identity)
			s.writeBearerError(w, r, http.StatusForbidden, "insufficient_scope")
			return
		}
		if identity.Scope == "agent" && !s.agentTokenRouteAllowed(identity, r.URL.Path) {
			s.writeBearerError(w, r, http.StatusForbidden, "insufficient_scope")
			return
		}
		if identity.Scope == "read" && r.Method != http.MethodGet && r.Method != http.MethodHead || identity.Scope == "read-write" && r.Method == http.MethodDelete {
			s.writeBearerError(w, r, http.StatusForbidden, "insufficient_scope")
			return
		}
		ctx := context.WithValue(r.Context(), apiTokenContextKey{}, identity)
		request := r.WithContext(ctx)
		if !identity.Admin && identity.UserID != "" {
			if activityStore, ok := s.Store.(store.UserActivityStore); ok {
				if err := activityStore.RecordUserAPIRequest(request.Context(), identity.UserID, time.Now().UTC()); err != nil && s.Logger != nil && s.Logger.Error != nil {
					s.Logger.Error.Printf("record authenticated API activity failed: %v", err)
				}
			}
		}
		next.ServeHTTP(w, request)
	})
}

func (s *Server) apiTokenOwnerRequiresPasswordChange(ctx context.Context, identity apiTokenIdentity) bool {
	if s.Store == nil || identity.Owner == "admin:operator" {
		return false
	}
	now := time.Now().UTC()
	maxAgeDays := 0
	if s.Config != nil {
		maxAgeDays = s.Config.Server.Security.Password.MaxAgeDays
	}
	if identity.Admin {
		id, err := strconv.Atoi(strings.TrimPrefix(identity.Owner, "admin:"))
		if err != nil || id <= 0 {
			return false
		}
		accountStore, ok := s.Store.(store.AdminPasswordLifecycleStore)
		if !ok {
			return false
		}
		account, err := accountStore.GetAdminByID(ctx, id)
		return err == nil && account != nil && (account.MustChangePassword || passwordExpired(account.PasswordChangedAt, maxAgeDays, now))
	}
	if identity.UserID == "" {
		return false
	}
	user, err := s.Store.GetUser(ctx, identity.UserID)
	return err == nil && user != nil && (user.MustChangePassword || passwordExpired(user.PasswordChangedAt, maxAgeDays, now))
}

func (s *Server) agentTokenRouteAllowed(identity apiTokenIdentity, path string) bool {
	apiPrefix := "/api/v1"
	if s.Config != nil && s.Config.Server.APIVersion != "" {
		apiPrefix = s.Config.APIBasePath()
	}
	if path == apiPrefix+"/server/auth/check" {
		return true
	}
	switch {
	case strings.HasPrefix(identity.Owner, "user:"):
		return agentOwnerRouteAllowed(path, apiPrefix+"/users/agents/", identity.AgentID)
	case strings.HasPrefix(identity.Owner, "admin:"):
		adminPath := "administration"
		if s.Config != nil && s.Config.Server.AdminPath != "" {
			adminPath = s.Config.Server.AdminPath
		}
		return agentOwnerRouteAllowed(path, apiPrefix+"/server/"+adminPath+"/agents/", identity.AgentID)
	default:
		return false
	}
}

func agentOwnerRouteAllowed(path, routePrefix, agentID string) bool {
	if agentID == "" || !strings.HasPrefix(path, routePrefix) {
		return false
	}
	route := strings.TrimPrefix(path, routePrefix)
	return route == "register" || route == "heartbeat" || route == "policy" || route == "report" || strings.HasPrefix(route, "agent/binaries/")
}

func (s *Server) validateBearerToken(ctx context.Context, value string) (*model.APIToken, apiTokenIdentity, bool) {
	if s.validOperatorToken(value) {
		return &model.APIToken{ID: "operator", TokenPrefix: "adm_", Scope: "global"}, apiTokenIdentity{ID: "operator", Owner: "admin:operator", Scope: "global", Admin: true}, true
	}
	if s.clusterAPIKeyIdentity(ctx, value) {
		return &model.APIToken{ID: "cluster_api_key", TokenPrefix: "cluster_", Scope: "global"}, apiTokenIdentity{ID: "cluster_api_key", Owner: "cluster_api_key", Scope: "global", Admin: true}, true
	}
	if validAdminAPITokenFormat(value) {
		hash := sha256.Sum256([]byte(value))
		account, err := s.Store.GetAdminByAPITokenHash(ctx, fmt.Sprintf("%x", hash[:]))
		if err == nil && account != nil && account.Enabled && (account.Role != "primary" || !admin.SetupRecoveryPending()) {
			id := fmt.Sprintf("admin-%d", account.ID)
			return &model.APIToken{ID: id, TokenPrefix: "adm_", Scope: "global"}, apiTokenIdentity{ID: id, Owner: "admin:" + strconv.Itoa(account.ID), Scope: "global", Admin: true}, true
		}
		if tokenStore, ok := s.Store.(store.AdminAPITokenStore); ok {
			token, adminAccount, tokenErr := tokenStore.GetAdminAPITokenByToken(ctx, value)
			if tokenErr == nil && token != nil && adminAccount != nil && adminAccount.Enabled && (adminAccount.Role != "primary" || !admin.SetupRecoveryPending()) && (token.ExpiresAt == nil || token.ExpiresAt.After(time.Now())) && validStoredBearerTokenScope(token) {
				id := fmt.Sprintf("admin-%d", adminAccount.ID)
				return token, apiTokenIdentity{ID: id, TokenID: token.ID, Owner: "admin:" + strconv.Itoa(adminAccount.ID), Scope: token.Scope, AgentID: token.AgentID, Admin: true}, true
			}
		}
		return nil, apiTokenIdentity{}, false
	}
	if len(value) != 36 || !strings.HasPrefix(value, "usr_") {
		return nil, apiTokenIdentity{}, false
	}
	for _, character := range value[4:] {
		if !strings.ContainsRune("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", character) {
			return nil, apiTokenIdentity{}, false
		}
	}
	token, err := s.Store.GetAPITokenByToken(ctx, value)
	if err != nil || token == nil || token.ExpiresAt != nil && !token.ExpiresAt.After(time.Now()) || !validStoredBearerTokenScope(token) {
		return nil, apiTokenIdentity{}, false
	}
	user, err := s.Store.GetUser(ctx, token.UserID)
	if err != nil || user == nil || !user.Approved || user.Disabled || !user.EmailVerified {
		return nil, apiTokenIdentity{}, false
	}
	scope := token.Scope
	if scope == "" {
		scope = "global"
	}
	return token, apiTokenIdentity{UserID: token.UserID, ID: token.ID, TokenID: token.ID, Owner: "user:" + token.UserID, Scope: scope, AgentID: token.AgentID}, true
}

func validBearerTokenScope(scope string) bool {
	return scope == "" || scope == "global" || scope == "read-write" || scope == "read" || scope == "agent"
}

func validStoredBearerTokenScope(token *model.APIToken) bool {
	return token != nil && validBearerTokenScope(token.Scope) && (token.Scope != "agent" || token.AgentID != "")
}

func validAdminAPITokenFormat(token string) bool {
	if len(token) != 36 || !strings.HasPrefix(token, "adm_") {
		return false
	}
	for _, character := range token[len("adm_"):] {
		if !strings.ContainsRune("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", character) {
			return false
		}
	}
	return true
}

func (s *Server) validOperatorToken(token string) bool {
	if len(token) != 36 || !strings.HasPrefix(token, "adm_") {
		return false
	}
	got := sha256.Sum256([]byte(token))
	s.operatorTokenMu.RLock()
	defer s.operatorTokenMu.RUnlock()
	if s.operatorTokenInvalid {
		return false
	}
	return subtle.ConstantTimeCompare(got[:], s.operatorTokenHash[:]) == 1
}

func (s *Server) writeBearerError(w http.ResponseWriter, r *http.Request, status int, code string) {
	w.Header().Set("WWW-Authenticate", `Bearer realm="casspeed", error="`+code+`"`)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": code, "message": localizedHTTPMessage(r, status), "details": map[string]any{}})
}

func (s *Server) requireOperatorAPI(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		header := r.Header.Get("Authorization")
		if !strings.HasPrefix(header, "Bearer ") {
			s.writeBearerError(w, r, http.StatusUnauthorized, "invalid_token")
			return
		}
		_, identity, valid := s.validateBearerToken(r.Context(), strings.TrimPrefix(header, "Bearer "))
		if valid && !identity.Admin {
			s.recordPrivilegeEscalation(r, identity)
			s.writeBearerError(w, r, http.StatusForbidden, "insufficient_scope")
			return
		}
		if !valid {
			s.recordFailedAuthentication(r)
			s.writeBearerError(w, r, http.StatusUnauthorized, "invalid_token")
			return
		}
		r = r.WithContext(context.WithValue(r.Context(), apiTokenContextKey{}, identity))
		next.ServeHTTP(w, r)
	}
}

func (s *Server) requireOperatorDebug(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header := r.Header.Get("Authorization")
		if !strings.HasPrefix(header, "Bearer ") || !s.validOperatorToken(strings.TrimPrefix(header, "Bearer ")) {
			s.writeBearerError(w, r, http.StatusUnauthorized, "invalid_token")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// corsMiddleware applies the configured origin policy consistently to every route.
func (s *Server) corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := strings.TrimSpace(r.Header.Get("Origin"))
		if origin == "" {
			next.ServeHTTP(w, r)
			return
		}
		allowed, wildcard := s.corsOriginAllowed(origin)
		if allowed {
			w.Header().Add("Vary", "Origin")
			if wildcard {
				w.Header().Set("Access-Control-Allow-Origin", "*")
			} else {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Set("Access-Control-Allow-Credentials", "true")
			}
			w.Header().Set("Access-Control-Allow-Methods", "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Accept, X-Requested-With, Authorization, X-CSRF-Token, X-XSRF-Token, MCP-Protocol-Version, Mcp-Method, Mcp-Name")
			w.Header().Set("Access-Control-Max-Age", "86400")
		}
		if r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") != "" {
			if !allowed {
				writeLocalizedHTTPError(w, r, http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// corsOriginAllowed resolves explicit web origins, DOMAIN entries, and the default wildcard.
func (s *Server) corsOriginAllowed(origin string) (bool, bool) {
	configured := strings.TrimSpace(s.Config.Web.CORS)
	if configured == "" {
		return false, false
	}
	if configured != "*" {
		for _, value := range strings.Split(configured, ",") {
			if strings.EqualFold(strings.TrimSpace(value), origin) {
				return true, false
			}
		}
	}
	domains := requestDomains()
	domains = append(domains, s.learnedDomainPatterns()...)
	hasDomain := len(domains) > 0
	parsedOrigin, parseErr := url.Parse(origin)
	if parseErr != nil || parsedOrigin.User != nil || parsedOrigin.Host == "" || parsedOrigin.Path != "" || parsedOrigin.RawQuery != "" || parsedOrigin.Fragment != "" || parsedOrigin.Scheme != "http" && parsedOrigin.Scheme != "https" {
		return false, false
	}
	if parsedOrigin.Port() != "" && parsedOrigin.Port() != "443" {
		return false, false
	}
	if strings.EqualFold(parsedOrigin.Scheme, "https") && domainAllowed(strings.ToLower(parsedOrigin.Hostname()), domains) {
		return true, false
	}
	learned := s.learnedOriginList()
	for _, learnedOrigin := range learned {
		if strings.EqualFold(learnedOrigin, origin) {
			return true, false
		}
	}
	if configured == "*" && !hasDomain && len(learned) == 0 {
		return true, true
	}
	return false, false
}

func (s *Server) corsOriginSources() []string {
	configured := strings.TrimSpace(s.Config.Web.CORS)
	if configured == "" {
		return nil
	}
	domains := requestDomains()
	domains = append(domains, s.learnedDomainPatterns()...)
	learned := s.learnedOriginList()
	sources := make([]string, 0, len(domains)+len(learned)+4)
	seen := make(map[string]struct{})
	add := func(value string) {
		if _, exists := seen[value]; !exists {
			seen[value] = struct{}{}
			sources = append(sources, value)
		}
	}
	if configured == "*" && len(domains) == 0 && len(learned) == 0 {
		add("*")
	} else if configured != "" && configured != "*" {
		for _, value := range strings.Split(configured, ",") {
			value = strings.TrimSpace(value)
			if validCORSOrigin(value) {
				add(value)
			}
		}
	}
	for _, domain := range domains {
		add("https://" + domain)
	}
	for _, origin := range learned {
		add(origin)
	}
	return sources
}

func validCORSOrigin(value string) bool {
	parsed, err := url.Parse(value)
	return err == nil && parsed.User == nil && parsed.Host != "" && parsed.Path == "" && parsed.RawQuery == "" && parsed.Fragment == "" && (parsed.Scheme == "http" || parsed.Scheme == "https")
}

func (s *Server) setupRoutes() {
	// Determine admin path (configurable, default "administration")
	adminPath := s.Config.Server.AdminPath
	if adminPath == "" {
		adminPath = "administration"
	}
	authHandler := handler.NewAuthHandler(s.Store)
	authHandler.SetURLBuilder(BuildURL)
	authHandler.SetFailedLoginCallback(s.recordFailedLogin)
	authHandler.SetPasswordResetTTL(parseUserPasswordResetTTL(s.Config.Server.Users.PasswordResetTTL))
	authHandler.SetPasswordValidator(s.validateUserPassword)
	authHandler.SetPasswordChangeRequired(func(user *model.User) bool {
		return user != nil && (user.MustChangePassword || passwordExpired(user.PasswordChangedAt, s.Config.Server.Security.Password.MaxAgeDays, time.Now().UTC()))
	})
	authHandler.SetPasswordHistoryCount(s.passwordHistoryCount)
	authHandler.SetAllowlistCheck(func(r *http.Request) bool { return IsAllowlisted(r.Context()) })
	authHandler.SetAccountLockoutPolicy(s.Config.Server.Security.AccountLockout)
	if s.EmailService != nil {
		authHandler.SetPasswordResetSender(func(recipient, resetURL string) error {
			body := fmt.Sprintf("Use this one-time link to reset your CasSpeed password:\n\n%s\n\nThe link expires in %s.", resetURL, passwordResetExpiryLabel(s.userPasswordResetTTL()))
			return s.EmailService.SendMessage(recipient, "", "CasSpeed password reset", body)
		})
		authHandler.SetUsernameReminderSender(func(recipient, username string) error {
			body := fmt.Sprintf("The username associated with this email address is: %s\n\nIf you did not request this reminder, you can ignore this message.", username)
			return s.EmailService.SendMessage(recipient, "", "CasSpeed username reminder", body)
		})
	}

	// Static files — served from embedded FS
	s.Router.Get("/sw.js", s.handleServiceWorker)
	s.Router.Get("/manifest.json", s.handleWebManifest)
	s.Router.Get("/static/css/accent.css", s.handleAccentCSS)
	s.Router.Get("/static/css/runtime.css", s.handleRuntimeCSS)
	s.Router.Get("/static/css/graphql-theme.css", graphql.ThemeCSSHandler)
	staticRoot, err := fs.Sub(staticFS, "static")
	if err != nil {
		panic(err)
	}
	staticHandler := http.FileServer(http.FS(staticRoot))
	s.mountStaticAssets(http.StripPrefix("/static", staticHandler))
	s.Router.Get("/locales/{lang}.json", s.serveLocale)

	// Root / public routes
	s.Router.Post("/speed-tests", s.handleStartSpeedTestPage)
	s.Router.Get("/speed-tests/{id}", s.handleSpeedTestPage)
	s.Router.Post("/speed-tests/{id}", s.createSpeedTestSharePage)
	s.Router.Get("/server", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/server/about", http.StatusMovedPermanently)
	})
	for _, page := range publicPageRegistry {
		if page.Enabled == nil || !page.Enabled(s) {
			continue
		}
		switch page.Path {
		case "/":
			s.Router.Get(page.Path, s.handleIndex)
			continue
		case "/server/preferences":
			s.Router.Get(page.Path, s.handlePreferences)
			s.Router.Post(page.Path, s.handlePreferences)
			continue
		case "/server/docs/swagger":
			s.Router.Get(page.Path, s.handleSwaggerPage)
			continue
		case "/server/docs/graphql":
			s.Router.Get(page.Path, s.handleGraphQLPage)
			continue
		}
		if page.Path == "/server/preferences/sync" {
			s.Router.Get(page.Path, s.handlePreferenceSync)
			s.Router.Post(page.Path, s.handlePreferenceSync)
			s.Router.Get("/api/v1"+page.Path, s.handlePreferenceSyncAPI)
			continue
		}
		if page.Path == "/server/preferences/tokens" {
			s.Router.Get(page.Path, s.handleUserTokensPage)
			continue
		}
		s.Router.Get(page.Path, s.handlePublicPage)
		s.Router.Get("/api/v1"+page.Path, s.handlePublicPageAPI)
	}
	s.Router.Get("/users/consents", s.handleUserConsentsPage)
	s.Router.Post("/users/consents", s.handleUserConsentsPage)
	s.Router.Post("/server/consent", s.handleConsent)
	s.Router.Post("/server/announcements/dismiss", s.handleAnnouncementDismiss)
	s.Router.Get("/server/tracking.js", s.trackingScriptHandler)
	s.Router.Post("/server/ccpa", s.handleCCPA)
	s.Router.Get("/api/v1/server/preferences", s.handlePreferencesAPI)
	s.Router.Post("/api/v1/server/preferences", s.handlePreferencesAPI)
	s.Router.Get("/server/preferences/sync/import", s.handlePreferenceSyncImport)
	s.Router.Get("/api/v1/server/preferences/sync/import", s.handlePreferenceSyncAPI)
	s.Router.Method(http.MethodGet, "/server/auth/register", s.onlyOpenRegistration(s.pageShellHandler(http.HandlerFunc(s.UserHandler.RegisterPage))))
	s.Router.Method(http.MethodPost, "/server/auth/register", s.onlyOpenRegistration(s.pageShellHandler(http.HandlerFunc(s.UserHandler.RegisterPage))))
	s.Router.Get("/server/auth/verify/{token}", s.handleEmailVerificationPage)
	s.Router.Method(http.MethodGet, "/server/auth/password/reset/{token}", s.pageShellHandler(http.HandlerFunc(authHandler.PasswordResetPage)))
	s.Router.Method(http.MethodPost, "/server/auth/password/reset/{token}", s.pageShellHandler(http.HandlerFunc(authHandler.PasswordResetComplete)))
	s.Router.Method(http.MethodGet, "/server/auth/password/forgot", s.pageShellHandler(http.HandlerFunc(authHandler.PasswordForgotPage)))
	s.Router.Method(http.MethodPost, "/server/auth/password/forgot", s.pageShellHandler(http.HandlerFunc(authHandler.PasswordResetRequest)))
	s.Router.Get("/server/auth/password/change-required", s.handlePasswordChangeRequired)
	s.Router.Post("/server/auth/password/change-required", s.handlePasswordChangeRequired)
	s.Router.Method(http.MethodGet, "/server/auth/username/forgot", s.pageShellHandler(http.HandlerFunc(authHandler.UsernameForgotPage)))
	s.Router.Method(http.MethodPost, "/server/auth/username/forgot", s.pageShellHandler(http.HandlerFunc(authHandler.UsernameReminderRequest)))
	s.routeRegistry.Mount(s.Router, swagger.Route{
		Method: http.MethodGet, Kind: "page", Path: "/server/contact",
		OperationID: "getContactPage", Summary: "Render the contact form",
		Auth: "none", Listed: false,
	}, http.HandlerFunc(s.ContactHandler.ServeHTTP))
	s.routeRegistry.Mount(s.Router, swagger.Route{
		Method: http.MethodPost, Kind: "page", Path: "/server/contact",
		OperationID: "submitContactPage", Summary: "Submit the contact form",
		Auth: "none", Listed: false,
	}, http.HandlerFunc(s.ContactHandler.ServeHTTP))
	s.Router.Get("/api/autodiscover", s.handleAPIAutodiscover)
	s.Router.Get("/api/v1/server/swagger", s.handleSwaggerSpec)
	s.Router.Get("/api/swagger", s.handleSwaggerSpec)
	graphqlHandler := graphql.NewQueryHandler(graphql.Dependencies{
		Store: s.Store, APIVersion: s.Config.Server.APIVersion,
		APIRoot: func(ctx context.Context) (graphql.APIRootSnapshot, error) {
			request, ok := graphql.RequestFromContext(ctx)
			if !ok {
				return graphql.APIRootSnapshot{}, errors.New("GraphQL request context is unavailable")
			}
			data := s.apiDiscoveryData(request)
			return graphql.APIRootSnapshot{
				Name: data.Name, Version: data.Version, CurrentVersion: data.API.CurrentVersion,
				URLs: data.URLs, CLIVersions: graphQLBinaryVersions(data.CLIVersions), CLIMinVersion: data.CLIMinVersion,
				AgentVersions: graphQLBinaryVersions(data.AgentVersions), AgentMinVersion: data.AgentMinVersion,
				I2P: optionalString(data.I2P), Onion: optionalString(data.Onion),
			}, nil
		},
		Health: func(context.Context) (graphql.HealthSnapshot, error) {
			response := s.cachedHealthResponse()
			checks := []graphql.HealthCheckSnapshot{
				graphQLHealthCheck("database", response.Checks.Database),
				graphQLHealthCheck("cache", response.Checks.Cache),
				graphQLHealthCheck("disk", response.Checks.Disk),
				graphQLHealthCheck("scheduler", response.Checks.Scheduler),
			}
			if response.Checks.Tor != "" {
				checks = append(checks, graphQLHealthCheck("tor", response.Checks.Tor))
			}
			if response.Checks.I2P != "" {
				checks = append(checks, graphQLHealthCheck("i2p", response.Checks.I2P))
			}
			dynamicNames := append([]string(nil), response.Checks.DynamicOrder...)
			if len(dynamicNames) == 0 {
				for name := range response.Checks.Dynamic {
					dynamicNames = append(dynamicNames, name)
				}
				sort.Strings(dynamicNames)
			}
			for _, name := range dynamicNames {
				if value, exists := response.Checks.Dynamic[name]; exists {
					checks = append(checks, graphQLHealthCheck(name, value))
				}
			}
			stats := []graphql.HealthStatSnapshot{
				{Name: "requests_total", Value: float64(response.Stats.RequestsTotal)},
				{Name: "requests_24h", Value: float64(response.Stats.Requests24h)},
				{Name: "active_connections", Value: float64(response.Stats.ActiveConns)},
			}
			return graphql.HealthSnapshot{
				Project: graphql.HealthProjectSnapshot{
					Name: response.Project.Name, Tagline: response.Project.Tagline, Description: response.Project.Description,
				},
				Status: response.Status, Version: response.Version, GoVersion: response.GoVersion,
				Build:  graphql.HealthBuildSnapshot{Commit: response.Build.Commit, Date: response.Build.Date},
				Uptime: response.Uptime, Mode: response.Mode, Timestamp: response.Timestamp.UTC().Truncate(time.Second).Format(time.RFC3339),
				Cluster: graphql.HealthClusterSnapshot{Enabled: response.Cluster.Enabled, Status: response.Cluster.Status},
				Features: graphql.HealthFeaturesSnapshot{
					Geoip: response.Features.GeoIP == "active",
					Tor: graphql.HealthTorSnapshot{
						Enabled: response.Features.Tor.Enabled, Running: response.Features.Tor.Running,
						Status: response.Features.Tor.Status, Hostname: response.Features.Tor.Hostname,
					},
					I2P: graphql.HealthI2PSnapshot{
						Enabled: response.Features.I2P.Enabled, Running: response.Features.I2P.Running,
						State: response.Features.I2P.State, Status: response.Features.I2P.Status,
						Hostname: response.Features.I2P.Hostname, Provider: response.Features.I2P.Provider,
					},
				},
				Checks: checks,
				Stats:  stats,
			}, nil
		},
	})
	s.routeRegistry.MountOperationID(s.Router, "executeGraphQLAlias", http.HandlerFunc(graphqlHandler.ServeHTTP))
	s.routeRegistry.MountOperationID(s.Router, "executeGraphQLQueryAlias", http.HandlerFunc(graphqlHandler.ServeHTTP))
	s.routeRegistry.MountOperationID(s.Router, "getHealthAlias", s.handleHealth)

	// Well-known files (PART 11 - NON-NEGOTIABLE)
	s.Router.Get("/.well-known/acme-challenge/{token}", s.handleACMEHTTPChallenge)
	s.Router.Get("/favicon.ico", s.handleFavicon)
	s.Router.Get("/branding-assets/{name}", s.handleBrandingAsset)
	s.Router.Get("/robots.txt", s.handleRobotsTxt)
	s.Router.Get("/llms.txt", s.handleLLMS)
	s.Router.Get("/.well-known/llms.txt", s.handleLLMS)
	s.Router.Get("/sitemap.xml", s.handleSitemap)
	s.Router.Get("/feed.xml", s.handleAtomFeed)
	s.Router.Get("/rss.xml", s.handleRSSFeed)
	s.Router.Get("/.well-known/security.txt", s.handleSecurityTxt)
	s.Router.Get("/.well-known/pgp-key.asc", s.SecurityReports.PGPKeyHandler)
	s.Router.Get("/.well-known/change-password", s.handleChangePassword)

	// Health checks keep the canonical public route and mount the root alias only when configured.
	s.Router.Get("/server/healthz", s.handleHealth)
	s.Router.Get("/server/healthz.json", s.handleHealth)
	s.Router.Get("/server/healthz.txt", s.handleHealth)
	s.Router.Get("/server/security/report/{tracking_id}", s.SecurityReports.StatusPageHandler)
	if s.Config.Server.Healthz.Root.Enabled {
		s.Router.Get("/healthz", s.handleHealth)
		s.Router.Get("/healthz.json", s.handleHealth)
		s.Router.Get("/healthz.txt", s.handleHealth)
	}

	if s.Config.Server.Metrics.Enabled {
		s.Router.Get("/server/metrics", s.handleMetrics)
		s.Router.Get("/server/metrics/{service}", s.handleMetrics)
		s.Router.Get("/api/metrics", s.handleMetrics)
		s.Router.Get("/api/metrics/{service}", s.handleMetrics)
		if s.Config.Server.Metrics.Root.Enabled {
			s.Router.Get("/metrics", s.handleMetrics)
			s.Router.Get("/metrics/{service}", s.handleMetrics)
		}
	}

	// API v1 routes
	s.routeRegistry.MountOperationID(s.Router, "mcpEndpointAlias", s.handleMCP)
	s.routeRegistry.MountOperationID(s.Router, "mcpEndpointRootAlias", s.handleMCP)
	s.Router.Route("/api/v1", func(r chi.Router) {
		s.routeRegistry.MountOperationID(r, "mcpEndpoint", s.handleMCP)
		s.routeRegistry.MountOperationID(r, "executeGraphQL", http.HandlerFunc(graphqlHandler.ServeHTTP))
		s.routeRegistry.MountOperationID(r, "executeGraphQLQuery", http.HandlerFunc(graphqlHandler.ServeHTTP))
		s.routeRegistry.MountOperationID(r, "getContactFormDescription", http.HandlerFunc(s.ContactHandler.API))
		s.routeRegistry.MountOperationID(r, "submitContactForm", http.HandlerFunc(s.ContactHandler.API))
		r.Get("/server/cluster/identity", s.handleClusterIdentityAPI)
		s.routeRegistry.MountOperationID(r, "getAPIRoot", s.handleAPIRoot)
		r.Get("/cli/binaries/{filename}", s.handleCLIBinaryDownload)
		if s.Config.Server.Metrics.Enabled {
			r.Get("/server/metrics", s.handleMetrics)
			r.Get("/server/metrics/{service}", s.handleMetrics)
		}

		// Health check API route (PART 13)
		s.routeRegistry.MountOperationID(r, "getHealth", s.handleHealth)
		s.routeRegistry.MountOperationID(r, "getHealthJSON", s.handleHealth)
		s.routeRegistry.MountOperationID(r, "getHealthText", s.handleHealth)
		for _, reportType := range []string{"default", "error", "crash", "intervention", "deprecation", "nel", "csp"} {
			r.Post("/server/reports/"+reportType, s.publicReportHandler(reportType))
		}

		// Auth endpoints — /api/v1/server/auth/* (PART 14)
		r.Post("/server/auth/register", s.onlyOpenRegistration(http.HandlerFunc(s.UserHandler.Register)).ServeHTTP)
		r.Post("/server/auth/login", s.handleAPILogin(authHandler))
		if configuredExternalProviderEnabled(s.Config, "ldap", "") {
			r.Get("/server/auth/ldap", s.handlePublicExternalAuthProviders("ldap"))
			r.Post("/server/auth/ldap/{provider}", s.handleLDAPLoginAPI)
			r.Post("/server/auth/ldap/{provider}/exchange", func(w http.ResponseWriter, req *http.Request) {
				s.handleExternalAuthExchange(w, req, "ldap", chi.URLParam(req, "provider"))
			})
		}
		if configuredExternalProviderEnabled(s.Config, "saml", "") {
			r.Get("/server/auth/saml", s.handlePublicExternalAuthProviders("saml"))
			r.Get("/server/auth/saml/{provider}", func(w http.ResponseWriter, req *http.Request) {
				s.handleSAMLLoginStart(w, req, chi.URLParam(req, "provider"), true)
			})
			r.Post("/server/auth/saml/{provider}/exchange", func(w http.ResponseWriter, req *http.Request) {
				s.handleSAMLLoginExchange(w, req, chi.URLParam(req, "provider"))
			})
			r.Post("/server/auth/saml/{provider}/slo", func(w http.ResponseWriter, req *http.Request) {
				s.handleSAMLLogoutAPI(w, req, chi.URLParam(req, "provider"))
			})
			r.Get("/server/auth/saml/{provider}/metadata", func(w http.ResponseWriter, req *http.Request) {
				s.handlePublicSAMLProviderMetadata(w, req, chi.URLParam(req, "provider"))
			})
		}
		if configuredExternalProviderEnabled(s.Config, "oidc", "") {
			r.Get("/server/auth/oidc/{provider}", func(w http.ResponseWriter, req *http.Request) {
				s.handleOIDCLoginStart(w, req, chi.URLParam(req, "provider"), true)
			})
			r.Post("/server/auth/oidc/{provider}/callback", func(w http.ResponseWriter, req *http.Request) {
				s.handleOIDCLoginExchange(w, req, chi.URLParam(req, "provider"))
			})
		}
		if configuredExternalProviderEnabled(s.Config, "oidc", "") || configuredExternalProviderEnabled(s.Config, "ldap", "") || configuredExternalProviderEnabled(s.Config, "saml", "") {
			r.Post("/server/auth/external/username", s.handleExternalUsernameAPI)
		}
		r.Post("/server/auth/logout", s.handleAPILogout)
		r.Post("/server/auth/refresh", s.handleWebSessionRefresh)
		r.Post("/server/auth/password/forgot", authHandler.PasswordResetRequest)
		r.Post("/server/auth/password/reset", authHandler.PasswordResetComplete)
		r.Post("/server/auth/password/change-required", s.handlePasswordChangeRequired)
		r.Post("/server/auth/username/forgot", authHandler.UsernameReminderRequest)
		r.Post("/server/auth/verify", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !strings.Contains(r.Header.Get("Content-Type"), "application/json") {
				if r.ParseForm() != nil || !sameOriginPageRequest(r) || !validPreferenceCSRF(r) {
					s.renderPrivatePageError(w, r, http.StatusForbidden)
					return
				}
			}
			s.UserHandler.VerifyEmail(w, r)
		}))
		r.Post("/server/auth/2fa", s.handleMFAChallenge)
		r.Post("/server/auth/recovery/use", s.handleMFARecovery)
		r.Post("/server/auth/passkey/challenge", s.handlePasskeyLoginChallenge)
		r.Post("/server/auth/passkey/verify", s.handlePasskeyLoginVerify)
		r.Get("/server/auth/invite/user/{token}", s.handleUserInviteAPI)
		r.Post("/server/auth/invite/user/{token}", s.handleUserInviteAPI)
		r.Get("/server/auth/activate/{token}", s.handleUserActivationAPI)
		r.Post("/server/auth/activate/{token}", s.handleUserActivationAPI)
		r.Get("/server/auth/invite/server/{token}", s.handleAdminInviteAcceptanceAPI)
		r.Post("/server/auth/invite/server/{token}", s.handleAdminInviteAcceptanceAPI)
		r.Get("/server/auth/check", s.handleAuthCheckAPI)
		r.Get("/server/"+adminPath+"/{username}/profile/token", s.requireOperatorAPI(s.handleAdminProfileTokenAPI))
		r.Post("/server/"+adminPath+"/{username}/profile/token", s.requireOperatorAPI(s.handleAdminProfileTokenAPI))
		r.Get("/server/"+adminPath+"/{username}/profile", s.requireOperatorAPI(s.handleAdminProfileAPI))
		r.Patch("/server/"+adminPath+"/{username}/profile", s.requireOperatorAPI(s.handleAdminProfileAPI))
		r.Post("/server/"+adminPath+"/{username}/profile/password", s.requireOperatorAPI(s.handleAdminProfilePasswordAPI))
		r.Get("/server/"+adminPath+"/{username}/profile/security/sessions", s.requireOperatorAPI(s.handleAdminProfileSessionsAPI))
		r.Delete("/server/"+adminPath+"/{username}/profile/security/sessions/{id}", s.requireOperatorAPI(s.handleAdminProfileSessionsAPI))
		r.Post("/server/"+adminPath+"/{username}/profile/security/reauthenticate/passkey/challenge", s.handleAdminProfilePasskeyChallenge)
		r.Post("/server/"+adminPath+"/{username}/profile/security/passkey/setup", s.handleAdminPasskeyAPI)
		r.Post("/server/"+adminPath+"/{username}/profile/security/passkey/register", s.handleAdminPasskeyAPI)
		r.Patch("/server/"+adminPath+"/{username}/profile/security/passkey/{id}", s.handleAdminPasskeyAPI)
		r.Delete("/server/"+adminPath+"/{username}/profile/security/passkey/{id}", s.handleAdminPasskeyAPI)
		r.Get("/server/"+adminPath+"/{username}/profile/security", s.handleAdminTOTP)
		r.Post("/server/"+adminPath+"/{username}/profile/security/totp/setup", s.handleAdminTOTP)
		r.Post("/server/"+adminPath+"/{username}/profile/security/totp/verify", s.handleAdminTOTP)
		r.Post("/server/"+adminPath+"/{username}/profile/security/totp/disable", s.handleAdminTOTP)
		r.Post("/server/"+adminPath+"/{username}/profile/security/totp/recovery-keys", s.handleAdminTOTP)
		r.Post("/server/"+adminPath+"/{username}/profile/security/recovery-keys/ack", s.handleAdminRecoveryKeysAck)
		r.Get("/users/{username}", s.handlePublicUserProfileAPI)

		// Speed test endpoints (public, project-specific)
		r.Post("/speed-tests", s.Handler.StartTest)
		r.Get("/speed-tests/{id}/status", s.Handler.TestStatus)
		r.Get("/speed-tests/{id}/download", s.Handler.Download)
		r.Post("/speed-tests/{id}/uploads", s.Handler.Upload)
		r.Get("/speed-tests/{id}", s.Handler.GetResult)
		r.Post("/speed-tests/{id}/shares", s.Handler.CreateShare)
		r.Get("/speed-tests", s.Handler.GetHistory)
		r.Get("/shares/{code}", withGeoIPShareContentRestriction(s, s.Handler.GetShareAPI))
		r.Get("/shares/{code}/images/png", withGeoIPShareContentRestriction(s, s.ImageHandler.GetSharePNG))
		r.Get("/shares/{code}/images/svg", withGeoIPShareContentRestriction(s, s.ImageHandler.GetShareSVG))

		// User self-management (no ID — session identifies user) (PART 14)
		r.Get("/users", s.UserHandler.GetProfile)
		r.Patch("/users", s.UserHandler.UpdateProfile)
		r.Get("/users/avatar", s.handleUserAvatarAPI)
		r.Post("/users/avatar", s.handleUserAvatarAPI)
		r.Patch("/users/avatar", s.handleUserAvatarAPI)
		r.Delete("/users/avatar", s.handleUserAvatarAPI)
		r.Post("/users/data/export", s.handleUserDataExport)
		r.Get("/users/data/export/{id}", s.handleUserDataExport)
		r.Post("/users/data/delete", s.handleUserDataDelete)
		r.Get("/users/data/requests/{request_id}", s.handleUserDataRequest)
		r.Post("/users/data/delete/{request_id}/cancel", s.handleUserDataDeletionCancel)
		r.Post("/users/reauthenticate", s.handleUserReauthentication)
		r.Post("/users/reauthenticate/passkey/challenge", s.handleUserReauthenticationPasskeyChallenge)
		r.Get("/users/consents", s.handleUserConsentsAPI)
		r.Patch("/users/consents", s.handleUserConsentsAPI)
		r.Post("/users/consents/import", s.handleUserConsentImport)
		r.Patch("/users/email", s.UserHandler.UpdateEmail)
		r.Get("/users/settings", s.handleUserSettingsAPI)
		r.Patch("/users/settings", s.handleUserSettingsAPI)
		r.Get("/users/settings/privacy", s.handleUserPrivacySettingsAPI)
		r.Patch("/users/settings/privacy", s.handleUserPrivacySettingsAPI)
		r.Get("/users/settings/appearance", s.handleUserAppearanceSettingsAPI)
		r.Patch("/users/settings/appearance", s.handleUserAppearanceSettingsAPI)
		r.Post("/users/security/password", s.handleUserPasswordAPI)
		r.Get("/users/security", s.UserHandler.GetSecurity)
		r.Get("/users/security/sessions", s.handleUserSessionsAPI)
		r.Delete("/users/security/sessions/{session_id}", s.handleUserSessionsAPI)
		r.Post("/users/security/recovery-keys/ack", s.handleUserRecoveryKeysAck)
		r.Get("/users/security/2fa", s.handleUserTOTP)
		r.Post("/users/security/2fa/start", s.handleUserTOTP)
		r.Post("/users/security/2fa/verify", s.handleUserTOTP)
		r.Post("/users/security/2fa/disable", s.handleUserTOTP)
		r.Get("/users/security/recovery", s.handleUserTOTP)
		r.Post("/users/security/recovery/regenerate", s.handleUserTOTP)
		r.Get("/users/security/passkeys", s.handleUserPasskeyAPI)
		r.Post("/users/security/passkeys/registration/start", s.handleUserPasskeyAPI)
		r.Post("/users/security/passkeys/registration/complete", s.handleUserPasskeyAPI)
		r.Delete("/users/security/passkeys/{passkey_id}", s.handleUserPasskeyAPI)
		r.Get("/users/notifications", s.handleUserNotificationsAPI)
		r.Get("/users/notifications/ws", s.handleUserNotificationWebSocket)
		r.Delete("/users/notifications", s.handleUserNotificationsAPI)
		r.Post("/users/notifications/read-all", s.handleUserNotificationReadAPI)
		r.Post("/users/notifications/{notification_id}/read", s.handleUserNotificationReadAPI)
		r.Get("/users/notifications/preferences", s.handleUserNotificationPreferencesAPI)
		r.Patch("/users/notifications/preferences", s.handleUserNotificationPreferencesAPI)
		r.Get("/users/devices", s.UserHandler.ListDevices)
		r.Post("/users/devices", s.UserHandler.CreateDevice)
		r.Delete("/users/devices/{device_id}", s.UserHandler.DeleteDevice)
		if agentComponentEnabled {
			for _, route := range []struct {
				method  string
				path    string
				handler http.HandlerFunc
			}{
				{http.MethodGet, "/users/agents", s.handleAgentCollectionAPI},
				{http.MethodPost, "/users/agents", s.handleAgentCollectionAPI},
				{http.MethodGet, "/users/agents/{name}", s.handleAgentItemAPI},
				{http.MethodPatch, "/users/agents/{name}", s.handleAgentItemAPI},
				{http.MethodDelete, "/users/agents/{name}", s.handleAgentItemAPI},
				{http.MethodPost, "/users/agents/{name}/token", s.handleAgentTokenAPI},
				{http.MethodGet, "/users/agents/{name}/metrics", s.handleAgentMetricsAPI},
				{http.MethodPost, "/users/agents/register", s.handleAgentRegisterAPI},
				{http.MethodPost, "/users/agents/heartbeat", s.handleAgentHeartbeatAPI},
				{http.MethodGet, "/users/agents/policy", s.handleAgentPolicyAPI},
				{http.MethodPost, "/users/agents/report", s.handleAgentReportAPI},
			} {
				s.routeRegistry.MountOperation(r, route.method, route.path, route.handler)
			}
			s.routeRegistry.MountOperation(r, http.MethodGet, "/users/agents/agent/binaries/casspeed-agent-{os}-{arch}", s.handleAgentBinaryDownload)
		}
		r.Get("/users/tokens", s.UserHandler.ListTokens)
		r.Post("/users/tokens", s.handleCreateUserTokenAPI)
		r.Get("/users/tokens/{token_id}", s.handleUserTokenAPI)
		r.Post("/users/tokens/{token_id}/rotate", s.handleRotateUserTokenAPI)
		r.Delete("/users/tokens/{token_id}", s.handleRevokeUserTokenAPI)

		// Admin API endpoints — /api/v1/server/{adminPath}/* (PART 17)
		r.Get("/server/"+adminPath+"/notifications", s.requireOperatorAPI(s.handleAdminNotificationPolicyAPI))
		r.Patch("/server/"+adminPath+"/notifications", s.requireOperatorAPI(s.handleAdminNotificationPolicyAPI))
		r.Get("/server/"+adminPath+"/{username}/notifications", s.handleAdminNotificationsAPI)
		r.Get("/server/"+adminPath+"/{username}/notifications/ws", s.handleAdminNotificationWebSocket)
		r.Delete("/server/"+adminPath+"/{username}/notifications", s.handleAdminNotificationsAPI)
		r.Post("/server/"+adminPath+"/{username}/notifications/read-all", s.handleAdminNotificationReadAllAPI)
		r.Post("/server/"+adminPath+"/{username}/notifications/{notificationID}/read", s.handleAdminNotificationReadAPI)
		r.Get("/server/"+adminPath+"/{username}/notifications/preferences", s.handleAdminNotificationPreferencesAPI)
		r.Patch("/server/"+adminPath+"/{username}/notifications/preferences", s.handleAdminNotificationPreferencesAPI)
		r.Get("/server/"+adminPath+"/setup", s.handleAdminSetupAPI)
		for _, action := range []string{"verify", "account", "token", "config", "security", "services", "complete", "recovery"} {
			r.Post("/server/"+adminPath+"/setup/"+action, s.handleAdminSetupAPI)
		}
		r.Post("/server/"+adminPath+"/setup/totp/setup", s.handleAdminTOTP)
		r.Post("/server/"+adminPath+"/setup/totp/verify", s.handleAdminTOTP)
		r.Post("/server/"+adminPath+"/setup/totp/recovery-keys/ack", s.handleAdminTOTP)
		r.Get("/server/"+adminPath+"/settings", s.requireOperatorAPI(s.AdminHandler.GetSettings))
		r.Patch("/server/"+adminPath+"/settings", s.requireOperatorAPI(s.AdminHandler.UpdateSettings))
		r.Get("/server/"+adminPath+"/updates", s.requireOperatorAPI(s.handleAdminUpdatesAPI))
		r.Patch("/server/"+adminPath+"/updates", s.requireOperatorAPI(s.handleAdminUpdatesAPI))
		r.Post("/server/"+adminPath+"/updates/check", s.requireOperatorAPI(s.handleAdminUpdatesAPI))
		r.Post("/server/"+adminPath+"/updates/apply", s.requireOperatorAPI(s.handleAdminUpdatesAPI))
		r.Post("/server/"+adminPath+"/updates/dismiss", s.requireOperatorAPI(s.handleAdminUpdatesAPI))
		r.Get("/server/"+adminPath+"/network", s.requireOperatorAPI(s.handleAdminNetworkAPI))
		r.Patch("/server/"+adminPath+"/network", s.requireOperatorAPI(s.handleAdminNetworkAPI))
		s.routeRegistry.MountOperation(r, http.MethodGet, "/server/"+adminPath+"/url/settings", s.requireOperatorAPI(s.handleAdminURLDetectionAPI))
		s.routeRegistry.MountOperation(r, http.MethodPatch, "/server/"+adminPath+"/url/settings", s.requireOperatorAPI(s.handleAdminURLDetectionAPI))
		r.Get("/server/"+adminPath+"/network/geoip", s.requireOperatorAPI(s.handleAdminGeoIPAPI))
		r.Patch("/server/"+adminPath+"/network/geoip", s.requireOperatorAPI(s.handleAdminGeoIPAPI))
		r.Post("/server/"+adminPath+"/network/geoip/update", s.requireOperatorAPI(s.handleAdminGeoIPUpdateAPI))
		r.Get("/server/"+adminPath+"/privacy", s.requireOperatorAPI(s.handlePrivacyAdminAPI))
		r.Patch("/server/"+adminPath+"/privacy", s.requireOperatorAPI(s.handlePrivacyAdminAPI))
		r.Get("/server/"+adminPath+"/security/reports", s.requireOperatorAPI(s.handleAdminSecurityReportListAPI))
		s.routeRegistry.MountOperation(r, http.MethodGet, "/server/"+adminPath+"/security/policy", s.requireOperatorAPI(s.handleAdminSecurityPolicyAPI))
		s.routeRegistry.MountOperation(r, http.MethodPut, "/server/"+adminPath+"/security/policy", s.requireOperatorAPI(s.handleAdminSecurityPolicyAPI))
		s.routeRegistry.MountOperation(r, http.MethodDelete, "/server/"+adminPath+"/security/policy", s.requireOperatorAPI(s.handleAdminSecurityPolicyAPI))
		r.Get("/server/"+adminPath+"/security/reports/{tracking_id}", s.requireOperatorAPI(s.handleAdminSecurityReportAPI))
		r.Patch("/server/"+adminPath+"/security/reports/{tracking_id}", s.requireOperatorAPI(s.handleAdminSecurityReportAPI))
		r.Get("/server/"+adminPath+"/ssl", s.requireOperatorAPI(s.handleAdminSSLAPI))
		r.Patch("/server/"+adminPath+"/ssl", s.requireOperatorAPI(s.handleAdminSSLAPI))
		r.Get("/server/"+adminPath+"/metrics", s.requireOperatorAPI(s.handleAdminMetricsAPI))
		r.Patch("/server/"+adminPath+"/metrics", s.requireOperatorAPI(s.handleAdminMetricsAPI))
		r.Get("/server/"+adminPath+"/ssl/dns-credentials", s.requireOperatorAPI(s.handleAdminSSLDNSCredentialsAPI))
		r.Patch("/server/"+adminPath+"/ssl/dns-credentials", s.requireOperatorAPI(s.handleAdminSSLDNSCredentialsAPI))
		r.Post("/server/"+adminPath+"/ssl/renew", s.requireOperatorAPI(s.handleAdminSSLAPI))
		r.Get("/server/"+adminPath+"/status", s.requireOperatorAPI(s.handleAdminServerStatus))
		r.Get("/server/"+adminPath+"/stats", s.requireOperatorAPI(s.handleAdminServerStats))
		r.Post("/server/"+adminPath+"/restart", s.requireOperatorAPI(s.handleAdminServerRestart))
		r.Get("/server/"+adminPath+"/admins/count", s.requireOperatorAPI(s.handleAdminCount))
		r.Delete("/server/"+adminPath+"/admins/{username}", s.requireOperatorAPI(s.handleAdminAccountAPI))
		r.Post("/server/"+adminPath+"/admins/{username}/disable", s.requireOperatorAPI(s.handleAdminAccountAPI))
		r.Post("/server/"+adminPath+"/admins/{username}/enable", s.requireOperatorAPI(s.handleAdminAccountAPI))
		r.Get("/server/"+adminPath+"/backup", s.requireOperatorAPI(s.handleAdminBackups))
		r.Post("/server/"+adminPath+"/backup", s.requireOperatorAPI(s.handleAdminBackups))
		r.Get("/server/"+adminPath+"/backup/settings", s.requireOperatorAPI(s.handleAdminBackupSettings))
		r.Patch("/server/"+adminPath+"/backup/settings", s.requireOperatorAPI(s.handleAdminBackupSettings))
		r.Post("/server/"+adminPath+"/backup/restore", s.requireOperatorAPI(s.handleAdminBackupRestore))
		r.Post("/server/"+adminPath+"/backup/test", s.requireOperatorAPI(s.handleAdminBackupTest))
		r.Get("/server/"+adminPath+"/backup/{id}/download", s.requireOperatorAPI(s.handleAdminBackupDownload))
		r.Get("/server/"+adminPath+"/backup/{id}", s.requireOperatorAPI(s.handleAdminBackup))
		r.Delete("/server/"+adminPath+"/backup/{id}", s.requireOperatorAPI(s.handleAdminBackup))
		r.Get("/server/"+adminPath+"/branding", s.requireOperatorAPI(s.handleBrandingAdminAPI))
		r.Patch("/server/"+adminPath+"/branding", s.requireOperatorAPI(s.handleBrandingAdminAPI))
		r.Get("/server/"+adminPath+"/footer", s.requireOperatorAPI(s.handleAdminFooterAPI))
		r.Patch("/server/"+adminPath+"/footer", s.requireOperatorAPI(s.handleAdminFooterAPI))
		r.Get("/server/"+adminPath+"/announcements", s.requireOperatorAPI(s.handleAdminAnnouncementsAPI))
		r.Patch("/server/"+adminPath+"/announcements", s.requireOperatorAPI(s.handleAdminAnnouncementsAPI))
		r.Get("/server/"+adminPath+"/web", s.requireOperatorAPI(s.handleAdminWebAPI))
		r.Patch("/server/"+adminPath+"/web", s.requireOperatorAPI(s.handleAdminWebAPI))
		r.Get("/server/"+adminPath+"/web/robots", s.requireOperatorAPI(s.handleAdminWebAPI))
		r.Patch("/server/"+adminPath+"/web/robots", s.requireOperatorAPI(s.handleAdminWebAPI))
		r.Get("/server/"+adminPath+"/web/robots/preview", s.requireOperatorAPI(s.handleAdminWebAPI))
		r.Get("/server/"+adminPath+"/web/security", s.requireOperatorAPI(s.handleAdminWebAPI))
		r.Patch("/server/"+adminPath+"/web/security", s.requireOperatorAPI(s.handleAdminWebAPI))
		r.Get("/server/"+adminPath+"/web/security/preview", s.requireOperatorAPI(s.handleAdminWebAPI))
		r.Get("/server/"+adminPath+"/web/well-known", s.requireOperatorAPI(s.handleAdminWebAPI))
		r.Get("/server/"+adminPath+"/web/well-known/preview/{name}", s.requireOperatorAPI(s.handleAdminWebAPI))
		r.Get("/server/"+adminPath+"/email", s.requireOperatorAPI(s.handleAdminEmailAPI))
		r.Patch("/server/"+adminPath+"/email", s.requireOperatorAPI(s.handleAdminEmailAPI))
		r.Post("/server/"+adminPath+"/email/test", s.requireOperatorAPI(s.handleAdminEmailTestAPI))
		r.Get("/server/"+adminPath+"/email/templates", s.requireOperatorAPI(s.handleAdminEmailTemplatesAPI))
		r.Get("/server/"+adminPath+"/email/templates/{name}", s.requireOperatorAPI(s.handleAdminEmailTemplatesAPI))
		r.Put("/server/"+adminPath+"/email/templates/{name}", s.requireOperatorAPI(s.handleAdminEmailTemplatesAPI))
		r.Post("/server/"+adminPath+"/email/templates/{name}/reset", s.requireOperatorAPI(s.handleAdminEmailTemplateActionAPI))
		r.Post("/server/"+adminPath+"/email/templates/{name}/preview", s.requireOperatorAPI(s.handleAdminEmailTemplateActionAPI))
		r.Post("/server/"+adminPath+"/email/templates/{name}/test", s.requireOperatorAPI(s.handleAdminEmailTemplateActionAPI))
		r.Get("/server/"+adminPath+"/scheduler", s.requireOperatorAPI(s.handleSchedulerAPI))
		r.Get("/server/"+adminPath+"/scheduler/{id}", s.requireOperatorAPI(s.handleSchedulerAPI))
		r.Get("/server/"+adminPath+"/scheduler/{id}/history", s.requireOperatorAPI(s.handleSchedulerAPI))
		r.Patch("/server/"+adminPath+"/scheduler/{id}", s.requireOperatorAPI(s.handleSchedulerAPI))
		r.Post("/server/"+adminPath+"/scheduler/{id}/run", s.requireOperatorAPI(s.handleSchedulerAPI))
		r.Post("/server/"+adminPath+"/scheduler/{id}/enable", s.requireOperatorAPI(s.handleSchedulerAPI))
		r.Post("/server/"+adminPath+"/scheduler/{id}/disable", s.requireOperatorAPI(s.handleSchedulerAPI))
		r.Get("/server/"+adminPath+"/pages/privacy", s.requireOperatorAPI(s.handlePrivacyPageContentAPI))
		r.Patch("/server/"+adminPath+"/pages/privacy", s.requireOperatorAPI(s.handlePrivacyPageContentAPI))
		r.Get("/server/"+adminPath+"/pages", s.requireOperatorAPI(s.handleAdminPagesAPI))
		r.Get("/server/"+adminPath+"/pages/{section}", s.requireOperatorAPI(s.handleAdminPagesAPI))
		r.Patch("/server/"+adminPath+"/pages/{section}", s.requireOperatorAPI(s.handleAdminPagesAPI))
		r.Delete("/server/"+adminPath+"/pages/{section}", s.requireOperatorAPI(s.handleAdminPagesAPI))
		r.Post("/server/"+adminPath+"/pages/{page}/preview", s.requireOperatorAPI(s.handleAdminPagePreviewAPI))
		r.Get("/server/"+adminPath+"/moderation/users", s.requireOperatorAPI(s.handleAdminUsersAPI))
		r.Get("/server/"+adminPath+"/moderation/users/{id}", s.requireOperatorAPI(s.handleAdminUsersAPI))
		r.Delete("/server/"+adminPath+"/moderation/users/{id}", s.requireOperatorAPI(s.handleAdminUsersAPI))
		r.Post("/server/"+adminPath+"/moderation/users/{id}/disable", s.requireOperatorAPI(s.handleAdminUsersAPI))
		r.Post("/server/"+adminPath+"/moderation/users/{id}/enable", s.requireOperatorAPI(s.handleAdminUsersAPI))
		r.Post("/server/"+adminPath+"/moderation/users/{id}/sessions/revoke", s.requireOperatorAPI(s.handleAdminUsersAPI))
		r.Post("/server/"+adminPath+"/moderation/users/{id}/password-reset", s.requireOperatorAPI(s.handleAdminUsersAPI))
		r.Put("/server/"+adminPath+"/moderation/users/{id}/role", s.requireOperatorAPI(s.handleAdminUsersAPI))
		r.Get("/server/"+adminPath+"/users", s.requireOperatorAPI(s.handleAdminUsersAPI))
		r.Post("/server/"+adminPath+"/users", s.requireOperatorAPI(s.handleAdminUsersAPI))
		r.Get("/server/"+adminPath+"/roles", s.requireOperatorAPI(s.handleRolesAPI))
		r.Post("/server/"+adminPath+"/roles", s.requireOperatorAPI(s.handleRolesAPI))
		r.Get("/server/"+adminPath+"/roles/{id}", s.requireOperatorAPI(s.handleRolesAPI))
		r.Patch("/server/"+adminPath+"/roles/{id}", s.requireOperatorAPI(s.handleRolesAPI))
		r.Delete("/server/"+adminPath+"/roles/{id}", s.requireOperatorAPI(s.handleRolesAPI))
		r.Get("/server/"+adminPath+"/users/invites", s.requireOperatorAPI(s.handleUserInvitesAPI))
		r.Post("/server/"+adminPath+"/users/invites", s.requireOperatorAPI(s.handleUserInvitesAPI))
		r.Get("/server/"+adminPath+"/users/invites/{id}", s.requireOperatorAPI(s.handleUserInvitesAPI))
		r.Delete("/server/"+adminPath+"/users/invites/{id}", s.requireOperatorAPI(s.handleUserInvitesAPI))
		r.Post("/server/"+adminPath+"/admins/invite", s.requireOperatorAPI(s.handleAdminInvitesAPI))
		r.Get("/server/"+adminPath+"/admins/invites", s.requireOperatorAPI(s.handleAdminInvitesListAPI))
		r.Delete("/server/"+adminPath+"/admins/invites/{id}", s.requireOperatorAPI(s.handleAdminInviteRevokeAPI))
		r.Get("/server/"+adminPath+"/logs", s.requireOperatorAPI(s.handleAdminLogsAPI))
		r.Get("/server/"+adminPath+"/logs/{type}", s.requireOperatorAPI(s.handleAdminLogsAPI))
		r.Delete("/server/"+adminPath+"/logs/{type}", s.requireOperatorAPI(s.handleAdminLogsAPI))
		r.Get("/server/"+adminPath+"/logs/{type}/download", s.requireOperatorAPI(s.handleAdminLogsAPI))
		s.routeRegistry.MountOperation(r, http.MethodPut, "/server/"+adminPath+"/settings/database", s.requireOperatorAPI(s.handleAdminDatabaseSettingsAPI))
		s.routeRegistry.MountOperation(r, http.MethodPost, "/server/"+adminPath+"/settings/database/test", s.requireOperatorAPI(s.handleAdminDatabaseConnectionTestAPI))
		s.routeRegistry.MountOperation(r, http.MethodGet, "/server/"+adminPath+"/logs/settings", s.requireOperatorAPI(s.handleAdminLogsAPI))
		s.routeRegistry.MountOperation(r, http.MethodPatch, "/server/"+adminPath+"/logs/settings", s.requireOperatorAPI(s.handleAdminLogsAPI))
		s.routeRegistry.MountOperation(r, http.MethodGet, "/server/"+adminPath+"/logs/{type}/export", s.requireOperatorAPI(s.handleAdminLogsAPI))
		s.routeRegistry.MountOperation(r, http.MethodGet, "/server/"+adminPath+"/logs/security/fail2ban", s.requireOperatorAPI(s.handleAdminLogsAPI))
		s.routeRegistry.MountOperation(r, http.MethodPost, "/server/"+adminPath+"/logs/test-format", s.requireOperatorAPI(s.handleAdminLogsAPI))
		r.Get("/server/"+adminPath+"/security/blocked-ips", s.requireOperatorAPI(s.handleAdminBlockedIPsAPI))
		r.Post("/server/"+adminPath+"/security/blocked-ips", s.requireOperatorAPI(s.handleAdminBlockedIPsAPI))
		r.Post("/server/"+adminPath+"/security/blocked-ips/bulk", s.requireOperatorAPI(s.handleAdminBlockedIPBulkAPI))
		r.Get("/server/"+adminPath+"/security/blocked-ips/export", s.requireOperatorAPI(s.handleAdminBlockedIPExportAPI))
		r.Delete("/server/"+adminPath+"/security/blocked-ips/expired", s.requireOperatorAPI(s.handleAdminExpiredBlocksAPI))
		r.Get("/server/"+adminPath+"/security/blocked-ips/{ip}", s.requireOperatorAPI(s.handleAdminBlockedIPAPI))
		r.Patch("/server/"+adminPath+"/security/blocked-ips/{ip}", s.requireOperatorAPI(s.handleAdminBlockedIPAPI))
		r.Delete("/server/"+adminPath+"/security/blocked-ips/{ip}", s.requireOperatorAPI(s.handleAdminBlockedIPAPI))
		r.Get("/server/"+adminPath+"/security/allowlist", s.requireOperatorAPI(s.handleAdminAllowlistAPI))
		r.Post("/server/"+adminPath+"/security/allowlist", s.requireOperatorAPI(s.handleAdminAllowlistAPI))
		r.Get("/server/"+adminPath+"/security/allowlist/check/{ip}", s.requireOperatorAPI(s.handleAdminAllowlistCheckAPI))
		r.Delete("/server/"+adminPath+"/security/allowlist/{id}", s.requireOperatorAPI(s.handleAdminAllowlistEntryAPI))
		r.Get("/server/"+adminPath+"/security/locked-accounts", s.requireOperatorAPI(s.handleAdminLockedAccountsAPI))
		r.Delete("/server/"+adminPath+"/security/locked-accounts/{kind}/{id}", s.requireOperatorAPI(s.handleAdminLockedAccountAPI))
		r.Get("/server/"+adminPath+"/security/settings", s.requireOperatorAPI(s.handleAdminSecuritySettingsAPI))
		r.Patch("/server/"+adminPath+"/security/settings", s.requireOperatorAPI(s.handleAdminSecuritySettingsAPI))
		r.Get("/server/"+adminPath+"/security/auth", s.requireOperatorAPI(s.handleAdminAuthSettingsAPI))
		r.Patch("/server/"+adminPath+"/security/auth", s.requireOperatorAPI(s.handleAdminAuthSettingsAPI))
		for _, providerKind := range []string{"oidc", "ldap", "saml"} {
			kind := providerKind
			providerPath := "/server/" + adminPath + "/security/auth/" + providerKind + "/providers"
			r.Get(providerPath, s.requireOperatorAPI(s.handleAdminExternalAuthAPI))
			r.Post(providerPath, s.requireOperatorAPI(s.handleAdminExternalAuthAPI))
			r.Get(providerPath+"/{provider}", s.requireOperatorAPI(s.handleAdminExternalAuthAPI))
			r.Patch(providerPath+"/{provider}", s.requireOperatorAPI(s.handleAdminExternalAuthAPI))
			r.Delete(providerPath+"/{provider}", s.requireOperatorAPI(s.handleAdminExternalAuthAPI))
			r.Post(providerPath+"/{provider}/test", s.requireOperatorAPI(func(w http.ResponseWriter, req *http.Request) {
				s.handleAdminExternalAuthProviderTest(w, req, kind, chi.URLParam(req, "provider"))
			}))
			if kind == "saml" {
				r.Get(providerPath+"/{provider}/metadata", s.requireOperatorAPI(func(w http.ResponseWriter, req *http.Request) {
					s.handleAdminSAMLProviderMetadata(w, req, chi.URLParam(req, "provider"))
				}))
				r.Post(providerPath+"/{provider}/certificate", s.requireOperatorAPI(func(w http.ResponseWriter, req *http.Request) {
					s.handleAdminSAMLProviderCertificate(w, req, chi.URLParam(req, "provider"))
				}))
			}
		}
		r.Get("/server/"+adminPath+"/security/tokens", s.requireOperatorAPI(s.handleAdminAPITokensAPI))
		r.Delete("/server/"+adminPath+"/security/tokens/{id}", s.requireOperatorAPI(s.handleAdminAPITokensAPI))
		r.Post("/server/"+adminPath+"/security/tokens/{id}/rotate", s.requireOperatorAPI(s.handleAdminAPITokensAPI))
		r.Get("/server/"+adminPath+"/security/ratelimit", s.requireOperatorAPI(s.handleAdminRateLimitAPI))
		r.Patch("/server/"+adminPath+"/security/ratelimit", s.requireOperatorAPI(s.handleAdminRateLimitAPI))
		r.Get("/server/"+adminPath+"/network/blocklists", s.requireOperatorAPI(s.handleAdminBlocklistsAPI))
		r.Patch("/server/"+adminPath+"/network/blocklists", s.requireOperatorAPI(s.handleAdminBlocklistsAPI))
		r.Post("/server/"+adminPath+"/network/blocklists/sources", s.requireOperatorAPI(s.handleAdminBlocklistSourceAPI))
		r.Patch("/server/"+adminPath+"/network/blocklists/sources/{id}", s.requireOperatorAPI(s.handleAdminBlocklistSourceAPI))
		r.Delete("/server/"+adminPath+"/network/blocklists/sources/{id}", s.requireOperatorAPI(s.handleAdminBlocklistSourceAPI))
		r.Post("/server/"+adminPath+"/network/blocklists/update", s.requireOperatorAPI(s.handleAdminBlocklistUpdateAPI))
		r.Post("/server/"+adminPath+"/network/blocklists/update/{id}", s.requireOperatorAPI(s.handleAdminBlocklistUpdateAPI))
		r.Get("/server/"+adminPath+"/network/blocklists/stats", s.requireOperatorAPI(s.handleAdminBlocklistStatsAPI))
		r.Get("/server/"+adminPath+"/network/blocklists/check/{ip}", s.requireOperatorAPI(s.handleAdminBlocklistCheckAPI))
		r.Get("/server/"+adminPath+"/compliance", s.requireOperatorAPI(s.handleAdminComplianceAPI))
		r.Get("/server/"+adminPath+"/compliance/standards", s.requireOperatorAPI(s.handleAdminComplianceAPI))
		r.Patch("/server/"+adminPath+"/compliance/standards", s.requireOperatorAPI(s.handleAdminComplianceAPI))
		r.Post("/server/"+adminPath+"/compliance/report", s.requireOperatorAPI(s.handleAdminComplianceAPI))
		r.Get("/server/"+adminPath+"/compliance/report/{reportID}", s.requireOperatorAPI(s.handleAdminComplianceAPI))
		r.Get("/server/"+adminPath+"/compliance/audit", s.requireOperatorAPI(s.handleAdminComplianceAPI))
		r.Get("/server/"+adminPath+"/compliance/breaches", s.requireOperatorAPI(s.handleAdminBreachesAPI))
		r.Post("/server/"+adminPath+"/compliance/breaches", s.requireOperatorAPI(s.handleAdminBreachesAPI))
		r.Get("/server/"+adminPath+"/compliance/breaches/{breach_id}", s.requireOperatorAPI(s.handleAdminBreachesAPI))
		r.Patch("/server/"+adminPath+"/compliance/breaches/{breach_id}", s.requireOperatorAPI(s.handleAdminBreachesAPI))
		for _, action := range []string{"investigate", "contain", "notify", "resolve"} {
			r.Post("/server/"+adminPath+"/compliance/breaches/{breach_id}/"+action, s.requireOperatorAPI(s.handleAdminBreachesAPI))
		}
		for _, view := range []string{"affected", "timeline", "report"} {
			r.Get("/server/"+adminPath+"/compliance/breaches/{breach_id}/"+view, s.requireOperatorAPI(s.handleAdminBreachesAPI))
		}
		r.Get("/server/"+adminPath+"/nodes", s.requireOperatorAPI(s.handleAdminNodesAPI))
		r.Get("/server/"+adminPath+"/nodes/{node}", s.requireOperatorAPI(s.handleAdminNodesAPI))
		r.Get("/server/"+adminPath+"/nodes/settings", s.requireOperatorAPI(s.handleAdminNodesAPI))
		r.Patch("/server/"+adminPath+"/nodes/settings", s.requireOperatorAPI(s.handleAdminNodesAPI))
		r.Put("/server/"+adminPath+"/nodes/api-key", s.requireOperatorAPI(s.handleClusterAPIKey))
		r.Delete("/server/"+adminPath+"/nodes/api-key", s.requireOperatorAPI(s.handleClusterAPIKey))
		r.Post("/server/"+adminPath+"/nodes/tokens", s.requireOperatorAPI(s.handleAdminNodesAPI))
		r.Post("/server/"+adminPath+"/nodes/leave", s.requireOperatorAPI(s.handleAdminNodesAPI))
		// Joining nodes authenticate with a short-lived one-use token in the request body.
		r.Post("/server/"+adminPath+"/nodes/join", s.handleAdminNodesAPI)
		if agentComponentEnabled {
			for _, route := range []struct {
				method  string
				path    string
				handler http.HandlerFunc
			}{
				{http.MethodGet, "/server/" + adminPath + "/agents", s.handleAgentCollectionAPI},
				{http.MethodPost, "/server/" + adminPath + "/agents", s.handleAgentCollectionAPI},
				{http.MethodGet, "/server/" + adminPath + "/agents/{name}", s.handleAgentItemAPI},
				{http.MethodPatch, "/server/" + adminPath + "/agents/{name}", s.handleAgentItemAPI},
				{http.MethodDelete, "/server/" + adminPath + "/agents/{name}", s.handleAgentItemAPI},
				{http.MethodPost, "/server/" + adminPath + "/agents/{name}/token", s.handleAgentTokenAPI},
				{http.MethodGet, "/server/" + adminPath + "/agents/{name}/metrics", s.handleAgentMetricsAPI},
				{http.MethodPost, "/server/" + adminPath + "/agents/register", s.handleAgentRegisterAPI},
				{http.MethodPost, "/server/" + adminPath + "/agents/heartbeat", s.handleAgentHeartbeatAPI},
				{http.MethodGet, "/server/" + adminPath + "/agents/policy", s.handleAgentPolicyAPI},
				{http.MethodPost, "/server/" + adminPath + "/agents/report", s.handleAgentReportAPI},
			} {
				s.routeRegistry.MountOperation(r, route.method, route.path, route.handler)
			}
			s.routeRegistry.MountOperation(r, http.MethodGet, "/server/"+adminPath+"/agents/agent/binaries/casspeed-agent-{os}-{arch}", s.handleAgentBinaryDownload)
		}
		s.registerI2PAPIRoutes(r)
		s.registerTorAPIRoutes(r)
	})
	s.Router.Get("/api/autodiscover", s.handleAPIAutodiscover)

	// ==========================================================================
	// Admin Panel Web UI — /server/{adminPath}/* (PART 17)
	// ==========================================================================

	// Setup wizard — accessible without auth before setup is complete
	s.Router.Post("/server/"+adminPath+"/setup", s.pageShellHandler(http.HandlerFunc(s.AdminHandler.SetupTokenHandler)).ServeHTTP)
	s.Router.Post("/server/"+adminPath+"/setup/recovery", s.pageShellHandler(http.HandlerFunc(s.AdminHandler.SetupRecoveryHandler)).ServeHTTP)
	s.Router.Get("/server/"+adminPath+"/setup", s.pageShellHandler(http.HandlerFunc(s.AdminHandler.SetupWizardHandler)).ServeHTTP)
	for _, action := range []string{"account", "token", "config", "security", "services", "complete"} {
		s.Router.Post("/server/"+adminPath+"/setup/"+action, s.pageShellHandler(http.HandlerFunc(s.AdminHandler.SetupStepHandler)).ServeHTTP)
	}
	s.Router.Post("/server/"+adminPath+"/setup/totp/setup", s.pageShellHandler(http.HandlerFunc(s.AdminHandler.SetupStepHandler)).ServeHTTP)
	s.Router.Post("/server/"+adminPath+"/setup/totp/verify", s.pageShellHandler(http.HandlerFunc(s.AdminHandler.SetupStepHandler)).ServeHTTP)
	s.Router.Post("/server/"+adminPath+"/setup/totp/recovery-keys/ack", s.pageShellHandler(http.HandlerFunc(s.AdminHandler.SetupStepHandler)).ServeHTTP)

	// Shared admin and user login, with one CSRF-protected logout route.
	s.Router.Get("/server/auth/login", s.handleSharedLogin)
	s.Router.Post("/server/auth/login", s.handleSharedLogin)
	s.Router.Get("/server/auth/passkey", s.handlePasskeyLoginPage)
	s.Router.Get("/server/auth/invite/user/{token}", s.handleUserInviteAcceptance)
	s.Router.Post("/server/auth/invite/user/{token}", s.handleUserInviteAcceptance)
	s.Router.Get("/server/auth/activate/{token}", s.handleUserInviteAcceptance)
	s.Router.Post("/server/auth/activate/{token}", s.handleUserInviteAcceptance)
	s.Router.Get("/server/auth/invite/server/{token}", s.handleAdminInviteAcceptance)
	s.Router.Post("/server/auth/invite/server/{token}", s.handleAdminInviteAcceptance)
	s.Router.Get("/server/auth/verify/resend", s.handleVerificationResend)
	s.Router.Post("/server/auth/verify/resend", s.handleVerificationResend)
	s.Router.Get("/server/auth/2fa", s.handleMFAChallenge)
	s.Router.Post("/server/auth/2fa", s.handleMFAChallenge)
	s.Router.Get("/server/auth/recovery/use", s.handleMFARecovery)
	s.Router.Post("/server/auth/recovery/use", s.handleMFARecovery)
	s.Router.Post("/server/auth/logout", s.handleSharedLogout)
	s.Router.Post("/server/auth/refresh", s.handleWebSessionRefresh)
	s.Router.Get("/users/notifications", s.handleUserNotifications)
	if agentComponentEnabled {
		s.Router.Get("/users/agents", s.handleUserAgentsPage)
		s.Router.Get("/users/agents/{name}", s.handleUserAgentDetailPage)
		s.Router.Post("/users/agents", s.handleAgentEnrollmentPage)
		s.Router.Post("/users/agents/update", s.handleAgentMutationPage)
		s.Router.Post("/users/agents/token", s.handleAgentMutationPage)
		s.Router.Get("/users/agents/remove", s.handleAgentRemovePage)
		s.Router.Post("/users/agents/remove", s.handleAgentRemovePage)
		s.routeRegistry.Mount(s.Router, swagger.Route{Method: http.MethodGet, Kind: "page", Path: "/server/{adminPath}/agents/add", RuntimePath: "/server/" + adminPath + "/agents/add", Summary: "Render the administrator's agent enrollment form", Auth: "operator", OperatorOnly: true}, s.AdminHandler.RequireAuth(s.handleAdminAgentEnrollmentPage))
		s.routeRegistry.Mount(s.Router, swagger.Route{Method: http.MethodPost, Kind: "page", Path: "/server/{adminPath}/agents/add", RuntimePath: "/server/" + adminPath + "/agents/add", Summary: "Enroll an agent from the administrator interface", Auth: "operator", OperatorOnly: true, Listed: false}, s.AdminHandler.RequireAuth(s.handleAgentEnrollmentPage))
		s.Router.Get("/server/"+adminPath+"/agents/remove", s.AdminHandler.RequireAuth(s.handleAgentRemovePage))
		s.Router.Post("/server/"+adminPath+"/agents/remove", s.AdminHandler.RequireAuth(s.handleAgentRemovePage))
		s.Router.Post("/server/"+adminPath+"/agents/update", s.AdminHandler.RequireAuth(s.handleAgentMutationPage))
		s.Router.Post("/server/"+adminPath+"/agents/token", s.AdminHandler.RequireAuth(s.handleAgentMutationPage))
		s.Router.Get("/server/"+adminPath+"/agents", s.AdminHandler.RequireAuth(s.handleAdminAgentsPage))
		s.Router.Get("/server/"+adminPath+"/agents/{name}", s.AdminHandler.RequireAuth(s.handleAdminAgentDetailPage))
	}
	s.Router.Get("/users/notifications/ws", s.handleUserNotificationWebSocket)
	s.Router.Get("/users/data/export", s.handleUserDataExport)
	s.Router.Post("/users/data/export", s.handleUserDataExport)
	s.Router.Get("/users/data/export/{id}", s.handleUserDataExport)
	s.Router.Post("/users/data/delete", s.handleUserDataDelete)
	s.Router.Get("/users/data/requests/{request_id}", s.handleUserDataRequest)
	s.Router.Get("/users/data/requests/{request_id}/status", s.handleUserDataStatusCapability)
	s.Router.Post("/users/data/requests/{request_id}/status", s.handleUserDataStatusCapability)
	s.Router.Post("/users/data/delete/{request_id}/cancel", s.handleUserDataDeletionCancel)
	s.Router.Get("/history", s.handleUserHistoryPage)
	s.Router.Get("/devices", s.handleUserDevicesPage)
	s.Router.Post("/devices", s.handleUserDevicesPage)
	s.Router.Post("/devices/{deviceID}/delete", s.handleUserDevicesPage)
	s.Router.Get("/users/{username}", s.handlePublicUserProfilePage)
	s.Router.Get("/users", s.handleUserProfilePage)
	s.Router.Get("/uploads/avatars/{avatar}", s.handleAvatarFile)
	s.Router.Post("/users", s.handleUserProfilePage)
	s.Router.Get("/users/tokens", s.handleUserTokensPage)
	s.Router.Post("/users/tokens", s.handleUserTokensPage)
	s.Router.Post("/users/tokens/{tokenID}/rotate", s.handleRotateUserTokenPage)
	s.Router.Post("/users/tokens/{tokenID}/delete", s.handleRevokeUserTokenPage)
	s.Router.Get("/users/settings", s.handleUserSettingsPage)
	s.Router.Post("/users/settings", s.handleUserSettingsPage)
	s.Router.Get("/users/settings/email", s.handleUserEmailSettings)
	s.Router.Post("/users/settings/email", s.handleUserEmailSettings)
	s.Router.Post("/users/settings/email/account", s.handleUserEmailSettings)
	s.Router.Post("/users/settings/email/notification", s.handleUserEmailSettings)
	s.Router.Post("/users/settings/email/notification/remove", s.handleUserEmailSettings)
	s.Router.Post("/users/settings/email/use-account", s.handleUserEmailSettings)
	for _, path := range []string{"/users/settings/privacy", "/users/settings/notifications", "/users/settings/appearance"} {
		s.Router.Get(path, s.handleUserSettingsPage)
		s.Router.Post(path, s.handleUserSettingsPage)
	}
	s.Router.Get("/users/security", s.handleUserSecurityPage)
	s.Router.Post("/users/security", s.handleUserSecurityPage)
	s.Router.Post("/users/security/recovery-keys/ack", s.handleUserSecurityPage)
	s.Router.Get("/users/security/password", s.handleUserSecurityPage)
	s.Router.Post("/users/security/password", s.handleUserSecurityPage)
	s.Router.Get("/users/security/2fa", s.handleUserTOTPPage)
	s.Router.Post("/users/security/2fa/start", s.handleUserTOTPPage)
	s.Router.Post("/users/security/2fa/verify", s.handleUserTOTPPage)
	s.Router.Post("/users/security/2fa/disable", s.handleUserTOTPPage)
	s.Router.Get("/users/security/recovery", s.handleUserRecoveryPage)
	s.Router.Post("/users/security/recovery/regenerate", s.handleUserRecoveryPage)
	s.Router.Get("/users/security/passkeys", s.handleUserPasskeys)
	s.Router.Post("/users/security/passkeys/registration/start", s.handleUserPasskeyAPI)
	s.Router.Post("/users/security/passkeys/registration/complete", s.handleUserPasskeyAPI)
	s.Router.Post("/users/security/passkeys/{passkeyID}/revoke", s.handleUserPasskeys)
	s.Router.Get("/users/security/sessions", s.handleUserSecurityPage)
	s.Router.Post("/users/security/sessions/{sessionID}/revoke", s.handleUserSecurityPage)
	s.Router.Post("/users/notifications/read-all", s.handleMarkAllUserNotificationsRead)
	s.Router.Post("/users/notifications/clear", s.handleClearUserNotifications)
	s.Router.Post("/users/notifications/{notificationID}/read", s.handleMarkUserNotificationRead)

	// Admin dashboard root (PART 17: dashboard ONLY at root)
	s.Router.Get("/server/"+adminPath, s.AdminHandler.RequireAuth(s.AdminHandler.Dashboard))
	s.Router.Get("/server/"+adminPath+"/", s.AdminHandler.RequireAuth(s.AdminHandler.Dashboard))
	s.Router.Post("/server/"+adminPath+"/restart", s.AdminHandler.RequireAuth(s.handleAdminServerRestartForm))
	s.Router.Get("/server/"+adminPath+"/notifications", s.AdminHandler.RequireAuth(s.handleAdminNotificationPolicyPage))
	s.Router.Post("/server/"+adminPath+"/notifications", s.AdminHandler.RequireAuth(s.handleAdminNotificationPolicyPage))

	// Admin's own account — /server/{adminPath}/{username}/* (PART 17)
	s.Router.Get("/server/"+adminPath+"/{username}/profile", s.AdminHandler.RequireAuth(s.handleAdminProfilePage))
	s.Router.Post("/server/"+adminPath+"/{username}/profile", s.AdminHandler.RequireAuth(s.handleAdminProfilePage))
	s.Router.Post("/server/"+adminPath+"/{username}/profile/token", s.AdminHandler.RequireAuth(s.handleAdminProfileTokenPage))
	s.Router.Post("/server/"+adminPath+"/{username}/profile/token/existing", s.AdminHandler.RequireAuth(s.handleAdminProfileTokenAdoptPage))
	s.Router.Get("/server/"+adminPath+"/{username}/preferences", s.AdminHandler.RequireAuth(s.AdminHandler.Preferences))
	s.Router.Get("/server/"+adminPath+"/{username}/notifications", s.AdminHandler.RequireAuth(s.handleAdminNotificationsPage))
	s.Router.Get("/server/"+adminPath+"/{username}/notifications/unread-count", s.AdminHandler.RequireAuth(s.handleAdminNotificationUnreadCount))
	s.Router.Get("/server/"+adminPath+"/{username}/notifications/ws", s.AdminHandler.RequireAuth(s.handleAdminNotificationWebSocket))
	s.Router.Post("/server/"+adminPath+"/{username}/notifications/read-all", s.AdminHandler.RequireAuth(s.handleAdminNotificationReadAllPage))
	s.Router.Post("/server/"+adminPath+"/{username}/notifications/{notificationID}/read", s.AdminHandler.RequireAuth(s.handleAdminNotificationReadPage))
	s.Router.Post("/server/"+adminPath+"/{username}/notifications/clear", s.AdminHandler.RequireAuth(s.handleAdminNotificationClearPage))
	s.Router.Get("/server/"+adminPath+"/{username}/notifications/preferences", s.AdminHandler.RequireAuth(s.handleAdminNotificationPreferencesPage))
	s.Router.Post("/server/"+adminPath+"/{username}/notifications/preferences", s.AdminHandler.RequireAuth(s.handleAdminNotificationPreferencesPage))
	s.Router.Get("/server/"+adminPath+"/{username}/profile/security", s.AdminHandler.RequireAuth(s.handleAdminSecurityPage))
	s.Router.Post("/server/"+adminPath+"/{username}/profile/security/sessions/{id}/revoke", s.AdminHandler.RequireAuth(s.handleAdminProfileSessionRevokePage))
	s.Router.Post("/server/"+adminPath+"/{username}/profile/security/reauthenticate/passkey/challenge", s.AdminHandler.RequireAuth(s.handleAdminProfilePasskeyChallenge))
	s.Router.Get("/server/"+adminPath+"/{username}/profile/security/totp/setup", s.AdminHandler.RequireAuth(s.handleAdminSecurityPage))
	s.Router.Post("/server/"+adminPath+"/{username}/profile/security/totp/setup", s.AdminHandler.RequireAuth(s.handleAdminSecurityPage))
	s.Router.Post("/server/"+adminPath+"/{username}/profile/security/totp/verify", s.AdminHandler.RequireAuth(s.handleAdminSecurityPage))
	s.Router.Post("/server/"+adminPath+"/{username}/profile/security/totp/disable", s.AdminHandler.RequireAuth(s.handleAdminSecurityPage))
	s.Router.Post("/server/"+adminPath+"/{username}/profile/security/totp/recovery-keys", s.AdminHandler.RequireAuth(s.handleAdminSecurityPage))
	s.Router.Post("/server/"+adminPath+"/{username}/profile/security/recovery-keys/ack", s.AdminHandler.RequireAuth(s.handleAdminSecurityPage))
	s.Router.Get("/server/"+adminPath+"/{username}/profile/security/passkey/setup", s.AdminHandler.RequireAuth(s.handleAdminPasskeys))
	s.Router.Post("/server/"+adminPath+"/{username}/profile/security/passkey/setup", s.AdminHandler.RequireAuth(s.handleAdminPasskeyAPI))
	s.Router.Post("/server/"+adminPath+"/{username}/profile/security/passkey/register", s.AdminHandler.RequireAuth(s.handleAdminPasskeyAPI))

	// Server management uses only declared section paths directly below adminPath.
	s.Router.Get("/server/"+adminPath+"/settings", s.AdminHandler.RequireAuth(s.AdminHandler.ServerSettings))
	s.Router.Post("/server/"+adminPath+"/settings", s.AdminHandler.RequireAuth(s.AdminHandler.ServerSettings))
	s.Router.Get("/server/"+adminPath+"/web", s.AdminHandler.RequireAuth(s.handleAdminWebPage))
	s.Router.Post("/server/"+adminPath+"/web", s.AdminHandler.RequireAuth(s.handleAdminWebPage))
	s.Router.Get("/server/"+adminPath+"/web/robots", s.AdminHandler.RequireAuth(s.handleAdminWebPage))
	s.Router.Post("/server/"+adminPath+"/web/robots", s.AdminHandler.RequireAuth(s.handleAdminWebPage))
	s.Router.Get("/server/"+adminPath+"/web/security", s.AdminHandler.RequireAuth(s.handleAdminWebPage))
	s.Router.Post("/server/"+adminPath+"/web/security", s.AdminHandler.RequireAuth(s.handleAdminWebPage))
	s.Router.Get("/server/"+adminPath+"/web/well-known", s.AdminHandler.RequireAuth(s.handleAdminWebPage))
	s.Router.Get("/server/"+adminPath+"/web/well-known/preview/{name}", s.AdminHandler.RequireAuth(s.handleAdminWebPage))
	s.Router.Get("/server/"+adminPath+"/branding", s.AdminHandler.RequireAuth(s.handleBrandingAdminPage))
	s.Router.Post("/server/"+adminPath+"/branding", s.AdminHandler.RequireAuth(s.handleBrandingAdminPage))
	s.Router.Get("/server/"+adminPath+"/footer", s.AdminHandler.RequireAuth(s.handleAdminFooterPage))
	s.Router.Post("/server/"+adminPath+"/footer", s.AdminHandler.RequireAuth(s.handleAdminFooterPage))
	s.Router.Get("/server/"+adminPath+"/announcements", s.AdminHandler.RequireAuth(s.handleAdminAnnouncementsPage))
	s.Router.Post("/server/"+adminPath+"/announcements", s.AdminHandler.RequireAuth(s.handleAdminAnnouncementsPage))
	s.Router.Get("/server/"+adminPath+"/info", s.AdminHandler.RequireAuth(s.AdminHandler.ServerInfo))
	s.Router.Get("/server/"+adminPath+"/network", s.AdminHandler.RequireAuth(s.handleAdminNetworkPage))
	s.Router.Get("/server/"+adminPath+"/database", s.AdminHandler.RequireAuth(s.handleAdminDatabasePage))
	s.Router.Post("/server/"+adminPath+"/database", s.AdminHandler.RequireAuth(s.handleAdminDatabasePage))
	s.Router.Post("/server/"+adminPath+"/database/test", s.AdminHandler.RequireAuth(s.handleAdminDatabasePage))
	s.Router.Get("/server/"+adminPath+"/logs", s.AdminHandler.RequireAuth(s.handleAdminLogsPage))
	s.Router.Post("/server/"+adminPath+"/logs", s.AdminHandler.RequireAuth(s.handleAdminLogsPage))
	s.Router.Get("/server/"+adminPath+"/logs/settings", s.AdminHandler.RequireAuth(s.handleAdminLogsPage))
	s.Router.Get("/server/"+adminPath+"/logs/security/fail2ban", s.AdminHandler.RequireAuth(s.handleAdminFail2BanPage))
	s.Router.Get("/server/"+adminPath+"/logs/security/fail2ban/download", s.AdminHandler.RequireAuth(s.handleAdminFail2BanDownload))
	s.Router.Post("/server/"+adminPath+"/logs/{type}/clear", s.AdminHandler.RequireAuth(s.handleAdminLogsPage))
	s.Router.Post("/server/"+adminPath+"/logs/settings", s.AdminHandler.RequireAuth(s.handleAdminLogsPage))
	s.Router.Post("/server/"+adminPath+"/logs/test-format", s.AdminHandler.RequireAuth(s.handleAdminLogsPage))
	s.Router.Get("/server/"+adminPath+"/logs/audit", s.AdminHandler.RequireAuth(s.AdminHandler.ServerAuditLogs))
	s.Router.Get("/server/"+adminPath+"/backup", s.AdminHandler.RequireAuth(s.handleAdminBackupWeb))
	s.Router.Post("/server/"+adminPath+"/backup", s.AdminHandler.RequireAuth(s.handleAdminBackupWeb))
	s.Router.Post("/server/"+adminPath+"/backup/settings", s.AdminHandler.RequireAuth(s.handleAdminBackupWeb))
	s.Router.Post("/server/"+adminPath+"/backup/password", s.AdminHandler.RequireAuth(s.handleAdminBackupWeb))
	s.Router.Post("/server/"+adminPath+"/backup/password/remove", s.AdminHandler.RequireAuth(s.handleAdminBackupWeb))
	s.Router.Post("/server/"+adminPath+"/backup/test", s.AdminHandler.RequireAuth(s.handleAdminBackupWeb))
	s.Router.Post("/server/"+adminPath+"/backup/restore", s.AdminHandler.RequireAuth(s.handleAdminBackupWeb))
	s.Router.Post("/server/"+adminPath+"/backup/{id}/delete", s.AdminHandler.RequireAuth(s.handleAdminBackupWeb))
	s.Router.Get("/server/"+adminPath+"/updates", s.AdminHandler.RequireAuth(s.handleAdminUpdatesPage))
	s.Router.Post("/server/"+adminPath+"/updates", s.AdminHandler.RequireAuth(s.handleAdminUpdatesPage))
	s.Router.Post("/server/"+adminPath+"/updates/check", s.AdminHandler.RequireAuth(s.handleAdminUpdatesPage))
	s.Router.Post("/server/"+adminPath+"/updates/apply", s.AdminHandler.RequireAuth(s.handleAdminUpdatesPage))
	s.Router.Post("/server/"+adminPath+"/updates/dismiss", s.AdminHandler.RequireAuth(s.handleAdminUpdatesPage))
	s.Router.Get("/server/"+adminPath+"/ssl", s.AdminHandler.RequireAuth(s.handleAdminSSLPage))
	s.Router.Post("/server/"+adminPath+"/ssl", s.AdminHandler.RequireAuth(s.handleAdminSSLPage))
	s.Router.Post("/server/"+adminPath+"/ssl/dns-credentials", s.AdminHandler.RequireAuth(s.handleAdminSSLDNSCredentialsPage))
	s.Router.Get("/server/"+adminPath+"/email", s.AdminHandler.RequireAuth(s.AdminHandler.ServerEmail))
	s.Router.Get("/server/"+adminPath+"/email/templates", s.AdminHandler.RequireAuth(s.handleAdminEmailTemplatesPage))
	s.Router.Post("/server/"+adminPath+"/email/templates", s.AdminHandler.RequireAuth(s.handleAdminEmailTemplatesPage))
	s.Router.Get("/server/"+adminPath+"/scheduler", s.AdminHandler.RequireAuth(s.handleSchedulerPage))
	s.Router.Post("/server/"+adminPath+"/scheduler", s.AdminHandler.RequireAuth(s.handleSchedulerPage))
	s.Router.Post("/server/"+adminPath+"/scheduler/{task}", s.AdminHandler.RequireAuth(s.handleSchedulerPage))
	s.Router.Get("/server/"+adminPath+"/metrics", s.AdminHandler.RequireAuth(s.handleAdminMetricsPage))
	s.Router.Get("/server/"+adminPath+"/reports", s.requirePublicReportsAdmin(s.handleAdminRecentReports))
	s.Router.Get("/server/"+adminPath+"/reports/{type}", s.requirePublicReportsAdmin(s.handleAdminRecentReports))
	s.Router.Get("/server/"+adminPath+"/tracking", s.AdminHandler.RequireAuth(s.handleTrackingAdminPage))
	s.Router.Post("/server/"+adminPath+"/tracking", s.AdminHandler.RequireAuth(s.handleTrackingAdminPage))
	s.Router.Get("/server/"+adminPath+"/nodes/add", s.AdminHandler.RequireAuth(s.handleAdminClusterNodeAddPage))
	s.Router.Post("/server/"+adminPath+"/nodes/add", s.AdminHandler.RequireAuth(s.handleAdminClusterNodeAddCreate))
	s.Router.Post("/server/"+adminPath+"/nodes/add/api-key", s.AdminHandler.RequireAuth(s.handleAdminClusterAPIKeyPage))
	s.Router.Post("/server/"+adminPath+"/nodes/add/join", s.AdminHandler.RequireAuth(s.handleAdminClusterNodeAddJoin))

	// Network config
	s.routeRegistry.Mount(s.Router, swagger.Route{Method: http.MethodGet, Kind: "page", Path: "/server/{adminPath}/url", RuntimePath: "/server/" + adminPath + "/url", Summary: "Read URL detection settings", Auth: "operator", OperatorOnly: true}, s.AdminHandler.RequireAuth(s.handleAdminURLDetectionPage))
	s.routeRegistry.Mount(s.Router, swagger.Route{Method: http.MethodPost, Kind: "page", Path: "/server/{adminPath}/url", RuntimePath: "/server/" + adminPath + "/url", Summary: "Update URL detection settings", Auth: "operator", OperatorOnly: true, Listed: false}, s.AdminHandler.RequireAuth(s.handleAdminURLDetectionPage))
	s.routeRegistry.Mount(s.Router, swagger.Route{Method: http.MethodGet, Kind: "page", Path: "/server/{adminPath}/network/geoip", RuntimePath: "/server/" + adminPath + "/network/geoip", Summary: "View GeoIP settings and database status", Auth: "operator", OperatorOnly: true}, s.AdminHandler.RequireAuth(s.handleAdminGeoIPPage))
	s.routeRegistry.Mount(s.Router, swagger.Route{Method: http.MethodPost, Kind: "page", Path: "/server/{adminPath}/network/geoip", RuntimePath: "/server/" + adminPath + "/network/geoip", Summary: "Update GeoIP settings", Auth: "operator", OperatorOnly: true, Listed: false}, s.AdminHandler.RequireAuth(s.handleAdminGeoIPPage))
	s.routeRegistry.Mount(s.Router, swagger.Route{Method: http.MethodPost, Kind: "page", Path: "/server/{adminPath}/network/geoip/update", RuntimePath: "/server/" + adminPath + "/network/geoip/update", Summary: "Update GeoIP databases", Auth: "operator", OperatorOnly: true, Listed: false}, s.AdminHandler.RequireAuth(s.handleAdminGeoIPUpdatePage))
	s.Router.Get("/server/"+adminPath+"/network/blocklists", s.AdminHandler.RequireAuth(s.handleAdminBlocklistsPage))
	s.Router.Post("/server/"+adminPath+"/network/blocklists", s.AdminHandler.RequireAuth(s.handleAdminBlocklistsPage))
	s.Router.Post("/server/"+adminPath+"/network/blocklists/sources", s.AdminHandler.RequireAuth(s.handleAdminBlocklistSourceAddPage))
	s.Router.Post("/server/"+adminPath+"/network/blocklists/sources/{id}", s.AdminHandler.RequireAuth(s.handleAdminBlocklistSourcePage))
	s.Router.Post("/server/"+adminPath+"/network/blocklists/sources/{id}/remove", s.AdminHandler.RequireAuth(s.handleAdminBlocklistSourceRemovePage))
	s.Router.Post("/server/"+adminPath+"/network/blocklists/update", s.AdminHandler.RequireAuth(s.handleAdminBlocklistUpdatePage))
	s.Router.Post("/server/"+adminPath+"/network/blocklists/update/{id}", s.AdminHandler.RequireAuth(s.handleAdminBlocklistUpdatePage))

	// Security config
	s.Router.Get("/server/"+adminPath+"/security/ratelimit", s.AdminHandler.RequireAuth(s.handleAdminRateLimitPage))
	s.Router.Post("/server/"+adminPath+"/security/ratelimit", s.AdminHandler.RequireAuth(s.handleAdminRateLimitPage))
	s.Router.Get("/server/"+adminPath+"/security/firewall", s.AdminHandler.RequireAuth(s.handleAdminFirewallPage))
	s.Router.Get("/server/"+adminPath+"/security/blocked-ips", s.AdminHandler.RequireAuth(s.handleAdminBlockedIPsPage))
	s.Router.Post("/server/"+adminPath+"/security/blocked-ips", s.AdminHandler.RequireAuth(s.handleAdminBlockedIPsPage))
	s.Router.Get("/server/"+adminPath+"/security/blocked-ips/export", s.AdminHandler.RequireAuth(s.handleAdminBlockedIPsPage))
	s.Router.Get("/server/"+adminPath+"/security/blocked-ips/{ip}", s.AdminHandler.RequireAuth(s.handleAdminBlockedIPsPage))
	s.Router.Get("/server/"+adminPath+"/security/allowlist", s.AdminHandler.RequireAuth(s.handleAdminAllowlistPage))
	s.Router.Post("/server/"+adminPath+"/security/allowlist", s.AdminHandler.RequireAuth(s.handleAdminAllowlistPage))
	s.Router.Get("/server/"+adminPath+"/security/locked-accounts", s.AdminHandler.RequireAuth(s.handleAdminLockedAccountsPage))
	s.Router.Post("/server/"+adminPath+"/security/locked-accounts", s.AdminHandler.RequireAuth(s.handleAdminLockedAccountsPage))
	s.Router.Get("/server/"+adminPath+"/maintenance", s.maintenancePageAccess(s.handleAdminMaintenancePage))
	s.Router.Get("/server/"+adminPath+"/security/auth", s.AdminHandler.RequireAuth(s.handleAdminAuthSettingsPage))
	s.Router.Post("/server/"+adminPath+"/security/auth", s.AdminHandler.RequireAuth(s.handleAdminAuthSettingsPage))
	for _, providerKind := range []string{"oidc", "ldap", "saml"} {
		providerPage := s.AdminHandler.RequireAuth(s.handleAdminExternalAuthPage(providerKind))
		base := "/server/" + adminPath + "/security/auth/" + providerKind
		s.Router.Get(base, providerPage)
		s.Router.Post(base, providerPage)
		s.Router.Get(base+"/new", providerPage)
		s.Router.Post(base+"/new", providerPage)
		s.Router.Get(base+"/{provider}", providerPage)
		s.Router.Post(base+"/{provider}", providerPage)
	}
	if configuredExternalProviderEnabled(s.Config, "oidc", "") {
		s.Router.Get("/server/auth/oidc/{provider}", func(w http.ResponseWriter, req *http.Request) {
			s.handleOIDCLoginStart(w, req, chi.URLParam(req, "provider"), false)
		})
		s.Router.Get("/server/auth/oidc/{provider}/callback", func(w http.ResponseWriter, req *http.Request) {
			s.handleOIDCLoginCallback(w, req, chi.URLParam(req, "provider"))
		})
		s.Router.Post("/server/auth/oidc/{provider}/backchannel-logout", func(w http.ResponseWriter, req *http.Request) {
			s.handleOIDCBackchannelLogout(w, req, chi.URLParam(req, "provider"))
		})
	}
	if configuredExternalProviderEnabled(s.Config, "ldap", "") {
		s.Router.Get("/server/auth/ldap", s.handleLDAPLoginChooser)
		s.Router.Get("/server/auth/ldap/{provider}", s.handleLDAPLoginPage)
		s.Router.Post("/server/auth/ldap/{provider}", s.handleLDAPLoginPage)
	}
	if configuredExternalProviderEnabled(s.Config, "saml", "") {
		s.Router.Get("/server/auth/saml", s.handleSAMLLoginChooser)
		s.Router.Get("/server/auth/saml/{provider}", func(w http.ResponseWriter, req *http.Request) {
			s.handleSAMLLoginStart(w, req, chi.URLParam(req, "provider"), false)
		})
		s.Router.Post("/server/auth/saml/{provider}/acs", func(w http.ResponseWriter, req *http.Request) {
			s.handleSAMLACS(w, req, chi.URLParam(req, "provider"))
		})
		s.Router.Get("/server/auth/saml/{provider}/slo", func(w http.ResponseWriter, req *http.Request) {
			s.handleSAMLLogoutPage(w, req, chi.URLParam(req, "provider"))
		})
		s.Router.Get("/server/auth/saml/{provider}/slo/callback", func(w http.ResponseWriter, req *http.Request) {
			s.handleSAMLLogoutCallback(w, req, chi.URLParam(req, "provider"))
		})
		s.Router.Post("/server/auth/saml/{provider}/slo/callback", func(w http.ResponseWriter, req *http.Request) {
			s.handleSAMLLogoutCallback(w, req, chi.URLParam(req, "provider"))
		})
		s.Router.Get("/server/auth/saml/{provider}/metadata", func(w http.ResponseWriter, req *http.Request) {
			s.handlePublicSAMLProviderMetadata(w, req, chi.URLParam(req, "provider"))
		})
	}
	if configuredExternalProviderEnabled(s.Config, "oidc", "") || configuredExternalProviderEnabled(s.Config, "ldap", "") || configuredExternalProviderEnabled(s.Config, "saml", "") {
		s.Router.Get("/server/auth/external/username", s.handleExternalUsernamePage)
		s.Router.Post("/server/auth/external/username", s.handleExternalUsernamePage)
	}
	tokenPage := s.AdminHandler.RequireAuth(s.handleAdminSecurityTokensPage)
	s.Router.Get("/server/"+adminPath+"/security/tokens", tokenPage)
	s.Router.Post("/server/"+adminPath+"/security/tokens/{id}/revoke", tokenPage)
	s.Router.Post("/server/"+adminPath+"/security/tokens/{id}/rotate", tokenPage)
	operatorTokenPage := s.AdminHandler.RequireAuth(s.handleAdminOperatorTokenPage)
	s.Router.Get("/server/"+adminPath+"/security", operatorTokenPage)
	s.Router.Post("/server/"+adminPath+"/security", operatorTokenPage)
	s.Router.Get("/server/"+adminPath+"/security/encryption", s.AdminHandler.RequireAuth(s.handleAdminEncryptionKeyPage))
	s.Router.Post("/server/"+adminPath+"/security/encryption", s.AdminHandler.RequireAuth(s.handleAdminEncryptionKeyPage))
	s.Router.Get("/server/"+adminPath+"/security/reports", s.AdminHandler.RequireAuth(s.SecurityReports.AdminReportsHandler))
	s.Router.Get("/server/"+adminPath+"/security/reports/{tracking_id}", s.AdminHandler.RequireAuth(s.SecurityReports.AdminReportHandler))
	s.Router.Post("/server/"+adminPath+"/security/reports/{tracking_id}", s.AdminHandler.RequireAuth(s.SecurityReports.AdminReportHandler))
	s.routeRegistry.Mount(s.Router, swagger.Route{Method: http.MethodGet, Kind: "page", Path: "/server/{adminPath}/security/policy", RuntimePath: "/server/" + adminPath + "/security/policy", Summary: "Read security disclosure policy", Auth: "operator", OperatorOnly: true}, s.AdminHandler.RequireAuth(s.handleAdminSecurityPolicyPage))
	s.routeRegistry.Mount(s.Router, swagger.Route{Method: http.MethodPost, Kind: "page", Path: "/server/{adminPath}/security/policy", RuntimePath: "/server/" + adminPath + "/security/policy", Summary: "Update security disclosure policy", Auth: "operator", OperatorOnly: true, Listed: false}, s.AdminHandler.RequireAuth(s.handleAdminSecurityPolicyPage))
	s.routeRegistry.Mount(s.Router, swagger.Route{Method: http.MethodPost, Kind: "page", Path: "/server/{adminPath}/security/policy/reset", RuntimePath: "/server/" + adminPath + "/security/policy/reset", Summary: "Reset security disclosure policy", Auth: "operator", OperatorOnly: true, Listed: false}, s.AdminHandler.RequireAuth(s.handleAdminSecurityPolicyPage))
	s.Router.Get("/server/"+adminPath+"/security/thanks", s.AdminHandler.RequireAuth(s.handleAdminSecurityThanksPage))
	s.Router.Post("/server/"+adminPath+"/security/thanks", s.AdminHandler.RequireAuth(s.handleAdminSecurityThanksPage))
	s.Router.Get("/server/"+adminPath+"/security/keypair", s.AdminHandler.RequireAuth(func(w http.ResponseWriter, r *http.Request) {
		s.SecurityReports.AdminKeypairHandler(w, r, s.SecurityKeypair)
	}))
	s.Router.Post("/server/"+adminPath+"/security/keypair", s.AdminHandler.RequireAuth(func(w http.ResponseWriter, r *http.Request) {
		s.SecurityReports.AdminKeypairHandler(w, r, s.SecurityKeypair)
	}))

	// User management (multi-user)
	s.Router.Get("/server/"+adminPath+"/privacy", s.AdminHandler.RequireAuth(s.handlePrivacyAdminPage))
	s.Router.Post("/server/"+adminPath+"/privacy", s.AdminHandler.RequireAuth(s.handlePrivacyAdminPage))
	s.Router.Get("/server/"+adminPath+"/compliance", s.AdminHandler.RequireAuth(s.handleAdminCompliancePage))
	s.Router.Get("/server/"+adminPath+"/compliance/breaches", s.AdminHandler.RequireAuth(s.handleAdminComplianceBreachesPage))
	s.Router.Get("/server/"+adminPath+"/compliance/breaches/{breach_id}", s.AdminHandler.RequireAuth(s.handleAdminComplianceBreachesPage))
	s.Router.Get("/server/"+adminPath+"/compliance/breaches/{breach_id}/investigate", s.AdminHandler.RequireAuth(s.handleAdminComplianceBreachesPage))
	s.Router.Get("/server/"+adminPath+"/compliance/breaches/{breach_id}/report", s.AdminHandler.RequireAuth(s.handleAdminComplianceBreachesPage))
	s.Router.Post("/server/"+adminPath+"/compliance/breaches", s.AdminHandler.RequireAuth(s.handleAdminComplianceBreachesPage))
	s.Router.Post("/server/"+adminPath+"/compliance/breaches/{breach_id}", s.AdminHandler.RequireAuth(s.handleAdminComplianceBreachesPage))
	for _, action := range []string{"investigate", "contain", "notify", "resolve"} {
		s.Router.Post("/server/"+adminPath+"/compliance/breaches/{breach_id}/"+action, s.AdminHandler.RequireAuth(s.handleAdminComplianceBreachesPage))
	}
	s.Router.Get("/server/"+adminPath+"/compliance/report/{reportID}", s.AdminHandler.RequireAuth(s.handleAdminCompliancePage))
	s.Router.Post("/server/"+adminPath+"/compliance/standards", s.AdminHandler.RequireAuth(s.handleAdminCompliancePage))
	s.Router.Post("/server/"+adminPath+"/compliance/report", s.AdminHandler.RequireAuth(s.handleAdminCompliancePage))
	s.Router.Get("/server/"+adminPath+"/pages", s.AdminHandler.RequireAuth(s.handlePagesAdminPage))
	s.Router.Post("/server/"+adminPath+"/pages", s.AdminHandler.RequireAuth(s.handlePagesAdminPage))
	s.Router.Get("/server/"+adminPath+"/pages/help", s.AdminHandler.RequireAuth(s.handleHelpAdminPage))
	s.Router.Post("/server/"+adminPath+"/pages/help", s.AdminHandler.RequireAuth(s.handleHelpAdminPage))
	s.Router.Get("/server/"+adminPath+"/users/roles", s.AdminHandler.RequireAuth(s.handleRolesPage))
	s.Router.Post("/server/"+adminPath+"/users/roles", s.AdminHandler.RequireAuth(s.handleRolesPage))
	s.Router.Get("/server/"+adminPath+"/users/roles/{id}", s.AdminHandler.RequireAuth(s.handleRolesPage))
	s.Router.Post("/server/"+adminPath+"/users/roles/{id}", s.AdminHandler.RequireAuth(s.handleRolesPage))
	s.Router.Post("/server/"+adminPath+"/users/roles/{id}/delete", s.AdminHandler.RequireAuth(s.handleDeleteRolePage))
	s.Router.Get("/server/"+adminPath+"/security/settings", s.AdminHandler.RequireAuth(s.handleAdminSecuritySettingsPage))
	s.Router.Post("/server/"+adminPath+"/security/settings", s.AdminHandler.RequireAuth(s.handleAdminSecuritySettingsPage))
	s.Router.Get("/server/"+adminPath+"/users", s.AdminHandler.RequireAuth(s.handleAdminUsersPage))
	s.Router.Post("/server/"+adminPath+"/users", s.AdminHandler.RequireAuth(s.handleAdminUsersPage))
	s.Router.Get("/server/"+adminPath+"/users/invites", s.AdminHandler.RequireAuth(s.handleUserInvitesPage))
	s.Router.Post("/server/"+adminPath+"/users/invites", s.AdminHandler.RequireAuth(s.handleUserInvitesPage))
	s.Router.Get("/server/"+adminPath+"/admins/invite", s.AdminHandler.RequireAuth(s.handleAdminInvitesPage))
	s.Router.Post("/server/"+adminPath+"/admins/invite", s.AdminHandler.RequireAuth(s.handleAdminInvitesPage))
	s.Router.Post("/server/"+adminPath+"/admins/invites/{id}/revoke", s.AdminHandler.RequireAuth(s.handleRevokeAdminInvitePage))
	s.Router.Get("/server/"+adminPath+"/admins", s.AdminHandler.RequireAuth(s.handleAdminAccountsPage))
	s.Router.Post("/server/"+adminPath+"/users/invites/{id}/revoke", s.AdminHandler.RequireAuth(s.handleRevokeUserInvite))
	s.Router.Get("/server/"+adminPath+"/users/{id}", s.AdminHandler.RequireAuth(s.handleAdminUsersPage))
	s.Router.Post("/server/"+adminPath+"/users/{id}/{action}", s.AdminHandler.RequireAuth(s.handleAdminUserAction))
	s.Router.Post("/server/"+adminPath+"/users/{id}/{action}/revoke", s.AdminHandler.RequireAuth(s.handleAdminUserAction))
	s.Router.Get("/server/"+adminPath+"/moderation/users", s.AdminHandler.RequireAuth(s.handleAdminUsersPage))
	s.Router.Get("/server/"+adminPath+"/moderation/users/{id}", s.AdminHandler.RequireAuth(s.handleAdminUsersPage))
	s.Router.Post("/server/"+adminPath+"/moderation/users/{id}/sessions/revoke", s.AdminHandler.RequireAuth(s.handleAdminUserAction))
	s.Router.Post("/server/"+adminPath+"/moderation/users/{id}/role", s.AdminHandler.RequireAuth(s.handleAdminUserAction))
	s.Router.Post("/server/"+adminPath+"/moderation/users/{id}/password-reset", s.AdminHandler.RequireAuth(s.handleAdminUserAction))
	s.Router.Post("/server/"+adminPath+"/moderation/users/{id}/{action}", s.AdminHandler.RequireAuth(s.handleAdminUserAction))
	s.Router.Post("/server/"+adminPath+"/moderation/users/{id}/{action}/revoke", s.AdminHandler.RequireAuth(s.handleAdminUserAction))

	// ==========================================================================
	// Share endpoints (public)
	// ==========================================================================
	s.Router.Get("/shares/{code}", withGeoIPShareContentRestriction(s, s.Handler.GetShare))
	s.Router.Get("/shares/{code}/images/png", withGeoIPShareContentRestriction(s, s.ImageHandler.GetSharePNG))
	s.Router.Get("/shares/{code}/images/svg", withGeoIPShareContentRestriction(s, s.ImageHandler.GetShareSVG))

	// Debug endpoints (only registered when --debug / DEBUG=true) (PART 6)
	s.registerDebugRoutes(s.Router)
	s.Router.NotFound(s.handleNotFound)
}

func graphQLHealthCheck(name, status string) graphql.HealthCheckSnapshot {
	message := ""
	if status != "ok" && status != "healthy" {
		message = status
	}
	return graphql.HealthCheckSnapshot{Name: name, Status: status, Message: message}
}

func graphQLBinaryVersions(values map[string]model.BinaryVersion) []graphql.BinaryVersionSnapshot {
	platforms := make([]string, 0, len(values))
	for platform := range values {
		platforms = append(platforms, platform)
	}
	sort.Strings(platforms)
	versions := make([]graphql.BinaryVersionSnapshot, 0, len(platforms))
	for _, platform := range platforms {
		value := values[platform]
		versions = append(versions, graphql.BinaryVersionSnapshot{Platform: platform, Version: value.Version, SHA256: value.SHA256})
	}
	return versions
}

func optionalString(value any) *string {
	text, ok := value.(string)
	if !ok || text == "" {
		return nil
	}
	return &text
}

func (s *Server) handleNotFound(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writeUserJSON(w, http.StatusNotFound, map[string]any{
			"ok": false, "error": "NOT_FOUND", "message": localizedHTTPMessage(r, http.StatusNotFound), "details": map[string]any{},
		})
		return
	}
	if strings.HasPrefix(r.URL.Path, "/.well-known/") || (path.Ext(r.URL.Path) != "" && !strings.HasSuffix(strings.ToLower(r.URL.Path), ".html")) {
		http.NotFound(w, r)
		return
	}
	s.renderPrivatePageError(w, r, http.StatusNotFound)
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if !requestutil.IsHeadRequest(r.Context()) {
		if cookie, err := r.Cookie("casspeed_owner"); err != nil || len(cookie.Value) < 32 {
			secret := make([]byte, 32)
			if _, err := rand.Read(secret); err != nil {
				http.Error(w, indexTranslation(r, "errors.http_500_message"), http.StatusInternalServerError)
				return
			}
			http.SetCookie(w, &http.Cookie{
				Name: "casspeed_owner", Value: base64.RawURLEncoding.EncodeToString(secret),
				Path: prefixPagePath(requestPathPrefix(r), "/"), MaxAge: 30 * 24 * 60 * 60, HttpOnly: true,
				Secure: requestIsHTTPS(r), SameSite: http.SameSiteLaxMode,
			})
		}
	}
	language, direction := requestLanguage(r)
	catalog, err := i18n.Resolve(language)
	if err != nil {
		catalog, _ = i18n.Resolve("en")
		language, direction = "en", "ltr"
	}
	homeMessages, err := json.Marshal(catalog.Messages["home"])
	if err != nil {
		http.Error(w, catalog.T("errors.http_500_message", nil), http.StatusInternalServerError)
		return
	}
	s.configMu.RLock()
	brand, seo := s.Config.Server.Branding, s.Config.Server.SEO
	s.configMu.RUnlock()
	brandTitle := strings.TrimSpace(brand.Title)
	if brandTitle == "" {
		brandTitle = "CasSpeed"
	}
	seoDescription := strings.TrimSpace(brand.Description)
	if seoDescription == "" {
		seoDescription = strings.TrimSpace(brand.Tagline)
	}
	if seoDescription == "" {
		seoDescription = catalog.T("home.description", nil)
	}
	if seo.OpenGraph.SiteName == "" {
		seo.OpenGraph.SiteName = brandTitle
	}
	csrfToken := s.issuePreferenceCSRF(w, r)
	if csrfToken == "" {
		http.Error(w, catalog.T("errors.http_500_message", nil), http.StatusInternalServerError)
		return
	}
	consentBanner, consentBannerTop := s.indexConsentBanners(r, catalog, csrfToken)
	page := publicPageTemplateData{
		TemplatePage: "page/index.tmpl", Title: brandTitle, Lead: seoDescription,
		BrandTitle: brandTitle, BrandTagline: brand.Tagline, Lang: language, Dir: direction,
		BasePath: requestPathPrefix(r), APIBase: prefixPagePath(requestPathPrefix(r), s.Config.APIBasePath()),
		CSRFToken: csrfToken, Theme: s.readPreferenceState(r).Theme, SEO: seo, NoIndex: seo.NoIndex,
		HomeTranslations: template.JS(homeMessages),
	}
	if err := s.preparePageChrome(w, r, &page); err != nil {
		http.Error(w, catalog.T("errors.http_500_message", nil), http.StatusInternalServerError)
		return
	}
	page.ConsentBanner, page.ConsentBannerTop = consentBanner, consentBannerTop
	hash := sha256.Sum256([]byte(s.version + "\x00" + s.commitID + "\x00" + s.buildDate + "\x00" + language))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("ETag", fmt.Sprintf("\"%x\"", hash[:]))
	if err := renderPublicPage(w, r, page); err != nil {
		http.Error(w, catalog.T("errors.http_500_message", nil), http.StatusInternalServerError)
	}
}

func indexTranslation(r *http.Request, key string) string {
	language, _ := requestLanguage(r)
	catalog, err := i18n.Resolve(language)
	if err != nil {
		catalog, _ = i18n.Resolve("en")
	}
	return catalog.T(key, nil)
}

type healthResponse = model.HealthResponse
type healthMaintenance = model.HealthMaintenance
type healthSelfHealingStatus = model.HealthSelfHealingStatus
type healthProject = model.HealthProject
type healthBuild = model.HealthBuild
type healthCluster = model.HealthCluster
type healthFeatures = model.HealthFeatures
type healthTor = model.HealthTor
type healthI2P = model.HealthI2P
type healthChecks = model.HealthChecks

type healthPinger interface {
	Ping(context.Context) error
}

type healthWriteProber interface {
	ProbeWrite(context.Context) error
}

type criticalWriteFailureObserver interface {
	SetWriteFailureHandler(func(error))
}

func databaseReady(ctx context.Context, value any) bool {
	checker, ok := value.(healthPinger)
	if !ok || checker.Ping(ctx) != nil {
		return false
	}
	prober, ok := value.(healthWriteProber)
	return ok && prober.ProbeWrite(ctx) == nil
}

type healthStats = model.HealthStats

// formatUptime renders a duration as a human-readable string (e.g. "2d 5h 30m")
func formatUptime(d time.Duration) string {
	if d < time.Minute {
		return fmt.Sprintf("%ds", int(d.Seconds()))
	}
	days := int(d.Hours() / 24)
	hours := int(d.Hours()) % 24
	minutes := int(d.Minutes()) % 60
	if days > 0 {
		return fmt.Sprintf("%dd %dh %dm", days, hours, minutes)
	}
	if hours > 0 {
		return fmt.Sprintf("%dh %dm", hours, minutes)
	}
	return fmt.Sprintf("%dm", minutes)
}

func (s *Server) buildHealthResponse() healthResponse {
	cluster := s.clusterHealth()
	s.configMu.RLock()
	pendingRestart, restartReasons := s.pendingRestartLocked()
	s.configMu.RUnlock()
	m := metrics.GetMetrics()
	s.cacheHealthMu.Lock()
	cacheStatus := s.cacheHealthStatus
	s.cacheHealthMu.Unlock()
	if cacheStatus == "" {
		cacheStatus = "ok"
	}
	cacheFallback := cacheStatus == "degraded" && (s.Config.Server.Cache.Type == "valkey" || s.Config.Server.Cache.Type == "redis")
	if cacheFallback {
		cacheStatus = "error"
	}
	i2pInfo := s.i2PHealth()
	blocklistChecks, blocklistOrder := s.blocklistHealthChecks()
	if s.Config.Runtime.ConfigDegraded || s.clusterConfigDegraded.Load() || s.clusterSecretsDegraded.Load() {
		if blocklistChecks == nil {
			blocklistChecks = make(map[string]string)
		}
		blocklistChecks["config"] = "degraded"
		blocklistOrder = append(blocklistOrder, "config")
	}
	checkContext, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	databaseStatus := "error"
	if databaseReady(checkContext, s.Store) {
		databaseStatus = "ok"
	}
	schedulerStatus := "error"
	if s.Scheduler != nil && s.SchedulerStore != nil {
		if s.SchedulerStore.Ping(checkContext) == nil && s.SchedulerStore.ProbeWrite(checkContext) == nil {
			if s.Scheduler.Started() {
				schedulerStatus = "ok"
			}
		}
	}
	clusterCheck := ""
	if cluster.Enabled {
		switch cluster.Status {
		case "connected":
			clusterCheck = "ok"
		case "degraded":
			clusterCheck = "degraded"
		case "disconnected":
			clusterCheck = "error"
		}
	}
	diskStatus := "error"
	if usage, err := diskUsagePercent(s.DataDir); err == nil {
		diskStatus = "ok"
		if usage >= 100 {
			diskStatus = "error"
		}
		if available, freeErr := diskFreeBytes(s.DataDir); freeErr != nil || available < 64*1024*1024 {
			diskStatus = "error"
		}
		if usage >= s.Config.Server.Maintenance.Cleanup.DiskThreshold {
			if err := s.runMaintenanceCleanup(time.Now().UTC()); err != nil && s.Logger != nil && s.Logger.Error != nil {
				s.Logger.Error.Printf("maintenance disk cleanup failed: %v", err)
			}
		}
	}
	filesystemWriteErr := s.checkRequiredFilesystemWrites()
	if filesystemWriteErr != nil {
		diskStatus = "error"
		if s.Logger != nil && s.Logger.Error != nil {
			s.Logger.Error.Printf("required filesystem write check failed: %v", filesystemWriteErr)
		}
		if err := s.runMaintenanceCleanup(time.Now().UTC()); err != nil && s.Logger != nil && s.Logger.Error != nil {
			s.Logger.Error.Printf("maintenance disk cleanup failed: %v", err)
		}
	}
	maintenanceReason := ""
	if databaseStatus != "ok" {
		maintenanceReason = "database_connection"
	} else if diskStatus == "error" {
		maintenanceReason = "filesystem_failure"
	} else if s.clusterJoinPending.Load() {
		maintenanceReason = "cluster_join"
	}
	maintenance := s.observeMaintenance(maintenanceReason)
	if s.restoreInProgress.Load() {
		maintenance = &healthMaintenance{Reason: "backup_restore", Message: "A verified backup is being restored"}
		maintenanceReason = "backup_restore"
	}
	overallStatus := "healthy"
	degradedReasons := make([]string, 0, 2)
	s.operatorTokenMu.RLock()
	operatorTokenInvalid := s.operatorTokenInvalid
	s.operatorTokenMu.RUnlock()
	if operatorTokenInvalid {
		degradedReasons = append(degradedReasons, "server_token_invalid")
	}
	if s.Config.Runtime.SecretsUnreadable {
		degradedReasons = append(degradedReasons, "secrets_unreadable")
	}
	if maintenanceReason != "" {
		overallStatus = "maintenance"
	} else if diskStatus != "ok" || schedulerStatus != "ok" || cacheFallback || clusterCheck == "degraded" || clusterCheck == "error" || len(degradedReasons) > 0 {
		overallStatus = "degraded"
	}
	for _, status := range blocklistChecks {
		if status != "ok" && overallStatus == "healthy" {
			overallStatus = "degraded"
			break
		}
	}
	i2pCheck := ""
	if i2pInfo.Status == "unavailable" {
		if overallStatus == "healthy" {
			overallStatus = "degraded"
		}
		i2pCheck = "degraded"
	} else if i2pInfo.Enabled {
		i2pCheck = "ok"
	}
	torState := s.currentTorState()
	torCheck := ""
	switch torState.Status {
	case "starting", "healthy":
		torCheck = "ok"
	case "unavailable":
		torCheck = "degraded"
		if overallStatus == "healthy" {
			overallStatus = "degraded"
		}
	}
	if overallStatus != "degraded" {
		degradedReasons = nil
	}
	if pendingRestart && overallStatus == "healthy" {
		overallStatus = "restart_required"
	}
	if s.shutdownStarted.Load() {
		overallStatus = "shutting_down"
	}
	return healthResponse{
		Project: healthProject{
			Name:        s.Config.Server.Branding.Title,
			Tagline:     s.Config.Server.Branding.Tagline,
			Description: s.Config.Server.Branding.Description,
		},
		Status:          overallStatus,
		PendingRestart:  pendingRestart,
		RestartReason:   restartReasons,
		DegradedReasons: degradedReasons,
		Version:         s.version,
		GoVersion:       runtime.Version(),
		Build: healthBuild{
			Commit: s.commitID,
			Date:   normalizeHealthBuildDate(s.buildDate),
		},
		Uptime:    formatUptime(time.Since(s.startTime)),
		Mode:      s.Mode.GetAppModeString(),
		Timestamp: time.Now().UTC().Truncate(time.Second),
		Cluster:   cluster,
		Features: healthFeatures{
			GeoIP: "active",
			Cache: model.HealthCache{Fallback: cacheFallback},
			Tor:   s.torHealth(),
			I2P:   i2pInfo,
		},
		Checks: healthChecks{
			Database:     databaseStatus,
			Cache:        cacheStatus,
			Disk:         diskStatus,
			Scheduler:    schedulerStatus,
			Cluster:      clusterCheck,
			Tor:          torCheck,
			I2P:          i2pCheck,
			Dynamic:      blocklistChecks,
			DynamicOrder: blocklistOrder,
		},
		Stats: healthStats{
			RequestsTotal: m.TotalRequests(),
			Requests24h:   m.Requests24h(),
			ActiveConns:   m.ActiveConnections(),
		},
		Maintenance: maintenance,
	}
}

func normalizeHealthBuildDate(value string) string {
	parsed, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(value))
	if err != nil {
		return strings.TrimSpace(value)
	}
	return parsed.UTC().Truncate(time.Second).Format(time.RFC3339)
}

func (s *Server) clusterHealth() healthCluster {
	status := healthCluster{Nodes: []string{}}
	shared, ok := s.Store.(store.SharedClusterNodeStore)
	if !ok || !shared.IsSharedClusterStore() || s.Config == nil {
		return status
	}
	status.Enabled = true
	status.Status = "disconnected"
	if s.Config.Server.Cache.Type != "valkey" && s.Config.Server.Cache.Type != "redis" {
		return status
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	nodes, err := shared.ListClusterNodes(ctx, time.Now().UTC())
	if err != nil {
		return status
	}
	status.NodeCount = len(nodes)
	publicNodes := make([]store.ClusterNode, 0, len(nodes))
	active := make([]store.ClusterNode, 0, len(nodes))
	for _, node := range nodes {
		if validClusterPublicURL(node.PublicURL) {
			publicNodes = append(publicNodes, node)
		}
		if node.Status == "healthy" && validClusterPublicURL(node.PublicURL) {
			active = append(active, node)
		}
	}
	sort.Slice(publicNodes, func(i, j int) bool { return publicNodes[i].ID < publicNodes[j].ID })
	sort.Slice(active, func(i, j int) bool { return active[i].ID < active[j].ID })
	for _, node := range publicNodes {
		status.Nodes = append(status.Nodes, node.PublicURL)
	}
	if len(active) == 0 {
		return status
	}
	status.Status = "connected"
	status.Primary = active[0].PublicURL
	var localHostname string
	localHostname, _ = os.Hostname()
	for _, node := range active {
		if node.Hostname == localHostname {
			if node.ID == active[0].ID {
				status.Role = "primary"
			} else {
				status.Role = "member"
			}
		}
	}
	return status
}

func (s *Server) refreshHealthSnapshot() healthResponse {
	s.refreshCacheHealth(context.Background())
	response := s.buildHealthResponse()
	s.healthSnapshotMu.Lock()
	s.healthSnapshot = response
	s.healthSnapshotAt = time.Now().UTC()
	s.healthSnapshotMu.Unlock()
	return response
}

func (s *Server) invalidateHealthSnapshot() {
	if s == nil {
		return
	}
	s.healthSnapshotMu.Lock()
	s.healthSnapshotAt = time.Time{}
	s.healthSnapshotMu.Unlock()
}

func (s *Server) cachedHealthResponse() healthResponse {
	now := time.Now().UTC().Truncate(time.Second)
	s.healthSnapshotMu.RLock()
	response := s.healthSnapshot
	available := !s.healthSnapshotAt.IsZero()
	s.healthSnapshotMu.RUnlock()
	if !available {
		response = s.refreshHealthSnapshot()
	}
	response.Timestamp = now
	response.Uptime = formatUptime(time.Since(s.startTime))
	metricSnapshot := metrics.GetMetrics()
	response.Stats = healthStats{
		RequestsTotal: metricSnapshot.TotalRequests(),
		Requests24h:   metricSnapshot.Requests24h(),
		ActiveConns:   metricSnapshot.ActiveConnections(),
	}
	if s.restoreInProgress.Load() {
		response.Status = "maintenance"
		response.Maintenance = &healthMaintenance{
			Reason:  "backup_restore",
			Message: "A verified backup is being restored",
		}
	}
	return response
}

func (s *Server) observeMaintenance(reason string) *healthMaintenance {
	s.maintenanceMu.Lock()
	defer s.maintenanceMu.Unlock()
	if reason == "" {
		if !s.maintenanceSince.IsZero() {
			if s.maintenanceEpisodeID == "" {
				if s.Logger != nil && s.Logger.Error != nil {
					s.Logger.Error.Printf("maintenance recovery blocked because the episode state is not durable")
				}
				return &healthMaintenance{Reason: s.maintenanceReason, Message: "Maintenance recovery state is unavailable", Since: s.maintenanceSince.UTC().Truncate(time.Second).Format(time.RFC3339), SelfHealing: healthSelfHealingStatus{Enabled: false}}
			}
			reason := s.maintenanceReason
			episodeID := s.maintenanceEpisodeID
			duration := time.Since(s.maintenanceSince).String()
			cause := s.maintenanceRecoveryCause
			if cause == "" {
				cause = "self_healing"
			}
			if s.maintenanceEpisodePhase == "open" {
				if s.Logger == nil {
					return &healthMaintenance{Reason: reason, Message: "Maintenance recovery audit is unavailable", Since: s.maintenanceSince.UTC().Truncate(time.Second).Format(time.RFC3339), SelfHealing: healthSelfHealingStatus{Enabled: false}}
				}
				filename := "audit.log"
				if s.Config != nil && s.Config.Server.Logs.Audit.Filename != "" {
					filename = s.Config.Server.Logs.Audit.Filename
				}
				recorded, err := maintenanceExitRecorded(s.LogDir, filename, episodeID)
				if err == nil && !recorded {
					err = s.Logger.AuditLogError("server.maintenance_exited", map[string]interface{}{"reason": reason, "duration": duration, "episode_id": episodeID, "cause": cause})
				}
				if err != nil {
					if s.Logger.Error != nil {
						s.Logger.Error.Printf("maintenance recovery audit append failed: %v", err)
					}
					return &healthMaintenance{Reason: reason, Message: "Maintenance recovery audit failed", Since: s.maintenanceSince.UTC().Truncate(time.Second).Format(time.RFC3339), SelfHealing: healthSelfHealingStatus{Enabled: false}}
				}
				notify := s.Config != nil && s.Config.Server.Maintenance.Notify.OnExit && s.EmailService != nil && s.EmailService.Available() && strings.TrimSpace(s.Config.Server.Contact.Admin.Email) != ""
				phase := "notification_suppressed"
				if notify {
					phase = "notification_attempted"
				}
				episode := maintenanceEpisode{EpisodeID: episodeID, Reason: reason, Since: s.maintenanceSince, Phase: phase, Cause: cause}
				if err := writeMaintenanceEpisode(s.DataDir, episode); err != nil {
					if s.Logger.Error != nil {
						s.Logger.Error.Printf("maintenance recovery state write failed: %v", err)
					}
					return &healthMaintenance{Reason: reason, Message: "Maintenance recovery state write failed", Since: s.maintenanceSince.UTC().Truncate(time.Second).Format(time.RFC3339), SelfHealing: healthSelfHealingStatus{Enabled: false}}
				}
				s.maintenanceEpisodePhase = phase
				if notify {
					s.notifyMaintenanceRecovery(duration)
				}
			}
			if err := removeMaintenanceEpisode(s.DataDir); err != nil {
				if s.Logger != nil && s.Logger.Error != nil {
					s.Logger.Error.Printf("maintenance state cleanup failed: %v", err)
				}
				return &healthMaintenance{Reason: reason, Message: "Maintenance recovery state cleanup failed", Since: s.maintenanceSince.UTC().Truncate(time.Second).Format(time.RFC3339), SelfHealing: healthSelfHealingStatus{Enabled: false}}
			}
			s.maintenanceSince = time.Time{}
			s.maintenanceReason = ""
			s.maintenanceEpisodeID = ""
			s.maintenanceEpisodePhase = ""
			s.maintenanceRecoveryCause = ""
			s.maintenanceEntryRecorded = false
			s.maintenanceAttempts = 0
			s.maintenanceLastTry = time.Time{}
			s.maintenanceNextTry = time.Time{}
			s.maintenanceExhausted = false
			s.maintenanceNotified = false
			if s.Logger != nil && s.Logger.Server != nil {
				s.Logger.Server.Printf("Issue resolved, exiting maintenance mode after %s", duration)
			}
		}
		return nil
	}
	newEpisode := s.maintenanceSince.IsZero() || s.maintenanceReason != reason
	if newEpisode {
		s.maintenanceSince = time.Now().UTC().Truncate(time.Second)
		s.maintenanceReason = reason
		s.maintenanceEpisodeID = ""
		s.maintenanceEpisodePhase = ""
		s.maintenanceRecoveryCause = ""
		s.maintenanceEntryRecorded = false
		s.maintenanceAttempts = 0
		s.maintenanceLastTry = time.Time{}
		s.maintenanceExhausted = false
		s.maintenanceNotified = false
		s.maintenanceNextTry = s.maintenanceSince.Add(s.maintenanceRetryInterval())
		if s.Logger != nil && s.Logger.Error != nil {
			s.Logger.Error.Printf("critical %s failure detected; entering read-only maintenance mode", reason)
		}
	}
	durable := s.maintenanceEpisodeID != ""
	if !durable {
		episodeID, idErr := uuid.NewV7()
		if idErr == nil {
			candidate := maintenanceEpisode{EpisodeID: episodeID.String(), Reason: s.maintenanceReason, Since: s.maintenanceSince, Phase: "open"}
			if writeErr := writeMaintenanceEpisode(s.DataDir, candidate); writeErr == nil {
				s.maintenanceEpisodeID = candidate.EpisodeID
				s.maintenanceEpisodePhase = candidate.Phase
				durable = true
			} else if s.Logger != nil && s.Logger.Error != nil {
				s.Logger.Error.Printf("maintenance episode could not be made durable: %v", writeErr)
			}
		} else if s.Logger != nil && s.Logger.Error != nil {
			s.Logger.Error.Printf("maintenance episode ID could not be generated: %v", idErr)
		}
	}
	if durable && !s.maintenanceEntryRecorded {
		if s.Logger != nil && s.Logger.Audit != nil {
			if err := s.Logger.AuditLogError("server.maintenance_entered", map[string]interface{}{"reason": reason, "episode_id": s.maintenanceEpisodeID}); err != nil && s.Logger.Error != nil {
				s.Logger.Error.Printf("maintenance entry audit append failed: %v", err)
			}
		}
		if durable && s.Config.Server.Maintenance.Notify.OnEnter {
			s.notifyMaintenance("Server entered maintenance mode", "The server detected a critical infrastructure failure ("+reason+") and entered read-only maintenance mode.")
		}
		s.maintenanceEntryRecorded = true
	}
	status := healthSelfHealingStatus{Enabled: !s.maintenanceExhausted, Exhausted: s.maintenanceExhausted, Attempts: s.maintenanceAttempts}
	if !s.maintenanceLastTry.IsZero() {
		last := s.maintenanceLastTry.UTC().Truncate(time.Second).Format(time.RFC3339)
		status.LastAttempt = &last
	}
	if !s.maintenanceExhausted && !s.maintenanceNextTry.IsZero() {
		next := s.maintenanceNextTry.UTC().Truncate(time.Second).Format(time.RFC3339)
		status.NextAttempt = &next
	}
	message := "Required filesystem access failed"
	switch s.maintenanceReason {
	case "database_connection":
		message = "Database connection failed"
	case "database_anomaly":
		message = "Database integrity check failed"
	}
	return &healthMaintenance{Reason: s.maintenanceReason, Message: message, Since: s.maintenanceSince.UTC().Truncate(time.Second).Format(time.RFC3339), SelfHealing: status}
}

func (s *Server) notifyMaintenance(subject, body string) {
	if s.Config == nil {
		return
	}
	event := "disk_low"
	if strings.Contains(strings.ToLower(body), "database") {
		event = "database_error"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.NotifyAdminEvent(ctx, event, "warning", subject, body, ""); err == nil {
		return
	}
	if s.EmailService == nil || !s.EmailService.Available() {
		return
	}
	to := strings.TrimSpace(s.Config.Server.Contact.Admin.Email)
	if to != "" {
		_ = s.EmailService.SendMessage(to, "", subject, body)
	}
}

func (s *Server) notifyMaintenanceRecovery(duration string) {
	if s.EmailService == nil || !s.EmailService.Available() || s.Config == nil {
		return
	}
	recipient := strings.TrimSpace(s.Config.Server.Contact.Admin.Email)
	if recipient == "" {
		return
	}
	templateValue, err := s.loadAdminEmailTemplate("maintenance_recovered")
	if err != nil {
		if s.Logger != nil && s.Logger.Error != nil {
			s.Logger.Error.Printf("maintenance recovery email template unavailable: %v", err)
		}
		return
	}
	values := s.emailSampleData(recipient)
	values["timestamp"] = s.formatEmailTime(context.Background(), "", 0, time.Now())
	values["details"] = "healthy after " + duration
	subject := renderAdminEmailText(templateValue.Subject, values)
	body := renderAdminEmailText(templateValue.Body, values)
	if err := s.EmailService.SendMessage(recipient, "", subject, body); err != nil && s.Logger != nil && s.Logger.Error != nil {
		s.Logger.Error.Printf("maintenance recovery email delivery failed: %v", err)
	}
}

func (s *Server) maintenanceRetryInterval() time.Duration {
	interval, err := time.ParseDuration(strings.TrimSpace(s.Config.Server.Maintenance.SelfHealing.RetryInterval))
	if err != nil || interval < time.Second || interval > 24*time.Hour {
		return 30 * time.Second
	}
	return interval
}

func (s *Server) maintenanceWriteMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.maintenanceMu.Lock()
		databaseAnomaly := s.maintenanceReason == "database_anomaly" && !s.maintenanceSince.IsZero()
		s.maintenanceMu.Unlock()
		if databaseAnomaly {
			path := r.URL.Path
			apiPrefix := "/api/v1"
			if s.Config != nil {
				apiPrefix = s.Config.APIBasePath()
			}
			maintenancePath := "/server/" + configuredAdminPath(s.Config) + "/maintenance"
			allowed := path == "/server/healthz" || path == "/server/healthz.json" || path == "/server/healthz.txt" || path == "/api/healthz" || path == apiPrefix+"/server/healthz" || path == apiPrefix+"/server/healthz.json" || path == apiPrefix+"/server/healthz.txt" || path == "/healthz" || path == "/healthz.json" || path == "/healthz.txt" || strings.HasPrefix(path, "/static/") || path == maintenancePath
			if !allowed {
				maintenance := s.observeMaintenance("database_anomaly")
				s.setMaintenanceHeaders(w, maintenance)
				writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "MAINTENANCE", "message": localizedHTTPMessage(r, http.StatusServiceUnavailable), "details": map[string]any{"reason": "database_anomaly"}})
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		if s.clusterJoinPending.Load() {
			apiPrefix := "/api/v1"
			if s.Config != nil {
				apiPrefix = s.Config.APIBasePath()
			}
			path := r.URL.Path
			allowed := path == "/server/healthz" || path == "/server/healthz.json" || path == "/server/healthz.txt" || path == "/api/healthz" || path == apiPrefix+"/server/healthz" || path == apiPrefix+"/server/cluster/identity" || strings.HasPrefix(path, "/static/") || strings.HasSuffix(path, "/maintenance")
			if !allowed {
				maintenance := s.observeMaintenance("cluster_join")
				s.setMaintenanceHeaders(w, maintenance)
				writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "MAINTENANCE", "message": localizedHTTPMessage(r, http.StatusServiceUnavailable), "details": map[string]any{"reason": "cluster_join"}})
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			if s.startupReadOnlyFallback {
				next.ServeHTTP(w, r)
				return
			}
			path := r.URL.Path
			s.maintenanceMu.Lock()
			databaseUnavailable := s.maintenanceReason == "database_connection" && !s.maintenanceSince.IsZero()
			s.maintenanceMu.Unlock()
			maintenancePath := "/server/" + configuredAdminPath(s.Config) + "/maintenance"
			maintenancePage := path == maintenancePath
			if databaseUnavailable && path != "/server/healthz" && path != "/server/healthz.json" && path != "/server/healthz.txt" && path != "/api/healthz" && path != "/healthz" && path != "/healthz.json" && path != "/healthz.txt" && !strings.HasPrefix(path, "/static/") && !maintenancePage {
				maintenance := s.observeMaintenance("database_connection")
				s.setMaintenanceHeaders(w, maintenance)
				writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{
					"ok": false, "error": "MAINTENANCE", "message": localizedHTTPMessage(r, http.StatusServiceUnavailable),
					"details": map[string]any{"reason": maintenance.Reason, "self_healing": maintenance.SelfHealing.Enabled},
				})
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		checkCtx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		dbReady := databaseReady(checkCtx, s.Store)
		ready := false
		if dbReady {
			if usage, diskErr := diskUsagePercent(s.DataDir); diskErr == nil && usage < 100 && s.checkRequiredFilesystemWrites() == nil {
				ready = true
			}
		}
		cancel()
		if ready && !s.clusterJoinPending.Load() {
			s.observeMaintenance("")
			next.ServeHTTP(w, r)
			return
		}
		reason := "database_connection"
		if dbReady {
			reason = "filesystem_failure"
		}
		if s.clusterJoinPending.Load() {
			reason = "cluster_join"
		}
		maintenance := s.observeMaintenance(reason)
		s.setMaintenanceHeaders(w, maintenance)
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{
			"ok": false, "error": "MAINTENANCE", "message": localizedHTTPMessage(r, http.StatusServiceUnavailable),
			"details": map[string]any{"reason": maintenance.Reason, "self_healing": maintenance.SelfHealing.Enabled},
		})
	})
}

func (s *Server) maintenancePageAccess(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		checkCtx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		checker, ok := s.Store.(healthPinger)
		databaseAvailable := ok && checker.Ping(checkCtx) == nil
		cancel()
		if !databaseAvailable {
			request := r.WithContext(context.WithValue(r.Context(), maintenanceAccessContextKey{}, true))
			next.ServeHTTP(w, request)
			return
		}
		s.AdminHandler.RequireAuth(next).ServeHTTP(w, r)
	}
}

func (s *Server) setMaintenanceHeaders(w http.ResponseWriter, maintenance *healthMaintenance) {
	if maintenance == nil {
		return
	}
	seconds := int(s.maintenanceRetryInterval().Seconds())
	if seconds < 1 {
		seconds = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(seconds))
	w.Header().Set("X-Maintenance-Mode", "true")
	w.Header().Set("X-Maintenance-Reason", maintenance.Reason)
}

func (s *Server) startMaintenanceMonitor(parent context.Context) {
	s.maintenanceMonitor.Do(func() {
		ctx, cancel := context.WithCancel(parent)
		s.maintenanceCancel = cancel
		go func() {
			ticker := time.NewTicker(s.maintenanceRetryInterval())
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					s.maintenanceMu.Lock()
					active := !s.maintenanceSince.IsZero()
					if !active || s.maintenanceExhausted {
						s.maintenanceMu.Unlock()
						continue
					}
					limit := s.Config.Server.Maintenance.SelfHealing.MaxAttempts
					if limit > 0 && s.maintenanceAttempts >= limit {
						s.maintenanceExhausted = true
						s.maintenanceNextTry = time.Time{}
						shouldNotify := !s.maintenanceNotified
						s.maintenanceNotified = true
						attempts := s.maintenanceAttempts
						s.maintenanceMu.Unlock()
						s.recordMaintenanceExhausted(attempts, shouldNotify)
						continue
					}
					s.maintenanceAttempts++
					s.maintenanceLastTry = time.Now().UTC()
					s.maintenanceNextTry = s.maintenanceLastTry.Add(s.maintenanceRetryInterval())
					s.maintenanceMu.Unlock()
					checkCtx, checkCancel := context.WithTimeout(ctx, 10*time.Second)
					ready := false
					if s.attemptStartupRecovery(checkCtx) {
						checkCancel()
						go s.restartAfterStartupRecovery()
						return
					} else if s.startupReadOnlyFallback {
						checkCancel()
						s.finishMaintenanceAttempt()
						continue
					} else if s.maintenanceDatabaseReady(checkCtx) {
						usage, diskErr := diskUsagePercent(s.DataDir)
						filesystemErr := s.checkRequiredFilesystemWrites()
						if diskErr == nil && usage >= s.Config.Server.Maintenance.Cleanup.DiskThreshold || filesystemErr != nil {
							if cleanupErr := s.runMaintenanceCleanup(time.Now().UTC()); cleanupErr != nil && s.Logger != nil && s.Logger.Error != nil {
								s.Logger.Error.Printf("maintenance disk cleanup failed: %v", cleanupErr)
							}
							usage, diskErr = diskUsagePercent(s.DataDir)
						}
						if diskErr == nil && usage < 100 && s.checkRequiredFilesystemWrites() == nil {
							ready = true
						}
					}
					checkCancel()
					if ready {
						s.observeMaintenance("")
					} else {
						s.finishMaintenanceAttempt()
					}
				}
			}
		}()
	})
}

func retryMaintenanceOperation(ctx context.Context, attempt func(context.Context) error) error {
	if attempt == nil {
		return errors.New("maintenance recovery operation is unavailable")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var lastErr error
	for index := 0; index < 3; index++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		lastErr = attempt(ctx)
		if lastErr == nil {
			return nil
		}
		if index == 2 {
			break
		}
		timer := time.NewTimer(time.Duration(index+1) * 100 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	return lastErr
}

func (s *Server) maintenanceDatabaseReady(ctx context.Context) bool {
	err := retryMaintenanceOperation(ctx, func(checkCtx context.Context) error {
		if !databaseReady(checkCtx, s.Store) {
			return errors.New("database readiness probe failed")
		}
		s.maintenanceMu.Lock()
		anomaly := s.maintenanceReason == "database_anomaly"
		s.maintenanceMu.Unlock()
		if anomaly {
			checker, ok := s.Store.(store.DatabaseIntegrityChecker)
			if !ok {
				return errors.New("database integrity checker is unavailable")
			}
			return checker.CheckDatabaseIntegrity(checkCtx)
		}
		return nil
	})
	return err == nil
}

func (s *Server) finishMaintenanceAttempt() {
	s.maintenanceMu.Lock()
	if s.maintenanceSince.IsZero() || s.maintenanceExhausted {
		s.maintenanceMu.Unlock()
		return
	}
	limit := s.Config.Server.Maintenance.SelfHealing.MaxAttempts
	if limit <= 0 || s.maintenanceAttempts < limit {
		s.maintenanceMu.Unlock()
		return
	}
	s.maintenanceExhausted = true
	s.maintenanceNextTry = time.Time{}
	shouldNotify := !s.maintenanceNotified
	s.maintenanceNotified = true
	attempts := s.maintenanceAttempts
	s.maintenanceMu.Unlock()
	s.recordMaintenanceExhausted(attempts, shouldNotify)
}

func (s *Server) attemptStartupRecovery(ctx context.Context) bool {
	if s == nil || !s.startupReadOnlyFallback || s.startupRecovery == nil || s.updateRestart.Load() {
		return false
	}
	if err := retryMaintenanceOperation(ctx, s.startupRecovery); err != nil {
		if s.Logger != nil && s.Logger.Error != nil {
			s.Logger.Error.Printf("database recovery check failed; cached read-only service remains active")
		}
		return false
	}
	return s.updateRestart.CompareAndSwap(false, true)
}

func (s *Server) restartAfterStartupRecovery() {
	_, retryable, err := restartRecoveredServer(s)
	if err != nil && retryable {
		s.updateRestart.Store(false)
		if s.Logger != nil && s.Logger.Error != nil {
			s.Logger.Error.Printf("database recovered but normal server restart could not be launched; recovery will retry")
		}
		return
	}
	if err != nil {
		s.startupRestartFailed.Store(true)
	}
	close(s.startupRecoveryDone)
}

func (s *Server) recordMaintenanceExhausted(attempts int, notify bool) {
	s.maintenanceMu.Lock()
	reason := s.maintenanceReason
	s.maintenanceMu.Unlock()
	if s.Logger == nil || s.Logger.Audit == nil {
		if s.Logger != nil && s.Logger.Error != nil {
			s.Logger.Error.Printf("self-healing exhaustion audit is unavailable for %s after %d attempts", reason, attempts)
		}
	} else if err := s.Logger.AuditLogError("server.self_healing_exhausted", map[string]interface{}{"reason": reason, "attempts": attempts}); err != nil && s.Logger.Error != nil {
		s.Logger.Error.Printf("self-healing exhaustion audit failed for %s after %d attempts: %v", reason, attempts, err)
	}
	if s.Logger != nil && s.Logger.Error != nil {
		s.Logger.Error.Printf("self-healing exhausted for %s after %d attempts; operator action is required", reason, attempts)
	}
	if notify {
		if s.Config == nil || strings.TrimSpace(s.Config.Server.Contact.Admin.Email) == "" {
			if s.Logger != nil && s.Logger.Error != nil {
				s.Logger.Error.Printf("self-healing exhausted for %s; contact.admin.email is unavailable, so no operator email was sent", reason)
			}
			return
		}
		if s.EmailService == nil || !s.EmailService.Available() {
			if s.Logger != nil && s.Logger.Error != nil {
				s.Logger.Error.Printf("self-healing exhausted for %s; SMTP is unavailable, so no operator email was sent", reason)
			}
			return
		}
		s.notifyMaintenance("Server recovery requires operator action", "Infrastructure health could not be restored. Restart the service after resolving the cause.")
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	resp := s.cachedHealthResponse()
	statusCode := http.StatusOK
	if resp.Status != "degraded" {
		resp.DegradedReasons = nil
	}
	if resp.Status == "maintenance" {
		s.setMaintenanceHeaders(w, resp.Maintenance)
		statusCode = http.StatusServiceUnavailable
	}

	path := r.URL.Path
	accept := r.Header.Get("Accept")
	if len(path) > 5 && path[len(path)-5:] == ".json" {
		accept = "application/json"
	} else if len(path) > 4 && path[len(path)-4:] == ".txt" {
		accept = "text/plain"
	}
	if acceptsAPIContentType(accept, "text/plain") {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(statusCode)
		_, _ = fmt.Fprintf(w, "status: %s\n", resp.Status)
		if len(resp.DegradedReasons) > 0 {
			_, _ = fmt.Fprintf(w, "degraded_reasons: %s\n", strings.Join(resp.DegradedReasons, ", "))
		}
		_, _ = fmt.Fprintf(w, "version: %s\n", resp.Version)
		_, _ = fmt.Fprintf(w, "go_version: %s\n", resp.GoVersion)
		_, _ = fmt.Fprintf(w, "mode: %s\n", resp.Mode)
		_, _ = fmt.Fprintf(w, "uptime: %s\n", resp.Uptime)
		_, _ = fmt.Fprintf(w, "database: %s\n", resp.Checks.Database)
		_, _ = fmt.Fprintf(w, "cache: %s\n", resp.Checks.Cache)
		_, _ = fmt.Fprintf(w, "disk: %s\n", resp.Checks.Disk)
		_, _ = fmt.Fprintf(w, "scheduler: %s\n", resp.Checks.Scheduler)
		if resp.Checks.Tor != "" {
			_, _ = fmt.Fprintf(w, "tor: %s\n", resp.Checks.Tor)
		}
		_, _ = fmt.Fprintf(w, "features.i2p: %s", resp.Features.I2P.Status)
		if resp.Features.I2P.Hostname != "" {
			_, _ = fmt.Fprintf(w, " %s", resp.Features.I2P.Hostname)
		}
		_, _ = fmt.Fprintln(w)
		if resp.Checks.I2P != "" {
			_, _ = fmt.Fprintf(w, "i2p: %s\n", resp.Checks.I2P)
		}
		for _, line := range resp.Checks.TextLines() {
			_, _ = fmt.Fprintln(w, line)
		}

		return
	}
	if acceptsAPIContentType(accept, "application/json") || isAPIRequestPath(path, s.Config.APIBasePath()) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(statusCode)
		data, _ := json.MarshalIndent(resp, "", "  ")
		_, _ = w.Write(data)
		_, _ = w.Write([]byte("\n"))
		return
	}
	if statusCode != http.StatusOK {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(statusCode)
	}
	writeHealthPage(s, w, r, resp)
}

func (s *Server) refreshCacheHealth(parent context.Context) {
	if s.Cache == nil {
		return
	}
	now := time.Now()
	s.cacheHealthMu.Lock()
	if now.Before(s.cacheHealthNext) {
		s.cacheHealthMu.Unlock()
		return
	}
	s.cacheHealthNext = now.Add(15 * time.Second)
	s.cacheHealthMu.Unlock()
	ctx, cancel := context.WithTimeout(parent, time.Second)
	const probeKey = "healthz:probe"
	probeValue := make([]byte, 16)
	_, err := rand.Read(probeValue)
	if err == nil {
		err = s.Cache.Set(ctx, probeKey, hex.EncodeToString(probeValue), 10*time.Second)
	}
	if err == nil {
		var got string
		got, err = s.Cache.Get(ctx, probeKey)
		if err == nil && got != hex.EncodeToString(probeValue) {
			err = errors.New("cache health probe returned a different value")
		}
	}
	if deleteErr := s.Cache.Delete(ctx, probeKey); err == nil && deleteErr != nil {
		err = deleteErr
	}
	cancel()
	s.cacheHealthMu.Lock()
	previous := s.cacheHealthStatus
	if err != nil {
		s.cacheHealthStatus = "degraded"
	} else {
		s.cacheHealthStatus = "ok"
	}
	s.cacheHealthMu.Unlock()
	if err != nil && previous != "degraded" && s.Logger != nil && s.Logger.Error != nil {
		s.Logger.Error.Printf("cache backend unavailable; counters are using the in-process fallback")
	}
}

func (s *Server) handleAPIRoot(w http.ResponseWriter, r *http.Request) {
	s.handleAPIAutodiscover(w, r)
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	s.configMu.RLock()
	metricsEnabled, rootMetricsEnabled := s.Config.Server.Metrics.Enabled, s.Config.Server.Metrics.Root.Enabled
	s.configMu.RUnlock()
	if !metricsEnabled || (strings.HasPrefix(strings.TrimPrefix(r.URL.Path, requestPathPrefix(r)), "/metrics") && !rootMetricsEnabled) {
		http.NotFound(w, r)
		return
	}
	serviceName := chi.URLParam(r, "service")
	if serviceName == "" {
		trimmed := strings.Trim(strings.TrimSuffix(r.URL.Path, "/"), "/")
		parts := strings.Split(trimmed, "/")
		if len(parts) > 0 {
			last := parts[len(parts)-1]
			if last == "prometheus" || last == "grafana" || last == "loki" {
				serviceName = last
			}
		}
	}
	if serviceName == "" {
		serviceName = "prometheus"
	}
	s.serveMetricsService(w, r, serviceName)
}

func (s *Server) handleSwaggerSpec(w http.ResponseWriter, r *http.Request) {
	recorder := httptest.NewRecorder()
	swagger.SpecHandlerWithRoutesWhen(recorder, r, s.openapiRouteInventory(), s.routeConditionEnabled, BuildURL(r, s.Config.APIBasePath()))
	for name, values := range recorder.Header() {
		for _, value := range values {
			w.Header().Add(name, value)
		}
	}
	w.WriteHeader(recorder.Code)
	_, _ = w.Write(recorder.Body.Bytes())
}

func (s *Server) openapiRouteInventory() []swagger.Route {
	s.routeMu.RLock()
	registry := s.routeRegistry
	s.routeMu.RUnlock()
	if registry == nil {
		return nil
	}
	return registry.OpenAPIRoutesWhen(s.routeConditionEnabled)
}

// handleRobotsTxt serves robots.txt per PART 11
func (s *Server) handleRobotsTxt(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=300")
	_, _ = fmt.Fprint(w, renderRobotsTxt(s, r))
}

type sitemapURLSet struct {
	XMLName xml.Name     `xml:"urlset"`
	XMLNS   string       `xml:"xmlns,attr"`
	URLs    []sitemapURL `xml:"url"`
}

type sitemapURL struct {
	Loc      string  `xml:"loc"`
	Priority float64 `xml:"priority,omitempty"`
}

func (s *Server) handleSitemap(w http.ResponseWriter, r *http.Request) {
	paths := []struct {
		path     string
		priority float64
	}{}
	for _, page := range s.PageRegistry() {
		if page.SitemapPriority <= 0 || (page.Enabled != nil && !page.Enabled(s)) {
			continue
		}
		paths = append(paths, struct {
			path     string
			priority float64
		}{path: page.Path, priority: page.SitemapPriority})
	}
	set := sitemapURLSet{XMLNS: "http://www.sitemaps.org/schemas/sitemap/0.9", URLs: make([]sitemapURL, 0, len(paths))}
	s.configMu.RLock()
	robots := normalizedRobotsConfig(s.Config)
	s.configMu.RUnlock()
	for _, page := range paths {
		if !robotsAllowsPath(page.path, robots) {
			continue
		}
		set.URLs = append(set.URLs, sitemapURL{Loc: BuildURL(r, page.path), Priority: page.priority})
	}
	body, err := xml.Marshal(set)
	if err != nil {
		writeLocalizedHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	writeCachedXML(w, r, append([]byte(xml.Header), body...), "application/xml; charset=utf-8", s.startTime)
}

type atomFeed struct {
	XMLName xml.Name `xml:"http://www.w3.org/2005/Atom feed"`
	ID      string   `xml:"id"`
	Title   string   `xml:"title"`
	Updated string   `xml:"updated"`
	Link    atomLink `xml:"link"`
}

type atomLink struct {
	Href string `xml:"href,attr"`
	Rel  string `xml:"rel,attr,omitempty"`
}

type rssFeed struct {
	XMLName xml.Name   `xml:"rss"`
	Version string     `xml:"version,attr"`
	Channel rssChannel `xml:"channel"`
}

type rssChannel struct {
	Title       string `xml:"title"`
	Link        string `xml:"link"`
	Description string `xml:"description"`
}

func (s *Server) handleAtomFeed(w http.ResponseWriter, r *http.Request) {
	base := BuildURL(r, "/")
	updated := s.startTime
	if updated.IsZero() {
		updated = time.Now().UTC()
	}
	body, err := xml.Marshal(atomFeed{ID: base, Title: "CasSpeed", Updated: updated.UTC().Format(time.RFC3339), Link: atomLink{Href: base, Rel: "alternate"}})
	if err != nil {
		writeLocalizedHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	writeCachedXML(w, r, append([]byte(xml.Header), body...), "application/atom+xml; charset=utf-8", updated)
}

func (s *Server) handleRSSFeed(w http.ResponseWriter, r *http.Request) {
	base := BuildURL(r, "/")
	body, err := xml.Marshal(rssFeed{Version: "2.0", Channel: rssChannel{Title: "CasSpeed", Link: base, Description: "Public CasSpeed updates"}})
	if err != nil {
		writeLocalizedHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	writeCachedXML(w, r, append([]byte(xml.Header), body...), "application/rss+xml; charset=utf-8", s.startTime)
}

func writeCachedXML(w http.ResponseWriter, r *http.Request, body []byte, contentType string, lastModified time.Time) {
	hash := sha256.Sum256(body)
	etag := fmt.Sprintf("\"%x\"", hash[:])
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.Header().Set("ETag", etag)
	modified := lastModified.UTC().Truncate(time.Second)
	if modified.IsZero() {
		modified = time.Unix(0, 0).UTC()
	}
	w.Header().Set("Last-Modified", modified.Format(http.TimeFormat))
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	if since := r.Header.Get("If-Modified-Since"); since != "" {
		if parsed, err := http.ParseTime(since); err == nil && !modified.After(parsed) {
			w.WriteHeader(http.StatusNotModified)
			return
		}
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

// handleSecurityTxt serves security.txt per PART 11 (RFC 9116)
func (s *Server) handleSecurityTxt(w http.ResponseWriter, r *http.Request) {
	data := s.securityPageData(r)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=300")
	_, _ = fmt.Fprintf(w, "# CasSpeed security.txt (RFC 9116)\n")
	for _, contact := range data.Contacts {
		_, _ = fmt.Fprintf(w, "Contact: %s\n", contact.Value)
	}
	_, _ = fmt.Fprintf(w, "Expires: %s\n", data.Expires)
	if languages := s.securityTxtPreferredLanguages(r); languages != "" {
		_, _ = fmt.Fprintf(w, "Preferred-Languages: %s\n", languages)
	}
	_, _ = fmt.Fprintf(w, "Policy: %s\n", data.PolicyURL)
	if pgpURL, ok := data.PGP["url"].(string); ok && pgpURL != "" {
		_, _ = fmt.Fprintf(w, "Encryption: %s\n", pgpURL)
	}
}

// handleChangePassword directs authenticated users to password management and guests to recovery.
func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	location := "/server/auth/password/forgot"
	if cookie, err := r.Cookie("user_session"); s.Store != nil && err == nil && cookie.Value != "" {
		if session, err := s.Store.GetSession(r.Context(), cookie.Value); err == nil && session != nil && session.ExpiresAt.After(time.Now()) {
			location = "/users/security/password"
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, location, http.StatusFound)
}

func (s *Server) Start(address string, port int) error {
	addr := fmt.Sprintf("%s:%d", address, port)
	s.startSharedEncryptionKeyRotationSync()
	if s.clusterEncryptionKeySyncCancel != nil {
		defer s.clusterEncryptionKeySyncCancel()
	}
	s.probeEmailTransport()
	s.startMaintenanceMonitor(context.Background())
	s.logStartupKeyserverReconciliation(context.Background())
	if s.Scheduler != nil {
		s.Scheduler.Start()
	}
	s.refreshHealthSnapshot()

	s.HTTP = &http.Server{
		Addr:         addr,
		Handler:      http.HandlerFunc(s.serveCurrentRouter),
		ReadTimeout:  s.httpTimeouts().read,
		WriteTimeout: s.httpTimeouts().write,
		IdleTimeout:  s.httpTimeouts().idle,
	}

	s.printStartupBanner(port, 0)

	errChan := make(chan error, 1)
	go func() {
		errChan <- s.HTTP.ListenAndServe()
	}()
	s.startClusterAutomation(context.Background())

	signals := signalHandler.Notify(context.Background(), signalHandler.Handlers{
		ReopenLogs: func() {
			if err := s.ReopenLogFiles(); err != nil {
				log.Printf("log reopen failed: %v", err)
			}
		},
		DumpStatus: s.DumpStatus,
	})
	defer signals.Stop()

	select {
	case err := <-errChan:
		if err == http.ErrServerClosed && s.restartStarted.Load() && s.restartDone != nil {
			<-s.restartDone
		}
		if err == http.ErrServerClosed && s.adminRestart.Load() {
			return ErrAdminRestart
		}
		if err == http.ErrServerClosed && s.updateRestart.Load() {
			return ErrUpdateRestart
		}
		return err
	case <-signals.Context.Done():
		return s.Shutdown()
	}
}

func (s *Server) probeEmailTransport() {
	if s.EmailService == nil {
		return
	}
	if s.Config != nil && strings.TrimSpace(s.Config.Server.Notifications.Email.SMTP.Host) == "" {
		cfg := s.Config.Server.Notifications.Email
		service, host, port, err := email.Detect(emailConfig(cfg.SMTP, cfg.From, s.Config.Server.FQDN), smtpDetectionHosts(s.Config.Server.FQDN), []int{25, 465, 587})
		if err != nil {
			if s.Logger != nil && s.Logger.Error != nil {
				s.Logger.Error.Printf("WARN: no local SMTP server detected; email features are disabled: %v", err)
			}
			return
		}
		s.EmailService = service
		if s.Logger != nil && s.Logger.Server != nil {
			s.Logger.Server.Printf("SMTP auto-detected at %s", net.JoinHostPort(host, strconv.Itoa(port)))
		}
	} else if err := s.EmailService.Probe(); err != nil && s.Logger != nil && s.Logger.Error != nil {
		s.Logger.Error.Printf("WARN: SMTP handshake failed; email features are disabled: %v", err)
	}
	if s.ContactHandler != nil && s.EmailService != nil {
		service := s.EmailService
		s.ContactHandler.SetDelivery(func(_ string, to, replyTo, subject, body string) error {
			return service.SendMessage(to, replyTo, subject, body)
		})
	}
	if s.EmailService != nil && s.EmailService.Available() && s.EmailService.TLSVerificationSkipped() && s.Logger != nil && s.Logger.Server != nil {
		host, _ := s.EmailService.Endpoint()
		s.Logger.Server.Printf("SMTP host %s is a private address: TLS certificate verification skipped", host)
	}
}

func smtpDetectionHosts(fqdn string) []string {
	hosts := []string{"127.0.0.1", "172.17.0.1", defaultGatewayIPv4(), fqdn, firstPublicIPv4()}
	if strings.TrimSpace(fqdn) != "" {
		hosts = append(hosts, "mail."+fqdn, "smtp."+fqdn)
	}
	seen := make(map[string]struct{}, len(hosts))
	unique := hosts[:0]
	for _, host := range hosts {
		host = strings.TrimSpace(host)
		if host == "" {
			continue
		}
		if _, ok := seen[host]; ok {
			continue
		}
		seen[host] = struct{}{}
		unique = append(unique, host)
	}
	return unique
}

func defaultGatewayIPv4() string {
	contents, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return ""
	}
	for index, line := range strings.Split(string(contents), "\n") {
		if index == 0 {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 || fields[1] != "00000000" {
			continue
		}
		flags, err := strconv.ParseUint(fields[3], 16, 16)
		if err != nil || flags&1 == 0 {
			continue
		}
		gateway, err := strconv.ParseUint(fields[2], 16, 32)
		if err == nil {
			var octets [4]byte
			binary.LittleEndian.PutUint32(octets[:], uint32(gateway))
			return net.IP(octets[:]).String()
		}
	}
	return ""
}

func firstPublicIPv4() string {
	ipv4, _ := currentPublicIPAddresses()
	return ipv4
}

// SetStartupSetupToken provides the one-time setup credential to the startup banner.
func (s *Server) SetStartupSetupToken(token string) {
	if !isInteractiveTTY(os.Stdin, os.Stdout) {
		return
	}
	s.startupSetupToken = strings.TrimSpace(token)
}

func isInteractiveTTY(input, output *os.File) bool {
	if input == nil || output == nil {
		return false
	}
	return term.IsTerminal(int(input.Fd())) && term.IsTerminal(int(output.Fd()))
}

func (s *Server) printStartupBanner(httpPort, httpsPort int) {
	if !s.startupBannerPrinted.CompareAndSwap(false, true) {
		return
	}
	if s.Config != nil {
		outputprefs.SetSettings(outputprefs.Settings{Color: s.Config.Output.Color, Emoji: s.Config.Output.Emoji})
	}
	host := startupFQDN()
	var urls []string
	if host == "" {
		if s.Logger != nil && s.Logger.Error != nil {
			s.Logger.Error.Printf("WARN: unable to resolve startup FQDN; no startup URL will be shown")
		}
		bindHost := "::"
		if s.Config != nil && strings.TrimSpace(s.Config.Server.Address) != "" {
			bindHost = strings.Trim(strings.TrimSpace(s.Config.Server.Address), "[]")
		}
		for _, port := range []int{httpPort, httpsPort} {
			if port > 0 {
				urls = append(urls, net.JoinHostPort(bindHost, strconv.Itoa(port)))
			}
		}
	} else {
		baseURL := "/"
		if s.Config != nil && validBasePath(s.Config.Server.BaseURL) {
			baseURL = s.Config.Server.BaseURL
		}
		urls = startupDisplayURLs(host, httpPort, httpsPort, baseURL)
	}
	setupURL := startupSetupURL(urls, s.Config, s.startupSetupToken)
	serverbanner.PrintServerStartupBanner(serverbanner.ServerBannerInfo{
		AppName: "CasSpeed", Version: s.version, AppMode: s.Mode.GetAppModeString(),
		StartupDatetime: s.startupDatetime(), URLs: urls,
		OnionAddress: s.currentTorState().Hostname, I2PAddress: s.exposedI2PAddress(),
		SMTPAddress: s.startupSMTPAddress(), SetupToken: s.startupSetupToken, SetupURL: setupURL,
		ForceColor: s.Config.Runtime.ForceColor, Lang: s.Config.Language,
	})
}

func startupDisplayURLs(host string, httpPort, httpsPort int, baseURL string) []string {
	if strings.TrimSpace(host) == "" {
		return nil
	}
	if !validBasePath(baseURL) {
		baseURL = "/"
	}
	protoPorts := make([]struct {
		proto string
		port  int
	}, 0, 2)
	if httpPort > 0 {
		protoPorts = append(protoPorts, struct {
			proto string
			port  int
		}{"http", httpPort})
	}
	if httpsPort > 0 {
		protoPorts = append(protoPorts, struct {
			proto string
			port  int
		}{"https", httpsPort})
	}
	if len(protoPorts) == 0 {
		protoPorts = append(protoPorts, struct {
			proto string
			port  int
		}{"http", 80})
	}
	addresses := make([]string, 0, len(protoPorts))
	for _, listener := range protoPorts {
		hostPart := host
		if net.ParseIP(strings.Trim(host, "[]")) != nil && strings.Contains(host, ":") {
			hostPart = "[" + strings.Trim(host, "[]") + "]"
		}
		address := listener.proto + "://" + hostPart
		if listener.proto == "http" && listener.port != 80 || listener.proto == "https" && listener.port != 443 {
			address += ":" + strconv.Itoa(listener.port)
		}
		if baseURL != "/" {
			address += strings.TrimRight(baseURL, "/")
		}
		addresses = append(addresses, address)
	}
	return addresses
}

func startupSetupURL(urls []string, cfg *config.Config, token string) string {
	if strings.TrimSpace(token) == "" || len(urls) == 0 {
		return ""
	}
	base, err := url.Parse(urls[0])
	if err != nil || base.Scheme == "" || base.Host == "" {
		return ""
	}
	basePath, adminPath := "/", "administration"
	if cfg != nil {
		if validBasePath(cfg.Server.BaseURL) {
			basePath = cfg.Server.BaseURL
		}
		if configured := strings.TrimSpace(cfg.Server.AdminPath); configured != "" {
			adminPath = configured
		}
	}
	path := strings.TrimRight(basePath, "/") + "/server/" + adminPath + "/setup"
	return (&url.URL{Scheme: base.Scheme, Host: base.Host, Path: path}).String()
}

func startupFQDN() string {
	for _, candidate := range append(requestDomains(), mustHostname(), os.Getenv("HOSTNAME"), firstPublicIP()) {
		candidate = strings.TrimSpace(candidate)
		candidate = strings.TrimPrefix(candidate, "*.")
		if host, _, ok := parseRequestHost(candidate); ok && !strings.EqualFold(host, "localhost") && !isDevTLD(host, "casspeed") {
			return host
		}
	}
	return ""
}

func isDevTLD(host, projectName string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	projectName = strings.ToLower(strings.TrimSpace(projectName))
	if projectName != "" && (host == projectName || strings.HasSuffix(host, "."+projectName)) {
		return true
	}
	for _, suffix := range []string{".local", ".test", ".example", ".invalid", ".localhost", ".lan", ".internal", ".home", ".localdomain", ".home.arpa", ".intranet", ".corp", ".private"} {
		if strings.HasSuffix(host, suffix) {
			return true
		}
	}
	return false
}

func (s *Server) startupDatetime() string {
	language := "en"
	if s != nil {
		s.configMu.RLock()
		if s.Config != nil && strings.TrimSpace(s.Config.Server.I18n.DefaultLanguage) != "" {
			language = s.Config.Server.I18n.DefaultLanguage
		}
		s.configMu.RUnlock()
	}
	return i18n.FormatTimeInZone(time.Now(), language, serverTimeZone())
}

func (s *Server) startupSMTPAddress() string {
	if s != nil && s.EmailService != nil && s.EmailService.Available() {
		host, port := s.EmailService.Endpoint()
		return net.JoinHostPort(host, strconv.Itoa(port))
	}
	if s == nil {
		return ""
	}
	cfg := s.Config
	if cfg == nil || strings.TrimSpace(cfg.Server.Notifications.Email.SMTP.Host) == "" {
		return ""
	}
	smtp := cfg.Server.Notifications.Email.SMTP
	port := smtp.Port
	if port == 0 {
		port = 587
	}
	return net.JoinHostPort(smtp.Host, strconv.Itoa(port))
}

func listenerPort(address net.Addr) int {
	if address == nil {
		return 0
	}
	_, value, err := net.SplitHostPort(address.String())
	if err != nil {
		return 0
	}
	port, err := strconv.Atoi(value)
	if err != nil || port < 0 || port > 65535 {
		return 0
	}
	return port
}

// Serve runs the HTTP server on an injected listener until the context is
// canceled or the listener exits. The ready channel closes after serving starts.
func (s *Server) Serve(ctx context.Context, listener net.Listener, ready chan<- struct{}) error {
	return s.ServeListeners(ctx, listener, nil, ready)
}

// ServeListeners serves the HTTP listener and, when configured, its HTTPS pair.
func (s *Server) ServeListeners(ctx context.Context, listener, httpsListener net.Listener, ready chan<- struct{}) error {
	if listener == nil && httpsListener == nil {
		return fmt.Errorf("at least one HTTP or HTTPS listener is required")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if config.IsClusterRemoved(s.ConfigPath) {
		s.clusterRemoved.Store(true)
	}
	s.probeEmailTransport()
	s.startMaintenanceMonitor(ctx)
	if !s.maintenanceOnly {
		if err := s.startOverlayManagers(); err != nil {
			return err
		}
		s.logStartupKeyserverReconciliation(ctx)
	}
	if s.Scheduler != nil {
		s.Scheduler.Start()
	}
	s.refreshHealthSnapshot()
	httpPort, httpsPort := 0, 0
	if listener != nil {
		httpPort = listenerPort(listener.Addr())
	}
	if httpsListener != nil {
		httpsPort = listenerPort(httpsListener.Addr())
	}
	s.printStartupBanner(httpPort, httpsPort)
	s.startListenerGeneration(listener, httpsListener, s.httpTimeouts())
	if ready != nil {
		close(ready)
	}
	s.startClusterAutomation(ctx)
	state := s.listenerState
	for {
		select {
		case event := <-state.events:
			state.mu.RLock()
			current := state.active != nil && state.active.id == event.id
			state.mu.RUnlock()
			if !current {
				continue
			}
			if errors.Is(event.err, http.ErrServerClosed) {
				if s.updateRestart.Load() {
					if s.startupReadOnlyFallback {
						return ErrDatabaseRecoveryRestart
					}
					return ErrUpdateRestart
				}
				continue
			}
			_ = s.closeListenerState(context.Background())
			return event.err
		case <-ctx.Done():
			return s.Shutdown()
		case <-s.startupRecoveryDone:
			if s.startupRestartFailed.Load() {
				return ErrDatabaseRecoveryRestart
			}
			return nil
		}
	}
}

func (s *Server) startOverlayManagers() error {
	s.overlayStart.Do(func() {
		configDir := filepath.Dir(s.ConfigPath)
		if err := s.startI2PManager(configDir, s.DataDir, s.LogDir, s.Config.Server.I2P); err != nil {
			s.overlayStartErr = fmt.Errorf("starting I2P manager: %w", err)
			return
		}
		if err := s.startTorManager(configDir, s.DataDir, s.LogDir, s.Config.Server.Tor); err != nil {
			s.overlayStartErr = fmt.Errorf("starting Tor manager: %w", err)
		}
	})
	return s.overlayStartErr
}

func (s *Server) Shutdown() error {
	s.shutdownStarted.Store(true)
	s.manualBackupMu.Lock()
	s.manualBackupShuttingDown = true
	backupDone := s.manualBackupDone
	s.manualBackupMu.Unlock()
	if s.clusterEncryptionKeySyncCancel != nil {
		s.clusterEncryptionKeySyncCancel()
	}
	if s.maintenanceCancel != nil {
		s.maintenanceCancel()
	}
	if os.Getenv("NO_COLOR") == "" {
		fmt.Println("\n🛑 Shutting down gracefully...")
	} else {
		fmt.Println("\nShutting down gracefully...")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if backupDone != nil {
		select {
		case <-backupDone:
		case <-ctx.Done():
			if s.Logger != nil && s.Logger.Error != nil {
				s.Logger.Error.Printf("manual backup exceeded shutdown deadline; waiting before closing shared stores")
			}
			<-backupDone
			cancel()
			ctx, cancel = context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
		}
	}
	if s.rateFlushCancel != nil {
		s.rateFlushCancel()
		if s.rateFlushDone != nil {
			select {
			case <-s.rateFlushDone:
			case <-ctx.Done():
				return fmt.Errorf("rate-counter flusher did not stop before shutdown deadline: %w", ctx.Err())
			}
		}
	}
	if s.Logger != nil {
		defer func() { _ = s.Logger.Close(ctx) }()
	}
	defer func() {
		if s.ldapPools != nil {
			if err := s.ldapPools.Close(); err != nil && s.Logger != nil && s.Logger.Error != nil {
				s.Logger.Error.Printf("LDAP pool shutdown failed: %v", err)
			}
		}
	}()
	s.overlayMu.RLock()
	i2pManager, i2pHTTP := s.i2pManager, s.i2pHTTP
	torManager, torHTTP := s.torManager, s.torHTTP
	s.overlayMu.RUnlock()
	if i2pManager != nil {
		if err := i2pManager.Close(); err != nil && s.Logger != nil && s.Logger.Error != nil {
			s.Logger.Error.Printf("I2P shutdown failed: %v", err)
		}
	}
	if i2pHTTP != nil {
		if err := i2pHTTP.Shutdown(ctx); err != nil && s.Logger != nil && s.Logger.Error != nil {
			s.Logger.Error.Printf("I2P HTTP shutdown failed: %v", err)
		}
	}
	if torManager != nil {
		if err := torManager.Close(); err != nil && s.Logger != nil && s.Logger.Error != nil {
			s.Logger.Error.Printf("Tor shutdown failed: %v", err)
		}
	}
	s.overlayMu.RLock()
	torVanity := s.torVanity
	s.overlayMu.RUnlock()
	if torVanity != nil {
		torVanity.Close()
	}
	if torHTTP != nil {
		if err := torHTTP.Shutdown(ctx); err != nil && s.Logger != nil && s.Logger.Error != nil {
			s.Logger.Error.Printf("Tor HTTP shutdown failed: %v", err)
		}
	}

	s.listenerMu.Lock()
	hasListenerState := s.listenerState != nil
	s.listenerMu.Unlock()
	if hasListenerState {
		if err := s.closeListenerState(ctx); err != nil {
			return fmt.Errorf("HTTP listener shutdown failed: %w", err)
		}
	} else {
		if s.HTTPS != nil {
			if err := s.HTTPS.Shutdown(ctx); err != nil {
				return fmt.Errorf("HTTPS server shutdown failed: %w", err)
			}
		}
		if s.HTTP != nil {
			if err := s.HTTP.Shutdown(ctx); err != nil {
				return fmt.Errorf("server shutdown failed: %w", err)
			}
		}
	}
	if s.Scheduler != nil {
		s.Scheduler.Stop()
	}
	if s.GeoIP != nil {
		s.GeoIP.Close()
	}
	if err := s.flushRateCounters(context.Background()); err != nil && s.Logger != nil && s.Logger.Error != nil {
		s.Logger.Error.Printf("unable to persist rate-limit counters during shutdown: %v", err)
	}
	if s.Store != nil {
		if err := s.Store.Close(); err != nil {
			return fmt.Errorf("store shutdown failed: %w", err)
		}
	}
	if s.SchedulerStore != nil {
		if err := s.SchedulerStore.Close(); err != nil {
			return fmt.Errorf("scheduler store shutdown failed: %w", err)
		}
	}
	if s.Cache != nil {
		if err := s.Cache.Close(); err != nil {
			return fmt.Errorf("cache shutdown failed: %w", err)
		}
	}

	if os.Getenv("NO_COLOR") == "" {
		fmt.Println("✅ Server stopped")
	} else {
		fmt.Println("Server stopped")
	}
	return nil
}

func padAddr(addr string) string {
	needed := 60 - len("🌐 HTTP   http://") - len(addr)
	if needed < 0 {
		needed = 0
	}
	return fmt.Sprintf("%*s", needed, "")
}

func padTime() string {
	ts := i18n.FormatTimeInZone(time.Now(), "en", serverTimeZone())
	needed := 60 - len("✅ Server started on ") - len(ts)
	if needed < 0 {
		needed = 0
	}
	return fmt.Sprintf("%*s", needed, "")
}

func (s *Server) rateLimitMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.clusterRemoved.Load() {
			adminPath := configuredAdminPath(s.Config)
			path := r.URL.Path
			clusterRecoveryRoute := path == "/server/"+adminPath+"/nodes/add" || path == "/server/"+adminPath+"/nodes/add/join" || path == "/server/"+adminPath+"/nodes/add/api-key"
			if clusterRecoveryRoute || path == "/server/healthz" || path == "/server/healthz.json" || path == "/server/healthz.txt" || path == "/api/healthz" || strings.HasSuffix(path, "/maintenance") || strings.HasPrefix(path, "/static/") || strings.HasSuffix(path, "/server/cluster/identity") {
				next.ServeHTTP(w, r)
				return
			}
			w.Header().Set("Retry-After", "60")
			writeLocalizedHTTPError(w, r, http.StatusServiceUnavailable)
			return
		}
		if isStrictTokenAction(r) && s.UserHandler != nil {
			if userID := s.UserHandler.CurrentUserID(r); userID != "" {
				r = requestWithStrictRateOwner(r, "user:"+userID)
			}
		}
		if IsAllowlisted(r.Context()) {
			next.ServeHTTP(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			if tokenHash := s.recordAPIRateAbuse(r); tokenHash != "" {
				if retry := s.apiThreatThrottleRetry(tokenHash, time.Now().UTC()); retry > 0 {
					s.writeRateLimited(w, r, retry)
					return
				}
			}
		}
		if r.Method == http.MethodPost && isLoginAttemptPath(r.URL.Path) {
			if retry := s.loginThreatThrottleRetry(peerIP(r.RemoteAddr), time.Now().UTC()); retry > 0 {
				s.recordFailedLogin(r, loginAttemptIdentifier(r))
				s.writeRateLimited(w, r, retry)
				return
			}
		}
		if locked, retry := s.authFailureLockedOut(r); locked {
			if r.Method == http.MethodPost && isLoginAttemptPath(r.URL.Path) {
				s.recordFailedLogin(r, loginAttemptIdentifier(r))
			}
			s.writeRateLimited(w, r, retry)
			return
		}
		if allowed, retryAfter := s.allowConfiguredRequest(r); !allowed {
			if r.Method == http.MethodPost && isLoginAttemptPath(r.URL.Path) {
				s.recordFailedLogin(r, loginAttemptIdentifier(r))
			}
			s.writeRateLimited(w, r, retryAfter)
			return
		}
		isTestStart := r.Method == http.MethodPost && (r.URL.Path == "/api/v1/speed-tests" || r.URL.Path == "/speed-tests")
		isTestStatus := r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/v1/speed-tests/") && strings.HasSuffix(r.URL.Path, "/status")
		if !isTestStart && !isTestStatus {
			next.ServeHTTP(w, r)
			return
		}

		clientIP := requestRateIdentity(r)
		if s.Cache != nil {
			cacheKey := sha256.Sum256([]byte(clientIP))
			ctx, cancel := context.WithTimeout(r.Context(), 500*time.Millisecond)
			defer cancel()
			cacheUsed := false
			cacheAttempted := false
			if isTestStart && s.Config.Test.MinInterval > 0 {
				cacheAttempted = true
				window := time.Duration(s.Config.Test.MinInterval) * time.Second
				count, err := s.Cache.Increment(ctx, "speedtest:start:"+hex.EncodeToString(cacheKey[:]), window)
				if err == nil {
					cacheUsed = true
					cancel()
					if count > 1 {
						s.recordIPOffense(r, "speed test interval exceeded")
						w.Header().Set("Retry-After", fmt.Sprintf("%d", s.Config.Test.MinInterval))
						writeLocalizedHTTPError(w, r, http.StatusTooManyRequests)
						return
					}
				}
			}
			if isTestStatus && !cacheUsed {
				cacheAttempted = true
				ttl := time.Duration(s.Config.Test.Timeout+30) * time.Second
				count, err := s.Cache.Increment(ctx, "speedtest:active:"+hex.EncodeToString(cacheKey[:]), ttl)
				if err == nil {
					cacheUsed = true
					cancel()
					if count > int64(s.Config.Test.MaxConcurrent) {
						s.recordIPOffense(r, "too many concurrent speed tests")
						cleanupCtx, cleanupCancel := context.WithTimeout(r.Context(), 500*time.Millisecond)
						if _, decrementErr := s.Cache.Decrement(cleanupCtx, "speedtest:active:"+hex.EncodeToString(cacheKey[:])); decrementErr != nil {
							s.markCacheDegraded()
						}
						cleanupCancel()
						w.Header().Set("Retry-After", "60")
						writeLocalizedHTTPError(w, r, http.StatusTooManyRequests)
						return
					}
					defer func() {
						decrementCtx, decrementCancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
						defer decrementCancel()
						if _, decrementErr := s.Cache.Decrement(decrementCtx, "speedtest:active:"+hex.EncodeToString(cacheKey[:])); decrementErr != nil {
							s.markCacheDegraded()
						}
					}()
				}
			}
			if !cacheUsed {
				cancel()
				if cacheAttempted {
					s.markCacheDegraded()
				}
			} else {
				s.cacheHealthMu.Lock()
				s.cacheHealthStatus = "ok"
				s.cacheHealthMu.Unlock()
				next.ServeHTTP(w, r)
				return
			}
		}

		s.ipMutex.Lock()
		limit, exists := s.ipTestCount[clientIP]
		if !exists {
			limit = &ipRateLimit{activeTests: 0, lastTest: time.Time{}}
			s.ipTestCount[clientIP] = limit
		}

		if isTestStatus && limit.activeTests >= s.Config.Test.MaxConcurrent {
			s.ipMutex.Unlock()
			s.recordIPOffense(r, "too many concurrent speed tests")
			w.Header().Set("Retry-After", "60")
			writeLocalizedHTTPError(w, r, http.StatusTooManyRequests)
			return
		}

		secondsSinceLastTest := time.Since(limit.lastTest).Seconds()
		if isTestStart && !limit.lastTest.IsZero() && secondsSinceLastTest < float64(s.Config.Test.MinInterval) {
			retryAfter := int(float64(s.Config.Test.MinInterval) - secondsSinceLastTest)
			s.ipMutex.Unlock()
			s.recordIPOffense(r, "speed test interval exceeded")
			w.Header().Set("Retry-After", fmt.Sprintf("%d", retryAfter))
			writeLocalizedHTTPError(w, r, http.StatusTooManyRequests)
			return
		}

		if isTestStatus {
			limit.activeTests++
		} else {
			limit.lastTest = time.Now()
		}
		s.ipMutex.Unlock()

		if isTestStatus {
			defer func() {
				s.ipMutex.Lock()
				if l, ok := s.ipTestCount[clientIP]; ok {
					l.activeTests--
				}
				s.ipMutex.Unlock()
			}()
		}

		next.ServeHTTP(w, r)
	})
}

func writeRateLimited(w http.ResponseWriter, r *http.Request, retryAfter int) {
	if retryAfter < 1 {
		retryAfter = 1
	}
	w.Header().Set("Retry-After", fmt.Sprintf("%d", retryAfter))
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusTooManyRequests)
	writeUserJSON(w, http.StatusTooManyRequests, map[string]any{"ok": false, "error": "RATE_LIMITED", "message": localizedHTTPMessage(r, http.StatusTooManyRequests)})
}

func (s *Server) allowConfiguredRequest(r *http.Request) (bool, int) {
	limits := s.Config.Server.RateLimit
	path := r.URL.Path
	class := "write"
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		class = "read"
	}
	configured := limits.Write
	if class == "read" {
		configured = limits.Read
	}
	if strings.HasPrefix(path, "/server/healthz") || strings.HasPrefix(path, "/api/healthz") || path == "/healthz" || path == "/api/v1/health" || path == "/api/v1/status" {
		class = "health"
		configured = limits.Health
	}
	if isStrictTokenAction(r) || (r.Method == http.MethodGet || r.Method == http.MethodHead) && (path == "/api/v1/users/tokens/reveal" || path == "/api/v1/users/tokens/rotate" || path == "/api/v1/users/tokens/restore") {
		if allowed, retry := s.allowRateClass(r, "strict", limits.Strict); !allowed {
			return false, retry
		}
	}
	if extra := authEndpointLimit(path, limits.Auth); extra != nil {
		if allowed, retry := s.allowRateClass(r, "auth:"+path, *extra); !allowed {
			return false, retry
		}
	}
	if allowed, retry := s.allowRateClass(r, class, configured); !allowed {
		return false, retry
	}
	if limits.GlobalBurst > 0 {
		return s.allowRateClass(r, "global", config.RateWindowLimit{Requests: limits.GlobalBurst, Window: 60})
	}
	return true, 0
}

func isStrictTokenAction(r *http.Request) bool {
	if strings.HasPrefix(r.URL.Path, "/api/v1/users/tokens") {
		return r.Method == http.MethodPost || r.Method == http.MethodDelete
	}
	if r.URL.Path == "/users/tokens" || strings.HasPrefix(r.URL.Path, "/users/tokens/") {
		return r.Method == http.MethodPost
	}
	return false
}

func authEndpointLimit(path string, limits config.AuthRateLimits) *config.RateWindowLimit {
	if strings.Contains(path, "login") {
		return &limits.Login
	}
	if strings.Contains(path, "password-reset") || strings.Contains(path, "password/reset") || strings.Contains(path, "password/forgot") {
		return &limits.PasswordReset
	}
	if strings.Contains(path, "register") || strings.Contains(path, "signup") {
		return &limits.Registration
	}
	return nil
}

func (s *Server) allowRateClass(r *http.Request, class string, limit config.RateWindowLimit) (bool, int) {
	if limit.Requests <= 0 || limit.Window <= 0 {
		return true, 0
	}
	identity := requestRateIdentity(r)
	if class == "strict" {
		if owner, ok := r.Context().Value(strictRateOwnerContextKey{}).(string); ok && owner != "" {
			identity = "owner:" + owner
		}
	}
	if token, ok := r.Context().Value(apiTokenContextKey{}).(apiTokenIdentity); ok && token.ID != "" {
		identity = "token:" + token.ID
		if class == "strict" && token.Owner != "" && r.Context().Value(strictRateOwnerContextKey{}) == nil {
			identity = "owner:" + token.Owner
		}
	} else if strings.HasPrefix(r.URL.Path, "/api/v1/") {
		if bearer := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "); bearer != r.Header.Get("Authorization") && bearer != "" {
			if _, tokenIdentity, valid := s.validateBearerToken(r.Context(), bearer); valid {
				identity = "token:" + tokenIdentity.ID
				if class == "strict" && tokenIdentity.Owner != "" {
					identity = "owner:" + tokenIdentity.Owner
				}
			}
		}
	}
	if strings.HasPrefix(class, "auth:") {
		if err := r.ParseForm(); err == nil {
			identifier := strings.ToLower(strings.TrimSpace(r.FormValue("username")))
			if identifier == "" {
				identifier = strings.ToLower(strings.TrimSpace(r.FormValue("email")))
			}
			if identifier != "" {
				digest := sha256.Sum256([]byte(identifier))
				identity += ":identifier:" + hex.EncodeToString(digest[:])
			}
		}
	}
	key := "rate:" + class + ":" + identity
	window := time.Duration(limit.Window) * time.Second
	ctx, cancel := context.WithTimeout(r.Context(), 500*time.Millisecond)
	defer cancel()
	if s.Cache != nil && (s.Config.Server.Cache.Type == "redis" || s.Config.Server.Cache.Type == "valkey") {
		allowed, retry, err := s.Cache.Allow(ctx, key, limit.Requests, window)
		if err == nil {
			s.cacheHealthMu.Lock()
			s.cacheHealthStatus = "ok"
			s.cacheHealthMu.Unlock()
			if allowed {
				return true, 0
			}
			return false, retry
		}
		s.markCacheDegraded()
	}
	return s.allowFallbackRate(key, limit, time.Now())
}

func requestWithStrictRateOwner(r *http.Request, owner string) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), strictRateOwnerContextKey{}, owner))
}

func (s *Server) authFailureKey(r *http.Request) string {
	return "rate:auth_failures:" + requestRateIdentity(r)
}

func (s *Server) recordFailedAuthentication(r *http.Request) {
	limit := s.Config.Server.RateLimit.AuthFailures
	if limit.Requests <= 0 || limit.Window <= 0 {
		return
	}
	key := s.authFailureKey(r)
	window := time.Duration(limit.Window) * time.Second
	if s.Cache != nil && (s.Config.Server.Cache.Type == "redis" || s.Config.Server.Cache.Type == "valkey") {
		ctx, cancel := context.WithTimeout(r.Context(), 500*time.Millisecond)
		_, _, err := s.Cache.Allow(ctx, key, int(^uint(0)>>1), window)
		cancel()
		if err == nil {
			return
		}
		s.markCacheDegraded()
	}
	_, _ = s.allowFallbackRate(key, config.RateWindowLimit{Requests: int(^uint(0) >> 1), Window: limit.Window}, time.Now())
}

func (s *Server) authFailureLockedOut(r *http.Request) (bool, int) {
	limit := s.Config.Server.RateLimit.AuthFailures
	if limit.Requests <= 0 || limit.Window <= 0 {
		return false, 0
	}
	key := s.authFailureKey(r)
	window := time.Duration(limit.Window) * time.Second
	if s.Cache != nil && (s.Config.Server.Cache.Type == "redis" || s.Config.Server.Cache.Type == "valkey") {
		ctx, cancel := context.WithTimeout(r.Context(), 500*time.Millisecond)
		count, err := s.Cache.Count(ctx, key, window)
		if err == nil {
			if count < limit.Requests {
				cancel()
				return false, 0
			}
			retry, waitErr := s.Cache.RetryAfter(ctx, key, window)
			cancel()
			if waitErr != nil {
				return true, limit.Window
			}
			return true, retry
		}
		cancel()
		s.markCacheDegraded()
	}
	s.ipMutex.RLock()
	events := append([]time.Time(nil), s.fallbackRates[key]...)
	s.ipMutex.RUnlock()
	cutoff := time.Now().Add(-window)
	count := 0
	for _, event := range events {
		if event.After(cutoff) {
			count++
		}
	}
	if count < limit.Requests {
		return false, 0
	}
	oldest := time.Time{}
	for _, event := range events {
		if event.After(cutoff) && (oldest.IsZero() || event.Before(oldest)) {
			oldest = event
		}
	}
	retry := int(time.Until(oldest.Add(window)).Seconds())
	if retry < 1 {
		retry = 1
	}
	return true, retry
}

func (s *Server) allowFallbackRate(key string, limit config.RateWindowLimit, now time.Time) (bool, int) {
	window := time.Duration(limit.Window) * time.Second
	cutoff := now.Add(-window)
	s.ipMutex.Lock()
	if s.fallbackRates == nil {
		s.fallbackRates = make(map[string][]time.Time)
	}
	prior := s.fallbackRates[key]
	active := prior[:0]
	for _, stamp := range prior {
		if stamp.After(cutoff) {
			active = append(active, stamp)
		}
	}
	if len(active) >= limit.Requests {
		s.fallbackRates[key] = active
		retry := int(time.Until(active[0].Add(window)).Seconds())
		if retry < 1 {
			retry = 1
		}
		s.ipMutex.Unlock()
		return false, retry
	}
	s.fallbackRates[key] = append(active, now)
	s.ipMutex.Unlock()
	return true, 0
}

func (s *Server) startRateCounterFlusher() {
	ctx, cancel := context.WithCancel(context.Background())
	s.rateFlushCancel = cancel
	s.rateFlushDone = make(chan struct{})
	go func() {
		defer close(s.rateFlushDone)
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if err := s.flushRateCounters(ctx); err != nil && s.Logger != nil && s.Logger.Error != nil {
					s.Logger.Error.Printf("unable to flush background hot counters: %v", err)
				}
			}
		}
	}()
}

func (s *Server) flushRateCounters(ctx context.Context) error {
	s.rateFlushMu.Lock()
	defer s.rateFlushMu.Unlock()
	s.ipMutex.RLock()
	snapshot := make(map[string][]time.Time, len(s.fallbackRates))
	for key, events := range s.fallbackRates {
		for _, event := range events {
			if event.After(time.Now().Add(-time.Hour)) {
				snapshot[key] = append(snapshot[key], event)
			}
		}
	}
	s.ipMutex.RUnlock()
	if storeCounters, ok := s.Store.(store.RateCounterStore); ok {
		if err := storeCounters.SaveRateCounters(ctx, snapshot); err != nil {
			return err
		}
	}
	if counters, ok := s.Store.(interface{ FlushHotCounters(context.Context) error }); ok {
		return counters.FlushHotCounters(ctx)
	}
	return nil
}

func pruneRateCounterSnapshot(counters map[string][]time.Time, cutoff time.Time) map[string][]time.Time {
	pruned := make(map[string][]time.Time, len(counters))
	for key, events := range counters {
		for _, event := range events {
			if event.After(cutoff) {
				pruned[key] = append(pruned[key], event)
			}
		}
	}
	return pruned
}

func (s *Server) markCacheDegraded() {
	s.cacheHealthMu.Lock()
	wasHealthy := s.cacheHealthStatus == "ok"
	s.cacheHealthStatus = "degraded"
	s.cacheHealthMu.Unlock()
	if wasHealthy && s.Logger != nil && s.Logger.Error != nil {
		s.Logger.Error.Printf("cache backend unavailable; counters are using the in-process fallback")
	}
}

// securityHeaders adds security headers per PART 11 specification
func securityHeaders(servers ...*Server) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Required security headers (PART 11 - NON-NEGOTIABLE)
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("X-Frame-Options", "SAMEORIGIN")
			w.Header().Set("X-XSS-Protection", "1; mode=block")
			w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
			connectSources := "'self'"
			resolvedURL, err := url.Parse(buildRequestURL(r, "/"))
			isHTTPS := err == nil && resolvedURL.Scheme == "https"
			if err == nil && resolvedURL.Host != "" {
				connectSources += " ws://" + resolvedURL.Host + " wss://" + resolvedURL.Host
			}
			if len(servers) > 0 && servers[0] != nil {
				for _, origin := range servers[0].corsOriginSources() {
					connectSources += " " + origin
					if strings.HasPrefix(origin, "https://") {
						connectSources += " wss://" + strings.TrimPrefix(origin, "https://")
					} else if strings.HasPrefix(origin, "http://") {
						connectSources += " ws://" + strings.TrimPrefix(origin, "http://")
					}
				}
			}
			scriptSources := "'self'"
			imageSources := "'self' data: blob: https:"
			frameSources := "'self'"
			if len(servers) > 0 && servers[0] != nil && servers[0].trackingAllowed(r) {
				provider := configuredTracking(servers[0].Config.Server.Tracking)
				if provider.scriptHost != "" {
					scriptSources += " " + provider.scriptHost
				}
				if provider.connectHost != "" {
					connectSources += " " + provider.connectHost
				}
				if provider.imageHost != "" {
					imageSources += " " + provider.imageHost
				}
			}
			if len(servers) > 0 && servers[0] != nil && servers[0].ContactHandler != nil && (r.URL.Path == "/server/contact" || r.URL.Path == "/api/v1/server/contact") {
				switch servers[0].ContactHandler.SelectedCaptchaProvider(r) {
				case "recaptcha":
					scriptSources += " https://www.google.com/recaptcha/ https://www.gstatic.com/recaptcha/"
					frameSources += " https://www.google.com/recaptcha/ https://recaptcha.google.com/recaptcha/"
					connectSources += " https://www.google.com/recaptcha/"
				case "hcaptcha":
					scriptSources += " https://js.hcaptcha.com https://*.hcaptcha.com"
					frameSources += " https://hcaptcha.com https://*.hcaptcha.com"
					connectSources += " https://hcaptcha.com https://*.hcaptcha.com"
				}
			}
			csp := "default-src 'self'; script-src " + scriptSources + "; style-src 'self' 'unsafe-inline'; img-src " + imageSources + "; font-src 'self' data: https:; connect-src " + connectSources + "; media-src 'self' blob:; worker-src 'self' blob:; manifest-src 'self'; frame-src " + frameSources + "; frame-ancestors 'self'; base-uri 'self'; form-action 'self'; object-src 'none'"
			if isHTTPS {
				csp += "; upgrade-insecure-requests"
			}
			w.Header().Set("Content-Security-Policy", csp)
			w.Header().Set("Permissions-Policy", "geolocation=(), microphone=(), camera=()")

			// HSTS when SSL is enabled
			if isHTTPS {
				w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
			}

			next.ServeHTTP(w, r)
		})
	}
}
