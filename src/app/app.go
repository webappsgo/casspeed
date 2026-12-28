package app

import (
	"context"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/admin"
	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/logging"
	"github.com/casapps/casspeed/src/mode"
	"github.com/casapps/casspeed/src/paths"
	"github.com/casapps/casspeed/src/pid"
	"github.com/casapps/casspeed/src/server"
	signalHandler "github.com/casapps/casspeed/src/signal"
	serviceManager "github.com/casapps/casspeed/src/svcmgr"
	"github.com/casapps/casspeed/src/update"
)

const serviceAccountName = "casspeed"

type privilegeLifecycle interface {
	Prepare(*paths.Paths) (serviceManager.Identity, bool, error)
	Drop(serviceManager.Identity, *paths.Paths, *config.Config) error
	Verify(serviceManager.Identity) error
}

type systemPrivilegeLifecycle struct{}

func (systemPrivilegeLifecycle) Prepare(appPaths *paths.Paths) (serviceManager.Identity, bool, error) {
	if runtime.GOOS == "windows" || os.Geteuid() != 0 {
		return serviceManager.Identity{}, false, nil
	}
	identity, err := serviceManager.EnsureServiceAccountAt(serviceAccountName,
		appPaths.Config, appPaths.Data, appPaths.DB, appPaths.Cache, appPaths.Log, appPaths.Backup, filepath.Dir(appPaths.PID),
	)
	if err != nil {
		return serviceManager.Identity{}, false, fmt.Errorf("prepare service account: %w", err)
	}
	return identity, true, nil
}

func (systemPrivilegeLifecycle) Drop(identity serviceManager.Identity, appPaths *paths.Paths, cfg *config.Config) error {
	if err := serviceManager.EnsureRuntimePaths(identity,
		[]string{appPaths.Config, appPaths.Data, appPaths.DB, appPaths.Cache, appPaths.Log, filepath.Dir(appPaths.PID)},
		[]string{appPaths.Backup},
	); err != nil {
		return err
	}
	group, err := logging.PrepareAuditPermissions(appPaths.Log, cfg.Server.Logs.Audit.Filename, cfg.Server.Logs.Audit.Group, true)
	if err != nil {
		return err
	}
	cfg.Server.Logs.Audit.Group = group
	return serviceManager.DropPrivileges(identity)
}

func (systemPrivilegeLifecycle) Verify(identity serviceManager.Identity) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	if os.Getuid() != identity.UID || os.Geteuid() != identity.UID || os.Getgid() != identity.GID || os.Getegid() != identity.GID {
		return fmt.Errorf("privilege drop verification failed for service account %q", identity.Name)
	}
	return nil
}

// Run starts the application and owns OS signal handling and graceful shutdown.
func Run(ctx context.Context, cfg config.Config) error {
	if ctx == nil {
		ctx = context.Background()
	}
	return run(ctx, cfg, nil, nil)
}

func run(ctx context.Context, cfg config.Config, listener net.Listener, ready chan<- struct{}) error {
	return runWithPrivilegeLifecycle(ctx, cfg, listener, ready, systemPrivilegeLifecycle{})
}

func runWithPrivilegeLifecycle(ctx context.Context, cfg config.Config, listener net.Listener, ready chan<- struct{}, privilege privilegeLifecycle) error {
	startup := config.StartupSettings{
		Port: cfg.Server.Port, Address: cfg.Server.Address,
		Daemonize:     cfg.Server.Daemonize,
		AuditFilename: cfg.Server.Logs.Audit.Filename, AuditGroup: cfg.Server.Logs.Audit.Group,
		PIDFile: cfg.Server.PIDFile,
	}
	return runWithConfigLoader(ctx, cfg, startup, func() (*config.Config, error) {
		loaded := cfg
		return &loaded, nil
	}, listener, ready, privilege)
}

// RunWithConfigLoader performs root-only path setup and privileged socket
// binding before loading the full configuration under the runtime identity.
func RunWithConfigLoader(ctx context.Context, runtimeInfo config.RuntimeInfo, startup config.StartupSettings, loader func() (*config.Config, error)) error {
	seed := *config.Default()
	seed.Runtime = runtimeInfo
	startup.Peek = true
	return runWithConfigLoader(ctx, seed, startup, loader, nil, nil, systemPrivilegeLifecycle{})
}

func runWithConfigLoader(ctx context.Context, seed config.Config, startup config.StartupSettings, loader func() (*config.Config, error), listener net.Listener, ready chan<- struct{}, privilege privilegeLifecycle) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if loader == nil {
		return fmt.Errorf("configuration loader is required")
	}
	cfg := seed
	appPaths, err := paths.Detect(cfg.Runtime.ConfigDir, cfg.Runtime.DataDir, cfg.Runtime.CacheDir, cfg.Runtime.LogDir, cfg.Runtime.BackupDir)
	if err != nil {
		return fmt.Errorf("detect paths: %w", err)
	}
	if cfg.Runtime.DBDir != "" {
		appPaths.DB = cfg.Runtime.DBDir
	}
	if cfg.Runtime.PIDFile != "" {
		appPaths.PID = cfg.Runtime.PIDFile
	}
	var updateResult *update.StartupResult
	var updateAttemptDeadline time.Time
	serviceUID := -1
	startedElevated := serviceManager.StartedElevated()
	if runtime.GOOS == "windows" {
		isWindowsService, serviceErr := serviceManager.IsWindowsService()
		if serviceErr != nil {
			return fmt.Errorf("detect Windows service context: %w", serviceErr)
		}
		if isWindowsService {
			startedElevated = false
		}
	}
	if startedElevated && runtime.GOOS != "windows" {
		identity, identityErr := serviceManager.LookupServiceIdentity(serviceAccountName)
		if identityErr == nil {
			serviceUID = identity.UID
		}
	}
	buildEpoch, _ := strconv.ParseInt(cfg.Runtime.BuildEpoch, 10, 64)
	updater := update.NewService(&update.Config{
		Enabled: true, RepoOwner: "casapps", RepoName: "casspeed", Branch: config.Default().Server.Update.Branch,
		CurrentVer: cfg.Runtime.Version, BuildEpoch: buildEpoch,
	})
	updateResult, err = updater.ProcessStartup(ctx, appPaths.Data, serviceUID, startedElevated)
	if err != nil {
		return fmt.Errorf("recover or apply pending update: %w", err)
	}
	if updateResult.Attempted {
		updateAttemptDeadline = time.Now().Add(60 * time.Second)
		candidateCtx, candidateCancel := context.WithDeadline(ctx, updateAttemptDeadline)
		defer candidateCancel()
		ctx = candidateCtx
	}
	if err := appPaths.Ensure(); err != nil {
		return fmt.Errorf("create directories: %w", err)
	}
	if err := config.MigrateBrandingAssets(appPaths.Config, appPaths.Data); err != nil {
		log.Printf("WARN: legacy branding asset migration could not be completed: %v", err)
	}
	identity, shouldDropPrivileges, err := privilege.Prepare(appPaths)
	if err != nil {
		return err
	}
	if startup.Peek {
		cliPort, cliAddress := startup.Port, startup.Address
		daemonizeRequested := startup.Daemonize
		pidFile, pidFileSet := startup.PIDFile, startup.PIDFileSet
		startup = config.PeekStartupSettings(appPaths.Config)
		startup.Daemonize = startup.Daemonize || daemonizeRequested
		if strings.TrimSpace(fmt.Sprint(cliPort)) != "" && fmt.Sprint(cliPort) != "<nil>" {
			startup.Port = cliPort
		}
		if cliAddress != "" {
			startup.Address = cliAddress
		}
		if pidFileSet {
			startup.PIDFile = pidFile
		}
	}
	if parent, err := maybeDaemonize(startup.Daemonize, appPaths.Container, os.Getenv(daemonChildEnvironment) == "1", startDetachedProcess); err != nil {
		return fmt.Errorf("start detached server: %w", err)
	} else if parent {
		return nil
	}
	cfg.Server.Logs.Audit.Filename = startup.AuditFilename
	cfg.Server.Logs.Audit.Group = startup.AuditGroup
	if !shouldDropPrivileges {
		group, err := logging.PrepareAuditPermissions(appPaths.Log, startup.AuditFilename, startup.AuditGroup, false)
		if err != nil {
			return err
		}
		cfg.Server.Logs.Audit.Group = group
	}
	bound := map[int]net.Listener{}
	ports := startupPorts(startup.Port)
	address := startup.Address
	if address == "" {
		address = "[::]"
	}
	closeBound := func() {
		for _, boundListener := range bound {
			if boundListener == nil {
				continue
			}
			_ = boundListener.Close()
		}
	}
	if listener == nil {
		for _, port := range ports {
			if !shouldDropPrivileges || port >= 1024 {
				continue
			}
			bound[port], err = net.Listen("tcp", listenerAddress(address, port))
			if err != nil {
				closeBound()
				return fmt.Errorf("listen privileged port %d: %w", port, err)
			}
		}
	}
	backupProbeErrorText := ""
	if shouldDropPrivileges {
		if err := privilege.Drop(identity, appPaths, &cfg); err != nil {
			closeBound()
			return fmt.Errorf("drop privileges: %w", err)
		}
		if err := privilege.Verify(identity); err != nil {
			closeBound()
			return err
		}
		if backupProbeError := verifyBackupDirectory(appPaths.Backup, identity.Name); backupProbeError != nil {
			backupProbeErrorText = backupProbeError.Error()
		}
	}
	if listener == nil {
		for _, port := range ports {
			if _, exists := bound[port]; exists {
				continue
			}
			bound[port], err = net.Listen("tcp", listenerAddress(address, port))
			if err != nil {
				closeBound()
				return fmt.Errorf("listen port %d: %w", port, err)
			}
		}
	}
	if startup.PIDFile {
		if err := pid.WritePIDFile(appPaths.PID); err != nil {
			closeBound()
			return fmt.Errorf("write PID file: %w", err)
		}
		defer func() { _ = pid.RemovePIDFile(appPaths.PID) }()
	}
	cfgLoaded, err := loader()
	if err != nil {
		closeBound()
		return fmt.Errorf("load configuration: %w", err)
	}
	if cfgLoaded == nil {
		closeBound()
		return fmt.Errorf("configuration loader returned no configuration")
	}
	cfg = *cfgLoaded
	if cfg.Runtime.ConfigDir == "" {
		cfg.Runtime = seed.Runtime
	}
	cfg.Runtime.BackupProbeError = backupProbeErrorText
	if strings.TrimSpace(fmt.Sprint(cfg.Server.Port)) == "" || fmt.Sprint(cfg.Server.Port) == "<nil>" {
		cfg.Server.Port = startup.Port
	}
	if err := cfg.ValidateStartup(); err != nil {
		closeBound()
		return fmt.Errorf("validate configuration: %w", err)
	}
	configPath := filepath.Join(appPaths.Config, "server.yml")
	if _, statErr := os.Stat(configPath); os.IsNotExist(statErr) {
		if saveErr := config.Save(&cfg, configPath); saveErr != nil {
			fmt.Fprintf(os.Stderr, "Warning: could not save default configuration: %v\n", saveErr)
		}
	}
	debugFlag := strconv.FormatBool(cfg.Runtime.Debug)
	if !cfg.Runtime.DebugFlagExplicit && !cfg.Runtime.Debug {
		debugFlag = ""
	}
	appMode, err := mode.Detect(cfg.Server.Mode, debugFlag)
	if err != nil {
		closeBound()
		return fmt.Errorf("detect application mode: %w", err)
	}
	var httpsListener net.Listener
	if listener == nil {
		httpPort, httpsPort, portErr := configuredPorts(cfg.Server.Port, cfg.Server.SSL.Enabled)
		if portErr != nil {
			closeBound()
			return portErr
		}
		listener = bound[httpPort]
		httpsListener = bound[httpsPort]
		if httpPort > 0 && listener == nil || httpsPort > 0 && httpsListener == nil {
			closeBound()
			return fmt.Errorf("listener configuration changed between startup peek and full config load")
		}
	}
	defer closeBound()
	buildDate := "N/A"
	if epoch, parseErr := strconv.ParseInt(cfg.Runtime.BuildEpoch, 10, 64); parseErr == nil && epoch > 0 {
		buildDate = time.Unix(epoch, 0).UTC().Format("2006-01-02T15:04:05Z")
	}
	srv, err := server.New(&cfg, appMode, appPaths.Config, appPaths.Data, appPaths.Log, cfg.Runtime.Version, cfg.Runtime.CommitID, buildDate)
	if err != nil {
		if listener != nil {
			_ = listener.Close()
		}
		if httpsListener != nil {
			_ = httpsListener.Close()
		}
		closeBound()
		return fmt.Errorf("initialize server: %w", err)
	}
	if updateResult != nil && updateResult.Event != "" {
		if err := srv.RecordUpdateStartupResult(ctx, *updateResult); err != nil {
			_ = srv.Shutdown()
			return fmt.Errorf("record update startup result: %w", err)
		}
	}
	var setupToken string
	generated := false
	if !sharedSetupStateEnabled(&cfg) {
		setupToken, generated, err = admin.LoadOrCreateSetupToken(filepath.Join(appPaths.Config, "setup_token.txt"))
		if err != nil {
			_ = srv.Shutdown()
			return fmt.Errorf("initialize setup token: %w", err)
		}
	} else {
		sharedSetupStore, ok := srv.Store.(admin.SharedSetupTokenStore)
		if !ok {
			_ = srv.Shutdown()
			return fmt.Errorf("initialize shared setup token: shared cluster state is unavailable")
		}
		setupToken, generated, err = admin.InitializeSharedSetupToken(ctx, sharedSetupStore, admin.IsSetupComplete())
		if err != nil {
			_ = srv.Shutdown()
			return fmt.Errorf("initialize shared setup token: %w", err)
		}
	}
	if !admin.IsSetupComplete() && generated {
		srv.SetStartupSetupToken(setupToken)
	}
	serve := func(runCtx context.Context, runReady chan<- struct{}) error {
		return serveWithConfigWatcher(runCtx, srv, appPaths.Config, listener, httpsListener, runReady)
	}
	signals := signalHandler.Notify(ctx, signalHandler.Handlers{
		ReopenLogs: func() {
			if err := srv.ReopenLogFiles(); err != nil {
				fmt.Fprintf(os.Stderr, "log reopen failed: %v\n", err)
			}
		},
		DumpStatus: srv.DumpStatus,
	})
	defer signals.Stop()
	if updateAttemptDeadline.IsZero() {
		return serve(signals.Context, ready)
	}
	return serveWithUpdateReadiness(signals.Context, serve, ready, appPaths.Data, updateResult.AttemptedVersion, updateAttemptDeadline, listener, httpsListener)
}

func sharedSetupStateEnabled(cfg *config.Config) bool {
	if cfg == nil {
		return false
	}
	switch config.NormalizeDatabaseDriver(cfg.Server.Database.Driver) {
	case "postgres", "mysql", "mssql", "libsql":
		return true
	default:
		return false
	}
}

func listenerAddress(address string, port int) string {
	address = strings.TrimSpace(address)
	if strings.HasPrefix(address, "[") && strings.HasSuffix(address, "]") {
		address = strings.TrimSuffix(strings.TrimPrefix(address, "["), "]")
	}
	return net.JoinHostPort(address, strconv.Itoa(port))
}

func configuredPorts(value any, sslEnabled bool) (int, int, error) {
	raw := strings.TrimSpace(fmt.Sprint(value))
	if raw == "" || raw == "<nil>" {
		raw = strconv.Itoa(configuredPort(value))
	}
	parts := strings.Split(raw, ",")
	parse := func(part string) (int, error) {
		port, err := strconv.Atoi(strings.TrimSpace(part))
		if err != nil || port < 1 || port > 65535 {
			return 0, fmt.Errorf("invalid server port %q", part)
		}
		return port, nil
	}
	if len(parts) == 2 {
		httpPort, err := parse(parts[0])
		if err != nil {
			return 0, 0, err
		}
		httpsPort, err := parse(parts[1])
		if err != nil {
			return 0, 0, err
		}
		return httpPort, httpsPort, nil
	}
	if len(parts) != 1 {
		return 0, 0, fmt.Errorf("server.port must contain one port or an HTTP,HTTPS pair")
	}
	port, err := parse(parts[0])
	if err != nil {
		return 0, 0, err
	}
	if sslEnabled || port == 443 {
		return 0, port, nil
	}
	return port, 0, nil
}

func configuredPort(value any) int {
	switch port := value.(type) {
	case int:
		if port > 0 {
			return port
		}
	case string:
		if parsed, err := strconv.Atoi(port); err == nil && parsed > 0 {
			return parsed
		}
	}
	return 64580
}

func startupPorts(value any) []int {
	raw := strings.TrimSpace(fmt.Sprint(value))
	if raw == "" || raw == "<nil>" {
		raw = "64580"
	}
	ports := make([]int, 0, 2)
	for _, part := range strings.Split(raw, ",") {
		port, err := strconv.Atoi(strings.TrimSpace(part))
		if err != nil || port < 1 || port > 65535 {
			return []int{64580}
		}
		ports = append(ports, port)
	}
	if len(ports) == 0 || len(ports) > 2 {
		return []int{64580}
	}
	return ports
}
