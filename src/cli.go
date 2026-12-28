package main

import (
	"bufio"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/admin"
	"github.com/casapps/casspeed/src/app"
	"github.com/casapps/casspeed/src/backup"
	"github.com/casapps/casspeed/src/common/i18n"
	outputprefs "github.com/casapps/casspeed/src/common/output"
	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/logging"
	"github.com/casapps/casspeed/src/mode"
	"github.com/casapps/casspeed/src/paths"
	serverRuntime "github.com/casapps/casspeed/src/server"
	"github.com/casapps/casspeed/src/server/store"
	serviceManager "github.com/casapps/casspeed/src/svcmgr"
	"github.com/casapps/casspeed/src/update"
	"golang.org/x/term"
)

var runAppWithConfigLoader = app.RunWithConfigLoader

func runCLI(args []string) int {
	return runCLIContext(context.Background(), args)
}

func runCLIContext(ctx context.Context, args []string) int {
	args = normalizeServiceValue(args)
	// Get binary name for help text
	binaryName := filepath.Base(os.Args[0])
	flags := flag.NewFlagSet(binaryName, flag.ContinueOnError)

	// Define flags
	var (
		showHelp       bool
		showVersion    bool
		showStatus     bool
		daemonFlag     bool
		debugFlag      bool
		modeFlag       string
		colorFlag      string
		langFlag       string
		baseurlFlag    string
		shellCmd       string
		configDir      string
		dataDir        string
		cacheDir       string
		logDir         string
		backupDir      string
		pidFile        string
		address        string
		portFlag       string
		serviceCmd     string
		maintCmd       string
		updateCmd      string
		forceColor     *bool
		serviceFlagSet bool
	)

	flags.BoolVar(&showHelp, "help", false, "Show help information")
	flags.BoolVar(&showHelp, "h", false, "Show help information (short)")
	flags.BoolVar(&showVersion, "version", false, "Show version information")
	flags.BoolVar(&showVersion, "v", false, "Show version information (short)")
	flags.BoolVar(&showStatus, "status", false, "Show status and health (exit 0=healthy, 1=unhealthy)")
	flags.BoolVar(&daemonFlag, "daemon", false, "Run as daemon (detach from terminal)")
	flags.BoolVar(&debugFlag, "debug", false, "Enable debug mode (verbose logging, debug endpoints)")
	flags.StringVar(&modeFlag, "mode", "", "Application mode (production|development|debug)")
	flags.StringVar(&colorFlag, "color", "auto", "Color output (auto|on|off)")
	flags.StringVar(&langFlag, "lang", "", "Language for output (default: auto from LANG env)")
	flags.StringVar(&baseurlFlag, "baseurl", "/", "URL path prefix (default: /)")
	flags.StringVar(&shellCmd, "shell", "", "Shell integration (completions|init|help) [SHELL]")
	flags.StringVar(&configDir, "config", "", "Configuration directory")
	flags.StringVar(&dataDir, "data", "", "Data directory")
	flags.StringVar(&cacheDir, "cache", "", "Cache directory")
	flags.StringVar(&logDir, "log", "", "Log directory")
	flags.StringVar(&backupDir, "backup", "", "Backup directory")
	flags.StringVar(&pidFile, "pid", "", "PID file path")
	flags.StringVar(&address, "address", "", "Listen address (default: [::])")
	flags.StringVar(&portFlag, "port", "", "Listen port (default: random 64xxx)")
	flags.StringVar(&serviceCmd, "service", "", "Service management (start|restart|stop|reload|--install|--uninstall|--disable|--help)")
	flags.StringVar(&maintCmd, "maintenance", "", "Maintenance operations (backup|restore|update|mode|setup)")
	flags.StringVar(&updateCmd, "update", "", "Update operations (check|yes|branch stable|beta|devel)")

	flags.Usage = func() {
		showHelpText(binaryName)
	}

	if err := flags.Parse(args); err != nil {
		return 2
	}
	if !strings.EqualFold(strings.TrimSpace(colorFlag), "auto") {
		if _, err := config.ParseBool(colorFlag, false); err != nil {
			fmt.Fprintf(os.Stderr, "Error: --color must be auto or a boolean value\n")
			return 2
		}
	}
	baseURLFlagSet, debugFlagSet := false, false
	flags.Visit(func(parsed *flag.Flag) {
		if parsed.Name == "debug" {
			debugFlagSet = true
		}
		if parsed.Name == "baseurl" {
			baseURLFlagSet = true
		}
		if parsed.Name == "color" {
			if !strings.EqualFold(strings.TrimSpace(colorFlag), "auto") {
				if value, err := config.ParseBool(colorFlag, false); err == nil {
					forceColor = &value
				}
			}
		}
		if parsed.Name == "service" {
			serviceFlagSet = true
		}
	})
	if serviceFlagSet && serviceCmd == "" {
		fmt.Fprintln(os.Stderr, "Error: --service requires exactly one command value")
		return 2
	}
	if serviceFlagSet && len(flags.Args()) > 0 {
		fmt.Fprintln(os.Stderr, "Error: --service accepts exactly one command value")
		return 2
	}
	if modeFlag != "" {
		if _, err := detectConfiguredMode(modeFlag, config.Default().Server.Mode, ""); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			return 1
		}
	}

	// Resolve color mode while honoring NO_COLOR as an unconditional override.
	colorEnabled := resolveColorMode(colorFlag)

	// Handle --help
	if showHelp {
		showHelpText(binaryName)
		return 0
	}

	// Handle --version
	if showVersion {
		showVersionInfo(binaryName, colorEnabled)
		return 0
	}

	// Handle --shell completions|init|help [SHELL]
	if shellCmd != "" {
		handleShell(binaryName, shellCmd, flags.Args())
		return 0
	}

	// Handle --service
	if serviceCmd != "" {
		return handleService(binaryName, serviceCmd)
	}

	// Handle --maintenance
	if maintCmd != "" {
		handleMaintenance(binaryName, maintCmd, flags.Args(), configDir, dataDir, cacheDir, logDir, backupDir)
		return 0
	}

	// Handle --update
	if updateCmd != "" {
		handleUpdate(binaryName, updateCmd, flags.Args(), configDir, dataDir, os.Getenv("DATABASE_DIR"))
		return 0
	}

	// Apply env var fallbacks for directory flags (PART 12 spec requirement)
	// Priority: CLI flag > environment variable > auto-detect
	if configDir == "" {
		configDir = os.Getenv("CONFIG_DIR")
	}
	if dataDir == "" {
		dataDir = os.Getenv("DATA_DIR")
	}
	if cacheDir == "" {
		cacheDir = os.Getenv("CACHE_DIR")
	}
	if logDir == "" {
		logDir = os.Getenv("LOG_DIR")
	}
	if backupDir == "" {
		backupDir = os.Getenv("BACKUP_DIR")
	}
	if pidFile == "" {
		pidFile = os.Getenv("PID_FILE")
	}
	if address == "" {
		address = os.Getenv("LISTEN")
	}
	if portFlag == "" {
		portFlag = os.Getenv("PORT")
	}
	// Detect paths
	appPaths, err := paths.Detect(configDir, dataDir, cacheDir, logDir, backupDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error detecting paths: %v\n", err)
		return 1
	}

	// Set PID file if specified
	if pidFile != "" {
		appPaths.PID = pidFile
	}

	// Override DB dir if DATABASE_DIR env is set (PART 12 - Docker: /data/db/sqlite)
	if dbDir := os.Getenv("DATABASE_DIR"); dbDir != "" {
		appPaths.DB = dbDir
	}

	configPath := filepath.Join(appPaths.Config, "server.yml")
	runtimeInfo := config.RuntimeInfo{
		ConfigDir: appPaths.Config, DataDir: appPaths.Data, DBDir: appPaths.DB, CacheDir: appPaths.Cache,
		LogDir: appPaths.Log, BackupDir: appPaths.Backup, PIDFile: appPaths.PID,
		Version: Version, CommitID: CommitID, BuildEpoch: BuildEpoch, OfficialSite: OfficialSite, ForceColor: forceColor, Debug: debugFlag, DebugFlagExplicit: debugFlagSet,
	}
	startup := config.StartupSettings{Port: portFlag, Address: address, Daemonize: daemonFlag, PIDFile: pidFile != "", PIDFileSet: pidFile != ""}
	loadConfig := func() (*config.Config, error) {
		cfg, err := config.Load(configPath)
		if err != nil {
			return nil, err
		}
		debugStr := ""
		if debugFlagSet {
			debugStr = strconv.FormatBool(debugFlag)
		}
		appMode, err := detectConfiguredMode(modeFlag, cfg.Server.Mode, debugStr)
		if err != nil {
			return nil, fmt.Errorf("validate configuration: %w", err)
		}
		outputprefs.SetSettings(outputprefs.Settings{Color: cfg.Output.Color, Emoji: cfg.Output.Emoji})
		selectedLang := langFlag
		if selectedLang == "" {
			selectedLang = os.Getenv("LC_ALL")
		}
		if selectedLang == "" {
			selectedLang = os.Getenv("LANG")
		}
		if selectedLang != "" {
			cfg.Language = i18n.Normalize(selectedLang)
		}
		if address != "" {
			cfg.Server.Address = address
		}
		if portFlag != "" {
			cfg.Server.Port = portFlag
		}
		cfg.Server.Mode = appMode.Mode.String()
		if baseURLFlagSet {
			cfg.Server.BaseURL = baseurlFlag
		}
		cfg.Runtime = runtimeInfo
		cfg.Runtime.Debug = appMode.Debug
		return cfg, nil
	}
	if showStatus {
		cfg, err := loadConfig()
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error loading configuration: %v\n", err)
			return 1
		}
		return showStatusInfo(binaryName, cfg, appPaths.DB)
	}
	if err := runAppWithConfigLoader(ctx, runtimeInfo, startup, func() (*config.Config, error) {
		return loadConfig()
	}); err != nil {
		if errors.Is(err, serverRuntime.ErrUpdateRestart) || errors.Is(err, serverRuntime.ErrDatabaseRecoveryRestart) || errors.Is(err, serverRuntime.ErrAdminRestart) {
			return 75
		}
		if strings.Contains(err.Error(), "create directories:") {
			fmt.Fprintf(os.Stderr, "Error creating directories: %v\n", err)
		} else if strings.Contains(err.Error(), "write PID file:") {
			fmt.Fprintf(os.Stderr, "PID file error: %v\n", err)
		} else if strings.Contains(err.Error(), "validate configuration:") {
			fmt.Fprintf(os.Stderr, "Configuration error: %v\n", err)
		} else if strings.Contains(err.Error(), "load configuration:") {
			fmt.Fprintf(os.Stderr, "Error loading configuration: %v\n", err)
		} else {
			fmt.Fprintf(os.Stderr, "Server error: %v\n", err)
		}
		return 1
	}
	return 0
}

func detectConfiguredMode(cliMode, configuredMode, debugFlag string) (*mode.State, error) {
	modeSource := cliMode
	if modeSource == "" {
		modeSource = os.Getenv("MODE")
	}
	if modeSource == "" {
		modeSource = configuredMode
	}
	return mode.Detect(modeSource, debugFlag)
}

func showHelpText(binaryName string) {
	fmt.Printf(`%s v%s - Self-hosted speed testing server

Usage:
  %s [flags]

Information:
  -h, --help                             Show help (--help for any command shows its help)
  -v, --version                          Show version
  --status                               Show server status and health

Shell Integration:
  --shell completions [SHELL]            Print shell completions
  --shell init [SHELL]                   Print shell init command
  --shell help                           Show shell help

Server Configuration:
  --mode {production|development|debug} Application mode (default: production)
  --config DIR                           Config directory
  --data DIR                             Data directory
  --cache DIR                            Cache directory
  --log DIR                              Log directory
  --backup DIR                           Backup directory
  --pid FILE                             PID file path
  --address ADDR                         Listen address (default: [::])
  --port PORT                            Listen port (default: random 64xxx)
  --baseurl PATH                         URL path prefix (default: /)
  --daemon                               Run as daemon (detach from terminal)
  --debug                                Enable debug mode
  --color {auto|on|off}                  Color output (default: auto)
  --lang CODE                            Language for output (default: auto)

Service Management:
  --service CMD                          Service management (run --service --help for details)
  --maintenance CMD                      Maintenance operations (run --maintenance help for details)
  --update [CMD]                         Check/perform updates (run --update help for details)

Run '%s <command> help' for detailed help on any command.
`, binaryName, Version, binaryName, binaryName)
}

// resolveColorMode determines if color/emoji output should be used.
// Priority: --color flag > NO_COLOR env > auto-detect TTY.
func resolveColorMode(flag string) bool {
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(flag), "auto") {
		value, err := config.ParseBool(flag, false)
		return err == nil && value
	}
	if os.Getenv("TERM") == "dumb" {
		return false
	}
	// auto: no TTY = no color (piped output)
	fi, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

func showVersionInfo(binaryName string, colorEnabled bool) {
	fmt.Printf("%s v%s (%s) built %s\n", binaryName, Version, CommitID, BuildDate)
}

// handleShell implements --shell completions|init|help [SHELL]
func handleShell(binaryName, cmd string, args []string) {
	targetShell := ""
	if len(args) > 0 {
		targetShell = normalizeShellName(args[0])
	}
	if targetShell == "" {
		// Auto-detect from SHELL env
		shell := os.Getenv("SHELL")
		if shell != "" {
			parts := strings.Split(shell, "/")
			targetShell = normalizeShellName(parts[len(parts)-1])
		}
		if targetShell == "" {
			targetShell = "bash"
		}
	}

	switch cmd {
	case "completions":
		handleShellCompletions(binaryName, targetShell)
	case "init":
		handleShellInit(binaryName, targetShell)
	case "help", "--help":
		fmt.Printf(`Shell Integration for %s

Usage:
  %s --shell completions [SHELL]  Print shell completions
  %s --shell init [SHELL]         Print shell init command
  %s --shell help                 Show this help

Supported shells: bash, zsh, fish, powershell, pwsh; sh, dash and ksh support init only

Add to your shell config:
  bash:  eval "$(%s --shell init bash)"
  zsh:   eval "$(%s --shell init zsh)"
  fish:  %s --shell init fish | source
  pwsh:  Invoke-Expression (& %s --shell init powershell)
Supported shells: bash, zsh, fish, powershell, pwsh; sh, dash and ksh init safely does nothing
`, binaryName, binaryName, binaryName, binaryName, binaryName, binaryName, binaryName, binaryName)
	default:
		fmt.Fprintf(os.Stderr, "Unknown shell command: %s\n", cmd)
		fmt.Fprintf(os.Stderr, "Run '%s --shell help' for available commands\n", binaryName)
		os.Exit(2)
	}
}

func normalizeShellName(shell string) string {
	return strings.TrimSuffix(strings.ToLower(filepath.Base(strings.TrimSpace(shell))), ".exe")
}

func handleShellCompletions(binaryName, shell string) {
	shell = normalizeShellName(shell)
	switch shell {
	case "bash":
		fmt.Printf(`_%s_completions() {
    local cur="${COMP_WORDS[COMP_CWORD]}"
    local prev="${COMP_WORDS[COMP_CWORD-1]}"
    local opts="--help --version --status --mode --config --data --cache --log --backup --pid --address --port --baseurl --daemon --debug --color --lang --service --maintenance --update --shell"
    case "${prev}" in
        --mode) COMPREPLY=( $(compgen -W 'production development debug' -- "${cur}") ); return ;;
        --color) COMPREPLY=( $(compgen -W 'auto on off' -- "${cur}") ); return ;;
        --service) COMPREPLY=( $(compgen -W 'start restart stop reload --install --uninstall --disable --help' -- "${cur}") ); return ;;
        --maintenance) COMPREPLY=( $(compgen -W 'backup restore update mode setup setup-token pgp security secret token data compliance scheduler email tor --help' -- "${cur}") ); return ;;
        --update) COMPREPLY=( $(compgen -W 'check yes branch --help' -- "${cur}") ); return ;;
        --shell) COMPREPLY=( $(compgen -W 'completions init --help' -- "${cur}") ); return ;;
        branch|mode) COMPREPLY=( $(compgen -W 'production development debug stable beta devel' -- "${cur}") ); return ;;
    esac
    COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
}
complete -F _%s_completions %s
`, binaryName, binaryName, binaryName)
	case "zsh":
		fmt.Printf(`#compdef %s
_%s() {
    case "${words[CURRENT-1]}" in
        --mode|mode) _values 'application mode' production development debug; return ;;
        --color) _values 'color output' auto on off; return ;;
        --service) _values 'service operation' start restart stop reload --install --uninstall --disable --help; return ;;
        --maintenance) _values 'maintenance operation' backup restore update mode setup setup-token pgp security secret token data compliance scheduler email tor --help; return ;;
        --update) _values 'update operation' check yes branch --help; return ;;
        --shell) _values 'shell operation' completions init --help; return ;;
        branch) _values 'update channel' stable beta devel; return ;;
    esac
    _arguments -s \
        '--help[Show help]' \
        '--version[Show version]' \
        '--status[Show server status]' \
        '--mode=[Application mode]:mode:(production development debug)' \
        '--config=[Configuration directory]:directory:_files -/' \
        '--data=[Data directory]:directory:_files -/' \
        '--cache=[Cache directory]:directory:_files -/' \
        '--log=[Log directory]:directory:_files -/' \
        '--backup=[Backup directory]:directory:_files -/' \
        '--pid=[PID file path]:file:_files' \
        '--port=[Listen port]:port:' \
        '--address=[Listen address]:address:' \
        '--baseurl=[URL path prefix]:path:' \
        '--daemon[Run as a background daemon]' \
        '--debug[Enable debug mode]' \
        '--color=[Color output]:color:(auto on off)' \
        '--lang=[Output language]:language:' \
        '--service=[Service management]:operation:(start restart stop reload --install --uninstall --disable --help)' \
        '--maintenance=[Maintenance operation]:operation:(backup restore update mode setup setup-token pgp security secret token data compliance scheduler email tor --help)' \
        '--update=[Update operation]:operation:(check yes branch --help)' \
        '--shell=[Shell integration]:operation:(completions init --help)'
}
_%s "$@"

`, binaryName, binaryName, binaryName)
	case "fish":
		fmt.Printf(`complete -c %s -l help -s h -d 'Show help'
complete -c %s -l version -s v -d 'Show version'
complete -c %s -l status -d 'Show server status'
complete -c %s -l mode -d 'Application mode' -r -a 'production development debug'
complete -c %s -l config -d 'Configuration directory' -r -F
complete -c %s -l data -d 'Data directory' -r -F
complete -c %s -l cache -d 'Cache directory' -r -F
complete -c %s -l log -d 'Log directory' -r -F
complete -c %s -l backup -d 'Backup directory' -r -F
complete -c %s -l pid -d 'PID file path' -r -F
complete -c %s -l port -d 'Listen port' -r
complete -c %s -l address -d 'Listen address' -r
complete -c %s -l baseurl -d 'URL path prefix' -r
complete -c %s -l daemon -d 'Run as a background daemon'
complete -c %s -l debug -d 'Enable debug mode'
complete -c %s -l i2p -d 'Enable the I2P eepsite'
complete -c %s -l color -d 'Color output' -r -a 'auto on off'
complete -c %s -l lang -d 'Output language' -r
complete -c %s -l service -d 'Service management' -r -a 'start restart stop reload --install --uninstall --disable --help'
complete -c %s -l maintenance -d 'Maintenance operations' -r -a 'backup restore update mode setup setup-token pgp security secret token data compliance scheduler email tor --help'
complete -c %s -l update -d 'Update operations' -r -a 'check yes branch --help'
complete -c %s -l shell -d 'Shell integration' -r -a 'completions init --help'
`, binaryName, binaryName, binaryName, binaryName, binaryName,
			binaryName, binaryName, binaryName, binaryName, binaryName, binaryName,
			binaryName, binaryName, binaryName, binaryName, binaryName, binaryName,
			binaryName, binaryName, binaryName, binaryName, binaryName)
	case "powershell", "pwsh":
		fmt.Printf(`Register-ArgumentCompleter -CommandName %s -ScriptBlock {
    param($wordToComplete, $commandAst, $cursorPosition)
    $elements = @($commandAst.CommandElements | ForEach-Object { $_.Extent.Text })
    $previous = if ($elements.Length -gt 1) { $elements[$elements.Length - 2] } else { '' }
    $options = switch ($previous) {
        { $_ -in '--mode','mode' } { 'production','development','debug' }
        '--color' { 'auto','on','off' }
        '--service' { 'start','restart','stop','reload','--install','--uninstall','--disable','--help' }
        '--maintenance' { 'backup','restore','update','mode','setup','setup-token','pgp','security','secret','token','data','compliance','scheduler','email','tor','--help' }
        '--update' { 'check','yes','branch','--help' }
        '--shell' { 'completions','init','--help' }
        'branch' { 'stable','beta','devel' }
        default { '--help','--version','--status','--mode','--config','--data','--cache','--log','--backup','--pid','--address','--port','--baseurl','--daemon','--debug','--color','--lang','--service','--maintenance','--update','--shell' }
    }
    $options | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object { [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_) }
}
`, binaryName)
	case "sh", "dash", "ksh":
		fmt.Fprintf(os.Stderr, "Unsupported shell: %s (completion is unavailable; use --shell init for a safe no-op)\n", shell)
		os.Exit(2)
	default:
		fmt.Fprintf(os.Stderr, "Unsupported shell: %s (supported: bash, zsh, fish, powershell, pwsh)\n", shell)
		os.Exit(2)
	}
}

func handleShellInit(binaryName, shell string) {
	shell = normalizeShellName(shell)
	switch shell {
	case "bash":
		fmt.Printf(`eval "$(%s --shell completions bash)"
`, binaryName)
	case "zsh":
		fmt.Printf(`eval "$(%s --shell completions zsh)"
`, binaryName)
	case "fish":
		fmt.Printf(`%s --shell completions fish | source
`, binaryName)
	case "powershell", "pwsh":
		fmt.Printf(`%s --shell completions %s | Out-String | Invoke-Expression
`, binaryName, shell)
	case "sh", "dash", "ksh":
		fmt.Println("# Shell has no programmable completions")
	default:
		fmt.Fprintf(os.Stderr, "Unsupported shell: %s (supported: bash, zsh, fish, powershell, pwsh; sh, dash and ksh init only)\n", shell)
		os.Exit(2)
	}
}

func showStatusInfo(binaryName string, cfg *config.Config, databaseDir string) int {
	client := &http.Client{Timeout: 5 * time.Second}
	port := 64580
	if cfg != nil && cfg.Server.Port != nil {
		switch configuredPort := cfg.Server.Port.(type) {
		case int:
			if configuredPort > 0 {
				port = configuredPort
			}
		case string:
			if parsed, err := strconv.Atoi(configuredPort); err == nil && parsed > 0 {
				port = parsed
			}
		}
	}
	host := "localhost"
	apiBasePath := "/api/v1"
	if cfg != nil {
		configuredHost := strings.Trim(cfg.Server.Address, "[]")
		if configuredHost != "" && configuredHost != "0.0.0.0" && configuredHost != "::" {
			host = configuredHost
		}
		apiBasePath = cfg.APIBasePath()
	}
	endpoint := "http://" + net.JoinHostPort(host, strconv.Itoa(port))
	request, err := http.NewRequest(http.MethodGet, endpoint+apiBasePath+"/server/healthz", nil)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: server is not responding at %s\n", binaryName, endpoint)
		return 1
	}
	request.Header.Set("Accept", "application/json")
	resp, err := client.Do(request)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: server is not responding at %s\n", binaryName, endpoint)
		return 1
	}
	defer func() { _ = resp.Body.Close() }()
	var health struct {
		Status   string `json:"status"`
		Mode     string `json:"mode"`
		Features struct {
			Tor struct {
				Enabled  bool   `json:"enabled"`
				Running  bool   `json:"running"`
				Status   string `json:"status"`
				Hostname string `json:"hostname"`
			} `json:"tor"`
			I2P struct {
				Enabled  bool   `json:"enabled"`
				Running  bool   `json:"running"`
				Status   string `json:"status"`
				Hostname string `json:"hostname"`
				Provider string `json:"provider"`
			} `json:"i2p"`
		} `json:"features"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&health); err != nil || resp.StatusCode != http.StatusOK {
		fmt.Fprintf(os.Stderr, "%s: health check failed (HTTP %d)\n", binaryName, resp.StatusCode)
		return 1
	}
	if health.Status != "healthy" {
		fmt.Fprintf(os.Stderr, "%s: server health is %q\n", binaryName, health.Status)
		return 1
	}
	fmt.Printf("%s Status\n", binaryName)
	fmt.Println("─────────────────────────────────────")
	fmt.Println("Status: Running")
	fmt.Printf("Health: %s\n", health.Status)
	fmt.Printf("Endpoint: %s\n", endpoint)
	if health.Mode != "" {
		fmt.Printf("Mode: %s\n", health.Mode)
	}
	if health.Features.Tor.Enabled {
		status := health.Features.Tor.Status
		if health.Features.Tor.Running {
			status = "Connected"
		}
		fmt.Printf("Tor Hidden Service: %s\n", status)
		if health.Features.Tor.Hostname != "" {
			fmt.Printf("  Address: %s\n", health.Features.Tor.Hostname)
		}
	}
	if health.Features.I2P.Enabled || health.Features.I2P.Status == "disabled" {
		status := health.Features.I2P.Status
		if health.Features.I2P.Running {
			status = "Running (" + health.Features.I2P.Provider + ")"
		}
		if status == "unavailable" {
			status = "Error"
			if health.Features.I2P.Provider == "none" {
				status = "No Provider"
			}
		}
		if status == "starting" {
			status = "Starting"
		}
		if status == "disabled" {
			status = "Disabled"
		}
		fmt.Printf("I2P Eepsite: %s\n", status)
		if health.Features.I2P.Hostname != "" {
			fmt.Printf("  Address: %s\n", health.Features.I2P.Hostname)
		}
	}
	language := "en"
	if cfg != nil && cfg.Language != "" {
		language = cfg.Language
	}
	printPersistedUpdateStatus(databaseDir, Version, language, cliTimeZone())
	return 0
}

func cliTimeZone() *time.Location {
	if configuredZone := strings.TrimSpace(os.Getenv("TZ")); configuredZone != "" {
		if zone, err := time.LoadLocation(configuredZone); err == nil {
			return zone
		}
	}
	return time.Local
}

func printPersistedUpdateStatus(databaseDir, currentVersion, language string, zone *time.Location) {
	status := "unknown"
	if databaseDir == "" {
		fmt.Printf("Update: %s\n", status)
		return
	}
	stateStore, err := store.OpenSchedulerSQLiteStoreReadOnly(filepath.Join(databaseDir, "server.db"))
	if err != nil {
		fmt.Printf("Update: %s\n", status)
		return
	}
	defer func() { _ = stateStore.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	state, err := stateStore.GetUpdateCheckState(ctx)
	if err != nil {
		fmt.Printf("Update: %s\n", status)
		return
	}
	now := time.Now().UTC()
	if !state.CheckedAt.After(now) && now.Sub(state.CheckedAt) <= 48*time.Hour && state.CurrentVersion == currentVersion {
		if state.Available {
			status = "available"
		} else {
			status = "current"
		}
	}
	fmt.Printf("Update: %s\n", status)
	fmt.Printf("Last successful update check: %s\n", i18n.FormatTimeInZone(state.CheckedAt, language, zone))
	history, err := stateStore.ListHistory(ctx, "update_check", 1)
	if err == nil && len(history) > 0 && history[0].Status == "failed" {
		fmt.Println("Latest scheduled update check: failed (showing last successful result)")
	}
}

func normalizeServiceValue(args []string) []string {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "--service" && strings.HasPrefix(args[i+1], "--") {
			out := append([]string(nil), args...)
			out[i] = "--service=" + args[i+1]
			return append(out[:i+1], out[i+2:]...)
		}
	}
	return args
}

func handleService(binaryName string, cmd string) int {
	if cmd == "--help" {
		printServiceHelp(binaryName)
		return 0
	}
	valid := map[string]bool{"start": true, "restart": true, "stop": true, "reload": true, "--install": true, "--uninstall": true, "--disable": true}
	if !valid[cmd] {
		fmt.Fprintf(os.Stderr, "Error: unknown service command %q\n", cmd)
		return 64
	}
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error locating server binary: %v\n", err)
		return 69
	}
	m := serviceManager.New("casspeed", exe, "casspeed")
	if cmd == "--install" && !serviceManager.IsElevated() && serviceManager.CanEscalate() {
		fmt.Print("Install a system service with administrator privileges? [Y/n] ")
		var answer string
		if _, scanErr := fmt.Fscan(os.Stdin, &answer); scanErr == nil && (strings.EqualFold(answer, "y") || strings.EqualFold(answer, "yes")) {
			if escalateErr := serviceManager.Escalate("Installing the system service", os.Args[1:], func(string) (bool, error) {
				return true, nil
			}); escalateErr != nil {
				fmt.Fprintf(os.Stderr, "Service installation failed: %v\n", escalateErr)
				return serviceEscalationExitCode(escalateErr)
			}
			return 0
		}
		fmt.Println("Installing a user service instead.")
	}
	if err := m.SelectServiceMode(cmd == "--install"); err != nil {
		if !serviceManager.CanEscalate() {
			fmt.Fprintf(os.Stderr, "Error: %s requires administrator privileges.\nNo supported escalation method is available. Contact your system administrator to manage the service.\n", err)
			return 77
		}
		var answer string
		fmt.Printf("%s Continue with administrator privileges? [y/N] ", err)
		if _, scanErr := fmt.Fscan(os.Stdin, &answer); scanErr != nil || strings.ToLower(answer) != "y" {
			fmt.Fprintf(os.Stderr, "Service %s failed: %v\n", cmd, err)
			return 77
		}
		if escalateErr := serviceManager.Escalate("Managing the system service", os.Args[1:], func(string) (bool, error) {
			return true, nil
		}); escalateErr != nil {
			fmt.Fprintf(os.Stderr, "Service %s failed: %v\n", cmd, escalateErr)
			return serviceEscalationExitCode(escalateErr)
		}
		return 0
	}
	if cmd == "--uninstall" {
		fmt.Print("This will delete ALL data, configs, and the system user. Continue? [y/N] ")
		var answer string
		if _, scanErr := fmt.Fscan(os.Stdin, &answer); scanErr != nil || strings.ToLower(answer) != "y" {
			fmt.Println("Service uninstall cancelled")
			return 0
		}
	}
	err = runServiceAction(m, cmd)
	if err == nil && cmd == "--uninstall" {
		p, pathErr := paths.Detect("", "", "", "", "")
		if pathErr != nil {
			err = pathErr
		} else {
			for _, path := range []string{p.Config, p.Data, p.Cache, p.Log, p.Backup, p.PID} {
				if path == "" {
					continue
				}
				if removeErr := os.RemoveAll(path); removeErr != nil {
					err = fmt.Errorf("remove %s: %w", path, removeErr)
					break
				}
			}
		}
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "Service %s failed: %v\n", cmd, err)
		if strings.Contains(strings.ToLower(err.Error()), "privileges") || strings.Contains(strings.ToLower(err.Error()), "permission denied") {
			return 77
		}
		return 69
	}
	if cmd == "--uninstall" {
		fmt.Printf("Service uninstalled. Delete binary manually: rm %s\n", exe)
	}
	return 0
}

func serviceEscalationExitCode(err error) int {
	var childErr interface{ ExitCode() int }
	if errors.As(err, &childErr) && childErr.ExitCode() >= 0 {
		return childErr.ExitCode()
	}
	return 77
}

var runServiceAction = func(m *serviceManager.Manager, cmd string) error {
	switch cmd {
	case "start":
		return m.Start()
	case "stop":
		return m.Stop()
	case "restart":
		return m.Restart()
	case "reload":
		return m.Reload()
	case "--install":
		return m.Install()
	case "--disable":
		return m.Disable()
	case "--uninstall":
		return m.Uninstall()
	}
	return fmt.Errorf("unknown service command %q", cmd)
}

func printServiceHelp(binaryName string) {
	exe, _ := os.Executable()
	m := serviceManager.New("casspeed", exe, "casspeed")
	if !runningAsRoot() {
		m.SetUserMode(true)
	}
	installed, state, autostart, pid := m.Details()
	pidText := ""
	if pid != "" {
		pidText = "  PID:        " + pid + "\n"
	}
	fmt.Printf(`Service management commands:

start                                  - Start the service
stop                                   - Stop the service
restart                                - Restart the service
reload                                 - Reload configuration without restart
--install                              - Install, enable, and start service
--disable                              - Stop and disable service (keeps data)
--uninstall                            - Stop, disable, and remove everything (keeps binary)

Current status:
  Service:    %s
  State:      %s
  Auto-start: %s
%s

Usage: %s --service --help
`, installed, state, autostart, pidText, binaryName)
}

func runningAsRoot() bool {
	if runtime.GOOS == "windows" {
		return exec.Command("net", "session").Run() == nil
	}
	current, err := user.Current()
	return err == nil && current.Uid == "0"
}

func latestFullBackup(directory string) (string, error) {
	entries, err := os.ReadDir(directory)
	if err != nil {
		return "", fmt.Errorf("reading backup directory: %w", err)
	}
	candidates := make([]string, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || strings.HasSuffix(name, "-daily.tar.gz") || strings.HasSuffix(name, "-daily.tar.gz.enc") || strings.HasSuffix(name, "-hourly.tar.gz") || strings.HasSuffix(name, "-hourly.tar.gz.enc") {
			continue
		}
		if strings.HasSuffix(name, ".tar.gz") || strings.HasSuffix(name, ".tar.gz.enc") {
			candidates = append(candidates, name)
		}
	}
	if len(candidates) == 0 {
		return "", fmt.Errorf("no full backup exists in %s", directory)
	}
	sort.Sort(sort.Reverse(sort.StringSlice(candidates)))
	return filepath.Join(directory, candidates[0]), nil
}

func backupTestCandidates(directory, selected string) ([]string, error) {
	if selected == "" {
		var err error
		selected, err = latestFullBackup(directory)
		if err != nil {
			return nil, err
		}
	}
	candidates := []string{selected}
	for _, slot := range []string{"casspeed-daily", "casspeed-hourly"} {
		var newest string
		var newestTime time.Time
		for _, extension := range []string{".tar.gz", ".tar.gz.enc"} {
			path := filepath.Join(directory, slot+extension)
			info, err := os.Stat(path)
			if err == nil && info.ModTime().After(newestTime) {
				newest, newestTime = path, info.ModTime()
			} else if err != nil && !errors.Is(err, os.ErrNotExist) {
				return nil, err
			}
		}
		if newest != "" {
			candidates = append(candidates, newest)
		}
	}
	seen := make(map[string]struct{}, len(candidates))
	unique := candidates[:0]
	for _, candidate := range candidates {
		absolute, err := filepath.Abs(candidate)
		if err != nil {
			return nil, err
		}
		if _, exists := seen[absolute]; exists {
			continue
		}
		seen[absolute] = struct{}{}
		unique = append(unique, candidate)
	}
	return unique, nil
}

func cliBackupSources(configDir, dataDir, dbDir string) []backup.SnapshotSource {
	sources := []backup.SnapshotSource{
		{ArchivePath: "config", SourcePath: configDir, SanitizeSecrets: true},
		{ArchivePath: "data", SourcePath: dataDir, ExcludePaths: []string{"db"}},
	}
	for _, name := range []string{"users.db", "server.db", "speedtest.db"} {
		path := filepath.Join(dbDir, name)
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
			archiveName := name
			if name == "speedtest.db" {
				archiveName = "speedtest.db.legacy"
			}
			sources = append(sources, backup.SnapshotSource{ArchivePath: "db/" + archiveName, SourcePath: path, SQLite: true})
		}
	}
	return sources
}

func remoteDatabaseDriver(driver string) bool {
	switch config.NormalizeDatabaseDriver(driver) {
	case "postgres", "mysql", "mssql", "libsql":
		return true
	default:
		return false
	}
}

func restoreRemoteBackupState(ctx context.Context, cfg *config.Config, dbDir string, service *backup.Service, archivePath, password, sourceDatabaseDriver string) error {
	if cfg == nil || service == nil || !remoteDatabaseDriver(cfg.Server.Database.Driver) {
		return nil
	}
	database := cfg.Server.Database
	var runtimeStore store.Store
	var err error
	switch config.NormalizeDatabaseDriver(database.Driver) {
	case "postgres":
		database.Driver = "postgres"
		runtimeStore, err = store.NewPostgresStoreFromConfig(database)
	case "mysql":
		database.Driver = "mysql"
		runtimeStore, err = store.NewMySQLStoreFromConfig(database)
	case "mssql":
		database.Driver = "mssql"
		runtimeStore, err = store.NewMSSQLStoreFromConfig(database)
	case "libsql":
		database.Driver = "libsql"
		runtimeStore, err = store.NewLibSQLStoreFromConfig(database)
	}
	if err != nil {
		return fmt.Errorf("open configured remote database: %w", err)
	}
	if runtimeStore == nil {
		return errors.New("configured remote database store is unavailable")
	}
	defer func() { _ = runtimeStore.Close() }()
	content, err := service.ReadBackupContent(archivePath, password, "app_secrets.json")
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read archived application secrets: %w", err)
	}
	if err == nil {
		var secrets []store.AppSecret
		if err := json.Unmarshal(content, &secrets); err != nil {
			return fmt.Errorf("decode archived application secrets: %w", err)
		}
		secretStore, ok := runtimeStore.(interface {
			RestoreAppSecrets(context.Context, []store.AppSecret, bool) (bool, error)
		})
		if !ok {
			return errors.New("remote application secret restore is unavailable")
		}
		if _, err := secretStore.RestoreAppSecrets(ctx, secrets, false); err != nil {
			return fmt.Errorf("seed remote application secrets: %w", err)
		}
	}
	if sourceDatabaseDriver == "sqlite" {
		seeder, ok := runtimeStore.(store.RemoteRestoreSeeder)
		if !ok {
			return errors.New("remote SQLite snapshot import is unavailable")
		}
		if _, err := seeder.SeedFromSQLiteSnapshots(ctx, filepath.Join(dbDir, "server.db"), filepath.Join(dbDir, "users.db")); err != nil {
			return fmt.Errorf("seed remote application database from SQLite snapshots: %w", err)
		}
	}
	return nil
}

func authorizeMaintenanceRestore(dbDir string) error {
	current, err := user.Current()
	if err != nil {
		return fmt.Errorf("determine restore operator: %w", err)
	}
	if current.Uid == "0" {
		return nil
	}
	serviceIdentity, serviceErr := serviceManager.LookupServiceIdentity("casspeed")
	databasePath := filepath.Join(dbDir, "users.db")
	if _, err := os.Stat(databasePath); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return fmt.Errorf("inspect administrator database: %w", err)
	}
	if serviceErr != nil || current.Uid != strconv.Itoa(serviceIdentity.UID) {
		return fmt.Errorf("restore is denied for this user")
	}
	database, err := store.NewSQLiteStore(databasePath)
	if err != nil {
		return fmt.Errorf("open administrator database: %w", err)
	}
	complete, statusErr := database.GetSetupComplete(context.Background())
	closeErr := database.Close()
	if statusErr != nil || closeErr != nil {
		return errors.Join(statusErr, closeErr)
	}
	if !complete {
		return nil
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return fmt.Errorf("service-user restore requires interactive administrator credentials")
	}
	var username string
	fmt.Print("Administrator username: ")
	if _, err := fmt.Scanln(&username); err != nil || strings.TrimSpace(username) == "" {
		return fmt.Errorf("administrator authentication failed")
	}
	fmt.Print("Administrator password: ")
	password, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Println()
	if err != nil {
		return fmt.Errorf("administrator authentication failed")
	}
	return verifyMaintenanceRestoreAdmin(dbDir, strings.TrimSpace(username), string(password))
}

func verifyMaintenanceRestoreAdmin(dbDir, username, password string) error {
	database, err := store.NewSQLiteStore(filepath.Join(dbDir, "users.db"))
	if err != nil {
		return fmt.Errorf("open administrator database: %w", err)
	}
	defer func() { _ = database.Close() }()
	account, err := database.GetAdminByUsername(context.Background(), strings.TrimSpace(username))
	if err != nil || account == nil || !account.Enabled || !admin.VerifyPassword(password, account.Password) {
		return fmt.Errorf("administrator authentication failed")
	}
	return nil
}

func setConfiguredMaintenanceMode(configPath, selectedMode string) error {
	if selectedMode != "production" && selectedMode != "development" && selectedMode != "debug" {
		return fmt.Errorf("invalid application mode %q", selectedMode)
	}
	cfg, err := config.Load(configPath)
	if err != nil {
		return fmt.Errorf("load configuration: %w", err)
	}
	cfg.Server.Mode = selectedMode
	if err := config.Save(cfg, configPath); err != nil {
		return fmt.Errorf("save configuration: %w", err)
	}
	return nil
}

func authorizeMaintenanceModeChange(dbDir string) error {
	if runningAsRoot() {
		return nil
	}
	current, err := user.Current()
	if err != nil {
		return fmt.Errorf("determine mode-change operator: %w", err)
	}
	serviceIdentity, err := serviceManager.LookupServiceIdentity("casspeed")
	if err != nil || !canChangeMaintenanceMode(false, current.Uid, strconv.Itoa(serviceIdentity.UID)) {
		return fmt.Errorf("mode changes are restricted to root or the casspeed service account")
	}
	databasePath := filepath.Join(dbDir, "users.db")
	if _, err := os.Stat(databasePath); err != nil {
		return fmt.Errorf("administrator credentials are unavailable")
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return fmt.Errorf("service-account mode changes require interactive administrator credentials")
	}
	var username string
	fmt.Print("Administrator username: ")
	if _, err := fmt.Scanln(&username); err != nil || strings.TrimSpace(username) == "" {
		return fmt.Errorf("administrator authentication failed")
	}
	fmt.Print("Administrator password: ")
	password, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Println()
	if err != nil {
		return fmt.Errorf("administrator authentication failed")
	}
	if err := verifyMaintenanceRestoreAdmin(dbDir, strings.TrimSpace(username), string(password)); err != nil {
		return err
	}
	return nil
}

func canChangeMaintenanceMode(elevated bool, currentUID, serviceUID string) bool {
	return elevated || (currentUID != "" && serviceUID != "" && currentUID == serviceUID)
}

func handleMaintenance(binaryName string, cmd string, args []string, configDir string, dirOverrides ...string) {
	fmt.Printf("%s: Maintenance Operations\n", binaryName)
	fmt.Println("─────────────────────────────────────")

	if configDir == "" {
		configDir = os.Getenv("CONFIG_DIR")
	}
	dataDir, cacheDir, logDir, backupDir := "", "", "", ""
	if len(dirOverrides) > 0 {
		dataDir = dirOverrides[0]
	}
	if len(dirOverrides) > 1 {
		cacheDir = dirOverrides[1]
	}
	if len(dirOverrides) > 2 {
		logDir = dirOverrides[2]
	}
	if len(dirOverrides) > 3 {
		backupDir = dirOverrides[3]
	}
	if dataDir == "" {
		dataDir = os.Getenv("DATA_DIR")
	}
	if cacheDir == "" {
		cacheDir = os.Getenv("CACHE_DIR")
	}
	if logDir == "" {
		logDir = os.Getenv("LOG_DIR")
	}
	if backupDir == "" {
		backupDir = os.Getenv("BACKUP_DIR")
	}
	// Detect paths for backup operations
	appPaths, err := paths.Detect(configDir, dataDir, cacheDir, logDir, backupDir)
	if err != nil {
		fmt.Printf("Error detecting paths: %v\n", err)
		os.Exit(1)
	}
	if dbDir := os.Getenv("DATABASE_DIR"); dbDir != "" {
		appPaths.DB = dbDir
	}
	restoreLimits := config.Default().Server.Restore
	if cmd == "backup" || cmd == "restore" {
		maintenanceConfig, err := config.Load(filepath.Join(appPaths.Config, "server.yml"))
		if err != nil {
			fmt.Printf("Error loading configuration: %v\n", err)
			os.Exit(1)
		}
		restoreLimits = maintenanceConfig.Server.Restore
	}
	maxArchiveSize, _ := config.ParseRestoreSize(restoreLimits.MaxArchiveSize)
	maxExpandedSize, _ := config.ParseRestoreSize(restoreLimits.MaxExpandedSize)
	maxRestoreFiles := restoreLimits.MaxFiles
	maxRestorePathLength := restoreLimits.MaxPathLength

	switch cmd {
	case "help", "--help":
		fmt.Printf("Maintenance commands for %s:\n", binaryName)
		fmt.Println("  backup [filename]       Create a backup")
		fmt.Println("  backup test [file]      Verify a backup without restoring it")
		fmt.Println("  restore [backup-file]   Restore a backup")
		fmt.Println("  setup-token             Rotate a pending setup token (root TTY only)")
		fmt.Println("  secret rotate encryption_key   Rotate the at-rest encryption key")
		fmt.Println("  update                  Show update guidance")
		fmt.Println("  mode <production|development|debug>")
		fmt.Println("  setup <credentials|mfa> --confirm \"typed confirmation\"   Recover primary admin credentials or MFA")
	case "backup":
		if len(args) > 0 && args[0] == "test" {
			if len(args) > 2 {
				fmt.Println("Usage: --maintenance backup test [file]")
				os.Exit(1)
			}
			backupFile := ""
			if len(args) > 1 {
				backupFile = args[1]
			}
			backupFiles, err := backupTestCandidates(appPaths.Backup, backupFile)
			if err != nil {
				fmt.Printf("Backup selection failed: %v\n", err)
				os.Exit(1)
			}
			password := ""
			needsPassword := false
			for _, file := range backupFiles {
				needsPassword = needsPassword || strings.HasSuffix(file, ".enc")
			}
			if needsPassword {
				password = os.Getenv("CASSPEED_BACKUP_PASSWORD")
				if password == "" {
					if !term.IsTerminal(int(os.Stdin.Fd())) {
						fmt.Println("Error: set CASSPEED_BACKUP_PASSWORD or run this command in an interactive terminal")
						os.Exit(1)
					}
					fmt.Print("Enter backup password: ")
					secret, readErr := term.ReadPassword(int(os.Stdin.Fd()))
					fmt.Println()
					if readErr != nil {
						fmt.Printf("Error reading backup password: %v\n", readErr)
						os.Exit(1)
					}
					password = string(secret)
				}
			}
			backupSvc := backup.NewService(&backup.Config{
				BackupDir: appPaths.Backup, EncryptionPassword: password, OptionalEncryption: true,
				MaxArchiveSize: maxArchiveSize, MaxExpandedSize: maxExpandedSize,
				MaxFiles: maxRestoreFiles, MaxPathLength: maxRestorePathLength,
			})
			for _, file := range backupFiles {
				if err := backupSvc.VerifyBackup(file, password); err != nil {
					fmt.Printf("Backup verification failed: %s: %v\n", filepath.Base(file), err)
					os.Exit(1)
				}
				fmt.Printf("Backup verified: %s\n", filepath.Base(file))
			}
			return
		}
		fmt.Println("Creating backup...")
		secrets, err := config.LoadOrCreateSecrets(filepath.Join(appPaths.Config, "secrets.yml"))
		if err != nil {
			fmt.Printf("Error loading backup secrets: %v\n", err)
			os.Exit(1)
		}
		if secrets.BackupPasswordUnreadable {
			fmt.Println("Error: configured backup encryption password is unreadable")
			os.Exit(1)
		}
		backupConfig, err := config.Load(filepath.Join(appPaths.Config, "server.yml"))
		if err != nil {
			fmt.Printf("Error loading backup configuration: %v\n", err)
			os.Exit(1)
		}

		backupSvc := backup.NewService(&backup.Config{
			Enabled:            true,
			BackupDir:          appPaths.Backup,
			MaxBackups:         backupConfig.Server.Backup.Retention.MaxBackups,
			KeepWeekly:         backupConfig.Server.Backup.Retention.KeepWeekly,
			KeepMonthly:        backupConfig.Server.Backup.Retention.KeepMonthly,
			KeepYearly:         backupConfig.Server.Backup.Retention.KeepYearly,
			MaxTotalSize:       backupConfig.Server.Backup.Retention.MaxTotalSize,
			ProjectName:        "casspeed",
			AppVersion:         Version,
			DatabaseDriver:     config.NormalizeDatabaseDriver(backupConfig.Server.Database.Driver),
			EncryptionKey:      string(secrets.EncryptionKey),
			EncryptionPassword: secrets.BackupEncryptionPassword,
			PasswordUnreadable: secrets.BackupPasswordUnreadable,
			OptionalEncryption: true,
			DiskThreshold:      backupConfig.Server.Maintenance.Cleanup.DiskThreshold,
			MaxArchiveSize:     maxArchiveSize, MaxExpandedSize: maxExpandedSize,
			MaxFiles: maxRestoreFiles, MaxPathLength: maxRestorePathLength,
		})
		sources := cliBackupSources(appPaths.Config, appPaths.Data, appPaths.DB)
		backupFile, err := backupSvc.CreateSnapshotWithTimestamp(sources, time.Now().UTC())
		if err != nil {
			fmt.Printf("Backup failed: %v\n", err)
			os.Exit(1)
		}

		fmt.Printf("%s Backup created: %s\n", cliEmoji("✅", "[OK]"), backupFile)

	case "restore":
		backupConfig, err := config.Load(filepath.Join(appPaths.Config, "server.yml"))
		if err != nil {
			fmt.Printf("Error loading backup configuration: %v\n", err)
			os.Exit(1)
		}
		dbDir := backupConfig.Runtime.DBDir
		if dbDir == "" {
			dbDir = appPaths.DB
		}
		if err := authorizeMaintenanceRestore(dbDir); err != nil {
			fmt.Printf("Restore authorization failed: %v\n", err)
			os.Exit(1)
		}
		secrets, err := config.LoadOrCreateSecrets(filepath.Join(appPaths.Config, "secrets.yml"))
		if err != nil {
			fmt.Printf("Error loading backup secrets: %v\n", err)
			os.Exit(1)
		}
		backupSvc := backup.NewService(&backup.Config{
			BackupDir: appPaths.Backup, ProjectName: "casspeed", AppVersion: Version,
			MaxBackups:    backupConfig.Server.Backup.Retention.MaxBackups,
			KeepWeekly:    backupConfig.Server.Backup.Retention.KeepWeekly,
			KeepMonthly:   backupConfig.Server.Backup.Retention.KeepMonthly,
			KeepYearly:    backupConfig.Server.Backup.Retention.KeepYearly,
			MaxTotalSize:  backupConfig.Server.Backup.Retention.MaxTotalSize,
			EncryptionKey: string(secrets.EncryptionKey), EncryptionPassword: secrets.BackupEncryptionPassword,
			PasswordUnreadable: secrets.BackupPasswordUnreadable, OptionalEncryption: true,
			DiskThreshold:  backupConfig.Server.Maintenance.Cleanup.DiskThreshold,
			MaxArchiveSize: maxArchiveSize, MaxExpandedSize: maxExpandedSize,
			MaxFiles: maxRestoreFiles, MaxPathLength: maxRestorePathLength,
		})
		backupFile := ""
		if len(args) > 0 {
			backupFile = args[0]
		} else {
			backupFile, err = backupSvc.NewestFullBackup()
		}
		if err != nil {
			fmt.Printf("Unable to select newest full backup: %v\n", err)
			os.Exit(1)
		}
		if !filepath.IsAbs(backupFile) {
			candidate := filepath.Join(appPaths.Backup, backupFile)
			if _, statErr := os.Stat(candidate); statErr == nil {
				backupFile = candidate
			}
		}
		if _, err := os.Stat(backupFile); err != nil {
			fmt.Printf("Backup file not found: %s\n", backupFile)
			os.Exit(1)
		}
		password := ""
		if strings.HasSuffix(backupFile, ".enc") {
			password = os.Getenv("CASSPEED_BACKUP_PASSWORD")
			if password == "" && term.IsTerminal(int(os.Stdin.Fd())) {
				fmt.Print("Enter backup password: ")
				secret, readErr := term.ReadPassword(int(os.Stdin.Fd()))
				fmt.Println()
				if readErr == nil {
					password = string(secret)
				}
			}
			if password == "" {
				fmt.Println("Error: set CASSPEED_BACKUP_PASSWORD or run this command in an interactive terminal")
				os.Exit(1)
			}
		}
		newScheduledPassword := ""
		if strings.HasSuffix(backupFile, ".enc") {
			newScheduledPassword = os.Getenv("CASSPEED_BACKUP_PASSWORD_NEW")
			if newScheduledPassword == "" && term.IsTerminal(int(os.Stdin.Fd())) {
				fmt.Print("Enter new scheduled backup password: ")
				first, readErr := term.ReadPassword(int(os.Stdin.Fd()))
				fmt.Println()
				if readErr != nil {
					fmt.Printf("Error reading scheduled backup password: %v\n", readErr)
					os.Exit(1)
				}
				fmt.Print("Confirm new scheduled backup password: ")
				second, confirmErr := term.ReadPassword(int(os.Stdin.Fd()))
				fmt.Println()
				if confirmErr != nil || string(first) != string(second) || len(first) == 0 {
					fmt.Println("Error: scheduled backup passwords do not match or are empty")
					os.Exit(1)
				}
				newScheduledPassword = string(first)
			}
			if newScheduledPassword == "" {
				fmt.Println("Error: set CASSPEED_BACKUP_PASSWORD_NEW or run this command in an interactive terminal")
				os.Exit(1)
			}
		}
		sourceDatabaseDriver, err := backupSvc.ReadBackupDatabaseDriver(backupFile, password)
		if err != nil {
			fmt.Printf("Backup verification failed: %v\n", err)
			os.Exit(1)
		}

		fmt.Printf("Restoring from: %s\n", backupFile)
		fmt.Printf("%s Warning: This will overwrite existing data!\n", cliEmoji("⚠️", "[WARN]"))
		if term.IsTerminal(int(os.Stdin.Fd())) {
			fmt.Print("Type RESTORE to continue: ")
			var confirmation string
			if _, err := fmt.Scanln(&confirmation); err != nil || confirmation != "RESTORE" {
				fmt.Println("Restore cancelled: confirmation must be RESTORE")
				os.Exit(1)
			}
		} else {
			fmt.Println("Error: restore confirmation requires an interactive terminal")
			os.Exit(1)
		}

		destinations := map[string]string{
			"config": filepath.Dir(filepath.Join(appPaths.Config, "server.yml")),
			"data":   appPaths.Data,
			"db":     dbDir,
		}
		if err := backupSvc.RestoreBackupToPaths(backupFile, password, destinations); err != nil {
			fmt.Printf("Restore failed: %v\n", err)
			os.Exit(1)
		}
		if remoteDatabaseDriver(backupConfig.Server.Database.Driver) {
			if err := restoreRemoteBackupState(context.Background(), backupConfig, dbDir, backupSvc, backupFile, password, sourceDatabaseDriver); err != nil {
				fmt.Printf("Restore completed but remote database import failed: %v\n", err)
				os.Exit(1)
			}
		}
		if newScheduledPassword != "" {
			restoredSecrets, err := config.LoadOrCreateSecrets(filepath.Join(appPaths.Config, "secrets.yml"))
			if err != nil {
				fmt.Printf("Restore completed but scheduled backup password could not be loaded: %v\n", err)
				os.Exit(1)
			}
			if err := config.SaveBackupEncryptionPassword(filepath.Join(appPaths.Config, "secrets.yml"), restoredSecrets.EncryptionKey, newScheduledPassword); err != nil {
				fmt.Printf("Restore completed but scheduled backup password could not be saved: %v\n", err)
				os.Exit(1)
			}
		}
		restoredConfig, err := config.Load(filepath.Join(appPaths.Config, "server.yml"))
		if err != nil {
			fmt.Printf("Restore completed but restored configuration could not be loaded: %v\n", err)
			os.Exit(1)
		}
		recoveryToken, err := createMaintenanceSetupRecoveryToken(context.Background(), restoredConfig, nil, dbDir, filepath.Join(appPaths.Config, "setup_token.txt"), "restore")
		if err != nil {
			fmt.Printf("Restore completed but primary-admin verification could not be marked: %v\n", err)
			os.Exit(1)
		}

		fmt.Printf("%s Restore completed successfully\n", cliEmoji("✅", "[OK]"))
		if term.IsTerminal(int(os.Stdout.Fd())) {
			fmt.Printf("Restore verification token (shown once): %s\n", recoveryToken)
		} else {
			fmt.Println("Primary-admin restore verification is pending. Run --maintenance setup-token from an interactive root terminal to disclose a token.")
		}

	case "update":
		fmt.Println("Server update:")
		fmt.Println("1. Download latest binary from GitHub releases")
		fmt.Println("2. Stop server")
		fmt.Println("3. Replace binary")
		fmt.Println("4. Start server")
		fmt.Println()
		fmt.Println("Docker: docker-compose pull && docker-compose up -d")
	case "mode":
		if len(args) == 1 {
			mode := args[0]
			if mode == "production" || mode == "development" || mode == "debug" {
				if err := authorizeMaintenanceModeChange(appPaths.DB); err != nil {
					fmt.Printf("Mode change denied: %v\n", err)
					os.Exit(1)
				}
				if runningAsRoot() {
					fmt.Println("Warning: changing application mode can affect security and diagnostic exposure.")
				}
				configPath := filepath.Join(appPaths.Config, "server.yml")
				if err := setConfiguredMaintenanceMode(configPath, mode); err != nil {
					fmt.Printf("Mode change failed: %v\n", err)
					os.Exit(1)
				}
				fmt.Printf("Configured application mode as %s. Restart the server to apply it.\n", mode)
			} else {
				fmt.Println("Invalid mode. Use: production, development, or debug")
				os.Exit(2)
			}
		} else {
			fmt.Println("Usage: --maintenance mode <production|development|debug>")
			os.Exit(2)
		}
	case "setup":
		if err := handleMaintenanceSetup(appPaths, args); err != nil {
			fmt.Fprintf(os.Stderr, "Setup recovery failed: %v\n", err)
			os.Exit(1)
		}
	case "setup-token":
		if !paths.IsRunningAsRoot() {
			fmt.Println("Error: --maintenance setup-token requires root privileges")
			os.Exit(1)
		}
		if !term.IsTerminal(int(os.Stdout.Fd())) {
			fmt.Println("Error: --maintenance setup-token requires an interactive TTY")
			os.Exit(1)
		}
		complete, statusErr := maintenanceSetupComplete(appPaths)
		if statusErr != nil {
			fmt.Fprintf(os.Stderr, "Error reading setup status: %v\n", statusErr)
			os.Exit(1)
		}
		admin.SetSetupComplete(complete)
		token, err := rotateMaintenanceSetupToken(appPaths)
		if err != nil {
			if err.Error() == "setup is already complete" {
				fmt.Fprintln(os.Stderr, "setup is already complete")
				os.Exit(2)
			}
			fmt.Printf("Error rotating setup token: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("Setup token (shown once): %s\n", token)
	case "secret":
		if len(args) < 2 || args[0] != "rotate" || args[1] != "encryption_key" {
			fmt.Println("Usage: --maintenance secret rotate encryption_key --confirm encryption_key --reason \"10–500 character reason\"")
			os.Exit(2)
		}
		var confirmation, reason string
		for index := 2; index < len(args); index++ {
			switch args[index] {
			case "--confirm", "--reason":
				if index+1 >= len(args) {
					fmt.Printf("Error: %s requires a value\n", args[index])
					os.Exit(2)
				}
				index++
				switch args[index-1] {
				case "--confirm":
					confirmation = args[index]
				case "--reason":
					reason = args[index]
				}
			default:
				fmt.Printf("Error: unknown secret rotation option %s\n", args[index])
				os.Exit(2)
			}
		}
		suppliedToken := os.Getenv("CASSPEED_SERVER_TOKEN")
		root := paths.IsRunningAsRoot()
		secretsPath := filepath.Join(appPaths.Config, "secrets.yml")
		secrets, err := config.LoadOrCreateSecrets(secretsPath)
		if err != nil {
			fmt.Printf("Error loading rotation authorization: %v\n", err)
			os.Exit(1)
		}
		tokenAuthorized := suppliedToken != "" && subtle.ConstantTimeCompare([]byte(suppliedToken), []byte(secrets.ServerToken)) == 1
		if !root && !tokenAuthorized {
			fmt.Println("Error: encryption-key rotation requires root or a valid server token")
			os.Exit(1)
		}
		interactive := term.IsTerminal(int(os.Stdin.Fd()))
		reader := bufio.NewReader(os.Stdin)
		if confirmation == "" && interactive {
			fmt.Print("Type encryption_key to confirm: ")
			confirmation, _ = reader.ReadString('\n')
			confirmation = strings.TrimSpace(confirmation)
		}
		if confirmation != "encryption_key" {
			fmt.Println("Error: confirmation must be encryption_key")
			os.Exit(1)
		}
		if reason == "" && interactive {
			fmt.Print("Reason (10–500 characters): ")
			reason, _ = reader.ReadString('\n')
			reason = strings.TrimSpace(reason)
		}
		if len(reason) < 10 || len(reason) > 500 {
			fmt.Println("Error: reason must be 10 to 500 characters")
			os.Exit(2)
		}
		maintenanceConfig, err := config.Load(filepath.Join(appPaths.Config, "server.yml"))
		if err != nil {
			fmt.Printf("Error loading server configuration: %v\n", err)
			os.Exit(1)
		}
		database, err := store.NewSQLiteStore(filepath.Join(appPaths.DB, "users.db"))
		if err != nil {
			fmt.Printf("Error opening server database: %v\n", err)
			os.Exit(1)
		}
		defer func() { _ = database.Close() }()
		logger, err := logging.New(appPaths.Log, maintenanceConfig.Server.Logs)
		if err != nil {
			_ = database.Close()
			fmt.Printf("Error initializing audit log: %v\n", err)
			os.Exit(1)
		}
		defer func() { _ = logger.Close(context.Background()) }()
		actor := "cli:server.token"
		if root {
			actor = "cli:root"
		}
		if err := serverRuntime.RotateEncryptionKey(context.Background(), database, secretsPath, appPaths.Data, actor, "local", reason, logger); err != nil {
			_ = logger.Close(context.Background())
			_ = database.Close()
			fmt.Printf("Encryption-key rotation failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("Encryption key rotated successfully; the previous key is retained for 30 days.")
	default:
		fmt.Printf("Unknown maintenance command: %s\n", cmd)
		fmt.Printf("Available: help, backup, restore, update, mode, setup, setup-token, secret\n")
		os.Exit(1)
	}
}

func handleUpdate(binaryName string, cmd string, args []string, configDir, dataDir, databaseDir string) {
	fmt.Printf("%s: Update System\n", binaryName)
	fmt.Println("─────────────────────────────────────")
	updateBranch := "stable"
	if configDir == "" {
		configDir = os.Getenv("CONFIG_DIR")
	}
	if dataDir == "" {
		dataDir = os.Getenv("DATA_DIR")
	}
	updatePaths, pathErr := paths.Detect(configDir, dataDir, "", "", "")
	if pathErr != nil {
		fmt.Fprintf(os.Stderr, "Error detecting update paths: %v\n", pathErr)
		os.Exit(1)
	}
	if databaseDir != "" {
		updatePaths.DB = databaseDir
	}
	if cmd != "branch" {
		if cfg, loadErr := config.Load(filepath.Join(updatePaths.Config, "server.yml")); loadErr != nil {
			fmt.Fprintf(os.Stderr, "Error loading update configuration: %v\n", loadErr)
			os.Exit(1)
		} else if cfg.Server.Update.Branch != "" {
			updateBranch = cfg.Server.Update.Branch
		}
	}
	buildEpoch, _ := strconv.ParseInt(BuildEpoch, 10, 64)

	updateSvc := update.NewService(&update.Config{
		Enabled:    true,
		RepoOwner:  "casapps",
		RepoName:   "casspeed",
		Branch:     updateBranch,
		CurrentVer: Version,
		BuildEpoch: buildEpoch,
	})

	switch cmd {
	case "check":
		fmt.Println("Checking for updates...")
		fmt.Printf("Current version: %s\n", Version)
		fmt.Println()

		release, err := updateSvc.CheckForUpdates()
		if err != nil {
			fmt.Printf("Error checking updates: %v\n", err)
			fmt.Println()
			fmt.Println("Manual check:")
			fmt.Println("https://github.com/casapps/casspeed/releases/latest")
			os.Exit(1)
		}
		if err := recordManualUpdateCheck(updatePaths, updateBranch, Version, release); err != nil {
			fmt.Fprintf(os.Stderr, "Error saving update check result: %v\n", err)
			os.Exit(1)
		}

		if release == nil {
			status := "[OK]"
			if outputprefs.EmojiEnabled() {
				status = "✅"
			}
			fmt.Printf("%s You are running the latest version\n", status)
		} else {
			status := "[NEW]"
			if outputprefs.EmojiEnabled() {
				status = "🆕"
			}
			fmt.Printf("%s New version available: %s\n", status, release.Version)
			fmt.Printf("   Download: %s\n", release.DownloadURL)
			fmt.Println()
			fmt.Printf("Run '%s --update yes' to update\n", binaryName)
		}

	case "yes":
		fmt.Println("Checking for updates...")
		release, err := updateSvc.CheckForUpdates()
		if err != nil {
			fmt.Printf("Error checking updates: %v\n", err)
			os.Exit(1)
		}
		if err := recordManualUpdateCheck(updatePaths, updateBranch, Version, release); err != nil {
			fmt.Fprintf(os.Stderr, "Error saving update check result: %v\n", err)
			os.Exit(1)
		}

		if release == nil {
			fmt.Printf("%s Already running latest version\n", cliEmoji("✅", "[OK]"))
			return
		}

		fmt.Printf("Updating to version %s...\n", release.Version)
		fmt.Printf("%s Downloading...\n", cliEmoji("⏳", "[INFO]"))

		result, err := updateSvc.PerformManualUpdate(context.Background(), updatePaths.Data, release)
		if err != nil {
			fmt.Printf("Update failed: %v\n", err)
			os.Exit(1)
		}
		if result != nil && result.AttemptedVersion != "" && result.AttemptedVersion != release.Version {
			fmt.Printf("Pending update recovery completed for version %s. Run '%s --update yes' again to apply %s.\n", result.AttemptedVersion, binaryName, release.Version)
			return
		}
		if result != nil && result.Event == "update.manual_start_required" {
			fmt.Println("Update is installed and pending startup readiness. Start the server manually to complete verification.")
			return
		}
		if result != nil && result.Event == "update.rolled_back" {
			fmt.Printf("Update to version %s was rolled back to %s.\n", result.AttemptedVersion, result.PreviousVersion)
			os.Exit(1)
		}

		fmt.Printf("%s Update completed successfully.\n", cliEmoji("✅", "[OK]"))

	case "branch":
		if configDir == "" {
			configDir = os.Getenv("CONFIG_DIR")
		}
		appPaths, err := paths.Detect(configDir, "", "", "", "")
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error detecting config path: %v\n", err)
			os.Exit(1)
		}
		if len(args) > 0 {
			branch, err := config.NormalizeUpdateBranch(args[0])
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			if err := config.SaveUpdateBranch(appPaths.Config, branch); err != nil {
				fmt.Fprintf(os.Stderr, "Error saving update branch: %v\n", err)
				os.Exit(1)
			}
			fmt.Printf("Update branch set to: %s\n", branch)
		} else {
			cfg, err := config.Load(filepath.Join(appPaths.Config, "server.yml"))
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error loading server config: %v\n", err)
				os.Exit(1)
			}
			fmt.Printf("Current branch: %s\n", cfg.Server.Update.Branch)
			fmt.Println()
			fmt.Println("Usage: --update branch <stable|beta|devel>")
		}
	default:
		fmt.Printf("Unknown update command: %s\n", cmd)
		fmt.Printf("Available: check, yes, branch <stable|beta|devel>\n")
		os.Exit(1)
	}
}

func cliEmoji(emoji, fallback string) string {
	if outputprefs.EmojiEnabled() {
		return emoji
	}
	return fallback
}

func recordManualUpdateCheck(appPaths *paths.Paths, branch, current string, release *update.Release) error {
	if appPaths == nil {
		return fmt.Errorf("application paths are unavailable")
	}
	latest := current
	available := false
	if release != nil && release.Eligible && !release.Deferred && release.Version != "" {
		latest = release.Version
		available = true
	}
	if err := os.MkdirAll(appPaths.DB, 0700); err != nil {
		return fmt.Errorf("create update-state directory: %w", err)
	}
	stateStore, err := store.NewSchedulerSQLiteStore(filepath.Join(appPaths.DB, "server.db"))
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	saveErr := stateStore.SaveUpdateCheckState(ctx, store.UpdateCheckState{
		ID: "server", Channel: branch, CurrentVersion: current, LatestVersion: latest,
		Available: available, CheckedAt: time.Now().UTC(),
	})
	closeErr := stateStore.Close()
	if saveErr != nil {
		return saveErr
	}
	return closeErr
}
