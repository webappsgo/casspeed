package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"

	"github.com/casapps/casspeed/src/common/i18n"
	"github.com/casapps/casspeed/src/common/output"
	projectconfig "github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/svcmgr"
)

var Version = "dev"
var CommitID = "unknown"
var BuildDate = "unknown"
var OfficialSite = ""
var agentLogger *slog.Logger

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	args = normalizeAgentUpdateArgument(args)
	name := filepath.Base(os.Args[0])
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	for index, arg := range args {
		if arg == "--shell" && index+1 < len(args) && args[index+1] == "--help" {
			if err := printShellHelp(stdout, agentLanguageFromArgs(args)); err != nil {
				return 74
			}
			return 0
		}
	}
	server := fs.String("server", "", "Server URL")
	configDir := fs.String("config", "", "Configuration directory")
	dataDir := fs.String("data", "", "Data directory")
	logDir := fs.String("log", "", "Log directory")
	tokenFile := fs.String("token-file", "", "Read agent token from a private file or - for stdin")
	mode := fs.String("mode", "", "Application mode")
	debug := fs.Bool("debug", false, "Enable debug logging")
	color := fs.String("color", "auto", "Color output: auto or a boolean value")
	lang := fs.String("lang", "", "Language for output")
	shell := fs.String("shell", "", "Print shell completions or initialization")
	status := fs.Bool("status", false, "Show agent health")
	service := fs.String("service", "", "Service management command")
	update := fs.String("update", "", "Check or perform self-update")
	showVersion, showHelp := false, false
	fs.BoolVar(&showVersion, "version", false, "Show version")
	fs.BoolVar(&showVersion, "v", false, "Show version (short)")
	fs.BoolVar(&showHelp, "help", false, "Show help")
	fs.BoolVar(&showHelp, "h", false, "Show help (short)")
	if err := fs.Parse(args); err != nil {
		if _, writeErr := fmt.Fprintln(stderr, agentText(agentLanguage(*lang), "agent.error.arguments", nil)); writeErr != nil {
			return 74
		}
		return 2
	}
	if showHelp {
		if err := printHelp(stdout, name, agentLanguage(*lang)); err != nil {
			return 74
		}
		return 0
	}
	if showVersion {
		if _, err := fmt.Fprintf(stdout, "%s v%s (%s) built %s\n", name, Version, CommitID, BuildDate); err != nil {
			return 74
		}
		return 0
	}
	if *shell != "" {
		if err := printShellIntegration(stdout, *shell, fs.Args()); err != nil {
			if _, writeErr := fmt.Fprintln(stderr, agentText(agentLanguage(*lang), "agent.error.shell", nil)); writeErr != nil {
				return 74
			}
			return 2
		}
		return 0
	}
	forceColor, colorErr := agentColorOverride(*color)
	if colorErr != nil {
		if _, err := fmt.Fprintln(stderr, agentText(agentLanguage(*lang), "agent.error.color", nil)); err != nil {
			return 74
		}
		return 2
	}
	if *mode != "" && *mode != "production" && *mode != "development" && *mode != "debug" {
		if _, err := fmt.Fprintln(stderr, agentText(agentLanguage(*lang), "agent.error.mode", nil)); err != nil {
			return 74
		}
		return 2
	}
	if *service != "" {
		if err := manageService(*service, agentLanguage(*lang)); err != nil {
			if _, writeErr := fmt.Fprintln(stderr, agentText(agentLanguage(*lang), "agent.error.service", nil)); writeErr != nil {
				return 74
			}
			if errors.Is(err, os.ErrPermission) {
				return 77
			}
			return 1
		}
		return 0
	}
	if *update != "" && *update != "check" && *update != "yes" {
		if _, err := fmt.Fprintln(stderr, agentText(agentLanguage(*lang), "agent.error.update_argument", nil)); err != nil {
			return 74
		}
		return 2
	}
	var command string
	if fs.NArg() > 0 {
		command = fs.Arg(0)
	}
	if command != "" && command != "status" && command != "test" && command != "register" {
		if err := writeAgentLine(stderr, agentText(agentLanguage(*lang), "agent.error.unknown_command", nil)); err != nil {
			return 74
		}
		return 2
	}
	if command == "test" || command == "register" {
		*status = false
	}
	if command == "status" {
		*status = true
	}
	cfg, err := loadConfig(*configDir, *dataDir, *server, os.Getenv, *logDir)
	if err != nil {
		if err := writeAgentLine(stderr, agentText(agentLanguage(*lang), "agent.error.config", nil)); err != nil {
			return 74
		}
		return 78
	}
	if *lang != "" {
		cfg.Lang = *lang
	}
	if *debug {
		cfg.Debug = true
		cfg.Mode = "debug"
	}
	if *mode != "" {
		cfg.Mode = *mode
	}
	output.SetSettings(output.Settings{Color: cfg.Output.Color, Emoji: cfg.Output.Emoji})
	if cfg.Debug {
		cfg.Logging.Level = "debug"
	}
	logger, err := newAgentLogger(cfg, cfg.logPath, stderr)
	if err != nil {
		if err := writeAgentLine(stderr, agentText(cfg.Lang, "agent.error.logging", nil)); err != nil {
			return 74
		}
		return 74
	}
	agentLogger = logger
	logAgentUpdateCompletion(logger, filepath.Join(cfg.dataPath, "agent-update-complete"))
	source := *tokenFile
	if source == "" {
		source = cfg.Auth.TokenFile
	}
	if source != "" {
		token, e := readAgentToken(source)
		if e != nil {
			if err := writeAgentLine(stderr, agentText(cfg.Lang, "agent.error.token_file", nil)); err != nil {
				return 74
			}
			return 78
		}
		cfg.Auth.Token = token
	}
	if cfg.Auth.Token == "" {
		if err := writeAgentLine(stderr, agentText(cfg.Lang, "agent.error.token_required", nil)); err != nil {
			return 74
		}
		return 78
	}
	if err := validateAgentToken(cfg.Auth.Token); err != nil {
		if err := writeAgentLine(stderr, agentText(cfg.Lang, "agent.error.token_invalid", nil)); err != nil {
			return 74
		}
		return 78
	}
	if err := secureConfigPermissions(cfg.configPath); err != nil {
		if err := writeAgentLine(stderr, agentText(cfg.Lang, "agent.error.config_permissions", nil)); err != nil {
			return 74
		}
		return 78
	}
	base, err := url.Parse(strings.TrimRight(cfg.Server.Primary, "/"))
	if err != nil || base.Host == "" || (base.Scheme != "https" && base.Scheme != "http") {
		if err := writeAgentLine(stderr, agentText(cfg.Lang, "agent.error.server_url", nil)); err != nil {
			return 74
		}
		return 78
	}
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Timeout: cfg.timeout, Jar: jar}
	connection := &agentConnection{}
	var officialSite *url.URL
	if OfficialSite != "" {
		if parsed, parseErr := url.Parse(OfficialSite); parseErr == nil && parsed.Host != "" && (parsed.Scheme == "http" || parsed.Scheme == "https") {
			officialSite = parsed
		}
	}
	api := agentAPI{base: base, fallback: officialSite, version: cfg.apiVersion, adminPath: cfg.Server.AdminPath, lang: cfg.Lang, client: client, token: cfg.Auth.Token, retry: cfg.Server.Retry, retryDelay: cfg.retryDelay, connection: connection}
	api.replaceNodes(cfg.Server.Cluster)
	autodiscoverCtx, autodiscoverCancel := context.WithTimeout(context.Background(), cfg.timeout)
	if err := verifyAgentServer(autodiscoverCtx, api); err != nil {
		autodiscoverCancel()
		logger.Warn("agent.server_autodiscover_failed", "error", err.Error())
		if err := writeAgentLine(stderr, agentText(cfg.Lang, "agent.error.server_url", nil)); err != nil {
			return 74
		}
		return 78
	}
	autodiscoverCancel()
	discoveryCtx, discoveryCancel := context.WithTimeout(context.Background(), cfg.timeout)
	primary, nodes, discoveryErr := api.discoverCluster(discoveryCtx)
	discoveryCancel()
	if discoveryErr == nil {
		applyDiscoveredCluster(&cfg, api, primary, nodes)
	} else {
		logger.Warn("agent.cluster_discovery_failed", "error", discoveryErr.Error())
	}
	if command == "status" || *status {
		ctx, cancel := context.WithTimeout(context.Background(), cfg.timeout)
		defer cancel()
		if err := api.health(ctx, cfg, 0); err != nil {
			if err := writeAgentLine(stderr, agentText(cfg.Lang, "agent.error.health_check", nil)); err != nil {
				return 74
			}
			return 1
		}
		serviceState, err := localServiceStatus()
		if err != nil {
			if err := writeAgentLine(stderr, agentText(cfg.Lang, "agent.error.service_health", nil)); err != nil {
				return 74
			}
			return 1
		}
		if err := writeAgentLine(stdout, agentText(cfg.Lang, "agent.status", map[string]string{"name": name, "version": Version, "hostname": cfg.Identity.Hostname, "server": cfg.Server.Primary, "service": serviceState})); err != nil {
			return 74
		}
		if serviceState == "inactive" || serviceState == "stopped" {
			if err := writeAgentLine(stderr, agentText(cfg.Lang, "agent.error.service_stopped", nil)); err != nil {
				return 74
			}
			return 1
		}
		return 0
	}
	ctx, cancel := signal.NotifyContext(context.Background(), agentSignals()...)
	defer cancel()
	if command == "test" {
		if err := api.health(ctx, cfg, 0); err != nil {
			if err := writeAgentLine(stderr, agentText(cfg.Lang, "agent.error.connection_test", nil)); err != nil {
				return 74
			}
			return 69
		}
		if err := writeAgentLine(stdout, agentText(cfg.Lang, "agent.connection_success", nil)); err != nil {
			return 74
		}
		return 0
	}
	marker := filepath.Join(cfg.dataPath, "agent-registration.json")
	registeredNew := false
	if command == "register" || command == "" && *update == "" && registrationRequired(marker, cfg.Auth.Token) {
		registered, err := api.register(ctx, cfg)
		if err != nil {
			if err := writeAgentLine(stderr, agentText(cfg.Lang, "agent.error.registration", nil)); err != nil {
				return 74
			}
			return exitFor(err)
		}
		cfg.Auth.TokenFile = ""
		if err := saveConfig(cfg.configPath, cfg.config); err != nil {
			if err := writeAgentLine(stderr, agentText(cfg.Lang, "agent.error.config_save", nil)); err != nil {
				return 74
			}
			return 1
		}
		if err := writeRegistrationMarker(marker, cfg.Auth.Token, registered.Data.AgentID); err != nil {
			if err := writeAgentLine(stderr, agentText(cfg.Lang, "agent.error.registration_state_save", nil)); err != nil {
				return 74
			}
			return 1
		}
		registeredNew = true
		if err := writeAgentLine(stdout, agentText(cfg.Lang, "agent.registration_success", map[string]string{"name": registered.Data.Name, "id": registered.Data.AgentID})); err != nil {
			return 74
		}
	}
	if registeredNew && command == "" && *update == "" && svcmgr.StartedElevated() {
		if err := manageService("install"); err != nil {
			if err := writeAgentLine(stderr, agentText(cfg.Lang, "agent.error.service_install", nil)); err != nil {
				return 74
			}
			if logger != nil {
				logger.Error("agent.service_install_failed", "error", err.Error())
			}
			return exitFor(err)
		}
		if err := writeAgentLine(stdout, agentText(cfg.Lang, "agent.service_installed", nil)); err != nil {
			return 74
		}
		return 0
	}
	if command == "" && *update == "" {
		if err := printAgentBanner(stdout, name, Version, resolvedAgentMode(cfg), cfg.Server.Primary, cfg.Identity.Hostname, cfg.Identity.Tags, forceColor, cfg.Lang); err != nil {
			if err := writeAgentLine(stderr, agentText(cfg.Lang, "agent.error.stopped", nil)); err != nil {
				return 74
			}
			return 74
		}
	}
	if *update != "" {
		return runManualAgentUpdate(ctx, api, cfg, *update, stdout, stderr)
	}
	if err := runAgent(ctx, api, cfg); err != nil {
		if errors.Is(err, errAgentRestart) {
			return 75
		}
		if err := writeAgentLine(stderr, agentText(cfg.Lang, "agent.error.stopped", nil)); err != nil {
			return 74
		}
		return exitFor(err)
	}
	return 0
}

func agentColorOverride(value string) (*bool, error) {
	if strings.EqualFold(strings.TrimSpace(value), "auto") {
		return nil, nil
	}
	enabled, err := projectconfig.ParseBool(value, false)
	if err != nil {
		return nil, err
	}
	return &enabled, nil
}

func normalizeAgentUpdateArgument(args []string) []string {
	out := append([]string(nil), args...)
	for i, arg := range out {
		if arg == "--update" && (i+1 == len(out) || strings.HasPrefix(out[i+1], "-")) {
			out[i] = "--update=yes"
		}
	}
	return out
}
func resolvedAgentMode(c runtimeConfig) string {
	if c.Mode != "" {
		return c.Mode
	}
	return "production"
}

func printHelp(w io.Writer, name string, languages ...string) error {
	language := "en"
	if len(languages) > 0 {
		language = languages[0]
	}
	return writeAgentLine(w, agentText(language, "agent.help", map[string]string{"name": name, "version": Version}))
}

func writeAgentLine(w io.Writer, value string) error {
	_, err := fmt.Fprintln(w, value)
	return err
}

func agentLanguage(language string) string {
	if language == "" {
		language = os.Getenv("LANG")
	}
	return i18n.Normalize(language)
}

func agentLanguageFromArgs(args []string) string {
	for index, arg := range args {
		if arg == "--lang" && index+1 < len(args) {
			return agentLanguage(args[index+1])
		}
		if strings.HasPrefix(arg, "--lang=") {
			return agentLanguage(strings.TrimPrefix(arg, "--lang="))
		}
	}
	return agentLanguage("")
}

func readAgentToken(source string) (string, error) {
	var b []byte
	var err error
	if source == "-" {
		line, e := bufio.NewReader(os.Stdin).ReadString('\n')
		if e != nil && !errors.Is(e, io.EOF) {
			return "", e
		}
		b = []byte(strings.TrimRight(line, "\r\n"))
	} else {
		info, e := os.Lstat(source)
		if e != nil {
			return "", e
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return "", errors.New("token file must be a regular non-symlink file")
		}
		if info.Mode().Perm()&0077 != 0 {
			return "", fmt.Errorf("token file %s must not be readable or writable by group or others", source)
		}
		b, err = os.ReadFile(source)
		if err != nil {
			return "", err
		}
		if strings.Contains(string(b), "\n") {
			b = []byte(strings.SplitN(string(b), "\n", 2)[0])
		}
	}
	return strings.TrimSpace(string(b)), nil
}

func secureConfigPermissions(path string) error {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return errors.New("agent config must be a regular non-symlink file")
	}
	if info.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("agent config %s must not be accessible by group or others", path)
	}
	return nil
}

func registrationRequired(path, token string) bool {
	data, err := os.ReadFile(path)
	if err != nil {
		return true
	}
	var stored struct {
		TokenHash string `json:"token_hash"`
		AgentID   string `json:"agent_id"`
	}
	if json.Unmarshal(data, &stored) != nil || stored.AgentID == "" {
		return true
	}
	digest := sha256.Sum256([]byte(token))
	return stored.TokenHash != hex.EncodeToString(digest[:])
}

func writeRegistrationMarker(path, token, agentID string) error {
	digest := sha256.Sum256([]byte(token))
	data, err := json.Marshal(struct {
		TokenHash string `json:"token_hash"`
		AgentID   string `json:"agent_id"`
	}{hex.EncodeToString(digest[:]), agentID})
	if err != nil {
		return err
	}
	if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".registration-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if err = tmp.Chmod(0600); err == nil {
		_, err = tmp.Write(data)
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(name, path)
}

func applyDiscoveredCluster(cfg *runtimeConfig, api agentAPI, primary string, nodes []string) {
	if primary != "" {
		if candidate, err := url.Parse(primary); err == nil && candidate.Host != "" && (candidate.Scheme == "http" || candidate.Scheme == "https") && candidate.User == nil && candidate.RawQuery == "" && candidate.Fragment == "" {
			candidate.Path = strings.TrimRight(candidate.Path, "/")
			*api.base = *candidate
			api.setActive(candidate)
			cfg.Server.Primary = strings.TrimRight(candidate.String(), "/")
		}
	}
	api.replaceNodes(nodes)
	cfg.Server.Cluster = append([]string(nil), nodes...)
	if err := saveConfig(cfg.configPath, cfg.config); err != nil && agentLogger != nil {
		agentLogger.Warn("agent.cluster_config_save_failed", "error", err.Error())
	}
}

func manageService(action string, languages ...string) error {
	if action == "--install" {
		action = "install"
	}
	if action == "--uninstall" {
		action = "uninstall"
	}
	if action == "--disable" {
		action = "disable"
	}
	if action == "--help" {
		language := agentLanguage("")
		if len(languages) > 0 {
			language = languages[0]
		}
		return writeAgentLine(os.Stdout, agentText(language, "agent.service_help", nil))
	}
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	manager := svcmgr.New("casspeed-agent", executable, "casspeed-agent")
	if err = manager.SelectServiceMode(action == "install"); err != nil {
		return err
	}
	switch action {
	case "install":
		if err := manager.Install(); err != nil {
			return err
		}
		return configureServiceRecovery()
	case "uninstall":
		return manager.Uninstall()
	case "start":
		return manager.Start()
	case "stop":
		return manager.Stop()
	case "restart":
		return manager.Restart()
	case "reload":
		return manager.Reload()
	case "disable":
		return manager.Disable()
	default:
		return fmt.Errorf("unknown service action %q", action)
	}
}

func exitFor(err error) int {
	if err == nil {
		return 0
	}
	var statusErr interface{ StatusCode() int }
	if errors.As(err, &statusErr) {
		switch statusErr.StatusCode() {
		case 401, 403:
			return 77
		case 404:
			return 66
		case 422:
			return 65
		}
	}
	return 69
}
