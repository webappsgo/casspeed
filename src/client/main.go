package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/casapps/casspeed/src/client/tui"
	"github.com/casapps/casspeed/src/common/display"
	"github.com/casapps/casspeed/src/common/i18n"
	outputprefs "github.com/casapps/casspeed/src/common/output"
	projectconfig "github.com/casapps/casspeed/src/config"
	"golang.org/x/term"
)

var (
	Version   = "dev"
	CommitID  = "unknown"
	BuildDate = "unknown"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	outputprefs.SetSettings(outputprefs.Settings{})
	args = normalizeUpdateArgument(args)
	binaryName := filepath.Base(os.Args[0])
	flags := flag.NewFlagSet(binaryName, flag.ContinueOnError)
	flags.SetOutput(stderr)
	serverURL := flags.String("server", "", "Server URL (or set CASSPEED_SERVER_PRIMARY)")
	configProfile := flags.String("config", "", "CLI config file or profile name")
	language := flags.String("lang", "", "Language for output (default: auto)")
	color := flags.String("color", "auto", "Color output: auto, on, off")
	debug := flags.Bool("debug", false, "Enable debug output")
	shell := flags.String("shell", "", "Shell integration: completions or init [SHELL]")
	token := flags.String("token", "", "API token")
	tokenFile := flags.String("token-file", "", "Read API token from file")
	admin := flags.Bool("admin", false, "Run authenticated server administrator commands")
	userContext := flags.String("user", "", "Target a user's URL-scoped API resources (use @NAME to force user context)")
	output := flags.String("output", "table", "Output format: json or table")
	update := flags.String("update", "", "Check for updates or request an update: check, yes")
	showVersion := false
	flags.BoolVar(&showVersion, "version", false, "Show version")
	flags.BoolVar(&showVersion, "v", false, "Show version (short)")
	showHelp := false
	flags.BoolVar(&showHelp, "help", false, "Show help")
	flags.BoolVar(&showHelp, "h", false, "Show help (short)")
	flags.Usage = func() {
		_, _ = fmt.Fprintf(stdout, `%s - CasSpeed CLI Client

Usage: %s [options] [command]

Commands:
  test                 Run a speed test
  health               Show server health
  history              List your saved test results
  share TEST_ID        Create a public share link for a saved result
  login                Save an API token for later commands
  api METHOD PATH      Call a versioned JSON API route
  --admin server config set KEY VALUE  Set server configuration through the admin API

Options:
  -h, --help           Show this help
  -v, --version        Show version
  --shell ACTION       Print shell completions or init command
  --debug              Enable debug output
  --color MODE         Color output: auto, on, off
  --server URL         Server URL (or set CASSPEED_SERVER_PRIMARY)
  --config FILE        Load a CLI config file or named profile
  --lang CODE          Language for output (en, es, fr, de, it, ar)
  --token TOKEN        API token
  --token-file FILE    Read API token from file
  --admin              Use the server administrator command namespace (requires adm_ token)
  --user NAME          Target a user's URL-scoped API resources
  --output FORMAT      table, json, or plain
  --update [ACTION]    check for a CLI update or request one (check, yes)

`, binaryName, binaryName)
	}
	if command, ok := clientCommandHelp(args, "shell"); ok {
		printClientCommandHelp(stdout, binaryName, command)
		return 0
	}
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if showHelp {
		flags.Usage()
		return 0
	}
	if showVersion {
		_, _ = fmt.Fprintf(stdout, "%s v%s (%s) built %s\n", binaryName, Version, CommitID, BuildDate)
		return 0
	}
	if *shell != "" {
		return printClientShell(stdout, stderr, binaryName, *shell, flags.Args())
	}
	commandArgs := flags.Args()
	if !strings.EqualFold(strings.TrimSpace(*color), "auto") {
		if _, parseErr := projectconfig.ParseBool(*color, false); parseErr != nil {
			_, _ = fmt.Fprintln(stderr, "error: --color must be auto or a boolean value")
			return 2
		}
	}
	if *output != "json" && *output != "table" && *output != "plain" {
		_, _ = fmt.Fprintln(stderr, "error: output format must be table, json, or plain")
		return 2
	}
	colorFlagSet, debugFlagSet, tokenFlagSet := false, false, false
	outputFlagSet, languageFlagSet := false, false
	flags.Visit(func(parsed *flag.Flag) {
		switch parsed.Name {
		case "color":
			colorFlagSet = true
		case "debug":
			debugFlagSet = true
		case "output":
			outputFlagSet = true
		case "lang":
			languageFlagSet = true
		case "token":
			tokenFlagSet = true
		}
	})
	configPath, err := cliConfigPath(*configProfile)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if err := initializeCLIStorage(configPath); err != nil {
		_, _ = fmt.Fprintf(stderr, "error: initialize CLI storage: %v\n", err)
		return 74
	}
	config, err := loadCLIConfig(configPath)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 78
	}
	if err := validateClientPreferences(config); err != nil {
		_, _ = fmt.Fprintf(stderr, "error: invalid CLI config: %v\n", err)
		return 78
	}
	runtimePreferences, err := resolveCLIRuntimePreferences(config, os.Getenv)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: invalid CLI runtime preference: %v\n", err)
		return 78
	}
	apiVersion, err := resolveCLIAPIVersion(config.Server.APIVersion)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 78
	}
	colorMode := *color
	configuredColor := strings.ToLower(strings.TrimSpace(config.Output.Color))
	if !colorFlagSet {
		if configured := os.Getenv("CASSPEED_OUTPUT_COLOR"); configured != "" {
			colorMode = strings.ToLower(strings.TrimSpace(configured))
			configuredColor = colorMode
		} else if config.Output.Color != "" {
			colorMode = strings.ToLower(strings.TrimSpace(config.Output.Color))
		}
	}
	if !strings.EqualFold(strings.TrimSpace(colorMode), "auto") {
		if _, parseErr := projectconfig.ParseBool(colorMode, false); parseErr != nil {
			_, _ = fmt.Fprintln(stderr, "error: output color must be auto or a boolean value")
			return 78
		}
	}
	var forceColor *bool
	if colorFlagSet && colorMode != "auto" {
		force, _ := projectconfig.ParseBool(colorMode, false)
		forceColor = &force
	}
	if configuredColor == "auto" {
		configuredColor = ""
	}
	configuredEmoji, emojiErr := resolveClientOutputEmoji(config.Output.Emoji, os.Getenv("CASSPEED_OUTPUT_EMOJI"), os.Getenv("CASSPEED_OUTPUT_EMOJI") != "")
	if emojiErr != nil {
		_, _ = fmt.Fprintln(stderr, "warning: invalid CASSPEED_OUTPUT_EMOJI; using configured default")
	}
	outputprefs.SetSettings(outputprefs.Settings{Color: configuredColor, Emoji: configuredEmoji})
	debugEnabled := *debug
	if !debugFlagSet {
		debugEnabled = config.Debug
		if env, exists := os.LookupEnv("CASSPEED_DEBUG"); exists {
			parsed, parseErr := projectconfig.ParseBool(env, debugEnabled)
			if parseErr != nil {
				_, _ = fmt.Fprintln(stderr, "warning: invalid CASSPEED_DEBUG; using configured default")
			} else {
				debugEnabled = parsed
			}
		}
	}
	outputFormat := *output
	if !outputFlagSet {
		if env := os.Getenv("CASSPEED_OUTPUT_FORMAT"); env != "" {
			outputFormat = strings.ToLower(strings.TrimSpace(env))
		} else if config.Output.Format != "" {
			outputFormat = strings.ToLower(strings.TrimSpace(config.Output.Format))
		}
	}
	if outputFormat != "json" && outputFormat != "table" && outputFormat != "plain" {
		_, _ = fmt.Fprintln(stderr, "error: output format must be table, json, or plain")
		if outputFlagSet {
			return 2
		}
		return 78
	}
	quiet, verbose := config.Output.Quiet, config.Output.Verbose
	pager := strings.ToLower(strings.TrimSpace(config.Output.Pager))
	if pager == "" {
		pager = "auto"
	}
	if pager != "auto" && pager != "always" && pager != "never" {
		_, _ = fmt.Fprintln(stderr, "error: output.pager must be auto, always, or never")
		return 78
	}
	tuiEnabled := configuredBool(config.TUI.Enabled, true)
	displayEnvironment := display.DetectDisplayEnv()
	displayMode := resolveClientDisplayPreference(config.Display.Mode)
	selectedDisplayMode, displayErr := selectClientDisplayMode(displayMode, tuiEnabled, len(commandArgs) > 0 || *update != "" || *admin, displayEnvironment)
	if displayErr != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", displayErr)
		return 2
	}
	if len(commandArgs) == 0 && *update == "" && !*admin && selectedDisplayMode != display.ModeTUI {
		_, _ = fmt.Fprintf(stderr, "error: no command was provided and no interactive display is available; run '%s --help'\n", binaryName)
		return 2
	}
	tuiMouse := configuredBool(config.TUI.Mouse, true)
	tuiUnicode := configuredBool(config.TUI.Unicode, true)
	tuiTheme := strings.ToLower(strings.TrimSpace(config.TUI.Theme))
	if tuiTheme == "" {
		tuiTheme = "dark"
	}
	if tuiTheme != "dark" && tuiTheme != "light" && tuiTheme != "system" {
		_, _ = fmt.Fprintln(stderr, "error: tui.theme must be dark, light, or system")
		return 78
	}
	serverFlagSet := false
	flags.Visit(func(parsed *flag.Flag) {
		if parsed.Name == "server" {
			serverFlagSet = true
		}
	})
	if *serverURL == "" {
		*serverURL = os.Getenv("CASSPEED_SERVER_PRIMARY")
	}
	if *serverURL == "" {
		*serverURL = config.Server.Primary
	}
	promptedForServer := false
	if *serverURL == "" && term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd())) {
		promptedForServer = true
		_, _ = fmt.Fprint(stdout, "Server URL: ")
		var answer string
		if _, err := fmt.Fscanln(os.Stdin, &answer); err != nil {
			_, _ = fmt.Fprintf(stderr, "error: read server URL: %v\n", err)
			return 1
		}
		*serverURL = answer
	}
	if *serverURL == "" {
		_, _ = fmt.Fprintf(stderr, "error: server URL is required; use --server URL, CASSPEED_SERVER_PRIMARY, or server.primary in %s\n", configPath)
		return 2
	}
	if !validServerURL(*serverURL) {
		_, _ = fmt.Fprintln(stderr, "error: server URL must be an absolute http or https URL without credentials")
		return 2
	}
	if serverFlagSet || promptedForServer {
		if err := saveServerPrimary(configPath, *serverURL); err != nil {
			_, _ = fmt.Fprintf(stderr, "error: save server URL: %v\n", err)
			return 74
		}
	}
	resolvedLanguage := i18n.Normalize(resolveCLILanguage(*language, languageFlagSet, config.Defaults.Language, os.Getenv("LC_ALL"), os.Getenv("LANG")))
	resolvedToken, tokenSource, tokenSourcePath, err := resolveTokenWithSource(*token, *tokenFile, configPath, config.Auth.Token, config.Auth.TokenFile)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if tokenFlagSet {
		if !validCLIToken(*token) {
			_, _ = fmt.Fprintln(stderr, "error: API token does not match the documented token format")
			return 2
		}
	}
	if resolvedToken != "" && !validCLIToken(resolvedToken) {
		_, _ = fmt.Fprintln(stderr, "error: API token does not match the documented token format")
		return 78
	}
	if tokenFlagSet {
		persisted := !validCLIToken(config.Auth.Token)
		if err := saveCLITokenIfUnset(configPath, *token); err != nil {
			_, _ = fmt.Fprintf(stderr, "error: save API token: %v\n", err)
			return 74
		}
		if persisted {
			tokenSource = "config_token"
			tokenSourcePath = configPath
		}
	}
	if *update != "" && *update != "check" && *update != "yes" {
		_, _ = fmt.Fprintln(stderr, "error: --update must be check or yes")
		return 2
	}
	if *update == "check" && len(commandArgs) > 0 {
		_, _ = fmt.Fprintln(stderr, "error: --update check cannot be combined with a command")
		return 2
	}
	updateCode, updated := checkAndUpdateCLI(*serverURL, resolvedToken, *update, os.Args, os.Stdin, stdout, stderr, configPath, tokenSource, tokenSourcePath)
	if *update == "check" || updated || updateCode != 0 {
		return updateCode
	}
	adminPath := config.Server.AdminPath
	if adminPath == "" {
		adminPath = "administration"
	}
	options := clientOptions{serverURL: *serverURL, clusterURLs: config.Server.Cluster, adminPath: adminPath, token: resolvedToken, tokenSource: tokenSource, tokenSourcePath: tokenSourcePath, configPath: configPath, tokenFile: *tokenFile, userContext: *userContext, apiVersion: apiVersion, output: outputFormat, language: resolvedLanguage, debug: debugEnabled, quiet: quiet, verbose: verbose, pager: pager, serverTimeout: runtimePreferences.ServerTimeout, retryAttempts: runtimePreferences.RetryAttempts, retryDelay: runtimePreferences.RetryDelay, cacheEnabled: runtimePreferences.CacheEnabled, cacheTTL: runtimePreferences.CacheTTL, cacheMaxSize: runtimePreferences.CacheMaxSize, runtimePreferences: true, forceColor: forceColor, terminalTheme: tuiTheme, loggingLevel: runtimePreferences.LogLevel, loggingFile: runtimePreferences.LogFile, loggingRotate: runtimePreferences.LogRotate, loggingKeep: runtimePreferences.LogKeep}
	if selectedDisplayMode == display.ModeTUI && tuiEnabled {
		actions := []tui.Action{
			{Name: "test", Label: "Speed test", Description: "Measure this connection", Key: "t"},
			{Name: "health", Label: "Server health", Description: "Check server availability", Key: "h"},
			{Name: "history", Label: "Test history", Description: "List saved speed tests", Key: "r"},
			{Name: "share", Label: "Share a result", Description: "Create a public result link", Key: "s", Prompt: "Test ID"},
			{Name: "login", Label: "Save API token", Description: "Authenticate future commands", Key: "l", Prompt: "API token", Secret: true},
			{Name: "api", Label: "API request", Description: "Call an API route", Key: "a", Prompt: "METHOD /api/PATH"},
		}
		handler := clientTUIActionHandler(options)
		if err := tui.RunWithModel(tui.NewInteractiveWithDraftStore(*serverURL, actions, handler, newClientTUIDraftStore(configPath)), outputprefs.ColorEnabled(forceColor), tuiTheme, tuiMouse, tuiUnicode); err != nil {
			_, _ = fmt.Fprintf(stderr, "TUI error: %v\n", err)
			return 1
		}
		return 0
	}
	if len(commandArgs) == 0 && !*admin {
		_, _ = fmt.Fprintf(stderr, "error: no command was provided and no interactive terminal is available; run '%s --help'\n", binaryName)
		return 2
	}
	command := "test"
	if *admin {
		command = "admin"
		return execute(command, commandArgs, options, stdout, stderr)
	}
	if len(commandArgs) > 0 {
		command = commandArgs[0]
		commandArgs = commandArgs[1:]
	}
	return execute(command, commandArgs, options, stdout, stderr)
}

func selectClientDisplayMode(configured string, tuiEnabled, hasCommand bool, environment display.Environment) (display.Mode, error) {
	if hasCommand {
		return display.ModeCLI, nil
	}
	switch strings.TrimSpace(configured) {
	case "gui":
		if !environment.HasDisplay || environment.IsSSH || environment.IsMosh {
			return "", errors.New("gui_unavailable: a local graphical display is not available")
		}
		return "", errors.New("gui_unavailable: this CLI build does not include GUI support")
	case "tui":
		if !environment.IsTerminal {
			return "", errors.New("TUI mode requires an interactive terminal")
		}
		return display.ModeTUI, nil
	case "", "auto":
		if !tuiEnabled {
			return display.ModeCLI, nil
		}
		if environment.IsSSH || environment.IsMosh {
			if environment.IsTerminal {
				return display.ModeTUI, nil
			}
			return display.ModeHeadless, nil
		}
		if environment.Mode == display.ModeGUI && environment.IsTerminal {
			return display.ModeTUI, nil
		}
		return environment.Mode, nil
	default:
		return "", fmt.Errorf("unsupported display mode %q", configured)
	}
}

func resolveClientDisplayPreference(configured string) string {
	return strings.ToLower(strings.TrimSpace(configured))
}

func clientTUIActionHandler(options clientOptions) tui.ActionHandler {
	return func(_ context.Context, command, argument string, progress func(string)) (string, error) {
		var actionOutput, actionErrors bytes.Buffer
		options.progress = progress
		var actionArgs []string
		if argument != "" {
			if command == "api" {
				actionArgs = strings.Fields(argument)
			} else {
				actionArgs = []string{argument}
			}
		}
		code := execute(command, actionArgs, options, &actionOutput, &actionErrors)
		if code != 0 {
			if code == 77 {
				return actionOutput.String(), tui.ErrTokenInvalid
			}
			message := strings.TrimSpace(actionErrors.String())
			if message == "" {
				message = fmt.Sprintf("command exited with status %d", code)
			}
			return actionOutput.String(), errors.New(message)
		}
		return actionOutput.String(), nil
	}
}

func normalizeUpdateArgument(args []string) []string {
	updated := append([]string(nil), args...)
	for index, argument := range updated {
		if argument != "--update" {
			continue
		}
		if index+1 == len(updated) || strings.HasPrefix(updated[index+1], "-") || isClientCommand(updated[index+1]) {
			updated[index] = "--update=yes"
		}
	}
	return updated
}

func isClientCommand(value string) bool {
	switch value {
	case "test", "health", "history", "share", "login", "api":
		return true
	default:
		return false
	}
}

func truthy(value string) bool {
	return projectconfig.IsTruthy(value)
}

func clientCommandHelp(args []string, commands ...string) (string, bool) {
	for i := 0; i+1 < len(args); i++ {
		if args[i+1] != "--help" && args[i+1] != "-h" && args[i+1] != "help" {
			continue
		}
		for _, command := range commands {
			if args[i] == "--"+command {
				return command, true
			}
		}
	}
	return "", false
}

func printClientCommandHelp(stdout io.Writer, binaryName, command string) {
	_, _ = fmt.Fprintf(stdout, "Shell integration for %s\n\nUsage: %s --shell {completions|init} [SHELL]\n\nSupported shells: bash, zsh, fish, powershell, pwsh; sh, dash and ksh support init only.\n", binaryName, binaryName)
	_ = command
}

func printClientShell(stdout, stderr io.Writer, binaryName, action string, args []string) int {
	shellName := ""
	if len(args) > 1 {
		_, _ = fmt.Fprintln(stderr, "error: --shell accepts at most one shell name")
		return 2
	}
	if len(args) == 1 {
		shellName = normalizeClientShell(args[0])
	} else if shellPath := os.Getenv("SHELL"); shellPath != "" {
		shellName = normalizeClientShell(shellPath)
	} else {
		shellName = "bash"
	}
	if action != "init" && action != "completions" {
		_, _ = fmt.Fprintln(stderr, "error: --shell must be init or completions")
		return 2
	}
	if action == "init" && (shellName == "sh" || shellName == "dash" || shellName == "ksh") {
		_, _ = fmt.Fprintln(stdout, "# Shell has no programmable completions")
		return 0
	}
	if action == "init" {
		switch shellName {
		case "bash", "zsh":
			_, _ = fmt.Fprintf(stdout, "eval \"$(%s --shell completions %s)\"\n", binaryName, shellName)
			return 0
		case "fish":
			_, _ = fmt.Fprintf(stdout, "%s --shell completions fish | source\n", binaryName)
			return 0
		case "powershell", "pwsh":
			_, _ = fmt.Fprintf(stdout, "%s --shell completions %s | Out-String | Invoke-Expression\n", binaryName, shellName)
			return 0
		}
	}
	switch shellName {
	case "bash":
		_, _ = fmt.Fprintf(stdout, "_%s_complete() { COMPREPLY=( $(compgen -W '-h -v --help --version --shell --debug --color --lang --config --server --token --token-file --user --output --update --admin test health history share login api server config set' -- \"${COMP_WORDS[COMP_CWORD]}\") ); }\ncomplete -F _%s_complete %s\n", binaryName, binaryName, binaryName)
	case "zsh":
		_, _ = fmt.Fprintf(stdout, "#compdef %s\n_arguments '*:command:(test health history share login api server config set)' '-h[Show help]' '-v[Show version]' '--help[Show help]' '--version[Show version]' '--shell[Shell integration]' '--debug[Enable debug output]' '--color[Color output]:mode:(auto on off)' '--lang[Language]:code:' '--config[CLI config profile or file]:file:_files' '--server[Server URL]:url:' '--token[API token]' '--token-file[Token file]:file:_files' '--user[User context]:username:' '--admin[Server admin commands]' '--output[Output format]:format:(table json plain)' '--update[Update action]:action:(check yes)'\n", binaryName)
	case "fish":
		_, _ = fmt.Fprintf(stdout, "complete -c %s -f -a 'test health history share login api server config set' -l user -d 'User context'\n", binaryName)
		for _, flag := range []string{"help", "version", "shell", "debug", "color", "lang", "config", "server", "token", "token-file", "admin", "output", "update"} {
			_, _ = fmt.Fprintf(stdout, "complete -c %s -l %s\n", binaryName, flag)
		}
	case "powershell", "pwsh":
		_, _ = fmt.Fprintf(stdout, "Register-ArgumentCompleter -CommandName %s -ScriptBlock { param($wordToComplete) 'test','health','history','share','login','api','server','config','set','-h','-v','--help','--version','--shell','--debug','--color','--lang','--config','--server','--token','--token-file','--user','--admin','--output','--update' | Where-Object { $_ -like \"$wordToComplete*\" } }\n", binaryName)
	default:
		_, _ = fmt.Fprintf(stderr, "error: unsupported shell %q (supported: bash, zsh, fish, powershell, pwsh; sh, dash and ksh init only)\n", shellName)
		return 2
	}
	return 0
}

func normalizeClientShell(shell string) string {
	return strings.TrimSuffix(strings.ToLower(filepath.Base(strings.TrimSpace(shell))), ".exe")
}
