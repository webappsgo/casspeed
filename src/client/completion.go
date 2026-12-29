package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type clientCompletionOption struct {
	name        string
	short       string
	description string
	usage       string
	values      []string
	pathValue   bool
	takesValue  bool
}

type clientCompletionCommand struct {
	name        string
	usage       string
	description string
}

var clientCompletionOptions = []clientCompletionOption{
	{name: "--help", short: "-h", description: "Show help"},
	{name: "--version", short: "-v", description: "Show version"},
	{name: "--shell", description: "Print shell completions or init command", usage: " ACTION [SHELL]", values: []string{"completions", "init"}, takesValue: true},
	{name: "--debug", description: "Enable debug output"},
	{name: "--color", usage: " MODE", description: "Color output: auto, on, off", values: []string{"auto", "on", "off"}, takesValue: true},
	{name: "--server", usage: " URL", description: "Server URL (or set CASSPEED_SERVER_PRIMARY)", takesValue: true},
	{name: "--config", usage: " FILE", description: "Load a CLI config file or named profile", pathValue: true, takesValue: true},
	{name: "--lang", usage: " CODE", description: "Language for output (default: auto)", values: []string{"en", "es", "fr", "de", "it", "ar"}, takesValue: true},
	{name: "--token", usage: " TOKEN", description: "API token", takesValue: true},
	{name: "--token-file", usage: " FILE", description: "Read API token from file", pathValue: true, takesValue: true},
	{name: "--admin", description: "Use the server administrator command namespace (requires adm_ token)"},
	{name: "--user", usage: " NAME", description: "Target a user's URL-scoped API resources", takesValue: true},
	{name: "--format", usage: " FORMAT", description: "table, json, or plain", values: []string{"table", "json", "plain"}, takesValue: true},
	{name: "--update", description: "Check for updates or request an update", usage: " [check|yes]", values: []string{"check", "yes"}, takesValue: true},
}

var clientCompletionCommands = []clientCompletionCommand{
	{name: "test", description: "Run a speed test"},
	{name: "health", description: "Show server health"},
	{name: "history", description: "List saved test results"},
	{name: "share", usage: "TEST_ID", description: "Create a public share link for a saved result"},
	{name: "login", usage: "[TOKEN]", description: "Save an API token for later commands"},
	{name: "api", usage: "METHOD PATH [JSON]", description: "Call a versioned JSON API route"},
}

var clientCompletionShells = []string{"bash", "zsh", "fish", "powershell", "pwsh"}

var clientAdminCommandPath = []string{"server", "config", "set"}

var clientAdminConfigKeys = []string{
	"server.port",
	"server.mode",
	"test.max_threads",
	"test.default_duration",
	"test.max_concurrent",
	"branding.title",
	"branding.tagline",
	"branding.description",
	"branding.logo",
	"branding.favicon",
	"branding.theme",
	"branding.accent_color",
}

func writeClientUsage(stdout io.Writer, binaryName string) {
	fmt.Fprintf(stdout, "%s - CasSpeed CLI Client\n\nUsage: %s [options] [command]\n\nCommands:\n", binaryName, binaryName)
	for _, command := range clientCompletionCommands {
		name := command.name
		if command.usage != "" {
			name += " " + command.usage
		}
		fmt.Fprintf(stdout, "  %-30s %s\n", name, command.description)
	}
	fmt.Fprintf(stdout, "  --admin %s KEY VALUE  Set server configuration through the admin API\n", strings.Join(clientAdminCommandPath, " "))
	fmt.Fprintln(stdout, "\nOptions:")
	for _, option := range clientCompletionOptions {
		name := option.name
		if option.short != "" {
			name = option.short + ", " + name
		}
		value := option.usage
		description := option.description
		if option.name == "--server" && strings.TrimSpace(OfficialSite) != "" {
			description += " (default: " + strings.TrimSpace(OfficialSite) + ")"
		}
		if option.takesValue && value == "" {
			value = " VALUE"
		}
		fmt.Fprintf(stdout, "  %-24s %s\n", name+value, description)
	}
	fmt.Fprintln(stdout)
}

func clientCompletionCandidates(words []string) []string {
	if len(words) == 0 {
		return clientRootCandidates(nil)
	}
	current := words[len(words)-1]
	if name, value, hasValue := strings.Cut(current, "="); hasValue {
		if option, ok := clientCompletionOptionByName(name); ok {
			if option.pathValue {
				paths := clientConfigPathCandidates(value)
				if name == "--config" {
					paths = append(paths, clientConfigProfileCandidates(value)...)
				}
				for index := range paths {
					paths[index] = name + "=" + paths[index]
				}
				return paths
			}
			return filterClientCandidates(option.values, value)
		}
	}
	prior := words[:len(words)-1]
	used := make(map[string]bool)
	expected := ""
	shellAction := ""
	shellNameSeen := false
	admin := false
	adminParts := make([]string, 0, 3)
	command := ""
	commandArgs := 0

	for index := 0; index < len(prior); index++ {
		word := prior[index]
		if expected != "" {
			if expected == "--shell" {
				shellAction = word
			} else if expected == "--admin" {
				admin = word == "server" || word == "config" || word == "set"
			}
			used[expected] = true
			expected = ""
			continue
		}
		if strings.HasPrefix(word, "--") {
			name, value, hasValue := strings.Cut(word, "=")
			option, ok := clientCompletionOptionByName(name)
			if !ok {
				continue
			}
			if option.name == "--admin" {
				admin = true
			}
			if option.name == "--shell" && hasValue {
				shellAction = value
			}
			used[name] = true
			if !hasValue && option.takesValue {
				expected = option.name
			}
			continue
		}
		if word == "-h" || word == "-v" {
			used["--help"] = word == "-h"
			used["--version"] = word == "-v"
			continue
		}
		if shellAction != "" && !shellNameSeen && (shellAction == "completions" || shellAction == "init") {
			shellNameSeen = true
			continue
		}
		if admin {
			adminParts = append(adminParts, word)
			continue
		}
		if command == "" {
			if isClientCommand(word) {
				command = word
			}
		} else {
			commandArgs++
		}
	}

	var candidates []string
	switch {
	case expected == "--shell":
		if option, ok := clientCompletionOptionByName(expected); ok {
			candidates = append(candidates, option.values...)
		}
	case expected == "--format" || expected == "--color" || expected == "--update" || expected == "--lang":
		if option, ok := clientCompletionOptionByName(expected); ok {
			candidates = append(candidates, option.values...)
		}
	case expected == "--config":
		candidates = append(candidates, clientConfigProfileCandidates(current)...)
		candidates = append(candidates, clientConfigPathCandidates(current)...)
	case expected == "--token-file":
		candidates = append(candidates, clientConfigPathCandidates(current)...)
	case expected != "":
		candidates = nil
	case shellAction != "" && !shellNameSeen:
		candidates = append(candidates, clientCompletionShells...)
	case admin:
		prefixMatches := len(adminParts) <= len(clientAdminCommandPath)
		for index, part := range adminParts {
			if part != clientAdminCommandPath[index] {
				prefixMatches = false
				break
			}
		}
		if prefixMatches && len(adminParts) < len(clientAdminCommandPath) {
			candidates = append(candidates, clientAdminCommandPath[len(adminParts)])
		} else if prefixMatches && len(adminParts) == len(clientAdminCommandPath) {
			candidates = append(candidates, clientAdminConfigKeys...)
		}
	case command == "api" && commandArgs == 0:
		candidates = append(candidates, "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")
	case command == "":
		candidates = clientRootCandidates(used)
	default:
		candidates = clientGlobalFlagCandidates(used)
	}

	return filterClientCandidates(candidates, current)
}

func clientRootCandidates(used map[string]bool) []string {
	candidates := clientGlobalFlagCandidates(used)
	for _, command := range clientCompletionCommands {
		candidates = append(candidates, command.name)
	}
	return candidates
}

func clientGlobalFlagCandidates(used map[string]bool) []string {
	candidates := make([]string, 0, len(clientCompletionOptions))
	for _, option := range clientCompletionOptions {
		if used != nil && used[option.name] {
			continue
		}
		candidates = append(candidates, option.name)
		if option.short != "" {
			candidates = append(candidates, option.short)
		}
	}
	return candidates
}

func clientCompletionOptionByName(name string) (clientCompletionOption, bool) {
	for _, option := range clientCompletionOptions {
		if option.name == name {
			return option, true
		}
	}
	return clientCompletionOption{}, false
}

func clientConfigProfiles() []string {
	defaultPath, err := cliConfigPath("")
	if err != nil {
		return nil
	}
	root := filepath.Dir(defaultPath)
	profiles := make([]string, 0)
	var collect func(string) error
	collect = func(directory string) error {
		entries, err := os.ReadDir(directory)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if entry.Type()&os.ModeSymlink != 0 {
				continue
			}
			path := filepath.Join(directory, entry.Name())
			if entry.IsDir() {
				if err := collect(path); err != nil {
					return err
				}
				continue
			}
			extension := strings.ToLower(filepath.Ext(entry.Name()))
			if extension != ".yml" && extension != ".yaml" {
				continue
			}
			relative, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			name := strings.TrimSuffix(relative, filepath.Ext(relative))
			if name != "cli" || filepath.Dir(relative) != "." {
				profiles = append(profiles, filepath.ToSlash(name))
			}
		}
		return nil
	}
	if err := collect(root); err != nil {
		return nil
	}
	sort.Strings(profiles)
	return profiles
}

func clientConfigProfileCandidates(prefix string) []string {
	normalizedPrefix := filepath.ToSlash(prefix)
	profiles := make([]string, 0)
	for _, profile := range clientConfigProfiles() {
		if !strings.HasPrefix(profile, normalizedPrefix) {
			continue
		}
		if filepath.Separator != '/' {
			profile = filepath.FromSlash(profile)
		}
		profiles = append(profiles, profile)
	}
	return profiles
}

func clientPathCandidates(prefix string) []string {
	originalPrefix := prefix
	expandedPrefix := prefix
	homePrefix := ""
	if prefix == "~" || strings.HasPrefix(prefix, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil
		}
		homePrefix = home
		if prefix == "~" {
			expandedPrefix = home
		} else {
			expandedPrefix = filepath.Join(home, prefix[2:])
		}
	}
	parent := filepath.Dir(expandedPrefix)
	base := filepath.Base(expandedPrefix)
	if strings.HasSuffix(prefix, string(filepath.Separator)) || strings.HasSuffix(prefix, "/") || strings.HasSuffix(prefix, "\\") {
		parent = filepath.Clean(expandedPrefix)
		base = ""
	}
	if prefix == "" {
		parent = "."
		base = ""
	}
	entries, err := os.ReadDir(parent)
	if err != nil {
		return nil
	}
	candidates := make([]string, 0, len(entries))
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), base) {
			continue
		}
		candidate := entry.Name()
		if parent != "." {
			candidate = filepath.Join(parent, entry.Name())
		} else if strings.HasPrefix(originalPrefix, "."+string(filepath.Separator)) {
			candidate = "." + string(filepath.Separator) + entry.Name()
		}
		if homePrefix != "" {
			candidate = "~" + strings.TrimPrefix(candidate, homePrefix)
		}
		if entry.IsDir() {
			candidate += string(filepath.Separator)
		}
		candidates = append(candidates, candidate)
	}
	return candidates
}

func clientConfigPathCandidates(prefix string) []string {
	if filepath.IsAbs(prefix) || prefix == "~" || strings.HasPrefix(prefix, "~/") {
		return clientPathCandidates(prefix)
	}
	defaultPath, err := cliConfigPath("")
	if err != nil {
		return nil
	}
	root := filepath.Dir(defaultPath)
	parentRelative := filepath.Dir(prefix)
	base := filepath.Base(prefix)
	if strings.HasSuffix(prefix, string(filepath.Separator)) || strings.HasSuffix(prefix, "/") || strings.HasSuffix(prefix, "\\") {
		parentRelative = filepath.Clean(prefix)
		base = ""
	}
	if prefix == "" {
		parentRelative = "."
		base = ""
	}
	parent := root
	if parentRelative != "." {
		parent = filepath.Join(root, parentRelative)
	}
	entries, err := os.ReadDir(parent)
	if err != nil {
		return nil
	}
	candidates := make([]string, 0, len(entries))
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), base) {
			continue
		}
		candidate := entry.Name()
		if parentRelative != "." {
			candidate = filepath.Join(parentRelative, entry.Name())
		}
		if entry.IsDir() {
			candidate += string(filepath.Separator)
		}
		candidates = append(candidates, candidate)
	}
	return candidates
}

func filterClientCandidates(candidates []string, prefix string) []string {
	filtered := make([]string, 0, len(candidates))
	for _, candidate := range candidates {
		if strings.HasPrefix(candidate, prefix) {
			filtered = append(filtered, candidate)
		}
	}
	return filtered
}

func writeClientCompletionCandidates(stdout io.Writer, words []string) {
	for _, candidate := range clientCompletionCandidates(words) {
		fmt.Fprintln(stdout, candidate)
	}
}

func generateClientBashCompletion(binaryName string) string {
	command := bashCompletionQuote(binaryName)
	return fmt.Sprintf(`__%s_complete() {
  local item
  local -a words
  COMPREPLY=()
  words=("${COMP_WORDS[@]:1:COMP_CWORD}")
  while IFS= read -r item; do COMPREPLY+=("$item"); done < <(%s --shell complete -- "${words[@]}")
}
complete -F __%s_complete %s
`, sanitizeCompletionFunctionName(binaryName), command, sanitizeCompletionFunctionName(binaryName), command)
}

func generateClientZshCompletion(binaryName string) string {
	command := shellSingleQuote(binaryName)
	return fmt.Sprintf(`#compdef %s
_%s() {
  local -a completion_words candidates
  completion_words=("${(@)words[2,CURRENT]}")
  candidates=("${(@f)$(%s --shell complete -- "${completion_words[@]}")}")
  compadd -Q -- "${candidates[@]}"
}
if (( $+functions[compdef] )); then
  compdef _%s %s
fi
`, binaryName, sanitizeCompletionFunctionName(binaryName), command, sanitizeCompletionFunctionName(binaryName), shellSingleQuote(binaryName))
}

func generateClientFishCompletion(binaryName string) string {
	command := fishCompletionQuote(binaryName)
	function := sanitizeCompletionFunctionName(binaryName)
	return fmt.Sprintf(`function __%s_candidates
  set -l completion_words (commandline -opc)
  set -l current_word (commandline -ct)
  if test (count $completion_words) -gt 0; and test $completion_words[1] = %s
    set -e completion_words[1]
  end
  %s --shell complete -- $completion_words $current_word
end
complete -c %s -f -a '(__%s_candidates)'
`, function, fishCompletionQuote(binaryName), command, binaryName, function)
}

func generateClientPowerShellCompletion(binaryName string) string {
	command := powershellCompletionQuote(binaryName)
	return fmt.Sprintf(`Register-ArgumentCompleter -CommandName %s -ScriptBlock {
  param($wordToComplete, $commandAst, $cursorPosition)
  $completionWords = @($commandAst.CommandElements | Select-Object -Skip 1 | ForEach-Object { $_.Extent.Text })
  if ($completionWords.Count -gt 0 -and $completionWords[$completionWords.Count - 1] -eq $wordToComplete) {
    $completionWords[$completionWords.Count - 1] = $wordToComplete
  } else {
    $completionWords += $wordToComplete
  }
  & %s --shell complete -- @completionWords | Where-Object { $_ -like "$wordToComplete*" }
}
`, command, command)
}

func sanitizeCompletionFunctionName(value string) string {
	var builder strings.Builder
	for _, char := range value {
		if char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' || char == '_' {
			builder.WriteRune(char)
		} else {
			builder.WriteByte('_')
		}
	}
	if builder.Len() == 0 {
		return "casspeed_cli"
	}
	return builder.String()
}

func shellSingleQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'"
}

func bashCompletionQuote(value string) string {
	return shellSingleQuote(value)
}

func fishCompletionQuote(value string) string {
	return shellSingleQuote(value)
}

func powershellCompletionQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "''") + "'"
}
