package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

var completionShells = []string{"bash", "zsh", "fish", "powershell", "pwsh"}
var initShells = []string{"bash", "zsh", "fish", "powershell", "pwsh", "sh", "dash", "ksh"}

func printShellHelp(w io.Writer, languages ...string) error {
	language := agentLanguage("")
	if len(languages) > 0 {
		language = languages[0]
	}
	return writeAgentLine(w, agentText(language, "agent.shell_help", nil))
}

func printShellIntegration(w io.Writer, action string, args []string) error {
	shell := ""
	if len(args) > 0 {
		shell = strings.ToLower(filepath.Base(args[0]))
	}
	if shell == "" {
		shell = detectedShell()
	}
	allowed := completionShells
	if action == "init" {
		allowed = initShells
	}
	if action != "init" && action != "completions" {
		return fmt.Errorf("shell action must be completions or init")
	}
	if !containsString(allowed, shell) {
		return fmt.Errorf("unsupported %s shell %q", action, shell)
	}
	if action == "completions" {
		switch shell {
		case "bash":
			return writeAgentLine(w, "complete -W 'status test register' casspeed-agent")
		case "zsh":
			return writeAgentLine(w, "#compdef casspeed-agent\n_arguments '1:command:(status test register)'")
		case "fish":
			return writeAgentLine(w, "complete -c casspeed-agent -f -a 'status test register'")
		case "powershell", "pwsh":
			return writeAgentLine(w, "Register-ArgumentCompleter -Native -CommandName casspeed-agent -ScriptBlock { param($wordToComplete) @('status','test','register') | Where-Object { $_ -like \"$wordToComplete*\" } }")
		}
		return nil
	}
	switch shell {
	case "bash":
		return writeAgentLine(w, "eval \"$(casspeed-agent --shell completions bash)\"")
	case "zsh":
		return writeAgentLine(w, "eval \"$(casspeed-agent --shell completions zsh)\"")
	case "fish":
		return writeAgentLine(w, "casspeed-agent --shell completions fish | source")
	case "powershell", "pwsh":
		return writeAgentLine(w, "casspeed-agent --shell completions powershell | Out-String | Invoke-Expression")
	case "sh", "dash", "ksh":
		return writeAgentLine(w, "# casspeed-agent has no programmable completion for this shell")
	}
	return nil
}

func detectedShell() string {
	shellPath := strings.TrimSpace(shellEnv())
	if shellPath == "" {
		return "bash"
	}
	path := filepath.Base(shellPath)
	shell := strings.ToLower(path)
	if shell == "" {
		return ""
	}
	if shell == "pwsh.exe" {
		return "pwsh"
	}
	return strings.TrimSuffix(shell, ".exe")
}
func shellEnv() string         { return shellEnvironment() }
func shellEnvironment() string { return os.Getenv("SHELL") }
func containsString(values []string, value string) bool {
	for _, candidate := range values {
		if candidate == value {
			return true
		}
	}
	return false
}
