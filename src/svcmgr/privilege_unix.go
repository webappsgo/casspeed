//go:build !windows

package svcmgr

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

func isElevated() bool         { return os.Geteuid() == 0 }
func windowsCanEscalate() bool { return false }

func execElevated(args []string) error {
	executable, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve executable for elevation: %w", err)
	}
	methods := unixEscalationMethods(runtime.GOOS)
	err = tryEscalationMethods(methods, func(method string) error {
		path, lookupErr := exec.LookPath(method)
		if lookupErr != nil {
			return errEscalationUnavailable
		}
		switch method {
		case "osascript":
			return runAppleScript(path, executable, args)
		case "pkexec":
			return runInteractive(path, append([]string{executable}, args...)...)
		default:
			return runInteractive(path, unixEscalationArgs(method, executable, args)...)
		}
	})
	if err == nil {
		return nil
	}
	var failures []error
	if !errors.Is(err, errEscalationUnavailable) {
		failures = append(failures, err)
	}
	if methodAllowedAfterConsent(runtime.GOOS, "su") {
		if path, lookupErr := exec.LookPath("su"); lookupErr == nil {
			suErr := runInteractive(path, unixEscalationArgs("su", executable, args)...)
			if suErr == nil {
				return nil
			}
			failures = append(failures, suErr)
		}
	}
	if len(failures) == 0 {
		return errEscalationUnavailable
	}
	return fmt.Errorf("all available escalation methods failed: %w", failures[len(failures)-1])
}

func tryEscalationMethods(methods []string, invoke func(string) error) error {
	var failures []error
	for _, method := range methods {
		err := invoke(method)
		if err == nil {
			return nil
		}
		if !errors.Is(err, errEscalationUnavailable) {
			failures = append(failures, err)
		}
	}
	if len(failures) == 0 {
		return errEscalationUnavailable
	}
	return fmt.Errorf("all available escalation methods failed: %w", failures[len(failures)-1])
}

func unixEscalationMethods(goos string) []string {
	switch goos {
	case "darwin":
		return []string{"sudo", "osascript"}
	case "freebsd", "openbsd", "netbsd", "dragonfly":
		return []string{"doas", "sudo"}
	default:
		return []string{"sudo", "doas", "pkexec"}
	}
}

func methodAllowedAfterConsent(goos, method string) bool {
	return method == "su" && goos != "darwin"
}

func runAppleScript(osascript, executable string, args []string) error {
	command := shellQuoteUnix(executable)
	for _, arg := range args {
		command += " " + shellQuoteUnix(arg)
	}
	script := "do shell script " + appleQuote(command) + " with administrator privileges"
	return runInteractive(osascript, "-e", script)
}

func shellQuoteUnix(value string) string {
	return "'" + stringsReplaceSingleQuote(value) + "'"
}

func stringsReplaceSingleQuote(value string) string {
	return strings.ReplaceAll(value, "'", "'\\''")
}

func appleQuote(value string) string {
	return "\"" + strings.ReplaceAll(strings.ReplaceAll(value, "\\", "\\\\"), "\"", "\\\"") + "\""
}
