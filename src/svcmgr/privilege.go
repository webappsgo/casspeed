package svcmgr

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"runtime"
	"strings"
)

// IsElevated reports whether the current process has administrator privileges.
func IsElevated() bool { return isElevated() }

// CanEscalate reports whether a supported privilege prompt or credential path exists.
// The su password is deliberately never probed; su is only a post-consent fallback.
func CanEscalate() bool {
	if isElevated() {
		return true
	}
	if runtime.GOOS == "windows" {
		return windowsCanEscalate()
	}
	_, sudoAvailable := exec.LookPath("sudo")
	sudoAllowed := sudoAvailable == nil && exec.Command("sudo", "-n", "true").Run() == nil
	_, doasAvailable := exec.LookPath("doas")
	doasAllowed := doasAvailable == nil && (exec.Command("doas", "-n", "true").Run() == nil || exec.Command("doas", "-C", "/etc/doas.conf", "true").Run() == nil)
	_, pkexecAvailable := exec.LookPath("pkexec")
	graphical := os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != ""
	return canEscalateUnix(runtime.GOOS, hasGroup("sudo", "wheel", "admin"), sudoAllowed,
		doasAllowed, doasAvailable == nil, pkexecAvailable == nil, graphical)
}

func canEscalateUnix(goos string, inPrivilegeGroup, sudoAllowed, doasAllowed, doasAvailable, pkexecAvailable, graphical bool) bool {
	if goos == "darwin" {
		return inPrivilegeGroup || sudoAllowed
	}
	if inPrivilegeGroup || sudoAllowed || doasAvailable && doasAllowed {
		return true
	}
	return goos == "linux" && pkexecAvailable && graphical
}

func hasGroup(names ...string) bool {
	current, err := user.Current()
	if err != nil {
		return false
	}
	ids, err := current.GroupIds()
	if err != nil {
		return false
	}
	for _, id := range ids {
		group, err := user.LookupGroupId(id)
		if err != nil {
			continue
		}
		for _, name := range names {
			if group.Name == name {
				return true
			}
		}
	}
	return false
}

// Escalate asks for consent and re-executes the current binary with args.
// A nil prompt is treated as a declined request.
func Escalate(action string, args []string, prompt func(string) (bool, error)) error {
	if isElevated() {
		return nil
	}
	if !CanEscalate() {
		return fmt.Errorf("%s requires administrator privileges; no supported escalation method is available", action)
	}
	if prompt == nil {
		return fmt.Errorf("%s requires administrator privileges and consent was not provided", action)
	}
	accepted, err := prompt(fmt.Sprintf("%s requires administrator privileges. Continue? [y/N]", action))
	if err != nil {
		return err
	}
	if !accepted {
		return fmt.Errorf("%s cancelled: administrator privileges were declined", action)
	}
	return execElevated(args)
}

func unixEscalationArgs(method, executable string, args []string) []string {
	full := append([]string{executable}, args...)
	switch method {
	case "sudo":
		return append([]string{"-E", "--"}, full...)
	case "doas":
		return append([]string{"--"}, full...)
	case "su":
		quoted := make([]string, len(full))
		for i, arg := range full {
			quoted[i] = "'" + strings.ReplaceAll(arg, "'", "'\\''") + "'"
		}
		return []string{"-c", strings.Join(quoted, " ")}
	default:
		return full
	}
}

func runInteractive(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s escalation failed: %w", name, err)
	}
	return nil
}

var errEscalationUnavailable = errors.New("no escalation method is available")
