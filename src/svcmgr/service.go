package svcmgr

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

const serviceDocumentationURL = "https://github.com/webappsgo/casspeed/tree/main/docs"

// Manager handles systemd service management
type Manager struct {
	ServiceName string
	BinaryPath  string
	User        string
	platform    string
	serviceDir  string
	rootDir     string
	plistPath   string
	runner      commandRunner
	initSystem  string
	userMode    bool
}

// Identity describes the fixed service account used for unprivileged runtime.
type Identity struct {
	Name string
	UID  int
	GID  int
	Home string
}

var startedElevated = isElevated()

// StartedElevated reports whether this process had administrator privileges
// when the service package initialized, before the application drops them.
func StartedElevated() bool { return startedElevated }

// EnsureServiceAccount creates or validates the system service account and its writable paths.
func EnsureServiceAccount(internalName string) (Identity, error) {
	return EnsureServiceAccountAt(internalName)
}

// EnsureServiceAccountAt provisions or validates the identity and owns the supplied runtime directories.
func EnsureServiceAccountAt(internalName string, directories ...string) (Identity, error) {
	if !validServiceName(internalName) {
		return Identity{}, fmt.Errorf("invalid service account name %q", internalName)
	}
	m := New(internalName, "", internalName)
	if err := m.ensureServiceAccount(directories...); err != nil {
		return Identity{}, err
	}
	return LookupServiceIdentity(internalName)
}

// LookupServiceIdentity resolves the service account uid, gid, and home directory.
func LookupServiceIdentity(internalName string) (Identity, error) {
	account, err := user.Lookup(internalName)
	if err != nil {
		return Identity{}, fmt.Errorf("lookup service account %q: %w", internalName, err)
	}
	uid, uidErr := strconv.Atoi(account.Uid)
	if uidErr != nil {
		return Identity{}, fmt.Errorf("invalid uid for service account %q: %w", internalName, uidErr)
	}
	gid, gidErr := strconv.Atoi(account.Gid)
	if gidErr != nil {
		return Identity{}, fmt.Errorf("invalid gid for service account %q: %w", internalName, gidErr)
	}
	return Identity{Name: internalName, UID: uid, GID: gid, Home: account.HomeDir}, nil
}

// EnsureRuntimePaths owns runtime trees recursively and backup directories themselves only.
func EnsureRuntimePaths(identity Identity, recursivePaths, directoryOnlyPaths []string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	for _, root := range recursivePaths {
		if err := os.MkdirAll(root, 0755); err != nil {
			return fmt.Errorf("create runtime path %s: %w", root, err)
		}
		err := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			info, err := entry.Info()
			if err != nil {
				return err
			}
			if info.Mode()&os.ModeSymlink != 0 {
				return os.Lchown(path, identity.UID, identity.GID)
			}
			return os.Chown(path, identity.UID, identity.GID)
		})
		if err != nil {
			return fmt.Errorf("set runtime ownership for %s: %w", root, err)
		}
	}
	for _, dir := range directoryOnlyPaths {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return fmt.Errorf("create directory %s: %w", dir, err)
		}
		if err := os.Chown(dir, identity.UID, identity.GID); err != nil {
			return fmt.Errorf("set directory ownership for %s: %w", dir, err)
		}
	}
	return nil
}

func validServiceName(name string) bool {
	if name == "" || len(name) > 32 {
		return false
	}
	for _, char := range name {
		if char < 'a' || char > 'z' {
			if char < '0' || char > '9' {
				if char != '-' && char != '_' {
					return false
				}
			}
		}
	}
	return true
}

type commandRunner interface {
	Run(string, ...string) error
	Output(string, ...string) ([]byte, error)
	CombinedOutput(string, ...string) ([]byte, error)
}

type execCommandRunner struct{}

func (execCommandRunner) Run(name string, args ...string) error {
	return exec.Command(name, args...).Run()
}

func (execCommandRunner) Output(name string, args ...string) ([]byte, error) {
	return exec.Command(name, args...).Output()
}

func (execCommandRunner) CombinedOutput(name string, args ...string) ([]byte, error) {
	return exec.Command(name, args...).CombinedOutput()
}

func (m *Manager) goos() string {
	if m.platform != "" {
		return m.platform
	}
	return runtime.GOOS
}

func (m *Manager) commands() commandRunner {
	if m.runner != nil {
		return m.runner
	}
	return execCommandRunner{}
}

// InitSystem reports the running service manager selected by the AI.md order.
func (m *Manager) InitSystem() string {
	if m.initSystem != "" {
		return m.initSystem
	}
	return DetectInitSystem(m.goos(), os.Stat, exec.LookPath, func() bool {
		out, err := exec.Command("pgrep", "-x", "s6-svscan").Output()
		return err == nil && len(out) != 0
	})
}

// DetectInitSystem selects the first running host service manager.
func DetectInitSystem(goos string, stat func(string) (os.FileInfo, error), lookPath func(string) (string, error), s6Running func() bool) string {
	if goos == "windows" {
		return "windows"
	}
	if goos == "darwin" {
		return "launchd"
	}
	if goos == "freebsd" || goos == "openbsd" || goos == "netbsd" {
		return "rc.d"
	}
	if goos != "linux" {
		return ""
	}
	exists := func(path string) bool { _, err := stat(path); return err == nil }
	if exists("/run/systemd/system") {
		return "systemd"
	}
	if exists("/sbin/openrc-run") && exists("/run/openrc") {
		return "openrc"
	}
	if exists("/etc/runit") {
		return "runit"
	}
	if _, err := lookPath("sv"); err == nil {
		return "runit"
	}
	if _, err := lookPath("s6-svc"); err == nil && s6Running() {
		return "s6"
	}
	if exists("/etc/init.d") {
		if _, err := lookPath("update-rc.d"); err == nil {
			return "sysv"
		}
		if _, err := lookPath("chkconfig"); err == nil {
			return "sysv"
		}
	}
	return ""
}

// New creates a new service manager
func New(serviceName, binaryPath, user string) *Manager {
	return &Manager{
		ServiceName: serviceName,
		BinaryPath:  binaryPath,
		User:        user,
	}
}

// SetUserMode selects the per-user service manager for unprivileged callers.
func (m *Manager) SetUserMode(enabled bool) {
	m.userMode = enabled
	m.serviceDir = ""
	m.plistPath = ""
	if enabled {
		switch m.goos() {
		case "darwin":
			m.plistPath = filepath.Join(userHome(), "Library", "LaunchAgents", m.ServiceName+".plist")
		case "linux":
			m.serviceDir = filepath.Join(userHome(), ".config", "systemd", "user")
		}
	}
}

// SelectServiceMode chooses system installation when elevated and a per-user
// service otherwise. Existing system services are never managed as the caller.
// For non-install operations, a detected system service requires escalation.
func (m *Manager) SelectServiceMode(install bool) error {
	return m.selectServiceMode(install, isElevated())
}

func (m *Manager) selectServiceMode(install, elevated bool) error {
	if install {
		m.SetUserMode(!elevated)
		return nil
	}
	if m.systemServiceInstalled() {
		m.SetUserMode(false)
		if !elevated {
			return fmt.Errorf("system service %q is installed and requires administrator privileges", m.ServiceName)
		}
		return nil
	}
	m.SetUserMode(!elevated)
	return nil
}

func (m *Manager) systemServiceInstalled() bool {
	var paths []string
	switch m.InitSystem() {
	case "systemd":
		paths = []string{m.rootPath(filepath.Join("/etc/systemd/system", m.ServiceName+".service"))}
	case "launchd":
		paths = []string{m.rootPath(filepath.Join("/Library/LaunchDaemons", m.ServiceName+".plist"))}
	case "windows":
		return m.commands().Run("sc", "query", m.ServiceName) == nil
	case "rc.d":
		paths = []string{m.rcdPath()}
	case "openrc", "sysv":
		paths = []string{m.initScriptPath()}
	case "runit":
		paths = []string{filepath.Join(m.runitServicePath(), "run")}
	case "s6":
		paths = []string{filepath.Join(m.s6ServicePath(), "run")}
	default:
		paths = []string{m.systemdServicePath(), m.initScriptPath(), m.rcdPath()}
	}
	for _, path := range paths {
		if _, err := os.Stat(path); err == nil {
			return true
		}
	}
	return false
}

// Reload asks the service manager to reload the running service configuration.
func (m *Manager) Reload() error {
	if m.userMode && m.goos() == "linux" {
		return m.commands().Run("systemctl", "--user", "reload", m.ServiceName)
	}
	switch m.InitSystem() {
	case "systemd":
		return m.commands().Run("systemctl", "reload", m.ServiceName)
	case "openrc":
		return m.commands().Run("rc-service", m.ServiceName, "reload")
	case "sysv", "rc.d":
		return m.commands().Run("pkill", "-HUP", "-x", m.ServiceName)
	case "runit":
		return m.commands().Run("sv", "hup", m.runitServicePath())
	case "s6":
		return m.commands().Run("s6-svc", "-h", m.s6EnabledPath())
	case "windows":
		return fmt.Errorf("windows services do not support configuration reload")
	case "launchd":
		return m.commands().Run("launchctl", "kickstart", "-k", "system/"+m.ServiceName)
	default:
		return fmt.Errorf("%s service reload is not available", m.InitSystem())
	}
}

// Details returns installed, running, autostart, and process information for help output.
func (m *Manager) Details() (installed, state, autostart, pid string) {
	installed, state, autostart, pid = "not installed", "stopped", "disabled", ""
	if m.userMode {
		m.serviceDir = filepath.Join(userHome(), ".config", "systemd", "user")
	}
	if m.goos() == "linux" && m.InitSystem() == "systemd" {
		if _, err := os.Stat(m.systemdServicePath()); err == nil {
			installed = "installed"
		}
		prefix := []string{}
		if m.userMode {
			prefix = append(prefix, "--user")
		}
		if out, err := m.commands().Output("systemctl", append(prefix, "is-active", m.ServiceName)...); err == nil {
			state = strings.TrimSpace(string(out))
		}
		if out, err := m.commands().Output("systemctl", append(prefix, "is-enabled", m.ServiceName)...); err == nil && strings.TrimSpace(string(out)) == "enabled" {
			autostart = "enabled"
		}
		if state == "active" {
			if out, err := m.commands().Output("systemctl", append(prefix, "show", "--property=MainPID", "--value", m.ServiceName)...); err == nil {
				pid = strings.TrimSpace(string(out))
				if pid == "0" {
					pid = ""
				}
			}
		}
		if state == "active" {
			state = "running"
		} else if autostart == "disabled" && installed == "installed" {
			state = "disabled"
		} else {
			state = "stopped"
		}
	} else {
		var definition string
		switch m.InitSystem() {
		case "launchd":
			definition = m.getplistPath()
		case "windows":
			if m.userMode {
				if _, err := m.commands().CombinedOutput("schtasks", "/Query", "/TN", m.ServiceName); err == nil {
					installed, autostart = "installed", "enabled"
				}
			} else if out, err := m.commands().CombinedOutput("sc", "qc", m.ServiceName); err == nil {
				installed = "installed"
				if strings.Contains(strings.ToUpper(string(out)), "AUTO_START") {
					autostart = "enabled"
				}
			}
			if installed == "installed" {
				if status, err := m.Status(); err == nil && status == "active" {
					state = "running"
				} else if autostart == "disabled" {
					state = "disabled"
				}
			}
		case "openrc", "sysv":
			definition = m.initScriptPath()
		case "runit":
			definition = m.runitServicePath() + "/run"
		case "s6":
			definition = m.s6ServicePath() + "/run"
		case "rc.d":
			definition = m.rcdPath()
		}
		if definition != "" {
			if _, err := os.Stat(definition); err == nil {
				installed = "installed"
			}
			if status, err := m.Status(); err == nil {
				state = status
			}
			if installed == "installed" && m.autostartEnabled() {
				autostart = "enabled"
			}
			if state == "active" {
				state = "running"
			} else if installed == "installed" && autostart == "disabled" {
				state = "disabled"
			} else {
				state = "stopped"
			}
		}
	}
	return
}

func (m *Manager) autostartEnabled() bool {
	switch m.InitSystem() {
	case "launchd":
		domain := "system"
		if m.userMode {
			domain = "gui/" + m.uid()
		}
		out, err := m.commands().Output("launchctl", "print-disabled", domain)
		return err == nil && !strings.Contains(string(out), "\""+m.ServiceName+"\" => true")
	case "windows":
		if m.userMode {
			out, err := m.commands().CombinedOutput("schtasks", "/Query", "/TN", m.ServiceName, "/FO", "LIST")
			return err == nil && !strings.Contains(strings.ToLower(string(out)), "disabled")
		}
		out, err := m.commands().CombinedOutput("sc", "qc", m.ServiceName)
		return err == nil && strings.Contains(strings.ToUpper(string(out)), "AUTO_START")
	case "openrc":
		out, err := m.commands().CombinedOutput("rc-update", "show", "default")
		return err == nil && strings.Contains(string(out), m.ServiceName)
	case "sysv":
		if _, err := exec.LookPath("chkconfig"); err == nil {
			out, err := m.commands().CombinedOutput("chkconfig", "--list", m.ServiceName)
			return err == nil && strings.Contains(string(out), "3:on")
		}
		return m.commands().Run("update-rc.d", "-n", m.ServiceName, "defaults") == nil
	case "runit":
		_, err := os.Lstat(m.runitLinkPath())
		return err == nil
	case "s6":
		_, err := os.Lstat(m.s6EnabledPath())
		return err == nil
	case "rc.d":
		out, err := m.commands().Output("sysrc", "-n", m.ServiceName+"_enable")
		return err == nil && strings.TrimSpace(strings.ToLower(string(out))) == "yes"
	default:
		return false
	}
}

func userHome() string { home, _ := os.UserHomeDir(); return home }
func (m *Manager) uid() string {
	current, _ := user.Current()
	if current == nil {
		return "0"
	}
	return current.Uid
}

// Install installs the service
func (m *Manager) Install() error {
	if m.userMode {
		return m.installUser()
	}
	initSystem := m.InitSystem()
	if m.runner == nil && m.goos() != "windows" && initSystem != "" {
		if err := m.ensureServiceAccount(); err != nil {
			return err
		}
	}
	switch initSystem {
	case "systemd":
		if err := m.installLinux(); err != nil {
			return err
		}
		if err := m.commands().Run("systemctl", "enable", m.ServiceName); err != nil {
			return err
		}
		return m.commands().Run("systemctl", "start", m.ServiceName)
	case "openrc":
		return m.installOpenRC()
	case "runit":
		return m.installRunit()
	case "s6":
		return m.installS6()
	case "sysv":
		return m.installSysV()
	case "rc.d":
		return m.installRCD()
	case "windows":
		return m.installWindows()
	case "launchd":
		if err := m.installDarwin(); err != nil {
			return err
		}
		domain := "system/" + m.ServiceName
		if err := m.commands().Run("launchctl", "enable", domain); err != nil {
			return err
		}
		if err := m.commands().Run("launchctl", "load", m.getplistPath()); err != nil {
			return err
		}
		return nil
	default:
		return fmt.Errorf("no supported service manager detected on %s", m.goos())
	}
}

func (m *Manager) installUser() error {
	switch m.goos() {
	case "linux":
		if m.InitSystem() != "systemd" {
			fmt.Println("No user service is available on this platform. Run the server directly or ask an administrator to install the system service.")
			return nil
		}
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		m.serviceDir = filepath.Join(home, ".config", "systemd", "user")
		if err := os.MkdirAll(m.serviceDir, 0755); err != nil {
			return err
		}
		if err := m.installLinux(); err != nil {
			return err
		}
		if err := m.commands().Run("systemctl", "--user", "enable", m.ServiceName); err != nil {
			return err
		}
		return m.commands().Run("systemctl", "--user", "start", m.ServiceName)
	case "darwin":
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		m.plistPath = filepath.Join(home, "Library", "LaunchAgents", m.ServiceName+".plist")
		if err := os.MkdirAll(filepath.Dir(m.plistPath), 0755); err != nil {
			return err
		}
		if err := m.installDarwin(); err != nil {
			return err
		}
		if err := m.commands().Run("launchctl", "enable", "gui/"+m.uid()+"/"+m.ServiceName); err != nil {
			return err
		}
		return m.commands().Run("launchctl", "load", m.getplistPath())
	case "windows":
		if err := m.commands().Run("schtasks", "/Create", "/TN", m.ServiceName, "/SC", "ONLOGON", "/TR", m.BinaryPath, "/F"); err != nil {
			return err
		}
		return m.commands().Run("schtasks", "/Run", "/TN", m.ServiceName)
	default:
		fmt.Println("No user service is available on this platform. Run the server directly or ask an administrator to install the system service.")
		return nil
	}
}

// Uninstall uninstalls the service
func (m *Manager) Uninstall() error {
	if m.userMode {
		return m.uninstallUser()
	}
	var err error
	switch m.InitSystem() {
	case "systemd":
		err = m.uninstallLinux()
	case "launchd":
		err = m.uninstallDarwin()
	case "windows":
		err = m.uninstallWindows()
	case "openrc":
		err = m.uninstallInitScript("openrc")
	case "sysv":
		err = m.uninstallInitScript("sysv")
	case "runit":
		err = m.uninstallRunit()
	case "s6":
		err = m.uninstallS6()
	case "rc.d":
		err = m.uninstallRCD()
	default:
		return fmt.Errorf("unsupported platform: %s", m.goos())
	}
	if err != nil {
		return err
	}
	if m.runner == nil {
		return m.removeServiceAccount()
	}
	return nil
}

func (m *Manager) uninstallUser() error {
	switch m.goos() {
	case "linux":
		if err := m.commands().Run("systemctl", "--user", "stop", m.ServiceName); err != nil {
			return err
		}
		if err := m.commands().Run("systemctl", "--user", "disable", m.ServiceName); err != nil {
			return err
		}
		if err := os.Remove(m.systemdServicePath()); err != nil && !os.IsNotExist(err) {
			return err
		}
		return m.commands().Run("systemctl", "--user", "daemon-reload")
	case "darwin":
		return m.uninstallDarwin()
	case "windows":
		_ = m.commands().Run("schtasks", "/End", "/TN", m.ServiceName)
		return m.commands().Run("schtasks", "/Delete", "/TN", m.ServiceName, "/F")
	default:
		return fmt.Errorf("no user service manager is available")
	}
}

// Start starts the service
func (m *Manager) Start() error {
	if m.userMode {
		switch m.goos() {
		case "linux":
			return m.commands().Run("systemctl", "--user", "start", m.ServiceName)
		case "darwin":
			return m.commands().Run("launchctl", "load", m.getplistPath())
		case "windows":
			return m.commands().Run("schtasks", "/Run", "/TN", m.ServiceName)
		default:
			return fmt.Errorf("no user service manager is available")
		}
	}
	switch m.InitSystem() {
	case "systemd":
		return m.commands().Run("systemctl", "start", m.ServiceName)
	case "launchd":
		return m.commands().Run("launchctl", "load", m.getplistPath())
	case "windows":
		return m.commands().Run("sc", "start", m.ServiceName)
	case "openrc":
		return m.commands().Run("rc-service", m.ServiceName, "start")
	case "sysv":
		return m.commands().Run(m.initScriptPath(), "start")
	case "runit":
		return m.commands().Run("sv", "up", m.runitServicePath())
	case "s6":
		return m.commands().Run("s6-svc", "-u", m.s6EnabledPath())
	case "rc.d":
		return m.commands().Run(m.rcdPath(), "start")
	default:
		return fmt.Errorf("unsupported platform: %s", m.goos())
	}
}

// Stop stops the service
func (m *Manager) Stop() error {
	if m.userMode {
		switch m.goos() {
		case "linux":
			return m.commands().Run("systemctl", "--user", "stop", m.ServiceName)
		case "darwin":
			return m.commands().Run("launchctl", "unload", m.getplistPath())
		case "windows":
			return m.commands().Run("schtasks", "/End", "/TN", m.ServiceName)
		default:
			return fmt.Errorf("no user service manager is available")
		}
	}
	switch m.InitSystem() {
	case "systemd":
		return m.commands().Run("systemctl", "stop", m.ServiceName)
	case "launchd":
		return m.commands().Run("launchctl", "unload", m.getplistPath())
	case "windows":
		return m.commands().Run("sc", "stop", m.ServiceName)
	case "openrc":
		return m.commands().Run("rc-service", m.ServiceName, "stop")
	case "sysv":
		return m.commands().Run(m.initScriptPath(), "stop")
	case "runit":
		return m.commands().Run("sv", "down", m.runitServicePath())
	case "s6":
		return m.commands().Run("s6-svc", "-d", m.s6EnabledPath())
	case "rc.d":
		return m.commands().Run(m.rcdPath(), "stop")
	default:
		return fmt.Errorf("unsupported platform: %s", m.goos())
	}
}

// Disable stops a service and removes its boot/login activation while keeping its definition and data.
func (m *Manager) Disable() error {
	if err := m.Stop(); err != nil {
		return err
	}
	if m.userMode {
		switch m.goos() {
		case "linux":
			return m.commands().Run("systemctl", "--user", "disable", m.ServiceName)
		case "darwin":
			return m.commands().Run("launchctl", "disable", "gui/"+m.uid()+"/"+m.ServiceName)
		case "windows":
			return m.commands().Run("schtasks", "/Change", "/TN", m.ServiceName, "/Disable")
		}
	}
	switch m.InitSystem() {
	case "systemd":
		return m.commands().Run("systemctl", "disable", m.ServiceName)
	case "launchd":
		return m.commands().Run("launchctl", "disable", "system/"+m.ServiceName)
	case "windows":
		return m.commands().Run("sc", "config", m.ServiceName, "start=", "demand")
	case "openrc":
		return m.commands().Run("rc-update", "del", m.ServiceName, "default")
	case "sysv":
		if _, err := exec.LookPath("update-rc.d"); err == nil {
			return m.commands().Run("update-rc.d", "-f", m.ServiceName, "remove")
		}
		return m.commands().Run("chkconfig", "--del", m.ServiceName)
	case "runit":
		return os.Remove(m.runitLinkPath())
	case "s6":
		if err := os.Remove(m.s6EnabledPath()); err != nil && !os.IsNotExist(err) {
			return err
		}
		return m.commands().Run("s6-svscanctl", "-a", m.s6ScanDir())
	case "rc.d":
		return m.disableRCD()
	default:
		return fmt.Errorf("%s service disable is not available", m.InitSystem())
	}
}

// Restart restarts the service
func (m *Manager) Restart() error {
	if err := m.Stop(); err != nil {
		return err
	}
	return m.Start()
}

// Status returns service status
func (m *Manager) Status() (string, error) {
	if m.userMode && m.goos() == "linux" {
		out, err := m.commands().Output("systemctl", "--user", "is-active", m.ServiceName)
		if err != nil {
			return "inactive", nil
		}
		return strings.TrimSpace(string(out)), nil
	}
	switch m.InitSystem() {
	case "systemd":
		out, err := m.commands().Output("systemctl", "is-active", m.ServiceName)
		if err != nil {
			return "inactive", nil
		}
		return strings.TrimSpace(string(out)), nil
	case "launchd":
		domain := "system/" + m.ServiceName
		if m.userMode {
			domain = "gui/" + m.uid() + "/" + m.ServiceName
		}
		out, err := m.commands().CombinedOutput("launchctl", "print", domain)
		if err != nil {
			if strings.Contains(strings.ToLower(string(out)), "could not find service") {
				return "inactive", nil
			}
			return "unknown", fmt.Errorf("checking launchd service status: %w", err)
		}
		if strings.Contains(string(out), "state = running") {
			return "active", nil
		}
		return "inactive", nil
	case "windows":
		if m.userMode {
			out, err := m.commands().CombinedOutput("schtasks", "/Query", "/TN", m.ServiceName, "/FO", "LIST")
			if err != nil {
				return "inactive", nil
			}
			if strings.Contains(strings.ToLower(string(out)), "running") {
				return "active", nil
			}
			return "inactive", nil
		}
		out, err := m.commands().CombinedOutput("sc", "query", m.ServiceName)
		if err != nil {
			return "unknown", fmt.Errorf("checking Windows service status: %w", err)
		}
		status := strings.ToUpper(string(out))
		if strings.Contains(status, "RUNNING") {
			return "active", nil
		}
		if strings.Contains(status, "STOPPED") {
			return "inactive", nil
		}
		return "unknown", nil
	case "openrc":
		out, err := m.commands().CombinedOutput("rc-service", m.ServiceName, "status")
		if err != nil {
			return "inactive", nil
		}
		if strings.Contains(strings.ToLower(string(out)), "started") {
			return "active", nil
		}
		return "inactive", nil
	case "sysv":
		if err := m.commands().Run(m.initScriptPath(), "status"); err == nil {
			return "active", nil
		}
		return "inactive", nil
	case "runit":
		out, err := m.commands().CombinedOutput("sv", "status", m.runitLinkPath())
		if err != nil {
			return "inactive", nil
		}
		if strings.Contains(string(out), "run:") {
			return "active", nil
		}
		return "inactive", nil
	case "s6":
		out, err := m.commands().CombinedOutput("s6-svstat", m.s6EnabledPath())
		if err != nil {
			return "inactive", nil
		}
		if strings.Contains(string(out), "up") {
			return "active", nil
		}
		return "inactive", nil
	case "rc.d":
		if err := m.commands().Run(m.rcdPath(), "status"); err == nil {
			return "active", nil
		}
		return "inactive", nil
	default:
		return "", fmt.Errorf("unsupported platform: %s", m.goos())
	}
}

// installLinux installs systemd service
func (m *Manager) installLinux() error {
	servicePath := m.systemdServicePath()
	configDir, dataDir, cacheDir, logsDir, runDir := m.serviceDirs()
	content := fmt.Sprintf(`[Unit]
Description=%s service
Documentation=%s
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=%s
Restart=on-failure
RestartSec=5
ExecReload=/bin/kill -HUP $MAINPID
	`, m.ServiceName, serviceDocumentationURL, m.BinaryPath)
	if !m.userMode {
		content += fmt.Sprintf(`StandardOutput=journal
StandardError=journal
Environment="HOME=%s"
ProtectSystem=true
ProtectHome=yes
PrivateTmp=yes
ExecStartPre=+/usr/bin/install -d -m 0755 %s %s %s %s %s
ReadWritePaths=-%s
ReadWritePaths=-%s
ReadWritePaths=-%s
ReadWritePaths=-%s
ReadWritePaths=-%s
ReadWritePaths=-/mnt/Backups/casapps/%s
ReadWritePaths=-/usr/local/bin

`, dataDir, configDir, dataDir, cacheDir, logsDir, runDir, configDir, dataDir, cacheDir, logsDir, runDir, m.ServiceName)
	}
	content += "\n[Install]\nWantedBy=multi-user.target\n"
	if m.userMode {
		content = strings.ReplaceAll(content, "WantedBy=multi-user.target", "WantedBy=default.target")
	}
	if err := os.MkdirAll(filepath.Dir(servicePath), 0755); err != nil {
		return err
	}

	if err := os.WriteFile(servicePath, []byte(content), 0644); err != nil {
		return err
	}

	if m.userMode {
		return m.commands().Run("systemctl", "--user", "daemon-reload")
	}
	return m.commands().Run("systemctl", "daemon-reload")
}

// uninstallLinux uninstalls systemd service
func (m *Manager) uninstallLinux() error {
	servicePath := m.systemdServicePath()

	_ = m.commands().Run("systemctl", "stop", m.ServiceName)
	_ = m.commands().Run("systemctl", "disable", m.ServiceName)

	if err := os.Remove(servicePath); err != nil && !os.IsNotExist(err) {
		return err
	}

	return m.commands().Run("systemctl", "daemon-reload")
}

// installDarwin installs launchd service
func (m *Manager) installDarwin() error {
	plistPath := m.getplistPath()

	content := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>%s</string>
    <key>ProgramArguments</key>
    <array>
        <string>%s</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>/var/log/casapps/casspeed/stdout.log</string>
    <key>StandardErrorPath</key>
    <string>/var/log/casapps/casspeed/stderr.log</string>
</dict>
</plist>
`, m.ServiceName, m.BinaryPath)

	if err := os.MkdirAll(filepath.Dir(plistPath), 0755); err != nil {
		return err
	}
	return os.WriteFile(plistPath, []byte(content), 0644)
}

// uninstallDarwin uninstalls launchd service
func (m *Manager) uninstallDarwin() error {
	plistPath := m.getplistPath()

	// Stopping is best-effort during service removal.
	_ = m.Stop()
	domain := "system/" + m.ServiceName
	if m.userMode {
		domain = "gui/" + m.uid() + "/" + m.ServiceName
	}
	_ = m.commands().Run("launchctl", "disable", domain)

	if err := os.Remove(plistPath); err != nil && !os.IsNotExist(err) {
		return err
	}

	return nil
}

// installWindows installs Windows service
func (m *Manager) installWindows() error {
	if err := m.commands().Run("sc", "create", m.ServiceName, "binPath=", m.BinaryPath, "start=", "auto"); err != nil {
		return err
	}
	if err := m.commands().Run("sc", "config", m.ServiceName, "obj=", "NT SERVICE\\"+m.ServiceName); err != nil {
		return err
	}
	if err := m.commands().Run("sc", "failure", m.ServiceName, "reset=", "86400", "actions=", "restart/5000/restart/5000/restart/5000"); err != nil {
		return err
	}
	if err := m.commands().Run("sc", "failureflag", m.ServiceName, "flag=", "1"); err != nil {
		return err
	}
	if m.runner == nil {
		configDir, dataDir, cacheDir, logDir, _ := m.serviceDirs()
		for _, dir := range []string{configDir, dataDir, cacheDir, logDir} {
			if err := os.MkdirAll(dir, 0750); err != nil {
				return err
			}
			if err := m.commands().Run("icacls", dir, "/inheritance:r", "/grant:r", "NT SERVICE\\"+m.ServiceName+":(OI)(CI)F", "NT AUTHORITY\\SYSTEM:(OI)(CI)F", "BUILTIN\\Administrators:(OI)(CI)F"); err != nil {
				return err
			}
		}
	}
	return m.commands().Run("sc", "start", m.ServiceName)
}

// uninstallWindows uninstalls Windows service
func (m *Manager) uninstallWindows() error {
	if err := m.Stop(); err != nil {
		return fmt.Errorf("stopping Windows service before uninstall: %w", err)
	}

	return m.commands().Run("sc", "delete", m.ServiceName)
}

// getplistPath returns the launchd plist path
func (m *Manager) getplistPath() string {
	if m.plistPath != "" {
		return m.plistPath
	}
	return fmt.Sprintf("/Library/LaunchDaemons/%s.plist", m.ServiceName)
}

func (m *Manager) systemdServicePath() string {
	dir := m.serviceDir
	if dir == "" {
		dir = "/etc/systemd/system"
	}
	return filepath.Join(dir, m.ServiceName+".service")
}

func (m *Manager) rootPath(path string) string {
	if m.rootDir == "" {
		return path
	}
	return filepath.Join(m.rootDir, strings.TrimPrefix(path, string(filepath.Separator)))
}

func (m *Manager) initScriptPath() string {
	return m.rootPath(filepath.Join("/etc/init.d", m.ServiceName))
}
func (m *Manager) rcdPath() string {
	return m.rootPath(filepath.Join("/usr/local/etc/rc.d", m.ServiceName))
}
func (m *Manager) runitServicePath() string {
	return m.rootPath(filepath.Join("/etc/sv", m.ServiceName))
}
func (m *Manager) runitLinkPath() string {
	return m.rootPath(filepath.Join("/var/service", m.ServiceName))
}
func (m *Manager) s6ServicePath() string {
	return m.rootPath(filepath.Join("/etc/s6/sv", m.ServiceName))
}
func (m *Manager) s6EnabledPath() string { return filepath.Join(m.s6ScanDir(), m.ServiceName) }
func (m *Manager) s6ScanDir() string {
	if m.rootDir != "" {
		return m.rootPath("/run/service")
	}
	return detectS6ScanDir()
}

func detectS6ScanDir() string {
	out, err := exec.Command("pgrep", "-x", "s6-svscan").Output()
	if err == nil {
		for _, pid := range strings.Fields(string(out)) {
			data, readErr := os.ReadFile(filepath.Join("/proc", pid, "cmdline"))
			if readErr != nil {
				continue
			}
			args := strings.Split(string(data), "\x00")
			for i := len(args) - 1; i >= 1; i-- {
				if filepath.IsAbs(args[i]) {
					return args[i]
				}
			}
		}
	}
	return "/run/service"
}

func (m *Manager) writeExecutable(path, content string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(content), 0755)
}

func (m *Manager) installOpenRC() error {
	_, dataDir, _, logsDir, runDir := m.serviceDirs()
	content := fmt.Sprintf("#!/sbin/openrc-run\nname=%s\ndescription=%s service\ncommand=%s\ncommand_args=\"\"\nexport HOME=%q\npidfile=%q\ncommand_background=true\noutput_log=%q\nerror_log=%q\nextra_commands=\"reload\"\nreload() { start-stop-daemon --signal HUP --pidfile \"$pidfile\"; }\ndepend() { need net; after firewall; use dns logger; }\nstart_pre() { checkpath -d -m 0755 %s; checkpath -d -m 0755 %s; checkpath -d -m 0755 -o %s:%s %s; checkpath -d -m 0755 -o %s:%s %s; }\n", shellQuote(m.ServiceName), m.ServiceName, shellQuote(m.BinaryPath), dataDir, filepath.Join("/var/run", "casapps-"+m.ServiceName+".pid"), filepath.Join(logsDir, "server.log"), filepath.Join(logsDir, "error.log"), runDir, logsDir, m.User, m.User, runDir, m.User, m.User, logsDir)
	if err := m.writeExecutable(m.initScriptPath(), content); err != nil {
		return err
	}
	if err := m.commands().Run("rc-update", "add", m.ServiceName, "default"); err != nil {
		return err
	}
	return m.commands().Run("rc-service", m.ServiceName, "start")
}

func (m *Manager) installSysV() error {
	content := fmt.Sprintf("#!/bin/sh\n### BEGIN INIT INFO\n# Provides: %s\n# Required-Start: $network $remote_fs $syslog\n# Required-Stop: $network $remote_fs $syslog\n# Default-Start: 2 3 4 5\n# Default-Stop: 0 1 6\n# Short-Description: %s daemon\n### END INIT INFO\nNAME=%s\nDAEMON=%s\nDAEMON_USER=%s\nPIDFILE=/var/run/casapps-%s.pid\nLOGFILE=/var/log/casapps/%s/server.log\ncase \"$1\" in start) mkdir -p \"$(dirname \"$LOGFILE\")\"; chown -R \"$DAEMON_USER:$DAEMON_USER\" \"$(dirname \"$LOGFILE\")\"; start-stop-daemon --start --quiet --background --make-pidfile --pidfile \"$PIDFILE\" --exec \"$DAEMON\" --no-close >> \"$LOGFILE\" 2>&1 ;; stop) start-stop-daemon --stop --quiet --pidfile \"$PIDFILE\" --retry 30; rm -f \"$PIDFILE\" ;; restart) \"$0\" stop; sleep 1; \"$0\" start ;; status) test -f \"$PIDFILE\" && kill -0 \"$(cat \"$PIDFILE\")\" ;; *) echo \"Usage: $0 {start|stop|restart|status}\" >&2; exit 2 ;; esac\n", m.ServiceName, m.ServiceName, m.ServiceName, shellQuote(m.BinaryPath), m.User, m.ServiceName, m.ServiceName)
	path := m.initScriptPath()
	if err := m.writeExecutable(path, content); err != nil {
		return err
	}
	if _, err := exec.LookPath("update-rc.d"); err == nil {
		if err := m.commands().Run("update-rc.d", m.ServiceName, "defaults"); err != nil {
			return err
		}
	} else if err := m.commands().Run("chkconfig", "--add", m.ServiceName); err != nil {
		return err
	}
	return m.commands().Run(path, "start")
}

func (m *Manager) installRunit() error {
	path := m.runitServicePath()
	if err := m.writeExecutable(filepath.Join(path, "run"), "#!/bin/sh\nexec "+shellQuote(m.BinaryPath)+" 2>&1\n"); err != nil {
		return err
	}
	if err := m.writeExecutable(filepath.Join(path, "log", "run"), "#!/bin/sh\nexec svlogd -tt /var/log/casapps/"+m.ServiceName+"\n"); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(m.runitLinkPath()), 0755); err != nil {
		return err
	}
	if err := os.Symlink(path, m.runitLinkPath()); err != nil && !os.IsExist(err) {
		return err
	}
	return m.commands().Run("sv", "up", m.runitLinkPath())
}

func (m *Manager) installS6() error {
	path := m.s6ServicePath()
	if err := m.writeExecutable(filepath.Join(path, "run"), "#!/bin/sh\nexec "+shellQuote(m.BinaryPath)+" 2>&1\n"); err != nil {
		return err
	}
	if err := m.writeExecutable(filepath.Join(path, "log", "run"), "#!/bin/sh\nexec s6-log n10 s1000000 /var/log/casapps/"+m.ServiceName+"\n"); err != nil {
		return err
	}
	if err := os.MkdirAll(m.s6ScanDir(), 0755); err != nil {
		return err
	}
	if err := os.Symlink(path, m.s6EnabledPath()); err != nil && !os.IsExist(err) {
		return err
	}
	if err := m.commands().Run("s6-svscanctl", "-a", m.s6ScanDir()); err != nil {
		return err
	}
	return m.commands().Run("s6-svc", "-u", m.s6EnabledPath())
}

func (m *Manager) installRCD() error {
	content := fmt.Sprintf("#!/bin/sh\n# PROVIDE: %s\n# REQUIRE: NETWORKING\n. /etc/rc.subr\nname=%s\nrcvar=%s_enable\ncommand=/usr/sbin/daemon\ncommand_args=\"-P /var/run/%s-%s.pid -r -f %s\"\nload_rc_config \"$name\"\nrun_rc_command \"$1\"\n", m.ServiceName, m.ServiceName, m.ServiceName, m.ServiceName, m.ServiceName, shellQuote(m.BinaryPath))
	path := m.rcdPath()
	if err := m.writeExecutable(path, content); err != nil {
		return err
	}
	if err := m.commands().Run("sysrc", m.ServiceName+"_enable=YES"); err != nil {
		return err
	}
	return m.commands().Run(path, "start")
}

func (m *Manager) uninstallInitScript(kind string) error {
	path := m.initScriptPath()
	_ = m.commands().Run(path, "stop")
	if kind == "openrc" {
		_ = m.commands().Run("rc-update", "del", m.ServiceName, "default")
	} else if _, err := exec.LookPath("update-rc.d"); err == nil {
		_ = m.commands().Run("update-rc.d", "-f", m.ServiceName, "remove")
	} else {
		_ = m.commands().Run("chkconfig", "--del", m.ServiceName)
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func (m *Manager) uninstallRunit() error {
	_ = m.commands().Run("sv", "down", m.runitLinkPath())
	if err := os.Remove(m.runitLinkPath()); err != nil && !os.IsNotExist(err) {
		return err
	}
	return os.RemoveAll(m.runitServicePath())
}

func (m *Manager) uninstallS6() error {
	_ = m.commands().Run("s6-svc", "-d", m.s6EnabledPath())
	if err := os.Remove(m.s6EnabledPath()); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := m.commands().Run("s6-svscanctl", "-a", m.s6ScanDir()); err != nil {
		return err
	}
	return os.RemoveAll(m.s6ServicePath())
}

func (m *Manager) uninstallRCD() error {
	_ = m.commands().Run(m.rcdPath(), "stop")
	_ = m.commands().Run("sysrc", m.ServiceName+"_enable=NO")
	if err := os.Remove(m.rcdPath()); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func (m *Manager) disableRCD() error { return m.commands().Run("sysrc", m.ServiceName+"_enable=NO") }
func shellQuote(value string) string { return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'" }

func (m *Manager) ensureServiceAccount(directories ...string) error {
	if m.goos() == "windows" {
		return nil
	}
	if os.Geteuid() != 0 {
		return fmt.Errorf("system service installation requires administrator privileges")
	}
	serviceUser, lookupErr := user.Lookup(m.User)
	if lookupErr == nil {
		uid, uidErr := strconv.Atoi(serviceUser.Uid)
		gid, gidErr := strconv.Atoi(serviceUser.Gid)
		group, groupErr := user.LookupGroupId(serviceUser.Gid)
		shell := accountShell(m.User)
		if uidErr != nil || gidErr != nil || groupErr != nil || uid < 1 || uid >= 1000 || gid < 1 || gid >= 1000 || (shell != "/sbin/nologin" && shell != "/usr/sbin/nologin" && shell != "/usr/bin/false" && shell != "/bin/false") {
			return fmt.Errorf("existing account %q is not a safe system service account", m.User)
		}
		_ = group
		if err := m.ensureServiceDirectoriesAt(uid, gid, false, directories); err != nil {
			return err
		}
		if m.goos() == "darwin" {
			if _, err := user.Lookup("_" + m.User); err == nil {
				fmt.Printf("WARN: legacy service account _%s exists; application directories are owned by canonical account %s\n", m.User, m.User)
			}
		}
		return nil
	}
	if _, err := user.LookupGroup(m.User); err == nil {
		return fmt.Errorf("group %q exists without a matching service account; refusing to take it over", m.User)
	}
	min, max := 200, 899
	if m.goos() == "darwin" {
		max = 399
	}
	id := 0
	for candidate := max; candidate >= min; candidate-- {
		if reservedServiceID(candidate) {
			continue
		}
		if _, err := user.LookupId(strconv.Itoa(candidate)); err == nil {
			continue
		}
		if _, err := user.LookupGroupId(strconv.Itoa(candidate)); err == nil {
			continue
		}
		id = candidate
		break
	}
	if id == 0 {
		return fmt.Errorf("no available UID/GID in safe service range %d-%d", min, max)
	}
	_, dataDir, _, _, _ := m.serviceDirs()
	if len(directories) > 1 && directories[1] != "" {
		dataDir = directories[1]
	}
	if err := m.createServiceAccount(id, dataDir); err != nil {
		return err
	}
	if err := m.writeAccountMarker(); err != nil {
		return err
	}
	if err := m.ensureServiceDirectoriesAt(id, id, false, directories); err != nil {
		return err
	}
	return nil
}

func accountShell(name string) string {
	if runtime.GOOS == "darwin" {
		out, err := exec.Command("dscl", ".", "-read", "/Users/"+name, "UserShell").Output()
		if err != nil {
			return ""
		}
		fields := strings.Fields(string(out))
		if len(fields) > 1 {
			return fields[len(fields)-1]
		}
		return ""
	}
	file, err := os.Open("/etc/passwd")
	if err != nil {
		return ""
	}
	defer func() { _ = file.Close() }()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		fields := strings.Split(scanner.Text(), ":")
		if len(fields) > 6 && fields[0] == name {
			return fields[6]
		}
	}
	return ""
}

func reservedServiceID(id int) bool {
	if id == 65534 || id >= 980 && id <= 999 || id >= 170 && id <= 179 || id >= 101 && id <= 110 {
		return true
	}
	return false
}

func (m *Manager) createServiceAccount(id int, data string) error {
	idText := strconv.Itoa(id)
	switch m.goos() {
	case "linux":
		if _, err := exec.LookPath("groupadd"); err == nil {
			if err := m.commands().Run("groupadd", "--system", "--gid", idText, m.User); err != nil {
				return err
			}
			return m.commands().Run("useradd", "--system", "--uid", idText, "--gid", idText, "--home-dir", data, "--no-create-home", "--shell", "/sbin/nologin", "--comment", m.ServiceName+" service account", m.User)
		}
		if err := m.commands().Run("addgroup", "-S", "-g", idText, m.User); err != nil {
			return err
		}
		return m.commands().Run("adduser", "-S", "-D", "-H", "-u", idText, "-G", m.User, "-h", data, "-s", "/sbin/nologin", "-g", m.ServiceName+" service account", m.User)
	case "darwin":
		commands := [][]string{{"dscl", ".", "-create", "/Groups/" + m.User}, {"dscl", ".", "-create", "/Groups/" + m.User, "PrimaryGroupID", idText}, {"dscl", ".", "-create", "/Groups/" + m.User, "Password", "*"}, {"dscl", ".", "-create", "/Users/" + m.User}, {"dscl", ".", "-create", "/Users/" + m.User, "UniqueID", idText}, {"dscl", ".", "-create", "/Users/" + m.User, "PrimaryGroupID", idText}, {"dscl", ".", "-create", "/Users/" + m.User, "UserShell", "/usr/bin/false"}, {"dscl", ".", "-create", "/Users/" + m.User, "RealName", m.ServiceName + " service account"}, {"dscl", ".", "-create", "/Users/" + m.User, "NFSHomeDirectory", data}, {"dscl", ".", "-create", "/Users/" + m.User, "Password", "*"}, {"dscl", ".", "-create", "/Users/" + m.User, "IsHidden", "1"}}
		for _, args := range commands {
			if err := m.commands().Run(args[0], args[1:]...); err != nil {
				return err
			}
		}
		return nil
	case "freebsd":
		if err := m.commands().Run("pw", "groupadd", "-n", m.User, "-g", idText); err != nil {
			return err
		}
		return m.commands().Run("pw", "useradd", "-n", m.User, "-u", idText, "-g", idText, "-d", data, "-s", "/usr/sbin/nologin", "-c", m.ServiceName+" service account")
	case "openbsd", "netbsd":
		if err := m.commands().Run("groupadd", "-g", idText, m.User); err != nil {
			return err
		}
		return m.commands().Run("useradd", "-u", idText, "-g", idText, "-d", data, "-s", "/sbin/nologin", "-c", m.ServiceName+" service account", m.User)
	default:
		return fmt.Errorf("service account setup is not supported on %s", m.goos())
	}
}

func (m *Manager) ensureServiceDirectoriesAt(uid, gid int, created bool, dirs []string) error {
	if len(dirs) == 0 {
		configDir, dataDir, cacheDir, logDir, runDir := m.serviceDirs()
		dirs = []string{configDir, dataDir, cacheDir, logDir, runDir}
	}
	if err := EnsureRuntimePaths(Identity{Name: m.User, UID: uid, GID: gid}, dirs, nil); err != nil {
		return err
	}
	if created {
		return m.writeAccountMarker()
	}
	return nil
}

func (m *Manager) writeAccountMarker() error {
	marker := m.accountMarker()
	if err := os.MkdirAll(filepath.Dir(marker), 0755); err != nil {
		return err
	}
	return os.WriteFile(marker, []byte("created\n"), 0600)
}

func (m *Manager) removeServiceAccount() error {
	marker := m.accountMarker()
	if _, err := os.Stat(marker); err != nil {
		return nil
	}
	switch m.goos() {
	case "linux":
		userDeleteCommand, err := firstAvailableCommand("userdel", "deluser")
		if err != nil {
			return err
		}
		if err := m.commands().Run(userDeleteCommand, m.User); err != nil {
			return err
		}
		if _, lookupErr := user.LookupGroup(m.User); lookupErr == nil {
			groupDeleteCommand, commandErr := firstAvailableCommand("groupdel", "delgroup")
			if commandErr != nil {
				return commandErr
			}
			if err := m.commands().Run(groupDeleteCommand, m.User); err != nil {
				var exitErr *exec.ExitError
				if !errors.As(err, &exitErr) || (exitErr.ExitCode() != 1 && exitErr.ExitCode() != 6) {
					return err
				}
			} else if _, ok := lookupErr.(user.UnknownGroupError); !ok {
				return lookupErr
			}
		}
	case "darwin":
		if err := m.commands().Run("dscl", ".", "-delete", "/Users/"+m.User); err != nil {
			return err
		}
		if err := m.commands().Run("dscl", ".", "-delete", "/Groups/"+m.User); err != nil {
			return err
		}
	case "freebsd":
		if err := m.commands().Run("pw", "userdel", "-n", m.User); err != nil {
			return err
		}
		if err := m.commands().Run("pw", "groupdel", "-n", m.User); err != nil {
			return err
		}
	case "openbsd", "netbsd":
		if err := m.commands().Run("userdel", m.User); err != nil {
			return err
		}
		if err := m.commands().Run("groupdel", m.User); err != nil {
			return err
		}
	}
	return os.Remove(marker)
}

func firstAvailableCommand(names ...string) (string, error) {
	for _, name := range names {
		if _, err := exec.LookPath(name); err == nil {
			return name, nil
		}
	}
	return "", fmt.Errorf("none of the required account commands are available: %s", strings.Join(names, ", "))
}

func (m *Manager) serviceDirs() (config, data, cache, logs, run string) {
	switch m.goos() {
	case "windows":
		root := filepath.Join(os.Getenv("ProgramData"), "casapps", m.ServiceName)
		return filepath.Join(root, "config"), filepath.Join(root, "data"), filepath.Join(root, "cache"), filepath.Join(root, "logs"), ""
	case "darwin":
		root := filepath.Join("/Library", "Application Support", "casapps", m.ServiceName)
		return root, filepath.Join(root, "data"), filepath.Join("/Library/Caches/casapps", m.ServiceName), filepath.Join("/Library/Logs/casapps", m.ServiceName), filepath.Join("/var/run/casapps", m.ServiceName)
	case "freebsd", "openbsd", "netbsd":
		return filepath.Join("/usr/local/etc/casapps", m.ServiceName), filepath.Join("/var/db/casapps", m.ServiceName), filepath.Join("/var/cache/casapps", m.ServiceName), filepath.Join("/var/log/casapps", m.ServiceName), filepath.Join("/var/run/casapps", m.ServiceName)
	default:
		return filepath.Join("/etc/casapps", m.ServiceName), filepath.Join("/var/lib/casapps", m.ServiceName), filepath.Join("/var/cache/casapps", m.ServiceName), filepath.Join("/var/log/casapps", m.ServiceName), filepath.Join("/var/run/casapps", m.ServiceName)
	}
}

func (m *Manager) accountMarker() string {
	_, data, _, _, _ := m.serviceDirs()
	return m.rootPath(filepath.Join(filepath.Dir(data), "."+m.ServiceName+"-account-created"))
}
