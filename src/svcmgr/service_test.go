package svcmgr

import (
	"errors"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// ---- New tests ----------------------------------------------------------

func TestNew_StoresFields(t *testing.T) {
	m := New("casspeed", "/usr/local/bin/casspeed", "www-data")
	if m == nil {
		t.Fatal("New returned nil")
	}
	if m.ServiceName != "casspeed" {
		t.Errorf("ServiceName = %q, want casspeed", m.ServiceName)
	}
	if m.BinaryPath != "/usr/local/bin/casspeed" {
		t.Errorf("BinaryPath = %q", m.BinaryPath)
	}
	if m.User != "www-data" {
		t.Errorf("User = %q", m.User)
	}
}

func TestSelectServiceModeUsesUserServiceForUnprivilegedInstall(t *testing.T) {
	m := New("casspeed-test", "/usr/bin/casspeed", "casspeed")
	m.platform, m.initSystem = "linux", "systemd"
	if err := m.selectServiceMode(true, false); err != nil {
		t.Fatal(err)
	}
	if !m.userMode {
		t.Fatal("unprivileged install did not select user service mode")
	}
}

func TestSelectServiceModeRefusesUnprivilegedSystemServiceManagement(t *testing.T) {
	root := t.TempDir()
	m := New("casspeed-test", "/usr/bin/casspeed", "casspeed")
	m.platform, m.initSystem, m.rootDir = "linux", "systemd", root
	path := filepath.Join(root, "etc", "systemd", "system", "casspeed-test.service")
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("[Service]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := m.selectServiceMode(false, false); err == nil {
		t.Fatal("unprivileged system service management unexpectedly succeeded")
	}
	if m.userMode {
		t.Fatal("system service management incorrectly fell back to user mode")
	}
}

func TestSelectServiceModeUsesSystemServiceWhenElevated(t *testing.T) {
	m := New("casspeed-test", "/usr/bin/casspeed", "casspeed")
	m.platform, m.initSystem = "linux", "systemd"
	if err := m.selectServiceMode(true, true); err != nil {
		t.Fatal(err)
	}
	if m.userMode {
		t.Fatal("elevated install selected user service mode")
	}
}

// ---- getplistPath tests (macOS-style path generation) -------------------

func TestGetplistPath_ContainsServiceName(t *testing.T) {
	m := New("casspeed", "/usr/local/bin/casspeed", "")
	path := m.getplistPath()
	if !strings.Contains(path, "casspeed") {
		t.Errorf("plist path %q should contain service name", path)
	}
}

func TestGetplistPath_HasPlistExtension(t *testing.T) {
	m := New("mysvc", "/bin/mysvc", "")
	path := m.getplistPath()
	if !strings.HasSuffix(path, ".plist") {
		t.Errorf("plist path %q should have .plist extension", path)
	}
}

type commandResult struct {
	output []byte
	err    error
}

type recordedCommand struct {
	name string
	args []string
}

type fakeRunner struct {
	commands []recordedCommand
	results  map[string]commandResult
}

func (r *fakeRunner) record(name string, args ...string) commandResult {
	r.commands = append(r.commands, recordedCommand{name: name, args: append([]string(nil), args...)})
	key := name + " " + strings.Join(args, " ")
	return r.results[key]
}

func (r *fakeRunner) Run(name string, args ...string) error {
	return r.record(name, args...).err
}

func (r *fakeRunner) Output(name string, args ...string) ([]byte, error) {
	result := r.record(name, args...)
	return result.output, result.err
}

func (r *fakeRunner) CombinedOutput(name string, args ...string) ([]byte, error) {
	result := r.record(name, args...)
	return result.output, result.err
}

func testManager(platform string, runner *fakeRunner) *Manager {
	m := New("casspeed-test", "/usr/bin/casspeed", "casspeed")
	m.platform = platform
	switch platform {
	case "linux":
		m.initSystem = "systemd"
	case "darwin":
		m.initSystem = "launchd"
	case "windows":
		m.initSystem = "windows"
	}
	m.runner = runner
	return m
}

func TestManagerPlatformCommands(t *testing.T) {
	for _, tc := range []struct {
		platform string
		command  string
		args     []string
	}{
		{"linux", "systemctl", []string{"start", "casspeed-test"}},
		{"darwin", "launchctl", []string{"load", "/tmp/casspeed-test.plist"}},
		{"windows", "sc", []string{"start", "casspeed-test"}},
	} {
		t.Run(tc.platform, func(t *testing.T) {
			runner := &fakeRunner{results: map[string]commandResult{}}
			m := testManager(tc.platform, runner)
			m.plistPath = "/tmp/casspeed-test.plist"
			if err := m.Start(); err != nil {
				t.Fatalf("Start() error = %v", err)
			}
			if len(runner.commands) != 1 || runner.commands[0].name != tc.command || strings.Join(runner.commands[0].args, " ") != strings.Join(tc.args, " ") {
				t.Fatalf("commands = %#v; want %s %v", runner.commands, tc.command, tc.args)
			}
		})
	}
}

func TestManagerStatusAcrossPlatforms(t *testing.T) {
	cases := []struct {
		name, platform, output, want string
		command                      string
		err                          error
	}{
		{"linux active", "linux", " active\n", "active", "systemctl", nil},
		{"linux command failure means inactive", "linux", "", "inactive", "systemctl", errors.New("not active")},
		{"darwin running", "darwin", "state = running\n", "active", "launchctl", nil},
		{"darwin stopped", "darwin", "state = waiting\n", "inactive", "launchctl", nil},
		{"darwin missing service", "darwin", "Could not find service", "inactive", "launchctl", errors.New("missing")},
		{"darwin unexpected failure", "darwin", "permission denied", "unknown", "launchctl", errors.New("denied")},
		{"windows running", "windows", "STATE : 4 RUNNING", "active", "sc", nil},
		{"windows stopped", "windows", "STATE : 1 STOPPED", "inactive", "sc", nil},
		{"windows unknown state", "windows", "STATE : 2 START_PENDING", "unknown", "sc", nil},
		{"windows command failure", "windows", "", "unknown", "sc", errors.New("unavailable")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runner := &fakeRunner{results: map[string]commandResult{
				tc.command + " is-active casspeed-test":    {output: []byte(tc.output), err: tc.err},
				tc.command + " print system/casspeed-test": {output: []byte(tc.output), err: tc.err},
				tc.command + " query casspeed-test":        {output: []byte(tc.output), err: tc.err},
			}}
			status, err := testManager(tc.platform, runner).Status()
			if status != tc.want {
				t.Fatalf("Status() = %q, want %q (error %v)", status, tc.want, err)
			}
			if tc.platform == "darwin" && tc.name == "darwin unexpected failure" || tc.platform == "windows" && tc.err != nil {
				if err == nil {
					t.Fatal("Status() error = nil, want command failure")
				}
			} else if err != nil {
				t.Fatalf("Status() error = %v, want nil", err)
			}
		})
	}
}

func TestDisableStopsAndRemovesAutostartAcrossManagers(t *testing.T) {
	cases := []struct {
		name, platform, init string
		want                 []string
	}{
		{"systemd", "linux", "systemd", []string{"systemctl stop casspeed-test", "systemctl disable casspeed-test"}},
		{"openrc", "linux", "openrc", []string{"rc-service casspeed-test stop", "rc-update del casspeed-test default"}},
		{"windows", "windows", "windows", []string{"sc stop casspeed-test", "sc config casspeed-test start= demand"}},
		{"launchd", "darwin", "launchd", []string{"launchctl unload /tmp/casspeed-test.plist", "launchctl disable system/casspeed-test"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runner := &fakeRunner{results: map[string]commandResult{}}
			manager := New("casspeed-test", "/usr/bin/casspeed", "casspeed")
			manager.platform, manager.initSystem, manager.runner = tc.platform, tc.init, runner
			manager.plistPath = "/tmp/casspeed-test.plist"
			if err := manager.Disable(); err != nil {
				t.Fatalf("Disable() error = %v", err)
			}
			if len(runner.commands) != len(tc.want) {
				t.Fatalf("commands = %#v, want %q", runner.commands, tc.want)
			}
			for index, command := range runner.commands {
				got := command.name + " " + strings.Join(command.args, " ")
				if got != tc.want[index] {
					t.Errorf("command %d = %q, want %q", index, got, tc.want[index])
				}
			}
		})
	}
	for _, tc := range []struct {
		name, init string
	}{
		{"runit", "runit"},
		{"s6", "s6"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runner := &fakeRunner{results: map[string]commandResult{}}
			root := t.TempDir()
			manager := New("casspeed-test", "/usr/bin/casspeed", "casspeed")
			manager.platform, manager.initSystem, manager.runner, manager.rootDir = "linux", tc.init, runner, root
			link := manager.runitLinkPath()
			if tc.init == "s6" {
				link = manager.s6EnabledPath()
			}
			if err := os.MkdirAll(filepath.Dir(link), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(link, []byte("enabled"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := manager.Disable(); err != nil {
				t.Fatalf("Disable() error = %v", err)
			}
			if _, err := os.Stat(link); !os.IsNotExist(err) {
				t.Fatalf("autostart entry still exists: %v", err)
			}
			if tc.init == "s6" {
				if len(runner.commands) != 2 || runner.commands[1].name != "s6-svscanctl" || strings.Join(runner.commands[1].args, " ") != "-a "+manager.s6ScanDir() {
					t.Fatalf("s6 disable commands = %#v", runner.commands)
				}
			} else if len(runner.commands) != 1 || runner.commands[0].name != "sv" || strings.Join(runner.commands[0].args, " ") != "down "+manager.runitServicePath() {
				t.Fatalf("runit disable commands = %#v", runner.commands)
			}
		})
	}
}

func TestDisableReturnsStopFailureWithoutDisabling(t *testing.T) {
	runner := &fakeRunner{results: map[string]commandResult{"systemctl stop casspeed-test": {err: errors.New("stop failed")}}}
	manager := New("casspeed-test", "/usr/bin/casspeed", "casspeed")
	manager.platform, manager.initSystem, manager.runner = "linux", "systemd", runner
	if err := manager.Disable(); err == nil {
		t.Fatal("Disable() succeeded after stop failure")
	}
	if len(runner.commands) != 1 || strings.Join(runner.commands[0].args, " ") != "stop casspeed-test" {
		t.Fatalf("disable continued after stop failure: %#v", runner.commands)
	}
}

func TestDetailsReportsEnabledServicesAcrossManagers(t *testing.T) {
	cases := []struct {
		name, platform, init, definition, statusCommand, statusArgs, statusOutput string
		autostartCommand, autostartArgs, autostartOutput                          string
	}{
		{"openrc", "linux", "openrc", "/etc/init.d/casspeed-test", "rc-service", "casspeed-test status", "* started", "rc-update", "show default", "default | casspeed-test"},
		{"runit", "linux", "runit", "/etc/sv/casspeed-test/run", "sv", "status", "run:", "", "", ""},
		{"s6", "linux", "s6", "/etc/s6/sv/casspeed-test/run", "s6-svstat", "", "up (pid 12)", "", "", ""},
		{"rc.d", "freebsd", "rc.d", "/usr/local/etc/rc.d/casspeed-test", "", "", "", "sysrc", "-n casspeed-test_enable", "YES"},
		{"launchd", "darwin", "launchd", "", "launchctl", "print system/casspeed-test", "state = running", "launchctl", "print-disabled system", `"casspeed-test" => false`},
		{"windows", "windows", "windows", "", "sc", "query casspeed-test", "STATE : 4 RUNNING", "sc", "qc casspeed-test", "AUTO_START"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			runner := &fakeRunner{results: map[string]commandResult{}}
			manager := New("casspeed-test", "/usr/bin/casspeed", "casspeed")
			manager.platform, manager.initSystem, manager.runner, manager.rootDir = tc.platform, tc.init, runner, root
			if tc.init == "launchd" {
				manager.plistPath = filepath.Join(root, "casspeed-test.plist")
				tc.definition = manager.plistPath
			}
			statusCommand, statusArgs := tc.statusCommand, tc.statusArgs
			switch tc.init {
			case "runit":
				statusArgs = "status " + manager.runitLinkPath()
			case "s6":
				statusArgs = manager.s6EnabledPath()
			case "rc.d":
				statusCommand, statusArgs = manager.rcdPath(), "status"
			}
			if tc.definition != "" {
				path := manager.rootPath(tc.definition)
				if tc.init == "launchd" {
					path = tc.definition
				}
				if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte("installed"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if tc.init == "runit" {
				if err := os.MkdirAll(filepath.Dir(manager.runitLinkPath()), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(manager.runitLinkPath(), []byte("enabled"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if tc.init == "s6" {
				if err := os.MkdirAll(filepath.Dir(manager.s6EnabledPath()), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(manager.s6EnabledPath(), []byte("enabled"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if statusCommand != "" {
				key := statusCommand + " " + statusArgs
				runner.results[key] = commandResult{output: []byte(tc.statusOutput)}
			}
			if tc.autostartCommand != "" {
				key := tc.autostartCommand + " " + tc.autostartArgs
				runner.results[key] = commandResult{output: []byte(tc.autostartOutput)}
			}
			installed, state, autostart, _ := manager.Details()
			if installed != "installed" || state != "running" || autostart != "enabled" {
				t.Fatalf("Details() = %q, %q, %q", installed, state, autostart)
			}
		})
	}
}

func TestUserServiceInstallAndUninstallUsePrivatePaths(t *testing.T) {
	for _, platform := range []string{"linux", "darwin", "windows"} {
		t.Run(platform, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			runner := &fakeRunner{results: map[string]commandResult{}}
			manager := New("casspeed-test", "/usr/bin/casspeed", "casspeed")
			manager.platform, manager.runner = platform, runner
			manager.SetUserMode(true)
			if platform == "linux" {
				manager.initSystem = "systemd"
			}
			if err := manager.Install(); err != nil {
				t.Fatalf("user Install() error = %v", err)
			}
			if platform == "linux" {
				path := filepath.Join(home, ".config", "systemd", "user", "casspeed-test.service")
				contents, err := os.ReadFile(path)
				if err != nil || !strings.Contains(string(contents), "WantedBy=default.target") {
					t.Fatalf("user unit = %q, %v", contents, err)
				}
			}
			if platform == "darwin" {
				path := filepath.Join(home, "Library", "LaunchAgents", "casspeed-test.plist")
				if _, err := os.Stat(path); err != nil {
					t.Fatalf("user launch agent was not installed: %v", err)
				}
			}
			if err := manager.Uninstall(); err != nil {
				t.Fatalf("user Uninstall() error = %v", err)
			}
			if platform == "linux" {
				path := filepath.Join(home, ".config", "systemd", "user", "casspeed-test.service")
				if _, err := os.Stat(path); !os.IsNotExist(err) {
					t.Fatalf("user systemd unit remains after uninstall: %v", err)
				}
			}
		})
	}
}

func TestUninstallRemovesAdditionalInitSystemFiles(t *testing.T) {
	for _, init := range []string{"openrc", "runit", "s6", "rc.d"} {
		t.Run(init, func(t *testing.T) {
			root := t.TempDir()
			runner := &fakeRunner{results: map[string]commandResult{}}
			manager := New("casspeed-test", "/usr/bin/casspeed", "casspeed")
			manager.platform, manager.initSystem, manager.rootDir, manager.runner = "linux", init, root, runner
			var paths []string
			switch init {
			case "openrc":
				paths = []string{manager.initScriptPath()}
			case "runit":
				paths = []string{manager.runitServicePath(), manager.runitLinkPath()}
			case "s6":
				paths = []string{manager.s6ServicePath(), manager.s6EnabledPath()}
			case "rc.d":
				paths = []string{manager.rcdPath()}
			}
			for index, path := range paths {
				if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
					t.Fatal(err)
				}
				if index == 0 && (init == "runit" || init == "s6") {
					if err := os.MkdirAll(path, 0700); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(path, "run"), []byte("run"), 0600); err != nil {
						t.Fatal(err)
					}
				} else if index == 1 && (init == "runit" || init == "s6") {
					if err := os.Symlink(paths[0], path); err != nil {
						t.Fatal(err)
					}
				} else if err := os.WriteFile(path, []byte("service"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := manager.Uninstall(); err != nil {
				t.Fatalf("Uninstall() error = %v", err)
			}
			for _, path := range paths {
				if _, err := os.Lstat(path); !os.IsNotExist(err) {
					t.Errorf("uninstall left %q behind: %v", path, err)
				}
			}
		})
	}
}

func TestSysVInstallAndUninstallUseIsolatedFilesAndCommands(t *testing.T) {
	bin := t.TempDir()
	updateRC := filepath.Join(bin, "update-rc.d")
	if err := os.WriteFile(updateRC, []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	root := t.TempDir()
	runner := &fakeRunner{results: map[string]commandResult{}}
	manager := New("casspeed-test", "/usr/bin/casspeed", "casspeed")
	manager.platform, manager.initSystem, manager.rootDir, manager.runner = "linux", "sysv", root, runner
	if err := manager.installSysV(); err != nil {
		t.Fatalf("installSysV() error = %v", err)
	}
	path := manager.initScriptPath()
	contents, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(contents), "DAEMON_USER=casspeed") || !strings.Contains(string(contents), "Usage: $0 {start|stop|restart|status}") {
		t.Fatalf("SysV script = %q, %v", contents, err)
	}
	if err := manager.uninstallInitScript("sysv"); err != nil {
		t.Fatalf("uninstallInitScript() error = %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("SysV script still exists after uninstall: %v", err)
	}
	want := []string{"update-rc.d casspeed-test defaults", path + " start", path + " stop", "update-rc.d -f casspeed-test remove"}
	if len(runner.commands) != len(want) {
		t.Fatalf("SysV commands = %#v, want %q", runner.commands, want)
	}
	for index, command := range runner.commands {
		if got := command.name + " " + strings.Join(command.args, " "); got != want[index] {
			t.Errorf("command %d = %q, want %q", index, got, want[index])
		}
	}
}

func TestCreateServiceAccountUsesSystemAndAlpineCommandForms(t *testing.T) {
	for _, tc := range []struct {
		name, executable string
		want             []string
	}{
		{"system utilities", "groupadd", []string{"groupadd --system --gid 230 casspeed", "useradd --system --uid 230 --gid 230 --home-dir /data/casspeed --no-create-home --shell /sbin/nologin --comment casspeed-test service account casspeed"}},
		{"Alpine utilities", "addgroup", []string{"addgroup -S -g 230 casspeed", "adduser -S -D -H -u 230 -G casspeed -h /data/casspeed -s /sbin/nologin -g casspeed-test service account casspeed"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bin := t.TempDir()
			if err := os.WriteFile(filepath.Join(bin, tc.executable), []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", bin)
			runner := &fakeRunner{results: map[string]commandResult{}}
			manager := New("casspeed-test", "/usr/bin/casspeed", "casspeed")
			manager.platform, manager.runner = "linux", runner
			if err := manager.createServiceAccount(230, "/data/casspeed"); err != nil {
				t.Fatalf("createServiceAccount() error = %v", err)
			}
			got := make([]string, 0, len(runner.commands))
			for _, command := range runner.commands {
				got = append(got, command.name+" "+strings.Join(command.args, " "))
			}
			if strings.Join(got, "\n") != strings.Join(tc.want, "\n") {
				t.Fatalf("account commands = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestSafeServiceIdentityHelpers(t *testing.T) {
	for _, id := range []int{101, 170, 980, 999, 65534} {
		if !reservedServiceID(id) {
			t.Errorf("service account ID %d was not reserved", id)
		}
	}
	for _, id := range []int{100, 200, 899, 900, 1000} {
		if reservedServiceID(id) {
			t.Errorf("service account ID %d was unexpectedly reserved", id)
		}
	}
	current, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	identity, err := LookupServiceIdentity(current.Username)
	if err != nil || identity.Name != current.Username || identity.Home != current.HomeDir {
		t.Fatalf("LookupServiceIdentity() = %#v, %v", identity, err)
	}
	root := t.TempDir()
	manager := New("casspeed-test", "/usr/bin/casspeed", "casspeed")
	manager.rootDir = root
	paths := []string{filepath.Join(root, "config"), filepath.Join(root, "data"), filepath.Join(root, "cache"), filepath.Join(root, "logs"), filepath.Join(root, "run")}
	if err := manager.ensureServiceDirectoriesAt(os.Getuid(), os.Getgid(), false, paths); err != nil {
		t.Fatalf("ensureServiceDirectoriesAt() error = %v", err)
	}
	for _, path := range paths {
		if info, err := os.Stat(path); err != nil || !info.IsDir() {
			t.Errorf("runtime path %q was not prepared: %v", path, err)
		}
	}
}

func TestCreateServiceAccountUsesPlatformSpecificCommands(t *testing.T) {
	for _, tc := range []struct {
		platform string
		count    int
		want     []string
	}{
		{"darwin", 11, []string{"dscl . -create /Groups/casspeed", "dscl . -create /Groups/casspeed PrimaryGroupID 230"}},
		{"freebsd", 2, []string{"pw groupadd -n casspeed -g 230", "pw useradd -n casspeed -u 230 -g 230 -d /data/casspeed -s /usr/sbin/nologin -c casspeed-test service account"}},
		{"openbsd", 2, []string{"groupadd -g 230 casspeed", "useradd -u 230 -g 230 -d /data/casspeed -s /sbin/nologin -c casspeed-test service account casspeed"}},
	} {
		t.Run(tc.platform, func(t *testing.T) {
			runner := &fakeRunner{results: map[string]commandResult{}}
			manager := New("casspeed-test", "/usr/bin/casspeed", "casspeed")
			manager.platform, manager.runner = tc.platform, runner
			if err := manager.createServiceAccount(230, "/data/casspeed"); err != nil {
				t.Fatalf("createServiceAccount() error = %v", err)
			}
			if len(runner.commands) != tc.count {
				t.Fatalf("commands = %#v; want %q", runner.commands, tc.want)
			}
			for index, command := range runner.commands[:len(tc.want)] {
				got := command.name + " " + strings.Join(command.args, " ")
				if got != tc.want[index] {
					t.Errorf("command %d = %q, want %q", index, got, tc.want[index])
				}
			}
		})
	}
}

func TestServiceDirectoriesAndAccountNameValidation(t *testing.T) {
	manager := New("casspeed-test", "", "")
	for platform, root := range map[string]string{
		"linux":   "/etc/casapps/casspeed-test",
		"darwin":  "/Library/Application Support/casapps/casspeed-test",
		"freebsd": "/usr/local/etc/casapps/casspeed-test",
	} {
		manager.platform = platform
		configDir, dataDir, cacheDir, logDir, runDir := manager.serviceDirs()
		if configDir != root || dataDir == "" || cacheDir == "" || logDir == "" || runDir == "" {
			t.Errorf("serviceDirs(%s) = %q, %q, %q, %q, %q", platform, configDir, dataDir, cacheDir, logDir, runDir)
		}
	}
	manager.platform = "windows"
	manager.rootDir = t.TempDir()
	for _, name := range []string{"", "BadName", strings.Repeat("a", 33), "name/other"} {
		if _, err := EnsureServiceAccountAt(name); err == nil {
			t.Errorf("invalid service account name %q was accepted", name)
		}
		if _, err := EnsureServiceAccount(name); err == nil {
			t.Errorf("invalid service account name %q was accepted through EnsureServiceAccount", name)
		}
	}
	if runtime.GOOS == "linux" {
		if _, err := (execCommandRunner{}).CombinedOutput("/bin/echo", "service-runner"); err != nil {
			t.Fatalf("exec command runner: %v", err)
		}
	}
}

func TestInstallUsesIsolatedPlatformPaths(t *testing.T) {
	for _, platform := range []string{"linux", "darwin"} {
		t.Run(platform, func(t *testing.T) {
			runner := &fakeRunner{results: map[string]commandResult{}}
			m := testManager(platform, runner)
			path := filepath.Join(t.TempDir(), "casspeed-test.service")
			if platform == "linux" {
				m.serviceDir = filepath.Dir(path)
			} else {
				path = filepath.Join(t.TempDir(), "casspeed-test.plist")
				m.plistPath = path
			}
			if err := m.Install(); err != nil {
				t.Fatalf("Install() error = %v", err)
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range []string{"casspeed-test", "/usr/bin/casspeed"} {
				if !strings.Contains(string(data), want) {
					t.Errorf("installed file lacks %q: %s", want, data)
				}
			}
			if platform == "linux" && (len(runner.commands) != 3 || runner.commands[0].args[0] != "daemon-reload" || strings.Join(runner.commands[1].args, " ") != "enable casspeed-test" || strings.Join(runner.commands[2].args, " ") != "start casspeed-test") {
				t.Fatalf("systemd install commands = %#v", runner.commands)
			}
		})
	}
}

func TestUninstallRemovesFilesEvenWhenStopFails(t *testing.T) {
	for _, platform := range []string{"linux", "darwin"} {
		t.Run(platform, func(t *testing.T) {
			runner := &fakeRunner{results: map[string]commandResult{
				"systemctl stop casspeed-test":              {err: errors.New("not running")},
				"launchctl unload /tmp/casspeed-test.plist": {err: errors.New("not loaded")},
			}}
			m := testManager(platform, runner)
			path := filepath.Join(t.TempDir(), "casspeed-test.service")
			if platform == "linux" {
				m.serviceDir = filepath.Dir(path)
			} else {
				path = filepath.Join(t.TempDir(), "casspeed-test.plist")
				m.plistPath = path
			}
			if err := os.WriteFile(path, []byte("installed"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := m.Uninstall(); err != nil {
				t.Fatalf("Uninstall() error = %v", err)
			}
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatalf("service file still exists or stat failed: %v", err)
			}
		})
	}
}

func TestWindowsInstallUninstallCommandsAndFailures(t *testing.T) {
	runner := &fakeRunner{results: map[string]commandResult{}}
	m := testManager("windows", runner)
	if err := m.Install(); err != nil {
		t.Fatal(err)
	}
	if err := m.Uninstall(); err != nil {
		t.Fatal(err)
	}
	want := []recordedCommand{
		{name: "sc", args: []string{"create", "casspeed-test", "binPath=", "/usr/bin/casspeed", "start=", "auto"}},
		{name: "sc", args: []string{"config", "casspeed-test", "obj=", "NT SERVICE\\casspeed-test"}},
		{name: "sc", args: []string{"failure", "casspeed-test", "reset=", "86400", "actions=", "restart/5000/restart/5000/restart/5000"}},
		{name: "sc", args: []string{"failureflag", "casspeed-test", "flag=", "1"}},
		{name: "sc", args: []string{"start", "casspeed-test"}},
		{name: "sc", args: []string{"stop", "casspeed-test"}},
		{name: "sc", args: []string{"delete", "casspeed-test"}},
	}
	if len(runner.commands) != len(want) {
		t.Fatalf("commands = %#v", runner.commands)
	}
	for i, command := range runner.commands {
		if command.name != want[i].name || strings.Join(command.args, "\x00") != strings.Join(want[i].args, "\x00") {
			t.Errorf("command %d = %#v, want %#v", i, command, want[i])
		}
	}

	runner = &fakeRunner{results: map[string]commandResult{"sc stop casspeed-test": {err: errors.New("cannot stop")}}}
	m.runner = runner
	if err := m.Uninstall(); err == nil {
		t.Fatal("Uninstall() succeeded after stop failure")
	}
	if len(runner.commands) != 1 {
		t.Fatalf("delete ran despite stop failure: %#v", runner.commands)
	}
}

func TestWindowsInstallDoesNotStartWithoutRecoveryActions(t *testing.T) {
	runner := &fakeRunner{results: map[string]commandResult{
		"sc failureflag casspeed-test flag= 1": {err: errors.New("failure behavior configuration failed")},
	}}
	manager := testManager("windows", runner)
	if err := manager.Install(); err == nil {
		t.Fatal("Windows service install succeeded without recovery actions")
	}
	if len(runner.commands) != 4 || runner.commands[3].name != "sc" || runner.commands[3].args[0] != "failureflag" {
		t.Fatalf("service start continued after recovery action setup failed: %#v", runner.commands)
	}
}

func TestUnsupportedPlatformReturnsError(t *testing.T) {
	m := testManager("plan9", &fakeRunner{results: map[string]commandResult{}})
	if err := m.Start(); err == nil || !strings.Contains(err.Error(), "plan9") {
		t.Fatalf("Start() error = %v, want unsupported-platform error", err)
	}
}

func TestDetectInitSystemUsesRunningManagerPrecedence(t *testing.T) {
	paths := map[string]bool{
		"/run/systemd/system": true,
		"/sbin/openrc-run":    true,
		"/run/openrc":         true,
		"/etc/runit":          true,
		"/etc/init.d":         true,
	}
	stat := func(path string) (os.FileInfo, error) {
		if paths[path] {
			return nil, nil
		}
		return nil, os.ErrNotExist
	}
	lookPath := func(name string) (string, error) {
		if name == "sv" || name == "s6-svc" || name == "update-rc.d" {
			return "/bin/" + name, nil
		}
		return "", os.ErrNotExist
	}
	if got := DetectInitSystem("linux", stat, lookPath, func() bool { return true }); got != "systemd" {
		t.Fatalf("systemd precedence result = %q", got)
	}
	delete(paths, "/run/systemd/system")
	if got := DetectInitSystem("linux", stat, lookPath, func() bool { return true }); got != "openrc" {
		t.Fatalf("OpenRC precedence result = %q", got)
	}
	delete(paths, "/sbin/openrc-run")
	delete(paths, "/run/openrc")
	if got := DetectInitSystem("linux", stat, lookPath, func() bool { return true }); got != "runit" {
		t.Fatalf("runit precedence result = %q", got)
	}
}

func TestAdditionalInitSystemsInstallAndStart(t *testing.T) {
	for _, initSystem := range []string{"openrc", "runit", "s6", "rc.d"} {
		t.Run(initSystem, func(t *testing.T) {
			root := t.TempDir()
			runner := &fakeRunner{results: map[string]commandResult{}}
			m := New("casspeed-test", "/usr/bin/casspeed", "casspeed")
			m.platform = "linux"
			if initSystem == "rc.d" {
				m.platform = "freebsd"
			}
			m.initSystem = initSystem
			m.rootDir = root
			m.runner = runner
			if err := m.Install(); err != nil {
				t.Fatalf("Install() error = %v", err)
			}
			if len(runner.commands) == 0 {
				t.Fatal("Install() did not invoke the service manager")
			}
			for _, command := range runner.commands {
				if command.name == "useradd" || command.name == "groupadd" || command.name == "adduser" || command.name == "addgroup" {
					t.Fatalf("test attempted to modify host account database: %#v", command)
				}
			}
			if initSystem == "runit" {
				if _, err := os.Stat(filepath.Join(root, "etc/sv/casspeed-test/run")); err != nil {
					t.Fatalf("runit service file missing: %v", err)
				}
			}
			if initSystem == "s6" {
				if _, err := os.Stat(filepath.Join(root, "etc/s6/sv/casspeed-test/run")); err != nil {
					t.Fatalf("s6 service file missing: %v", err)
				}
			}
			if initSystem == "openrc" {
				contents, err := os.ReadFile(filepath.Join(root, "etc/init.d/casspeed-test"))
				if err != nil || !strings.HasPrefix(string(contents), "#!/sbin/openrc-run") || !strings.Contains(string(contents), `export HOME="/var/lib/casapps/casspeed-test"`) {
					t.Fatalf("OpenRC service file = %q, %v", contents, err)
				}
			}
			if initSystem == "rc.d" {
				if _, err := os.Stat(filepath.Join(root, "usr/local/etc/rc.d/casspeed-test")); err != nil {
					t.Fatalf("BSD rc.d service file missing: %v", err)
				}
			}
		})
	}
}

func TestSystemdUnitUsesServiceDataHomeAndCanonicalDocsURL(t *testing.T) {
	root := t.TempDir()
	manager := New("casspeed-test", "/usr/bin/casspeed", "casspeed")
	manager.platform, manager.initSystem, manager.rootDir = "linux", "systemd", root
	manager.serviceDir = filepath.Join(root, "etc/systemd/system")
	manager.runner = &fakeRunner{results: map[string]commandResult{}}
	if err := manager.installLinux(); err != nil {
		t.Fatalf("installLinux() error = %v", err)
	}
	contents, err := os.ReadFile(filepath.Join(root, "etc/systemd/system/casspeed-test.service"))
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{
		"Documentation=" + serviceDocumentationURL,
		`Environment="HOME=/var/lib/casapps/casspeed-test"`,
		"ExecStartPre=+/usr/bin/install -d -m 0755 /etc/casapps/casspeed-test /var/lib/casapps/casspeed-test /var/cache/casapps/casspeed-test /var/log/casapps/casspeed-test /var/run/casapps/casspeed-test",
		"ReadWritePaths=-/var/lib/casapps/casspeed-test",
	} {
		if !strings.Contains(string(contents), expected) {
			t.Errorf("systemd unit is missing %q: %s", expected, contents)
		}
	}
}

func TestUserServiceModeUsesUserManagers(t *testing.T) {
	for _, tc := range []struct {
		platform string
		command  string
		args     []string
	}{
		{platform: "linux", command: "systemctl", args: []string{"--user", "start", "casspeed-test"}},
		{platform: "windows", command: "schtasks", args: []string{"/Run", "/TN", "casspeed-test"}},
	} {
		t.Run(tc.platform, func(t *testing.T) {
			runner := &fakeRunner{results: map[string]commandResult{}}
			m := testManager(tc.platform, runner)
			m.SetUserMode(true)
			if err := m.Start(); err != nil {
				t.Fatal(err)
			}
			if len(runner.commands) != 1 || runner.commands[0].name != tc.command || strings.Join(runner.commands[0].args, "\x00") != strings.Join(tc.args, "\x00") {
				t.Fatalf("user manager command = %#v, want %s %#v", runner.commands, tc.command, tc.args)
			}
		})
	}
}

func TestInvalidServiceAccountNameIsRejected(t *testing.T) {
	for _, name := range []string{"", "Invalid", "contains space", "a/../../b", strings.Repeat("a", 33)} {
		if _, err := EnsureServiceAccountAt(name, t.TempDir()); err == nil {
			t.Errorf("EnsureServiceAccountAt(%q) succeeded for invalid account name", name)
		}
	}
}

func TestServicePathHelpersAndRuntimeOwnership(t *testing.T) {
	if !validServiceName("casspeed_2-test") {
		t.Fatal("valid service name was rejected")
	}
	for _, name := range []string{"../casspeed", "Casspeed", "bad name", strings.Repeat("a", 33)} {
		if validServiceName(name) {
			t.Errorf("invalid service name %q was accepted", name)
		}
	}
	if got := shellQuote("a'b"); got != "'a'\\''b'" {
		t.Fatalf("shellQuote() = %q", got)
	}
	manager := New("casspeed", "", "casspeed")
	manager.platform = "linux"
	manager.rootDir = t.TempDir()
	configDir, dataDir, cacheDir, logsDir, runDir := manager.serviceDirs()
	for _, test := range []struct{ path, suffix string }{
		{configDir, "/etc/casapps/casspeed"},
		{dataDir, "/var/lib/casapps/casspeed"},
		{cacheDir, "/var/cache/casapps/casspeed"},
		{logsDir, "/var/log/casapps/casspeed"},
		{runDir, "/var/run/casapps/casspeed"},
	} {
		if test.path != test.suffix {
			t.Errorf("service directory = %q, want %q", test.path, test.suffix)
		}
	}
	if got := manager.rootPath("/etc/init.d/casspeed"); !strings.HasPrefix(got, manager.rootDir) {
		t.Errorf("rootPath() = %q, outside isolated root %q", got, manager.rootDir)
	}
	root := t.TempDir()
	file := filepath.Join(root, "private", "state.db")
	if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("state"), 0600); err != nil {
		t.Fatal(err)
	}
	identity := Identity{UID: os.Geteuid(), GID: os.Getegid()}
	if err := EnsureRuntimePaths(identity, []string{root}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(file); err != nil {
		t.Fatal(err)
	}
}

func TestAccountMarkerAndRuntimeDirectoriesStayInsideRoot(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the missing-group exit code is specific to Unix user/group tools")
	}
	root := t.TempDir()
	groupMissing := exec.Command("sh", "-c", "exit 6").Run()
	runner := &fakeRunner{results: map[string]commandResult{"groupdel casspeed": {err: groupMissing}}}
	manager := testManager("linux", runner)
	manager.rootDir = root
	configDir := filepath.Join(root, "config")
	dataDir := filepath.Join(root, "data")
	if err := manager.ensureServiceDirectoriesAt(os.Geteuid(), os.Getegid(), true, []string{configDir, dataDir}); err != nil {
		t.Fatalf("ensure isolated service directories: %v", err)
	}
	for _, directory := range []string{configDir, dataDir} {
		if info, err := os.Stat(directory); err != nil || !info.IsDir() {
			t.Errorf("service directory %s = %v, err=%v", directory, info, err)
		}
	}
	marker := manager.accountMarker()
	if !strings.HasPrefix(marker, root+string(filepath.Separator)) {
		t.Fatalf("service account marker escaped isolated root: %s", marker)
	}
	if info, err := os.Stat(marker); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("service account marker = %v, err=%v", info, err)
	}
	if err := manager.removeServiceAccount(); err != nil {
		t.Fatalf("remove isolated service account: %v", err)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("service account marker remains after account removal: %v", err)
	}
}

func TestDisableRCDUsesSysrc(t *testing.T) {
	runner := &fakeRunner{results: map[string]commandResult{}}
	manager := testManager("freebsd", runner)
	if err := manager.disableRCD(); err != nil {
		t.Fatalf("disable rc.d service: %v", err)
	}
	if len(runner.commands) != 1 || runner.commands[0].name != "sysrc" || strings.Join(runner.commands[0].args, " ") != "casspeed-test_enable=NO" {
		t.Fatalf("rc.d disable commands = %#v", runner.commands)
	}
}
