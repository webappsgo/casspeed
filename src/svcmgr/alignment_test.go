package svcmgr

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestLinuxServiceCommandsUseExpectedSystemctlActions(t *testing.T) {
	requireLinuxServiceCommands(t)
	commandLog := installFakeSystemctl(t)
	manager := New("casspeed-alignment-test", "/usr/local/bin/casspeed", "casspeed")
	manager.initSystem = "systemd"

	for _, action := range []func() error{manager.Start, manager.Stop, manager.Restart} {
		if err := action(); err != nil {
			t.Fatalf("service command failed: %v", err)
		}
	}
	status, err := manager.Status()
	if err != nil || status != "active" {
		t.Fatalf("service status = %q, %v; want active", status, err)
	}
	contents, err := os.ReadFile(commandLog)
	if err != nil {
		t.Fatal(err)
	}
	want := "start casspeed-alignment-test\nstop casspeed-alignment-test\nstop casspeed-alignment-test\nstart casspeed-alignment-test\nis-active casspeed-alignment-test\n"
	if string(contents) != want {
		t.Fatalf("systemctl command sequence = %q, want %q", contents, want)
	}
}

func TestLinuxServiceStatusTreatsStoppedServiceAsInactive(t *testing.T) {
	requireLinuxServiceCommands(t)
	commandLog := installFakeSystemctl(t)
	t.Setenv("SYSTEMCTL_STATUS", "inactive")
	t.Setenv("SYSTEMCTL_STATUS_EXIT", "3")
	manager := New("casspeed-alignment-test", "/usr/local/bin/casspeed", "casspeed")
	manager.initSystem = "systemd"

	status, err := manager.Status()
	if err != nil || status != "inactive" {
		t.Fatalf("service status = %q, %v; want inactive without an error", status, err)
	}
	contents, err := os.ReadFile(commandLog)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(contents)) != "is-active casspeed-alignment-test" {
		t.Fatalf("status command log = %q", contents)
	}
}

func TestLinuxServiceRestartDoesNotStartWhenStopFails(t *testing.T) {
	requireLinuxServiceCommands(t)
	commandLog := installFakeSystemctl(t)
	t.Setenv("SYSTEMCTL_FAIL_STOP", "true")
	manager := New("casspeed-alignment-test", "/usr/local/bin/casspeed", "casspeed")
	manager.initSystem = "systemd"

	if err := manager.Restart(); err == nil {
		t.Fatal("restart succeeded after systemctl stop failed")
	}
	contents, err := os.ReadFile(commandLog)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(contents)) != "stop casspeed-alignment-test" {
		t.Fatalf("restart continued after stop failure: %q", contents)
	}
}

func TestLinuxServiceStartAndStopReturnCommandFailures(t *testing.T) {
	requireLinuxServiceCommands(t)
	commandLog := installFakeSystemctl(t)
	manager := New("casspeed-alignment-test", "/usr/local/bin/casspeed", "casspeed")
	manager.initSystem = "systemd"

	for _, action := range []struct {
		name string
		run  func() error
	}{
		{name: "start", run: manager.Start},
		{name: "stop", run: manager.Stop},
	} {
		t.Run(action.name, func(t *testing.T) {
			t.Setenv("SYSTEMCTL_FAIL_ACTION", action.name)
			if err := action.run(); err == nil {
				t.Fatalf("%s succeeded after systemctl returned a failure", action.name)
			}
		})
	}

	contents, err := os.ReadFile(commandLog)
	if err != nil {
		t.Fatal(err)
	}
	want := "start casspeed-alignment-test\nstop casspeed-alignment-test\n"
	if string(contents) != want {
		t.Fatalf("systemctl command log = %q, want %q", contents, want)
	}
}

func TestLinuxServiceStatusTrimsSystemctlOutput(t *testing.T) {
	requireLinuxServiceCommands(t)
	installFakeSystemctl(t)
	t.Setenv("SYSTEMCTL_STATUS", "  active  ")
	manager := New("casspeed-alignment-test", "/usr/local/bin/casspeed", "casspeed")
	manager.initSystem = "systemd"

	status, err := manager.Status()
	if err != nil || status != "active" {
		t.Fatalf("service status = %q, %v; want trimmed active", status, err)
	}
}

func TestReloadUsesPlatformSpecificManager(t *testing.T) {
	cases := []struct {
		name, platform, init, command string
		args                          []string
	}{
		{"systemd", "linux", "systemd", "systemctl", []string{"reload", "casspeed"}},
		{"openrc", "linux", "openrc", "rc-service", []string{"casspeed", "reload"}},
		{"sysv", "linux", "sysv", "pkill", []string{"-HUP", "-x", "casspeed"}},
		{"runit", "linux", "runit", "sv", []string{"hup", "/etc/sv/casspeed"}},
		{"s6", "linux", "s6", "s6-svc", []string{"-h", "/run/service/casspeed"}},
		{"launchd", "darwin", "launchd", "launchctl", []string{"kickstart", "-k", "system/casspeed"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runner := &fakeRunner{results: map[string]commandResult{}}
			manager := New("casspeed", "/usr/bin/casspeed", "casspeed")
			manager.platform, manager.initSystem, manager.runner = tc.platform, tc.init, runner
			if err := manager.Reload(); err != nil {
				t.Fatalf("Reload() error = %v", err)
			}
			if len(runner.commands) != 1 || runner.commands[0].name != tc.command || strings.Join(runner.commands[0].args, " ") != strings.Join(tc.args, " ") {
				t.Fatalf("commands = %#v; want %s %v", runner.commands, tc.command, tc.args)
			}
		})
	}
	t.Run("user systemd", func(t *testing.T) {
		runner := &fakeRunner{results: map[string]commandResult{}}
		manager := New("casspeed", "/usr/bin/casspeed", "casspeed")
		manager.platform, manager.initSystem, manager.runner, manager.userMode = "linux", "systemd", runner, true
		if err := manager.Reload(); err != nil {
			t.Fatalf("Reload() error = %v", err)
		}
		if got := runner.commands[0]; got.name != "systemctl" || strings.Join(got.args, " ") != "--user reload casspeed" {
			t.Fatalf("command = %#v", got)
		}
	})
	t.Run("windows unsupported", func(t *testing.T) {
		manager := New("casspeed", "", "")
		manager.platform, manager.initSystem = "windows", "windows"
		if err := manager.Reload(); err == nil {
			t.Fatal("Reload() succeeded for Windows")
		}
	})
	t.Run("unsupported manager", func(t *testing.T) {
		manager := New("casspeed", "", "")
		manager.platform, manager.initSystem = "plan9", ""
		if err := manager.Reload(); err == nil {
			t.Fatal("Reload() succeeded without a service manager")
		}
	})
}

func TestSystemdDetailsReportsInstallationStateAndPID(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "casspeed.service"), []byte("[Service]"), 0600); err != nil {
		t.Fatal(err)
	}
	runner := &fakeRunner{results: map[string]commandResult{
		"systemctl is-active casspeed":                       {output: []byte("active\n")},
		"systemctl is-enabled casspeed":                      {output: []byte("enabled\n")},
		"systemctl show --property=MainPID --value casspeed": {output: []byte("1234\n")},
	}}
	manager := New("casspeed", "/usr/bin/casspeed", "casspeed")
	manager.platform, manager.initSystem, manager.serviceDir, manager.runner = "linux", "systemd", dir, runner
	installed, state, autostart, pid := manager.Details()
	if installed != "installed" || state != "running" || autostart != "enabled" || pid != "1234" {
		t.Fatalf("Details() = %q, %q, %q, %q", installed, state, autostart, pid)
	}
}

func requireLinuxServiceCommands(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("systemctl command behavior is Linux-specific")
	}
}

func installFakeSystemctl(t *testing.T) string {
	t.Helper()
	binDir := t.TempDir()
	commandLog := filepath.Join(binDir, "systemctl.log")
	script := `#!/bin/sh
printf '%s\n' "$*" >> "$COMMAND_LOG"
if [ "$1" = "is-active" ]; then
  printf '%s\n' "${SYSTEMCTL_STATUS:-active}"
  exit "${SYSTEMCTL_STATUS_EXIT:-0}"
fi
if [ "$1" = "stop" ] && [ "${SYSTEMCTL_FAIL_STOP:-}" = "true" ]; then
  exit 1
fi
if [ "$1" = "${SYSTEMCTL_FAIL_ACTION:-}" ]; then
  exit 1
fi
exit 0
`
	if err := os.WriteFile(filepath.Join(binDir, "systemctl"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("COMMAND_LOG", commandLog)
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return commandLog
}
