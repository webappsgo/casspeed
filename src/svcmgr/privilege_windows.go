//go:build windows

package svcmgr

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

func isElevated() bool {
	var admins *windows.SID
	if err := windows.AllocateAndInitializeSid(&windows.SECURITY_NT_AUTHORITY, 2,
		windows.SECURITY_BUILTIN_DOMAIN_RID, windows.DOMAIN_ALIAS_RID_ADMINS,
		0, 0, 0, 0, 0, 0, &admins); err != nil {
		return false
	}
	defer windows.FreeSid(admins)
	member, err := windows.Token(0).IsMember(admins)
	return err == nil && member
}

func windowsCanEscalate() bool { return isInAdminGroup() }

func isInAdminGroup() bool {
	var admins *windows.SID
	if err := windows.AllocateAndInitializeSid(&windows.SECURITY_NT_AUTHORITY, 2,
		windows.SECURITY_BUILTIN_DOMAIN_RID, windows.DOMAIN_ALIAS_RID_ADMINS,
		0, 0, 0, 0, 0, 0, &admins); err != nil {
		return false
	}
	defer windows.FreeSid(admins)
	groups, err := windows.Token(0).GetTokenGroups()
	if err != nil {
		return false
	}
	for _, group := range groups.AllGroups() {
		if windows.EqualSid(group.Sid, admins) {
			return true
		}
	}
	return false
}

func execElevated(args []string) error {
	executable, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve executable for elevation: %w", err)
	}
	parameters := make([]string, len(args))
	for i, arg := range args {
		parameters[i] = quoteWindowsArg(arg)
	}
	cwd, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("resolve working directory for elevation: %w", err)
	}
	commandLine := quoteWindowsArg(executable)
	if len(parameters) != 0 {
		commandLine += " " + strings.Join(parameters, " ")
	}
	return runWindowsEscalation(
		func() error { return shellExecuteElevated(executable, strings.Join(parameters, " "), cwd) },
		func() error {
			command := exec.Command("runas.exe", "/user:Administrator", commandLine)
			command.Stdin, command.Stdout, command.Stderr = os.Stdin, os.Stdout, os.Stderr
			return command.Run()
		},
	)
}

func runWindowsEscalation(uac, runas func() error) error {
	if err := uac(); err == nil {
		return nil
	} else {
		var childErr interface{ ExitCode() int }
		if errors.As(err, &childErr) {
			return err
		}
		if fallbackErr := runas(); fallbackErr != nil {
			return fmt.Errorf("UAC launch failed (%v) and runas escalation failed: %w", err, fallbackErr)
		}
	}
	return nil
}

type shellExecuteInfo struct {
	cbSize       uint32
	fMask        uint32
	hwnd         windows.Handle
	lpVerb       *uint16
	lpFile       *uint16
	lpParameters *uint16
	lpDirectory  *uint16
	nShow        int32
	hInstApp     windows.Handle
	lpIDList     uintptr
	lpClass      *uint16
	hkeyClass    windows.Handle
	dwHotKey     uint32
	hIcon        windows.Handle
	hProcess     windows.Handle
}

func shellExecuteElevated(executable, parameters, directory string) error {
	verb, err := windows.UTF16PtrFromString("runas")
	if err != nil {
		return err
	}
	file, err := windows.UTF16PtrFromString(executable)
	if err != nil {
		return err
	}
	args, err := windows.UTF16PtrFromString(parameters)
	if err != nil {
		return err
	}
	workDir, err := windows.UTF16PtrFromString(directory)
	if err != nil {
		return err
	}
	info := shellExecuteInfo{
		cbSize:       uint32(unsafe.Sizeof(shellExecuteInfo{})),
		fMask:        0x00000040,
		lpVerb:       verb,
		lpFile:       file,
		lpParameters: args,
		lpDirectory:  workDir,
		nShow:        1,
	}
	proc := windows.NewLazySystemDLL("shell32.dll").NewProc("ShellExecuteExW")
	if err := proc.Find(); err != nil {
		return err
	}
	result, _, _ := proc.Call(uintptr(unsafe.Pointer(&info)))
	if result == 0 {
		return windows.GetLastError()
	}
	defer windows.CloseHandle(info.hProcess)
	const waitInfinite = 0xffffffff
	const waitObject0 = 0
	event, err := windows.WaitForSingleObject(info.hProcess, waitInfinite)
	if err != nil {
		return fmt.Errorf("wait for elevated process: %w", err)
	}
	if event != waitObject0 {
		return fmt.Errorf("wait for elevated process returned status %#x", event)
	}
	var exitCode uint32
	if err := windows.GetExitCodeProcess(info.hProcess, &exitCode); err != nil {
		return fmt.Errorf("read elevated process exit status: %w", err)
	}
	if exitCode != 0 {
		return windowsChildExitError{code: int(exitCode)}
	}
	return nil
}

type windowsChildExitError struct{ code int }

func (e windowsChildExitError) Error() string {
	return fmt.Sprintf("elevated process exited with status %d", e.code)
}
func (e windowsChildExitError) ExitCode() int { return e.code }

func quoteWindowsArg(value string) string {
	if value != "" && !strings.ContainsAny(value, " \t\n\v\"") {
		return value
	}
	var result strings.Builder
	result.WriteByte('"')
	backslashes := 0
	for _, char := range value {
		if char == '\\' {
			backslashes++
			continue
		}
		if char == '"' {
			result.WriteString(strings.Repeat("\\", backslashes*2+1))
			result.WriteRune(char)
			backslashes = 0
			continue
		}
		result.WriteString(strings.Repeat("\\", backslashes))
		backslashes = 0
		result.WriteRune(char)
	}
	result.WriteString(strings.Repeat("\\", backslashes*2))
	result.WriteByte('"')
	return result.String()
}
