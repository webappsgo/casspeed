//go:build windows

package display

import (
	"strings"

	"golang.org/x/sys/windows"
)

func detectPlatformDisplay(getenv func(string) string, _ bool) string {
	var sessionID uint32
	if windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &sessionID) != nil || sessionID == 0 {
		return "none"
	}
	if strings.TrimSpace(getenv("SESSIONNAME")) != "" {
		return "windows-rdp"
	}
	kernel32 := windows.NewLazySystemDLL("kernel32.dll")
	getConsoleWindow := kernel32.NewProc("GetConsoleWindow")
	hwnd, _, _ := getConsoleWindow.Call()
	if hwnd != 0 {
		return "windows"
	}
	return "none"
}
