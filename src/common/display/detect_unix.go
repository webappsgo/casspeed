//go:build !windows

package display

import (
	"context"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

func detectPlatformDisplay(getenv func(string) string, isSSH bool) string {
	if wayland := getenv("WAYLAND_DISPLAY"); wayland != "" {
		return "wayland"
	}
	if x11 := getenv("DISPLAY"); x11 != "" {
		return "x11"
	}
	if runtime.GOOS != "darwin" || isSSH {
		return "none"
	}
	if getenv("__CFBundleIdentifier") != "" {
		return "macos"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, "launchctl", "managername").Output()
	if err == nil && strings.Contains(string(output), "Aqua") {
		return "macos"
	}
	return "none"
}
