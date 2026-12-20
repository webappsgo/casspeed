//go:build !windows

package server

import (
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
)

func platformRestartSupervisor() bool {
	parentPID := strconv.Itoa(os.Getppid())
	output, err := exec.Command("ps", "-o", "comm=", "-p", parentPID).Output()
	if err != nil {
		return false
	}
	parent := strings.ToLower(strings.TrimSpace(string(output)))
	if parent == "" {
		return false
	}
	switch runtime.GOOS {
	case "linux":
		return parent == "systemd" || parent == "runsv" || parent == "s6-supervise"
	case "darwin":
		return parent == "launchd"
	case "freebsd", "openbsd", "netbsd":
		if parent != "daemon" {
			return false
		}
		arguments, err := exec.Command("ps", "-o", "args=", "-p", parentPID).Output()
		if err != nil {
			return false
		}
		for _, argument := range strings.Fields(string(arguments))[1:] {
			if argument == "-r" {
				return true
			}
		}
	}
	return false
}
