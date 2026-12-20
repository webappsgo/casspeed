//go:build windows

package svcmgr

import "golang.org/x/sys/windows/svc"

// IsWindowsService reports whether the current process runs under the Windows Service Control Manager.
func IsWindowsService() (bool, error) {
	return svc.IsWindowsService()
}
