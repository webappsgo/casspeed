//go:build windows

package server

import "golang.org/x/sys/windows/svc"

func platformRestartSupervisor() bool {
	isService, err := svc.IsWindowsService()
	return err == nil && isService
}
