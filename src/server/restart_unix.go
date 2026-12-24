//go:build !windows

package server

import (
	"os"
	"syscall"
)

func restartSelf() error {
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	return syscall.Exec(executable, os.Args, os.Environ())
}

func restartRecoveredServer(_ *Server) (bool, bool, error) {
	return restartRecoveredWith(nil, restartSelf, true)
}
