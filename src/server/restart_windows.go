//go:build windows

package server

import "os"

func restartSelf() error {
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	process, err := os.StartProcess(executable, os.Args, &os.ProcAttr{
		Env:   os.Environ(),
		Files: []*os.File{os.Stdin, os.Stdout, os.Stderr},
	})
	if err != nil {
		return err
	}
	return process.Release()
}

func restartRecoveredServer(s *Server) (bool, bool, error) {
	if platformRestartSupervisor() {
		return restartRecoveredWithSupervisor(s.Shutdown)
	}
	return restartRecoveredWith(s.Shutdown, restartSelf, false)
}
