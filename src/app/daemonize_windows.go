//go:build windows

package app

import (
	"fmt"
	"os"
	"syscall"
)

func startDetachedExecutable(executable string, args, environment []string) error {
	null, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("open null device: %w", err)
	}
	defer null.Close()
	process, err := os.StartProcess(executable, args, &os.ProcAttr{
		Env:   environment,
		Files: []*os.File{null, null, null},
		Sys:   &syscall.SysProcAttr{CreationFlags: 0x00000008 | 0x00000200},
	})
	if err != nil {
		return err
	}
	return process.Release()
}
