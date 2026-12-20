//go:build !windows

package main

import (
	"fmt"
	"os"
	"syscall"
)

func validatePrivatePath(_ string, info os.FileInfo) error {
	if info.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("mode is %04o; run chmod 0600", info.Mode().Perm())
	}
	return nil
}

func securePrivatePath(path string, directory bool) error {
	mode := os.FileMode(0600)
	if directory {
		mode = 0700
	}
	return os.Chmod(path, mode)
}

func verifyPrivateOwner(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("ownership metadata is unavailable")
	}
	if stat.Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("owned by uid %d, current uid is %d", stat.Uid, os.Geteuid())
	}
	return nil
}

func replacePrivateFile(source, target string) error {
	return os.Rename(source, target)
}
