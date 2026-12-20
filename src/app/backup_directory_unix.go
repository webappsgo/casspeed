//go:build linux || darwin || freebsd || openbsd || netbsd

package app

import (
	"fmt"
	"log"
	"os"
	"os/user"
	"strconv"
	"syscall"
)

func verifyBackupDirectory(directory, serviceName string) error {
	file, err := os.CreateTemp(directory, ".casspeed-write-probe-")
	if err == nil {
		name := file.Name()
		if closeErr := file.Close(); closeErr != nil {
			err = closeErr
		}
		if removeErr := os.Remove(name); err == nil && removeErr != nil {
			err = removeErr
		}
	}
	if err == nil {
		return nil
	}
	owner, mode := "unknown", "unknown"
	if info, statErr := os.Stat(directory); statErr == nil {
		mode = info.Mode().Perm().String()
		if stat, ok := info.Sys().(*syscall.Stat_t); ok {
			if account, lookupErr := user.LookupId(strconv.FormatUint(uint64(stat.Uid), 10)); lookupErr == nil {
				owner = account.Username
			}
		}
	}
	probeErr := fmt.Errorf("backup directory %q is not writable by service user %q (owner %s, mode %s): %w", directory, serviceName, owner, mode, err)
	log.Printf("ERROR: %v", probeErr)
	return probeErr
}
