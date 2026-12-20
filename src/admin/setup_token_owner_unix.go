//go:build !windows

package admin

import (
	"os"
	"syscall"
)

func preserveSetupTokenOwner(stagedPath, existingPath string) error {
	info, err := os.Stat(existingPath)
	if err != nil {
		return err
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	return os.Chown(stagedPath, int(owner.Uid), int(owner.Gid))
}
