//go:build linux || darwin || freebsd || openbsd || netbsd

package svcmgr

import (
	"fmt"
	"os"
	"syscall"
)

// DropPrivileges changes the process identity to the dedicated service account.
func DropPrivileges(identity Identity) error {
	if os.Geteuid() != 0 {
		if os.Geteuid() == identity.UID && os.Getegid() == identity.GID {
			return nil
		}
		return fmt.Errorf("cannot switch process to service account %q without root privileges", identity.Name)
	}
	if err := syscall.Setgroups([]int{identity.GID}); err != nil {
		return fmt.Errorf("set service supplementary groups: %w", err)
	}
	if err := syscall.Setgid(identity.GID); err != nil {
		return fmt.Errorf("set service group: %w", err)
	}
	if err := syscall.Setuid(identity.UID); err != nil {
		return fmt.Errorf("set service user: %w", err)
	}
	if os.Geteuid() != identity.UID || os.Getegid() != identity.GID {
		return fmt.Errorf("privilege drop verification failed for service account %q", identity.Name)
	}
	return nil
}
