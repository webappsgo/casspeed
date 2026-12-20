//go:build !windows && !linux && !darwin && !freebsd && !openbsd && !netbsd

package svcmgr

import "fmt"

// DropPrivileges reports platforms without a supported service identity switch.
func DropPrivileges(Identity) error {
	return fmt.Errorf("service privilege dropping is not supported on this platform")
}
