//go:build windows

package svcmgr

// DropPrivileges leaves identity selection to the Windows Service Control Manager VSA.
func DropPrivileges(Identity) error { return nil }
