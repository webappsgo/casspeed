//go:build !linux && !darwin && !freebsd && !openbsd && !netbsd && !windows

package app

func verifyBackupDirectory(string, string) error { return nil }
