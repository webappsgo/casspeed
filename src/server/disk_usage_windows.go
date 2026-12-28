//go:build windows

package server

import (
	"fmt"
	"path/filepath"

	"golang.org/x/sys/windows"
)

func diskUsagePercent(path string) (int, error) {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return 0, fmt.Errorf("resolve disk usage path: %w", err)
	}
	directory, err := windows.UTF16PtrFromString(absPath)
	if err != nil {
		return 0, fmt.Errorf("encode disk usage path: %w", err)
	}
	var free, total, available uint64
	if err := windows.GetDiskFreeSpaceEx(directory, &available, &total, &free); err != nil {
		return 0, fmt.Errorf("inspect disk usage: %w", err)
	}
	if total == 0 {
		return 0, fmt.Errorf("disk usage is unavailable for %q", path)
	}
	return int((total - free) * 100 / total), nil
}

func diskFreeBytes(path string) (uint64, error) {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return 0, fmt.Errorf("resolve free disk space path: %w", err)
	}
	directory, err := windows.UTF16PtrFromString(absPath)
	if err != nil {
		return 0, fmt.Errorf("encode free disk space path: %w", err)
	}
	var free, total, available uint64
	if err := windows.GetDiskFreeSpaceEx(directory, &available, &total, &free); err != nil {
		return 0, fmt.Errorf("inspect free disk space: %w", err)
	}
	return available, nil
}
