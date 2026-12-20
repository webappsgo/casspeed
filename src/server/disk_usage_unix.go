//go:build !windows

package server

import (
	"fmt"
	"syscall"
)

func diskUsagePercent(path string) (int, error) {
	var stats syscall.Statfs_t
	if err := syscall.Statfs(path, &stats); err != nil {
		return 0, fmt.Errorf("inspect disk usage: %w", err)
	}
	if stats.Blocks == 0 {
		return 0, fmt.Errorf("disk usage is unavailable for %q", path)
	}
	used := stats.Blocks - stats.Bfree
	return int(used * 100 / stats.Blocks), nil
}
