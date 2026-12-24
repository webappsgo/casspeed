//go:build !windows

package main

func runWindowsService([]string) (bool, int) {
	return false, 0
}
