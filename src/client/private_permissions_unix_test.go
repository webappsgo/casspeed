//go:build !windows

package main

import "os"

func makePrivatePathUnsafe(path string) error {
	return os.Chmod(path, 0644)
}
