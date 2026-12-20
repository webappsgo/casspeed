//go:build !windows

package update

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

func validateInstallTarget(path string) (string, error) {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("resolve executable path: %w", err)
	}
	linkInfo, err := os.Lstat(absPath)
	if err != nil {
		return "", fmt.Errorf("inspect executable path: %w", err)
	}
	if linkInfo.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("executable path must not be a symlink")
	}
	if !linkInfo.Mode().IsRegular() {
		return "", fmt.Errorf("executable path is not a regular file")
	}

	resolvedDir, err := filepath.EvalSymlinks(filepath.Dir(absPath))
	if err != nil {
		return "", fmt.Errorf("resolve executable directory: %w", err)
	}
	resolvedPath := filepath.Join(resolvedDir, filepath.Base(absPath))
	fileInfo, err := os.Lstat(resolvedPath)
	if err != nil {
		return "", fmt.Errorf("inspect resolved executable: %w", err)
	}
	if fileInfo.Mode()&os.ModeSymlink != 0 || !fileInfo.Mode().IsRegular() {
		return "", fmt.Errorf("resolved executable is not a regular non-symlink file")
	}
	dirInfo, err := os.Stat(resolvedDir)
	if err != nil {
		return "", fmt.Errorf("inspect executable directory: %w", err)
	}
	if !dirInfo.IsDir() {
		return "", fmt.Errorf("executable parent is not a directory")
	}
	if os.Geteuid() == 0 {
		return resolvedPath, nil
	}
	if err := validateUnixInstallOwnership(fileInfo, dirInfo, uint32(os.Geteuid())); err != nil {
		return "", err
	}
	return resolvedPath, nil
}

func validateUnixInstallOwnership(fileInfo, dirInfo os.FileInfo, effectiveUID uint32) error {
	fileStat, ok := fileInfo.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("cannot determine executable owner")
	}
	dirStat, ok := dirInfo.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("cannot determine executable directory owner")
	}
	if fileStat.Uid != effectiveUID {
		return fmt.Errorf("%w: current user does not own the installed executable", os.ErrPermission)
	}
	if dirStat.Uid != effectiveUID || dirInfo.Mode().Perm()&0200 == 0 {
		return fmt.Errorf("%w: current user must own and be able to write the executable directory", os.ErrPermission)
	}
	return nil
}
