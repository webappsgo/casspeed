//go:build windows

package update

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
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
	if linkInfo.Mode()&os.ModeSymlink != 0 || !linkInfo.Mode().IsRegular() {
		return "", fmt.Errorf("executable path must be a regular non-symlink file")
	}
	if err := rejectReparsePoint(absPath); err != nil {
		return "", err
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
	if err := rejectReparsePoint(resolvedPath); err != nil {
		return "", err
	}
	dirInfo, err := os.Stat(resolvedDir)
	if err != nil {
		return "", fmt.Errorf("inspect executable directory: %w", err)
	}
	if !dirInfo.IsDir() {
		return "", fmt.Errorf("executable parent is not a directory")
	}

	token := windows.GetCurrentProcessToken()
	if token.IsElevated() {
		return resolvedPath, nil
	}
	user, err := token.GetTokenUser()
	if err != nil {
		return "", fmt.Errorf("read current user identity: %w", err)
	}
	if err := validateWindowsInstallOwner(resolvedPath, user.User.Sid); err != nil {
		return "", err
	}
	if err := validateWindowsInstallOwner(resolvedDir, user.User.Sid); err != nil {
		return "", err
	}
	if err := validateWindowsDirectoryWritable(resolvedDir); err != nil {
		return "", fmt.Errorf("%w: %v", os.ErrPermission, err)
	}
	return resolvedPath, nil
}

func rejectReparsePoint(path string) error {
	pathPtr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return fmt.Errorf("encode executable path: %w", err)
	}
	attributes, err := windows.GetFileAttributes(pathPtr)
	if err != nil {
		return fmt.Errorf("read executable path attributes: %w", err)
	}
	if attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("executable path must not be a reparse point")
	}
	return nil
}

func validateWindowsInstallOwner(path string, expected *windows.SID) error {
	securityDescriptor, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("read install path owner: %w", err)
	}
	owner, _, err := securityDescriptor.Owner()
	if err != nil {
		return fmt.Errorf("read install path owner SID: %w", err)
	}
	if owner == nil || !owner.Equals(expected) {
		return fmt.Errorf("%w: current user must own the executable and its directory", os.ErrPermission)
	}
	return nil
}

func validateWindowsDirectoryWritable(directory string) error {
	probe, err := os.CreateTemp(directory, ".casspeed-update-check-")
	if err != nil {
		return fmt.Errorf("current user cannot write to the executable directory: %w", err)
	}
	probePath := probe.Name()
	closeErr := probe.Close()
	removeErr := os.Remove(probePath)
	if closeErr != nil || removeErr != nil {
		return fmt.Errorf("clean up executable directory permission check: %w", errors.Join(closeErr, removeErr))
	}
	return nil
}
