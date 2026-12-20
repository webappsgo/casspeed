//go:build windows

package update

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func openOwnedRegular(path string, _ int64) (*os.File, error) {
	cleanPath := filepath.Clean(path)
	dirInfo, err := os.Lstat(filepath.Dir(cleanPath))
	if err != nil {
		return nil, err
	}
	if !dirInfo.IsDir() || dirInfo.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("update staging directory is not a regular directory")
	}
	if err := rejectReparsePoint(filepath.Dir(cleanPath)); err != nil {
		return nil, err
	}
	dirOwner, err := windowsPathOwner(filepath.Dir(cleanPath))
	if err != nil {
		return nil, fmt.Errorf("read update staging directory owner: %w", err)
	}
	file, err := openWindowsRegular(cleanPath)
	if err != nil {
		return nil, err
	}
	fileOwner, err := windowsPathOwner(cleanPath)
	if err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("read staged update owner: %w", err)
	}
	if !fileOwner.Equals(dirOwner) {
		_ = file.Close()
		return nil, errors.New("staged update file is not owned by the staging directory owner")
	}
	return file, nil
}

func openPending(path string) (*os.File, error) {
	return openWindowsRegular(path)
}

func openReadyMarker(path string) (*os.File, error) {
	return openOwnedRegular(path, 0)
}

func startupInstallTargetPlatform(path string) (string, error) {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	info, err := os.Lstat(absPath)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("installed executable must be a regular non-symlink file")
	}
	if err := rejectReparsePoint(absPath); err != nil {
		return "", err
	}
	return absPath, nil
}

func openWindowsRegular(path string) (*os.File, error) {
	pathPtr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateFile(pathPtr, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	var fileInfo windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &fileInfo); err != nil {
		_ = windows.CloseHandle(handle)
		return nil, err
	}
	if fileInfo.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		_ = windows.CloseHandle(handle)
		return nil, errors.New("update file is not a regular non-reparse file")
	}
	file := os.NewFile(uintptr(handle), path)
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = file.Close()
		return nil, errors.New("update file is not regular")
	}
	return file, nil
}

func createProtectedInstallTemp(installPath string) (*os.File, error) {
	validatedPath, err := validateInstallTarget(installPath)
	if err != nil {
		return nil, err
	}
	directory := filepath.Dir(validatedPath)
	file, err := os.CreateTemp(directory, ".casspeed-update-*.tmp")
	if err != nil {
		return nil, fmt.Errorf("create protected update temporary file: %w", err)
	}
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		_ = os.Remove(file.Name())
		return nil, err
	}
	if err := copyWindowsSecurity(validatedPath, file.Name()); err != nil {
		_ = file.Close()
		_ = os.Remove(file.Name())
		return nil, fmt.Errorf("preserve install security on temporary file: %w", err)
	}
	return file, nil
}

func replaceProtectedBinary(tempPath, installPath string, _ os.FileInfo) error {
	if err := preserveWindowsSecurity(installPath, tempPath); err != nil {
		return err
	}
	return replaceWindowsImage(tempPath, installPath)
}

func replaceWindowsImage(tempPath, installPath string) error {
	serviceName := strings.TrimSuffix(filepath.Base(installPath), filepath.Ext(installPath))
	if _, err := stopWindowsService(serviceName); err != nil {
		return fmt.Errorf("stop Windows service before binary replacement: %w", err)
	}
	asidePath, err := uniqueWindowsAsidePath(installPath, "replaced")
	if err != nil {
		return err
	}
	if err := os.Rename(installPath, asidePath); err != nil {
		return fmt.Errorf("rename running binary aside: %w", err)
	}
	if err := windowsMoveFile(tempPath, installPath, false); err != nil {
		restoreErr := windowsMoveFile(asidePath, installPath, false)
		return errors.Join(fmt.Errorf("install protected update: %w", err), restoreErr)
	}
	if err := os.Remove(asidePath); err != nil {
		return fmt.Errorf("remove renamed previous image: %w", err)
	}
	return nil
}

func restorePreviousBinary(previousPath, installPath string) error {
	serviceName := strings.TrimSuffix(filepath.Base(installPath), filepath.Ext(installPath))
	if _, err := stopWindowsService(serviceName); err != nil {
		return fmt.Errorf("stop Windows service before rollback: %w", err)
	}
	previous, err := openWindowsRegular(previousPath)
	if err != nil {
		return fmt.Errorf("open previous binary safely: %w", err)
	}
	info, err := previous.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = previous.Close()
		return errors.New("previous binary is not a regular file")
	}
	temp, err := createProtectedInstallTemp(installPath)
	if err != nil {
		_ = previous.Close()
		return err
	}
	tempPath := temp.Name()
	_, copyErr := io.Copy(temp, previous)
	previousCloseErr := previous.Close()
	syncErr := temp.Sync()
	closeErr := temp.Close()
	if err := errors.Join(copyErr, previousCloseErr, syncErr, closeErr); err != nil {
		_ = os.Remove(tempPath)
		return err
	}
	if err := preserveWindowsSecurity(previousPath, tempPath); err != nil {
		_ = os.Remove(tempPath)
		return err
	}
	return replaceWindowsImage(tempPath, installPath)
}

func preserveFileOwner(string, os.FileInfo) error { return nil }

func removeStageEntries(dir string, names []string) error {
	info, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("update staging directory is not a regular directory")
	}
	if err := rejectReparsePoint(dir); err != nil {
		return err
	}
	var result error
	for _, name := range names {
		if filepath.Base(name) != name || name == "." || name == ".." {
			result = errors.Join(result, errors.New("invalid staged update entry name"))
			continue
		}
		path := filepath.Join(dir, name)
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			result = errors.Join(result, err)
		}
	}
	return result
}

func writeWindowsAttemptMarker(stageDir, version string) error {
	if !validStagedVersion(version) {
		return errors.New("invalid Windows update attempt version")
	}
	if err := ensurePrivateStageDir(stageDir); err != nil {
		return err
	}
	if err := removeStageEntries(stageDir, []string{version + ".attempt", version + ".attempt.consumed"}); err != nil {
		return err
	}
	path := filepath.Join(stageDir, version+".attempt")
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return fmt.Errorf("create Windows update attempt marker: %w", err)
	}
	_, writeErr := file.WriteString(version + "\n")
	syncErr := file.Sync()
	closeErr := file.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		_ = os.Remove(path)
		return err
	}
	if err := setOwnerFromDirectory(path, stageDir); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("set Windows update attempt marker owner: %w", err)
	}
	return nil
}

func consumeWindowsAttemptMarker(dataDir, version string) (bool, error) {
	if !validStagedVersion(version) || strings.TrimSpace(dataDir) == "" {
		return false, errors.New("invalid Windows update attempt marker location")
	}
	stageDir := filepath.Join(dataDir, "update")
	path := filepath.Join(stageDir, version+".attempt")
	file, err := openOwnedRegular(path, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	body, readErr := io.ReadAll(io.LimitReader(file, 256))
	closeErr := file.Close()
	if err := errors.Join(readErr, closeErr); err != nil {
		return false, err
	}
	if strings.TrimSpace(string(body)) != version {
		return false, errors.New("Windows update attempt marker version does not match")
	}
	consumed := filepath.Join(stageDir, version+".attempt.consumed")
	if _, err := os.Lstat(consumed); err == nil {
		return false, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	if err := os.Rename(path, consumed); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	consumedFile, err := openOwnedRegular(consumed, 0)
	if err != nil {
		return false, err
	}
	consumedBody, readErr := io.ReadAll(io.LimitReader(consumedFile, 256))
	consumedCloseErr := consumedFile.Close()
	if err := errors.Join(readErr, consumedCloseErr); err != nil {
		return false, err
	}
	if strings.TrimSpace(string(consumedBody)) != version {
		return false, errors.New("Windows update attempt marker changed before it was consumed")
	}
	return true, nil
}

func removeWindowsAttemptMarkers(stageDir, version string) error {
	if !validStagedVersion(version) {
		return errors.New("invalid Windows update attempt version")
	}
	return removeStageEntries(stageDir, []string{version + ".attempt", version + ".attempt.consumed"})
}

func consumeUnixManualAttempt(string, string) (bool, error) { return false, nil }

func cleanupAttemptMarkers(dataDir, version string) error {
	return removeWindowsAttemptMarkers(filepath.Join(dataDir, "update"), version)
}

func (s *Service) performManualUpdate(ctx context.Context, dataDir string, release *Release) (*StartupResult, error) {
	if release == nil || strings.TrimSpace(dataDir) == "" {
		return nil, errors.New("a release and data directory are required for a manual update")
	}
	currentPath, err := s.installTarget()
	if err != nil {
		return nil, fmt.Errorf("validating update installation target: %w", err)
	}
	result, err := s.ProcessStartup(ctx, dataDir, 0, true)
	if err != nil {
		return nil, err
	}
	if result.Event == "update.rolled_back" || result.Event == "update.installed" {
		return result, nil
	}
	if err := s.StageUpdate(ctx, release, dataDir); err != nil {
		return nil, err
	}
	stageDir := filepath.Join(dataDir, "update")
	if err := setWindowsOwnerFromDirectory(filepath.Join(stageDir, s.config.RepoName+".new"), stageDir); err != nil {
		return nil, fmt.Errorf("set staged binary service owner: %w", err)
	}
	if err := setWindowsOwnerFromDirectory(filepath.Join(stageDir, s.config.RepoName+".new.json"), stageDir); err != nil {
		return nil, fmt.Errorf("set staged metadata service owner: %w", err)
	}
	if err := setWindowsOwnerFromDirectory(filepath.Join(stageDir, s.config.RepoName+".new.sha256"), stageDir); err != nil {
		return nil, fmt.Errorf("set staged checksum service owner: %w", err)
	}
	result = &StartupResult{}
	if err := s.applyStagedUpdate(ctx, dataDir, currentPath, 0, result); err != nil {
		return nil, err
	}
	if result.Attempted {
		if err := waitWindowsUpdateReady(ctx, dataDir, result.AttemptedVersion); err != nil {
			rollback, recoveryErr := s.ProcessStartup(ctx, dataDir, 0, true)
			if recoveryErr != nil {
				return nil, errors.Join(err, recoveryErr)
			}
			if rollback.Event == "update.rolled_back" {
				if _, startErr := startWindowsService(s.config.RepoName); startErr != nil {
					return rollback, errors.Join(err, startErr)
				}
			}
			return rollback, err
		}
		return s.ProcessStartup(ctx, dataDir, 0, true)
	}
	return result, nil
}

func waitWindowsUpdateReady(parent context.Context, dataDir, version string) error {
	ctx, cancel := context.WithTimeout(parent, 60*time.Second)
	defer cancel()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		if IsReady(dataDir, version) {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("updated server did not become ready within 60 seconds")
		case <-ticker.C:
		}
	}
}

func reexecUpdateAttempt(path, projectName, version string) error {
	if !validStagedVersion(version) || strings.TrimSpace(projectName) == "" {
		return errors.New("invalid Windows update restart request")
	}
	started, err := startWindowsService(projectName)
	if err != nil {
		return err
	}
	if started {
		return nil
	}
	command := exec.Command(path)
	command.Dir = filepath.Dir(path)
	if err := command.Start(); err != nil {
		return fmt.Errorf("start updated server process: %w", err)
	}
	return command.Process.Release()
}

func windowsPathOwner(path string) (*windows.SID, error) {
	securityDescriptor, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return nil, err
	}
	owner, _, err := securityDescriptor.Owner()
	if err != nil {
		return nil, err
	}
	if owner == nil {
		return nil, errors.New("path has no owner SID")
	}
	return owner, nil
}

func preserveWindowsSecurity(sourcePath, destinationPath string) error {
	securityDescriptor, err := windows.GetNamedSecurityInfo(sourcePath, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.GROUP_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := securityDescriptor.Owner()
	if err != nil {
		return err
	}
	group, _, err := securityDescriptor.Group()
	if err != nil {
		return err
	}
	dacl, _, err := securityDescriptor.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(destinationPath, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.GROUP_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION, owner, group, dacl, nil)
}

func copyWindowsSecurity(sourcePath, destinationPath string) error {
	return preserveWindowsSecurity(sourcePath, destinationPath)
}

func setOwnerFromDirectory(path, directory string) error {
	return setWindowsOwnerFromDirectory(path, directory)
}

func setWindowsOwnerFromDirectory(path, directory string) error {
	owner, err := windowsPathOwner(directory)
	if err != nil {
		return err
	}
	currentUser, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	if owner.Equals(currentUser.User.Sid) {
		return nil
	}
	restorePrivilege, err := enableWindowsPrivilege("SeRestorePrivilege")
	if err != nil {
		return err
	}
	defer restorePrivilege()
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, owner, nil, nil, nil)
}

func enableWindowsPrivilege(name string) (func(), error) {
	var token windows.Token
	err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY|windows.TOKEN_ADJUST_PRIVILEGES, &token)
	if err != nil {
		return nil, err
	}
	var luid windows.LUID
	namePtr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		_ = token.Close()
		return nil, err
	}
	if err := windows.LookupPrivilegeValue(nil, namePtr, &luid); err != nil {
		_ = token.Close()
		return nil, err
	}
	state := windows.Tokenprivileges{PrivilegeCount: 1, Privileges: [1]windows.LUIDAndAttributes{{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}}}
	var previous windows.Tokenprivileges
	var previousLength uint32
	if err := windows.AdjustTokenPrivileges(token, false, &state, uint32(unsafe.Sizeof(previous)), &previous, &previousLength); err != nil {
		_ = token.Close()
		return nil, err
	}
	return func() {
		_ = windows.AdjustTokenPrivileges(token, false, &previous, previousLength, nil, nil)
		_ = token.Close()
	}, nil
}

func uniqueWindowsAsidePath(installPath, suffix string) (string, error) {
	candidate := filepath.Join(filepath.Dir(installPath), fmt.Sprintf(".%s.%s-%d", filepath.Base(installPath), suffix, time.Now().UnixNano()))
	if _, err := os.Lstat(candidate); err == nil {
		return "", errors.New("Windows update temporary path already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	return candidate, nil
}

func windowsMoveFile(source, destination string, replace bool) error {
	flags := uint32(windows.MOVEFILE_WRITE_THROUGH)
	if replace {
		flags |= windows.MOVEFILE_REPLACE_EXISTING
	}
	sourcePtr, err := windows.UTF16PtrFromString(source)
	if err != nil {
		return err
	}
	destinationPtr, err := windows.UTF16PtrFromString(destination)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(sourcePtr, destinationPtr, flags)
}

func publishAtomicFile(tempPath, path string) error {
	return windowsMoveFile(tempPath, path, false)
}

func stopWindowsService(name string) (bool, error) {
	manager, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return false, err
	}
	defer func() { _ = windows.CloseServiceHandle(manager) }()
	serviceName, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return false, err
	}
	service, err := windows.OpenService(manager, serviceName, windows.SERVICE_QUERY_STATUS|windows.SERVICE_STOP)
	if err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return false, nil
		}
		return false, err
	}
	defer func() { _ = windows.CloseServiceHandle(service) }()
	var status windows.SERVICE_STATUS
	err = windows.QueryServiceStatus(service, &status)
	if err != nil {
		return true, err
	}
	if status.CurrentState == windows.SERVICE_STOPPED {
		return true, nil
	}
	if err := windows.ControlService(service, windows.SERVICE_CONTROL_STOP, &status); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
		return true, err
	}
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		err = windows.QueryServiceStatus(service, &status)
		if err != nil {
			return true, err
		}
		if status.CurrentState == windows.SERVICE_STOPPED {
			return true, nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return true, errors.New("Windows service did not stop within 60 seconds")
}

func startWindowsService(name string) (bool, error) {
	manager, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return false, err
	}
	defer func() { _ = windows.CloseServiceHandle(manager) }()
	serviceName, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return false, err
	}
	service, err := windows.OpenService(manager, serviceName, windows.SERVICE_QUERY_STATUS|windows.SERVICE_START)
	if err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return false, nil
		}
		return false, err
	}
	defer func() { _ = windows.CloseServiceHandle(service) }()
	var status windows.SERVICE_STATUS
	err = windows.QueryServiceStatus(service, &status)
	if err != nil {
		return true, err
	}
	if status.CurrentState != windows.SERVICE_RUNNING && status.CurrentState != windows.SERVICE_START_PENDING {
		if err := windows.StartService(service, 0, nil); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
			return true, err
		}
	}
	return true, nil
}
