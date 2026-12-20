//go:build !windows

package update

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	serviceManager "github.com/casapps/casspeed/src/svcmgr"
	"golang.org/x/sys/unix"
)

func writeWindowsAttemptMarker(string, string) error {
	return errors.New("windows update marker is unavailable on this platform")
}

func consumeWindowsAttemptMarker(string, string) (bool, error) {
	return false, errors.New("windows update marker is unavailable on this platform")
}

func removeWindowsAttemptMarkers(string, string) error {
	return nil
}

func openOwnedRegular(path string, uid int64) (*os.File, error) {
	dirFD, err := syscall.Open(filepath.Dir(path), syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0)
	if err != nil {
		return nil, err
	}
	dir := os.NewFile(uintptr(dirFD), filepath.Dir(path))
	dirInfo, err := dir.Stat()
	if err != nil {
		_ = dir.Close()
		return nil, err
	}
	dirStat, ok := dirInfo.Sys().(*syscall.Stat_t)
	if !ok || !dirInfo.IsDir() || dirStat.Uid != uint32(uid) || dirInfo.Mode().Perm()&0077 != 0 {
		_ = dir.Close()
		return nil, fmt.Errorf("update staging directory is not private and owned by the service user")
	}
	fd, err := unix.Openat(dirFD, filepath.Base(path), unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	dirCloseErr := dir.Close()
	if err != nil {
		return nil, err
	}
	if dirCloseErr != nil {
		_ = syscall.Close(fd)
		return nil, dirCloseErr
	}
	file := os.NewFile(uintptr(fd), path)
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || stat.Uid != uint32(uid) {
		_ = file.Close()
		return nil, fmt.Errorf("staged update file is not a regular file owned by the service user")
	}
	return file, nil
}

func openPending(path string) (*os.File, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}

func openReadyMarker(path string) (*os.File, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), path)
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = file.Close()
		return nil, errors.New("readiness marker is not a regular file")
	}
	return file, nil
}

func startupInstallTargetPlatform(path string) (string, error) {
	return validateInstallTarget(path)
}

func publishAtomicFile(tempPath, path string) error {
	return os.Rename(tempPath, path)
}

func (s *Service) performManualUpdate(ctx context.Context, dataDir string, release *Release) (*StartupResult, error) {
	if release == nil || !validStagedVersion(release.Version) {
		return nil, errors.New("update release has an invalid version")
	}
	currentPath, err := s.manualInstallTarget()
	if err != nil {
		return nil, err
	}
	manager := serviceManager.New(s.config.RepoName, currentPath, s.config.RepoName)
	if err := manager.SelectServiceMode(false); err != nil {
		return nil, err
	}
	installed, state, _, _ := manager.Details()
	pendingPath := currentPath + ".update-pending.json"
	if _, err := os.Lstat(pendingPath); err == nil {
		return nil, errors.New("an update is already pending")
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("inspect pending update record: %w", err)
	}
	if err := s.StageUpdate(ctx, release, dataDir); err != nil {
		return nil, err
	}
	stageDir := filepath.Join(dataDir, "update")
	stagePath := filepath.Join(stageDir, s.config.RepoName+".new")
	if err := s.verifyBinary(stagePath); err != nil {
		_ = removeStagedFiles(stageDir, s.config.RepoName)
		return nil, fmt.Errorf("verify staged update binary: %w", err)
	}
	currentInfo, err := os.Lstat(currentPath)
	if err != nil || !currentInfo.Mode().IsRegular() || currentInfo.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("installed executable changed or is unsafe")
	}
	previousPath := currentPath + ".previous"
	if _, err := os.Lstat(previousPath); err == nil {
		return nil, errors.New("an unfinalized previous binary already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("inspect previous binary: %w", err)
	}
	newFile, err := os.Open(stagePath)
	if err != nil {
		return nil, fmt.Errorf("open staged update: %w", err)
	}
	installTemp, err := os.CreateTemp(filepath.Dir(currentPath), ".casspeed-manual-update-*.tmp")
	if err != nil {
		_ = newFile.Close()
		return nil, fmt.Errorf("create installed update temporary file: %w", err)
	}
	installTempPath := installTemp.Name()
	_, copyErr := io.Copy(installTemp, newFile)
	stageCloseErr := newFile.Close()
	modeErr := installTemp.Chmod(currentInfo.Mode().Perm())
	ownerErr := preserveFileOwner(installTempPath, currentInfo)
	syncErr := installTemp.Sync()
	closeErr := installTemp.Close()
	if err := errors.Join(copyErr, stageCloseErr, modeErr, ownerErr, syncErr, closeErr); err != nil {
		_ = os.Remove(installTempPath)
		return nil, fmt.Errorf("prepare manual update binary: %w", err)
	}
	if err := copyProtectedFile(currentPath, previousPath, currentInfo); err != nil {
		_ = os.Remove(installTempPath)
		return nil, fmt.Errorf("preserve previous binary: %w", err)
	}
	pending := pendingRecord{PreviousVersion: s.config.CurrentVer, AttemptedVersion: release.Version, Attempt: release.Version, InstallPath: currentPath}
	encoded, err := json.Marshal(pending)
	if err != nil {
		_ = os.Remove(installTempPath)
		_ = os.Remove(previousPath)
		return nil, fmt.Errorf("encode pending update: %w", err)
	}
	readyPath := filepath.Join(stageDir, release.Version+".ready")
	if err := os.Remove(readyPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		_ = os.Remove(installTempPath)
		_ = os.Remove(previousPath)
		return nil, fmt.Errorf("clear stale readiness marker: %w", err)
	}
	if err := atomicWrite(filepath.Join(stageDir, release.Version+".attempt"), []byte(release.Version+"\n"), 0600); err != nil {
		_ = os.Remove(installTempPath)
		_ = os.Remove(previousPath)
		return nil, fmt.Errorf("write manual update attempt marker: %w", err)
	}
	if err := atomicWrite(pendingPath, append(encoded, '\n'), 0600); err != nil {
		_ = os.Remove(installTempPath)
		_ = os.Remove(previousPath)
		_ = os.Remove(filepath.Join(stageDir, release.Version+".attempt"))
		return nil, fmt.Errorf("write pending update record: %w", err)
	}
	if err := os.Rename(installTempPath, currentPath); err != nil {
		return nil, fmt.Errorf("replace installed binary; pending recovery state retained: %w", err)
	}
	if err := errors.Join(syncDirectory(filepath.Dir(currentPath)), removeStagedFiles(stageDir, s.config.RepoName)); err != nil {
		return nil, fmt.Errorf("finish manual update replacement: %w", err)
	}
	result := &StartupResult{Event: "update.manual_start_required", PreviousVersion: pending.PreviousVersion, AttemptedVersion: release.Version, Staged: true}
	if installed != "installed" {
		return result, nil
	}
	if state == "running" {
		err = manager.Restart()
	} else {
		err = manager.Start()
	}
	if err != nil {
		return nil, fmt.Errorf("restart updated service: %w", err)
	}
	result.Event = "update.attempted"
	result.Staged = false
	deadline := time.NewTimer(60 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		if IsReady(dataDir, release.Version) {
			if err := finalizePending(pendingPath, currentPath, readyPath); err != nil {
				return nil, fmt.Errorf("finalize manual update: %w", err)
			}
			return &StartupResult{Event: "update.installed", PreviousVersion: pending.PreviousVersion, AttemptedVersion: release.Version}, nil
		}
		select {
		case <-ctx.Done():
			return result, ctx.Err()
		case <-deadline.C:
			return result, errors.New("updated service did not become ready within 60 seconds; pending state is retained for recovery")
		case <-ticker.C:
		}
	}
}

func (s *Service) manualInstallTarget() (string, error) {
	path := s.config.BinaryPath
	if path == "" {
		var err error
		path, err = os.Executable()
		if err != nil {
			return "", err
		}
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("resolve executable path: %w", err)
	}
	info, err := os.Lstat(absPath)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("manual update requires a regular, non-symlink executable")
	}
	dirInfo, err := os.Stat(filepath.Dir(absPath))
	if err != nil || !dirInfo.IsDir() {
		return "", errors.New("manual update requires an accessible executable directory")
	}
	if err := validateUnixInstallOwnership(info, dirInfo, uint32(os.Geteuid())); err != nil {
		return "", fmt.Errorf("manual update is limited to an executable owned by the current user in a user-writable directory: %w", err)
	}
	return absPath, nil
}

func consumeUnixManualAttempt(dataDir, version string) (bool, error) {
	dir := filepath.Join(dataDir, "update")
	attemptPath := filepath.Join(dir, version+".attempt")
	consumedPath := attemptPath + ".consumed"
	lockPath := attemptPath + ".lock"
	lock, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return false, err
	}
	defer func() { _ = lock.Close() }()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return false, err
	}
	defer func() { _ = syscall.Flock(int(lock.Fd()), syscall.LOCK_UN) }()
	if _, err := os.Lstat(consumedPath); err == nil {
		return false, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	marker, err := openPending(attemptPath)
	if err != nil {
		return false, err
	}
	markerInfo, statErr := marker.Stat()
	contents, readErr := io.ReadAll(io.LimitReader(marker, 256))
	closeErr := marker.Close()
	if err := errors.Join(statErr, readErr, closeErr); err != nil || markerInfo == nil || !markerInfo.Mode().IsRegular() {
		return false, errors.New("manual update attempt marker is not a regular file")
	}
	if strings.TrimSpace(string(contents)) != version {
		return false, errors.New("manual update attempt marker version does not match")
	}
	if err := os.Rename(attemptPath, consumedPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	return true, syncDirectory(dir)
}

func cleanupAttemptMarkers(dataDir, version string) error {
	dir := filepath.Join(dataDir, "update")
	var result error
	for _, suffix := range []string{".attempt", ".attempt.consumed", ".attempt.lock"} {
		if err := os.Remove(filepath.Join(dir, version+suffix)); err != nil && !errors.Is(err, os.ErrNotExist) {
			result = errors.Join(result, err)
		}
	}
	return result
}

func createProtectedInstallTemp(installPath string) (*os.File, error) {
	dir := filepath.Dir(installPath)
	info, err := os.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("inspect protected install directory: %w", err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || os.Geteuid() != 0 || stat.Uid != 0 || info.Mode().Perm()&0022 != 0 {
		return nil, fmt.Errorf("automatic update requires a root-owned protected install directory")
	}
	file, err := os.CreateTemp(dir, ".casspeed-update-*.tmp")
	if err != nil {
		return nil, fmt.Errorf("create protected update temporary file: %w", err)
	}
	if err := file.Chmod(0700); err != nil {
		_ = file.Close()
		_ = os.Remove(file.Name())
		return nil, err
	}
	return file, nil
}

func replaceProtectedBinary(tempPath, installPath string, info os.FileInfo) error {
	if err := os.Chmod(tempPath, info.Mode().Perm()); err != nil {
		return err
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		if err := os.Chown(tempPath, int(stat.Uid), int(stat.Gid)); err != nil {
			return err
		}
	}
	if err := os.Rename(tempPath, installPath); err != nil {
		return err
	}
	return syncDirectory(filepath.Dir(installPath))
}

func restorePreviousBinary(previousPath, installPath string) error {
	previous, err := os.Open(previousPath)
	if err != nil {
		return err
	}
	defer func() { _ = previous.Close() }()
	info, err := previous.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return fmt.Errorf("previous binary is not a regular file")
	}
	if _, err := validateInstallTarget(installPath); err != nil {
		return fmt.Errorf("validate rollback install target: %w", err)
	}
	temp, err := os.CreateTemp(filepath.Dir(installPath), ".casspeed-rollback-*.tmp")
	if err != nil {
		return err
	}
	tempPath := temp.Name()
	_, copyErr := io.Copy(temp, previous)
	modeErr := temp.Chmod(info.Mode().Perm())
	syncErr := temp.Sync()
	closeErr := temp.Close()
	if err := errors.Join(copyErr, modeErr, syncErr, closeErr); err != nil {
		_ = os.Remove(tempPath)
		return err
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		if err := os.Chown(tempPath, int(stat.Uid), int(stat.Gid)); err != nil {
			_ = os.Remove(tempPath)
			return err
		}
	}
	if err := os.Rename(tempPath, installPath); err != nil {
		_ = os.Remove(tempPath)
		return err
	}
	return syncDirectory(filepath.Dir(installPath))
}

func preserveFileOwner(destination string, info os.FileInfo) error {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("cannot determine installed binary owner")
	}
	if os.Geteuid() != 0 && stat.Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("current user does not own the installed binary")
	}
	return os.Chown(destination, int(stat.Uid), int(stat.Gid))
}

func removeStageEntries(dir string, names []string) error {
	dirFD, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0)
	if err != nil {
		if err == syscall.ENOENT {
			return nil
		}
		return err
	}
	defer func() { _ = syscall.Close(dirFD) }()
	var result error
	for _, name := range names {
		if filepath.Base(name) != name || name == "." || name == ".." {
			result = errors.Join(result, fmt.Errorf("invalid staged update entry name"))
			continue
		}
		if err := unix.Unlinkat(dirFD, name, 0); err != nil && err != syscall.ENOENT {
			result = errors.Join(result, err)
		}
	}
	return result
}

func reexecUpdateAttempt(path, projectName, version string) error {
	env := os.Environ()
	key := updateAttemptEnvName(projectName) + "="
	filtered := make([]string, 0, len(env)+1)
	for _, value := range env {
		if len(value) < len(key) || value[:len(key)] != key {
			filtered = append(filtered, value)
		}
	}
	filtered = append(filtered, key+version)
	return syscall.Exec(path, os.Args, filtered)
}
