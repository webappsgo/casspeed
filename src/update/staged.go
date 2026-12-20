package update

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const updateAttemptSuffix = "_UPDATE_ATTEMPT"

type stageRecord struct {
	Tag      string    `json:"tag"`
	Version  string    `json:"version"`
	StagedAt time.Time `json:"staged_at"`
}

type pendingRecord struct {
	PreviousVersion  string `json:"previous_version"`
	AttemptedVersion string `json:"attempted_version"`
	Attempt          string `json:"attempt,omitempty"`
	InstallPath      string `json:"install_path"`
}

// StartupResult describes an update lifecycle event that should be recorded
// after the server has initialized its logger, database, and notification path.
type StartupResult struct {
	Event            string
	PreviousVersion  string
	AttemptedVersion string
	FailureStage     string
	Reason           string
	Staged           bool
	Attempted        bool
}

// StageUpdate downloads and verifies a release into the service-owned data
// directory. The staged path is deliberately treated as untrusted by startup.
func (s *Service) StageUpdate(ctx context.Context, release *Release, dataDir string) error {
	if release == nil || release.TagName == "" || !validStagedVersion(release.Version) || release.DownloadURL == "" || release.ChecksumURL == "" {
		return errors.New("update release is missing a tag, binary, or checksum")
	}
	if s == nil || s.config == nil || s.config.RepoName == "" || dataDir == "" {
		return errors.New("project name and data directory are required for update staging")
	}
	if err := validateReleaseAssetURL(release.DownloadURL); err != nil {
		return fmt.Errorf("invalid update binary URL: %w", err)
	}
	if err := validateReleaseAssetURL(release.ChecksumURL); err != nil {
		return fmt.Errorf("invalid update checksum URL: %w", err)
	}
	stageDir := filepath.Join(dataDir, "update")
	if err := ensurePrivateStageDir(stageDir); err != nil {
		return err
	}
	stagePath := filepath.Join(stageDir, s.config.RepoName+".new")
	if _, err := os.Lstat(stagePath); err == nil {
		return errors.New("an update is already staged")
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect staged update: %w", err)
	}

	tmpFile, err := s.downloadBinary(release.DownloadURL)
	if err != nil {
		return fmt.Errorf("downloading update: %w", err)
	}
	defer func() { _ = os.RemoveAll(filepath.Dir(tmpFile)) }()
	checksumCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	expectedHash, err := fetchChecksum(checksumCtx, release.ChecksumURL, filepath.Base(s.getAssetName()))
	if err != nil {
		return fmt.Errorf("fetching update checksum: %w", err)
	}
	if err := verifyChecksum(tmpFile, expectedHash); err != nil {
		return fmt.Errorf("verifying update checksum: %w", err)
	}

	stagedTmp, err := os.CreateTemp(stageDir, ".staged-*.tmp")
	if err != nil {
		return fmt.Errorf("create staged update file: %w", err)
	}
	stagedTmpPath := stagedTmp.Name()
	cleanup := func() { _ = stagedTmp.Close(); _ = os.Remove(stagedTmpPath) }
	if err := stagedTmp.Chmod(0600); err != nil {
		cleanup()
		return fmt.Errorf("protect staged update: %w", err)
	}
	source, err := os.Open(tmpFile)
	if err != nil {
		cleanup()
		return fmt.Errorf("open downloaded update: %w", err)
	}
	_, copyErr := io.Copy(stagedTmp, source)
	sourceErr := source.Close()
	syncErr := stagedTmp.Sync()
	closeErr := stagedTmp.Close()
	if err := errors.Join(copyErr, sourceErr, syncErr, closeErr); err != nil {
		_ = os.Remove(stagedTmpPath)
		return fmt.Errorf("write staged update: %w", err)
	}
	if err := publishAtomicFile(stagedTmpPath, stagePath); err != nil {
		_ = os.Remove(stagedTmpPath)
		return fmt.Errorf("publish staged update: %w", err)
	}
	if err := atomicWrite(filepath.Join(stageDir, s.config.RepoName+".new.sha256"), []byte(expectedHash+"\n"), 0600); err != nil {
		_ = os.Remove(stagePath)
		return fmt.Errorf("write informational staged checksum: %w", err)
	}
	record := stageRecord{Tag: release.TagName, Version: release.Version, StagedAt: time.Now().UTC()}
	metadata, err := json.Marshal(record)
	if err != nil {
		_ = removeStagedFiles(stageDir, s.config.RepoName)
		return fmt.Errorf("encode staged update metadata: %w", err)
	}
	if err := atomicWrite(filepath.Join(stageDir, s.config.RepoName+".new.json"), append(metadata, '\n'), 0600); err != nil {
		_ = removeStagedFiles(stageDir, s.config.RepoName)
		return fmt.Errorf("write staged update metadata: %w", err)
	}
	return syncDirectory(stageDir)
}

// PerformManualUpdate applies a release explicitly requested by an operator.
func (s *Service) PerformManualUpdate(ctx context.Context, dataDir string, release *Release) (*StartupResult, error) {
	return s.performManualUpdate(ctx, dataDir, release)
}

// StagedVersion returns the version recorded beside a complete staged binary.
func StagedVersion(dataDir, projectName string) (string, error) {
	if strings.TrimSpace(dataDir) == "" || strings.TrimSpace(projectName) == "" || filepath.Base(projectName) != projectName {
		return "", errors.New("invalid staged update location")
	}
	stageDir := filepath.Join(dataDir, "update")
	binaryPath := filepath.Join(stageDir, projectName+".new")
	metadataPath := binaryPath + ".json"
	binaryInfo, err := os.Lstat(binaryPath)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("inspect staged update: %w", err)
	}
	if !binaryInfo.Mode().IsRegular() || binaryInfo.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("staged update is not a regular file")
	}
	metadataInfo, err := os.Lstat(metadataPath)
	if err != nil {
		return "", fmt.Errorf("inspect staged update metadata: %w", err)
	}
	if !metadataInfo.Mode().IsRegular() || metadataInfo.Mode()&os.ModeSymlink != 0 || metadataInfo.Mode().Perm()&0077 != 0 {
		return "", errors.New("staged update metadata is not a private regular file")
	}
	encoded, err := os.ReadFile(metadataPath)
	if err != nil {
		return "", fmt.Errorf("read staged update metadata: %w", err)
	}
	var record stageRecord
	if err := json.Unmarshal(encoded, &record); err != nil || !validStagedVersion(record.Version) || record.Tag == "" || record.StagedAt.IsZero() {
		return "", errors.New("staged update metadata is invalid")
	}
	return record.Version, nil
}

// ProcessStartup finalizes a ready update, rolls back an unhealthy update, or
// verifies and applies a staged update before the process drops privileges.
func (s *Service) ProcessStartup(ctx context.Context, dataDir string, serviceUID int, startedElevated bool) (*StartupResult, error) {
	result := &StartupResult{}
	nonElevatedUnix := !startedElevated && !runtimeIsWindows()
	currentPath, err := s.startupInstallTarget()
	if err != nil {
		if nonElevatedUnix {
			return result, nil
		}
		return nil, fmt.Errorf("resolve installed update target: %w", err)
	}
	pendingPath := currentPath + ".update-pending.json"
	pending, err := readPending(pendingPath, currentPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read pending update record: %w", err)
	}
	if nonElevatedUnix && pending == nil {
		return result, nil
	}
	if pending != nil {
		attemptVersion := pending.AttemptedVersion
		if pending.Attempt != "" {
			attemptVersion = pending.Attempt
		}
		attempted := os.Getenv(updateAttemptEnvName(s.config.RepoName)) == attemptVersion
		if runtimeIsWindows() {
			if s.config.CurrentVer == attemptVersion {
				consumed, markerErr := consumeWindowsAttemptMarker(dataDir, attemptVersion)
				if markerErr != nil && !errors.Is(markerErr, os.ErrNotExist) {
					return nil, fmt.Errorf("consume Windows update attempt marker: %w", markerErr)
				}
				attempted = attempted || consumed
			} else {
				attempted = false
			}
		}
		if nonElevatedUnix && s.config.CurrentVer != attemptVersion {
			return nil, errors.New("running binary does not match the pending manual update")
		}
		if nonElevatedUnix && s.config.CurrentVer == attemptVersion {
			consumed, markerErr := consumeUnixManualAttempt(dataDir, attemptVersion)
			if markerErr != nil && !errors.Is(markerErr, os.ErrNotExist) {
				return nil, fmt.Errorf("consume manual update attempt marker: %w", markerErr)
			}
			attempted = attempted || consumed
		}
		if attempted {
			result.Attempted = true
			result.AttemptedVersion = attemptVersion
			return result, nil
		}
		if nonElevatedUnix {
			readyPath := filepath.Join(dataDir, "update", pending.AttemptedVersion+".ready")
			if validateReadyMarker(readyPath, pending.AttemptedVersion) == nil {
				if err := finalizePending(pendingPath, currentPath, readyPath); err != nil {
					return nil, fmt.Errorf("finalize ready manual update: %w", err)
				}
				result.Event = "update.installed"
			} else {
				if err := MarkVersionFailed(dataDir, pending.AttemptedVersion); err != nil {
					return nil, fmt.Errorf("record failed manual update version: %w", err)
				}
				if err := rollbackPending(pendingPath, currentPath, readyPath); err != nil {
					return nil, fmt.Errorf("rollback unhealthy manual update: %w", err)
				}
				result.Event = "update.rolled_back"
				result.FailureStage = "readiness"
				result.Reason = "candidate did not become ready within 60 seconds"
			}
			result.PreviousVersion = pending.PreviousVersion
			result.AttemptedVersion = pending.AttemptedVersion
			return result, nil
		}
		if runtimeIsWindows() && !startedElevated {
			if s.config.CurrentVer != attemptVersion {
				return nil, errors.New("running Windows binary does not match the pending update")
			}
			if markerErr := validateReadyMarker(filepath.Join(dataDir, "update", attemptVersion+".ready"), attemptVersion); markerErr != nil {
				return nil, errors.New("pending Windows update requires elevated recovery")
			}
			if _, accessErr := validateInstallTarget(currentPath); accessErr != nil {
				return result, nil
			}
		}
		readyPath := filepath.Join(dataDir, "update", pending.AttemptedVersion+".ready")
		if markerErr := validateReadyMarker(readyPath, pending.AttemptedVersion); markerErr == nil {
			if err := finalizePending(pendingPath, currentPath, readyPath); err != nil {
				return nil, fmt.Errorf("finalize ready update: %w", err)
			}
			result.Event = "update.installed"
			result.PreviousVersion = pending.PreviousVersion
			result.AttemptedVersion = pending.AttemptedVersion
		} else {
			if err := MarkVersionFailed(dataDir, pending.AttemptedVersion); err != nil {
				return nil, fmt.Errorf("record failed update version: %w", err)
			}
			if err := rollbackPending(pendingPath, currentPath, readyPath); err != nil {
				return nil, fmt.Errorf("rollback pending update: %w", err)
			}
			result.Event = "update.rolled_back"
			result.PreviousVersion = pending.PreviousVersion
			result.AttemptedVersion = pending.AttemptedVersion
			result.FailureStage = "readiness"
			result.Reason = "candidate did not become ready within 60 seconds"
		}
	}
	if runtimeIsWindows() {
		return result, nil
	}

	stageDir := filepath.Join(dataDir, "update")
	stageDirInfo, stageDirErr := os.Lstat(stageDir)
	if errors.Is(stageDirErr, os.ErrNotExist) {
		return result, nil
	}
	if stageDirErr != nil || !stageDirInfo.IsDir() || stageDirInfo.Mode()&os.ModeSymlink != 0 {
		result.Event = "update.failed"
		result.FailureStage = "stage_directory"
		result.Reason = "update staging directory is unavailable or unsafe"
		return result, nil
	}
	stagePath := filepath.Join(stageDir, s.config.RepoName+".new")
	if _, err := os.Lstat(stagePath); errors.Is(err, os.ErrNotExist) {
		return result, nil
	} else if err != nil {
		result.Event = "update.failed"
		result.FailureStage = "stage_open"
		result.Reason = "staged update could not be inspected"
		if cleanupErr := removeStagedFiles(stageDir, s.config.RepoName); cleanupErr != nil {
			result.Reason = "staged update could not be inspected or fully cleaned up"
		}
		return result, nil
	}
	if result.Event != "" {
		return result, nil
	}
	if serviceUID < 0 {
		result.Event = "update.failed"
		result.FailureStage = "service_identity"
		result.Reason = "expected service user is unavailable for staged update verification"
		if err := removeStagedFiles(stageDir, s.config.RepoName); err != nil {
			result.Reason = "expected service user is unavailable and staged update cleanup failed"
		}
		return result, nil
	}
	if err := s.applyStagedUpdate(ctx, dataDir, currentPath, serviceUID, result); err != nil {
		result.Event = "update.failed"
		result.FailureStage = "verification_or_install"
		result.Reason = "staged update verification or installation failed"
		cleanupErr := removeStagedFiles(stageDir, s.config.RepoName)
		if result.AttemptedVersion != "" {
			if err := MarkVersionFailed(dataDir, result.AttemptedVersion); err != nil {
				cleanupErr = errors.Join(cleanupErr, err)
			}
		}
		if cleanupErr != nil {
			result.Reason = "staged update failed and cleanup could not be fully completed"
		}
		return result, nil
	}
	result.Staged = false
	result.Attempted = true
	return result, nil
}

func (s *Service) startupInstallTarget() (string, error) {
	path := s.config.BinaryPath
	if path == "" {
		var err error
		path, err = os.Executable()
		if err != nil {
			return "", err
		}
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", fmt.Errorf("resolve installed executable: %w", err)
	}
	return startupInstallTargetPlatform(resolved)
}

func (s *Service) applyStagedUpdate(ctx context.Context, dataDir, currentPath string, serviceUID int, result *StartupResult) error {
	stageDir := filepath.Join(dataDir, "update")
	base := s.config.RepoName + ".new"
	metadataPath := filepath.Join(stageDir, base+".json")
	metadataFile, err := openOwnedRegular(metadataPath, int64(serviceUID))
	if err != nil {
		return fmt.Errorf("open staged update metadata: %w", err)
	}
	var record stageRecord
	decodeErr := json.NewDecoder(io.LimitReader(metadataFile, 16*1024)).Decode(&record)
	closeErr := metadataFile.Close()
	if err := errors.Join(decodeErr, closeErr); err != nil || record.Tag == "" || record.Version == "" {
		return errors.New("staged update metadata is invalid")
	}
	result.AttemptedVersion = record.Version
	if filepath.Base(record.Tag) != record.Tag || strings.ContainsAny(record.Tag, `/\\`) {
		return errors.New("staged update tag is invalid")
	}

	apiCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	releases, err := s.fetchReleases(apiCtx)
	if err != nil {
		return fmt.Errorf("fetch official release metadata: %w", err)
	}
	var selected *releaseCandidate
	candidates := make([]releaseCandidate, 0, len(releases))
	for _, release := range releases {
		candidate, _, valid := parseReleaseCandidate(release)
		if !valid || !releaseHasAsset(release, s.getAssetName()) || !releaseHasAsset(release, "sha256.txt") {
			continue
		}
		candidates = append(candidates, candidate)
		if candidate.Release.TagName == record.Tag {
			copy := candidate
			selected = &copy
		}
	}
	if selected == nil || selected.Release.Version != record.Version {
		return errors.New("staged version is no longer present in official release metadata")
	}
	if s.config.CurrentVer != "" && !candidateIsNewer(s.config.CurrentVer, *selected, candidates, s.config.BuildEpoch) {
		return errors.New("staged version is not newer than the installed version")
	}
	stagePath := filepath.Join(stageDir, base)
	staged, err := openOwnedRegular(stagePath, int64(serviceUID))
	if err != nil {
		return fmt.Errorf("open staged update binary: %w", err)
	}
	protected, err := createProtectedInstallTemp(currentPath)
	if err != nil {
		_ = staged.Close()
		return err
	}
	protectedPath := protected.Name()
	copyErr := func() error { _, err := io.Copy(protected, staged); return err }()
	stageCloseErr := staged.Close()
	if err := errors.Join(copyErr, stageCloseErr); err != nil {
		_ = protected.Close()
		_ = os.Remove(protectedPath)
		return fmt.Errorf("copy staged update into protected directory: %w", err)
	}
	if err := protected.Sync(); err != nil {
		_ = protected.Close()
		_ = os.Remove(protectedPath)
		return fmt.Errorf("sync protected update: %w", err)
	}
	if err := protected.Close(); err != nil {
		_ = os.Remove(protectedPath)
		return fmt.Errorf("close protected update: %w", err)
	}
	checksumCtx, checksumCancel := context.WithTimeout(ctx, 2*time.Minute)
	defer checksumCancel()
	expectedHash, err := fetchChecksum(checksumCtx, selected.Release.ChecksumURL, filepath.Base(s.getAssetName()))
	if err != nil {
		_ = os.Remove(protectedPath)
		return fmt.Errorf("fetch official checksum: %w", err)
	}
	if err := verifyChecksum(protectedPath, expectedHash); err != nil {
		_ = os.Remove(protectedPath)
		return err
	}
	info, err := os.Stat(currentPath)
	if err != nil {
		_ = os.Remove(protectedPath)
		return fmt.Errorf("inspect installed binary: %w", err)
	}
	previousPath := currentPath + ".previous"
	if _, err := os.Lstat(previousPath); err == nil {
		_ = os.Remove(protectedPath)
		return errors.New("an unfinalized previous binary already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		_ = os.Remove(protectedPath)
		return fmt.Errorf("inspect previous binary: %w", err)
	}
	if err := copyProtectedFile(currentPath, previousPath, info); err != nil {
		_ = os.Remove(protectedPath)
		return fmt.Errorf("preserve previous binary: %w", err)
	}
	pending := pendingRecord{PreviousVersion: s.config.CurrentVer, AttemptedVersion: record.Version, InstallPath: currentPath}
	if runtimeIsWindows() {
		pending.Attempt = record.Version
		if err := writeWindowsAttemptMarker(stageDir, record.Version); err != nil {
			_ = os.Remove(protectedPath)
			_ = os.Remove(previousPath)
			return fmt.Errorf("write Windows update attempt marker: %w", err)
		}
	}
	pendingData, err := json.Marshal(pending)
	if err != nil {
		_ = os.Remove(protectedPath)
		_ = os.Remove(previousPath)
		if runtimeIsWindows() {
			_ = removeWindowsAttemptMarkers(stageDir, record.Version)
		}
		return fmt.Errorf("encode pending update: %w", err)
	}
	pendingPath := currentPath + ".update-pending.json"
	if err := atomicWrite(pendingPath, append(pendingData, '\n'), 0600); err != nil {
		_ = os.Remove(protectedPath)
		_ = os.Remove(previousPath)
		if runtimeIsWindows() {
			_ = removeWindowsAttemptMarkers(stageDir, record.Version)
		}
		return fmt.Errorf("write pending update record: %w", err)
	}
	readyPath := filepath.Join(stageDir, record.Version+".ready")
	if err := os.Remove(readyPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		_ = os.Remove(protectedPath)
		return fmt.Errorf("clear prior readiness marker: %w", err)
	}
	if err := replaceProtectedBinary(protectedPath, currentPath, info); err != nil {
		return fmt.Errorf("replace installed binary: %w", err)
	}
	if err := removeStagedFiles(stageDir, s.config.RepoName); err != nil {
		return fmt.Errorf("remove staged update files: %w", err)
	}
	result.Event = "update.attempted"
	result.PreviousVersion = pending.PreviousVersion
	result.AttemptedVersion = pending.AttemptedVersion
	if err := reexecUpdateAttempt(currentPath, s.config.RepoName, record.Version); err != nil {
		return fmt.Errorf("restart with staged update: %w", err)
	}
	return nil
}

// MarkReady writes the availability marker only after the candidate has bound
// its listeners and passed the local readiness check.
func MarkReady(dataDir, version string) error {
	if strings.TrimSpace(version) == "" || filepath.Base(version) != version {
		return errors.New("invalid update version for readiness marker")
	}
	stageDir := filepath.Join(dataDir, "update")
	if err := ensurePrivateStageDir(stageDir); err != nil {
		return err
	}
	return atomicWrite(filepath.Join(stageDir, version+".ready"), []byte(version+"\n"), 0600)
}

// IsReady reports whether startup readiness has been recorded for this exact
// update version in the private update staging directory.
func IsReady(dataDir, version string) bool {
	if strings.TrimSpace(dataDir) == "" || !validStagedVersion(version) {
		return false
	}
	return validateReadyMarker(filepath.Join(dataDir, "update", version+".ready"), version) == nil
}

// AttemptedVersion returns the internal candidate version marker, if any.
func AttemptedVersion(projectName string) string {
	return strings.TrimSpace(os.Getenv(updateAttemptEnvName(projectName)))
}

// VersionPreviouslyFailed reports whether the updater already rejected this
// release so scheduled checks do not retry the same bad version.
func VersionPreviouslyFailed(dataDir, version string) bool {
	if !validStagedVersion(version) || dataDir == "" {
		return false
	}
	info, err := os.Lstat(filepath.Join(dataDir, "update", version+".failed"))
	return err == nil && info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0
}

// MarkVersionFailed prevents scheduled staging attempts for a release that
// failed verification or download.
func MarkVersionFailed(dataDir, version string) error {
	if !validStagedVersion(version) || dataDir == "" {
		return errors.New("invalid failed update version")
	}
	dir := filepath.Join(dataDir, "update")
	if err := ensurePrivateStageDir(dir); err != nil {
		return err
	}
	return atomicWrite(filepath.Join(dir, version+".failed"), []byte(version+"\n"), 0644)
}

func validStagedVersion(version string) bool {
	return strings.TrimSpace(version) != "" && filepath.Base(version) == version && !strings.ContainsAny(version, `/\\`)
}

func updateAttemptEnvName(projectName string) string {
	return strings.ToUpper(projectName) + updateAttemptSuffix
}

func validateReleaseAssetURL(value string) error {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil {
		return errors.New("release assets require an absolute verified HTTPS URL")
	}
	return nil
}

func ensurePrivateStageDir(path string) error {
	if err := os.MkdirAll(path, 0700); err != nil {
		return fmt.Errorf("create update staging directory: %w", err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect update staging directory: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("update staging path is not a regular directory")
	}
	if err := os.Chmod(path, 0700); err != nil {
		return fmt.Errorf("protect update staging directory: %w", err)
	}
	return nil
}

func atomicWrite(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	file, err := os.CreateTemp(dir, ".update-state-*.tmp")
	if err != nil {
		return err
	}
	tempPath := file.Name()
	defer func() { _ = file.Close(); _ = os.Remove(tempPath) }()
	if err := file.Chmod(mode); err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := publishAtomicFile(tempPath, path); err != nil {
		return err
	}
	return syncDirectory(dir)
}

func syncDirectory(path string) error {
	if runtimeIsWindows() {
		return nil
	}
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}

func removeStagedFiles(dir, projectName string) error {
	return removeStageEntries(dir, []string{projectName + ".new", projectName + ".new.sha256", projectName + ".new.json"})
}

func readPending(path, installPath string) (*pendingRecord, error) {
	file, err := openPending(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || !runtimeIsWindows() && info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("pending update record is not a private regular file")
	}
	var pending pendingRecord
	if err := json.NewDecoder(io.LimitReader(file, 16*1024)).Decode(&pending); err != nil {
		return nil, err
	}
	if pending.InstallPath != installPath || pending.AttemptedVersion == "" || pending.PreviousVersion == "" || pending.Attempt != "" && pending.Attempt != pending.AttemptedVersion {
		return nil, errors.New("pending update record does not match the installed binary")
	}
	return &pending, nil
}

func validateReadyMarker(path, version string) error {
	file, err := openReadyMarker(path)
	if err != nil {
		return err
	}
	body, readErr := io.ReadAll(io.LimitReader(file, 256))
	closeErr := file.Close()
	if err := errors.Join(readErr, closeErr); err != nil || strings.TrimSpace(string(body)) != version {
		return errors.New("readiness marker version does not match")
	}
	return nil
}

func finalizePending(pendingPath, currentPath, readyPath string) error {
	version := strings.TrimSuffix(filepath.Base(readyPath), ".ready")
	if err := cleanupAttemptMarkers(filepath.Dir(filepath.Dir(readyPath)), version); err != nil {
		return err
	}
	if err := os.Remove(pendingPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Remove(readyPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Remove(currentPath + ".previous"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return syncDirectory(filepath.Dir(currentPath))
}

func rollbackPending(pendingPath, currentPath, readyPath string) error {
	previousPath := currentPath + ".previous"
	info, err := os.Lstat(previousPath)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("previous binary is missing or unsafe; pending state retained")
	}
	if err := os.Remove(readyPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove readiness marker; pending state retained: %w", err)
	}
	if err := restorePreviousBinary(previousPath, currentPath); err != nil {
		return fmt.Errorf("restore previous binary; pending state retained: %w", err)
	}
	version := strings.TrimSuffix(filepath.Base(readyPath), ".ready")
	if err := cleanupAttemptMarkers(filepath.Dir(filepath.Dir(readyPath)), version); err != nil {
		return fmt.Errorf("remove update attempt markers; pending state retained: %w", err)
	}
	if err := os.Remove(pendingPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Remove(previousPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return syncDirectory(filepath.Dir(currentPath))
}

func copyProtectedFile(sourcePath, destinationPath string, sourceInfo os.FileInfo) error {
	source, err := os.Open(sourcePath)
	if err != nil {
		return err
	}
	defer func() { _ = source.Close() }()
	destination, err := os.OpenFile(destinationPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(destination, source)
	modeErr := destination.Chmod(sourceInfo.Mode().Perm())
	syncErr := destination.Sync()
	closeErr := destination.Close()
	if err := errors.Join(copyErr, modeErr, syncErr, closeErr); err != nil {
		_ = os.Remove(destinationPath)
		return err
	}
	if err := preserveFileOwner(destinationPath, sourceInfo); err != nil {
		_ = os.Remove(destinationPath)
		return err
	}
	return nil
}

func runtimeIsWindows() bool { return runtime.GOOS == "windows" }
