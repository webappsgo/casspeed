package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/update"
)

var errAgentRestart = errors.New("agent update installed; service manager restart required")

type agentRelease struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
}
type autodiscoverResponse struct {
	OK   bool `json:"ok"`
	Data struct {
		Name            string                  `json:"name"`
		AgentVersions   map[string]agentRelease `json:"agent_versions"`
		AgentMinVersion string                  `json:"agent_min_version"`
	} `json:"data"`
}
type agentUpdateStatus struct {
	Available string
	Required  string
	Release   *agentRelease
}

func verifyAgentServer(ctx context.Context, api agentAPI) error {
	var last error
	for _, base := range api.candidates() {
		var response autodiscoverResponse
		endpoint := strings.TrimRight(base.String(), "/") + "/api/autodiscover"
		if err := plainRequest(ctx, api.client, http.MethodGet, endpoint, nil, &response, api.lang); err != nil {
			last = err
			continue
		}
		if response.OK && response.Data.Name == "casspeed" {
			api.setActive(base)
			return nil
		}
		last = errors.New("server autodiscover response does not identify CasSpeed")
	}
	if last == nil {
		last = errors.New("no server candidates are configured")
	}
	return last
}

func fetchAgentUpdates(ctx context.Context, api agentAPI) (agentUpdateStatus, error) {
	var last error
	for _, base := range api.candidates() {
		var response autodiscoverResponse
		err := plainRequest(ctx, api.client, http.MethodGet, strings.TrimRight(base.String(), "/")+"/api/autodiscover", nil, &response, api.lang)
		if err != nil {
			last = err
			continue
		}
		if !response.OK {
			last = errors.New("server autodiscover response is invalid")
			continue
		}
		platform := runtime.GOOS + "-" + runtime.GOARCH
		release, exists := response.Data.AgentVersions[platform]
		result := agentUpdateStatus{}
		if exists && validVersion(release.Version) && validSHA256(release.SHA256) && versionNewer(release.Version, Version) {
			result.Available = release.Version
			result.Release = &release
		}
		minimum := response.Data.AgentMinVersion
		if validVersion(minimum) && (versionNewer(minimum, Version) || isDevelVersion(minimum) && minimum != Version) {
			result.Required = minimum
		}
		return result, nil
	}
	if last == nil {
		last = errors.New("no server nodes available for update discovery")
	}
	return agentUpdateStatus{}, last
}

func validSHA256(value string) bool {
	if len(value) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}
func validVersion(value string) bool {
	if _, ok := versionParts(value); ok {
		return true
	}
	if len(value) == 19 && strings.HasSuffix(value, "-beta") {
		_, err := time.Parse("20060102150405-beta", value)
		return err == nil
	}
	return value == "devel" || isDevelVersion(value)
}
func isDevelVersion(value string) bool {
	if len(value) != 7 {
		return false
	}
	_, err := hex.DecodeString("0" + value)
	return err == nil
}
func versionNewer(candidate, current string) bool {
	if candidate == "" || candidate == current {
		return false
	}
	candidateParts, candidateStable := versionParts(candidate)
	currentParts, currentStable := versionParts(current)
	if !candidateStable || !currentStable {
		if len(candidate) == 19 && strings.HasSuffix(candidate, "-beta") && len(current) == 19 && strings.HasSuffix(current, "-beta") {
			return candidate > current
		}
		return true
	}
	for i := range candidateParts {
		if candidateParts[i] > currentParts[i] {
			return true
		}
		if candidateParts[i] < currentParts[i] {
			return false
		}
	}
	return false
}
func versionParts(value string) ([3]uint64, bool) {
	var result [3]uint64
	parts := strings.Split(strings.TrimPrefix(value, "v"), ".")
	if len(parts) != 3 {
		return result, false
	}
	for i, part := range parts {
		n, err := strconv.ParseUint(part, 10, 64)
		if err != nil {
			return result, false
		}
		result[i] = n
	}
	return result, true
}

func runManualAgentUpdate(ctx context.Context, api agentAPI, c runtimeConfig, action string, stdout, stderr io.Writer) int {
	status, err := fetchAgentUpdates(ctx, api)
	if err != nil {
		if err := writeAgentLine(stderr, agentText(c.Lang, "agent.update.check_failed", nil)); err != nil {
			return 74
		}
		if agentLogger != nil {
			agentLogger.Error("agent.update_failed", "error", err.Error())
		}
		return 69
	}
	if status.Release == nil {
		if status.Required != "" {
			if err := writeAgentLine(stdout, agentText(c.Lang, "agent.update.required", map[string]string{"required": status.Required, "current": Version})); err != nil {
				return 74
			}
			if action == "yes" {
				if err := writeAgentLine(stderr, agentText(c.Lang, "agent.update.required_unavailable", map[string]string{"required": status.Required, "os": runtime.GOOS, "arch": runtime.GOARCH})); err != nil {
					return 74
				}
				return 1
			}
			return 0
		}
		if err := writeAgentLine(stdout, agentText(c.Lang, "agent.update.none_available", map[string]string{"current": Version})); err != nil {
			return 74
		}
		return 0
	}
	if err := writeAgentLine(stdout, agentText(c.Lang, "agent.update.available", map[string]string{"version": status.Available})); err != nil {
		return 74
	}
	if action == "check" {
		return 0
	}
	if err := installAgentUpdate(ctx, api, c, *status.Release); err != nil {
		if writeErr := writeAgentLine(stderr, agentText(c.Lang, "agent.update.failed", nil)); writeErr != nil {
			return 74
		}
		return 1
	}
	return 75
}

func installAgentUpdate(ctx context.Context, api agentAPI, c runtimeConfig, release agentRelease) error {
	if agentLogger != nil {
		agentLogger.Info("agent.update_started", "version", release.Version)
	}
	filename := "casspeed-agent-" + runtime.GOOS + "-" + runtime.GOARCH
	if runtime.GOOS == "windows" {
		filename += ".exe"
	}
	path, runDir, err := downloadAgentBinary(ctx, api, filename)
	if err != nil {
		return updateFailed("download", err)
	}
	defer func() { _ = os.Remove(path); _ = os.Remove(runDir) }()
	file, err := os.Open(path)
	if err != nil {
		return updateFailed("verify", err)
	}
	hash := sha256.New()
	_, copyErr := io.Copy(hash, file)
	closeErr := file.Close()
	if err = errors.Join(copyErr, closeErr); err != nil {
		return updateFailed("verify", err)
	}
	if !strings.EqualFold(hex.EncodeToString(hash.Sum(nil)), release.SHA256) {
		if agentLogger != nil {
			agentLogger.Error("agent.update_checksum_invalid", "version", release.Version)
		}
		return updateFailed("checksum", errors.New("downloaded agent SHA-256 did not match autodiscover"))
	}
	if err := flushSamples(ctx, api, filepath.Join(c.dataPath, "agent-buffer.json"), c.Collection.BatchSize); err != nil {
		return updateFailed("flush", err)
	}
	completionPath := filepath.Join(c.dataPath, "agent-update-complete")
	if err := writeUpdateCompletion(completionPath, Version, release.Version); err != nil {
		return updateFailed("record", err)
	}
	if err := replaceAgentBinary(path); err != nil {
		_ = os.Remove(completionPath)
		return updateFailed("replace", err)
	}
	return nil
}

func downloadAgentBinary(ctx context.Context, api agentAPI, filename string) (string, string, error) {
	tmpRoot := os.Getenv("TMPDIR")
	if tmpRoot == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", "", err
		}
		tmpRoot = filepath.Join(home, ".local", "tmp")
	}
	runID, err := newRunID()
	if err != nil {
		return "", "", err
	}
	runDir := filepath.Join(tmpRoot, "casapps", "casspeed", "runs", runID)
	if err = os.MkdirAll(runDir, 0700); err != nil {
		return "", "", err
	}
	if err = os.Chmod(runDir, 0700); err != nil {
		return "", runDir, err
	}
	path := filepath.Join(runDir, "agent.update.tmp")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return "", runDir, err
	}
	defer func() { _ = file.Close() }()
	var last error
	for _, base := range api.candidates() {
		if _, err := file.Seek(0, io.SeekStart); err != nil {
			last = err
			break
		}
		if err := file.Truncate(0); err != nil {
			last = err
			break
		}
		endpoint := strings.TrimRight(base.String(), "/") + "/api/" + api.version + api.routeBase() + "/agent/binaries/" + url.PathEscape(filename)
		req, requestErr := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if requestErr != nil {
			last = requestErr
			continue
		}
		req.Header.Set("Authorization", "Bearer "+api.token)
		req.Header.Set("Accept", "application/octet-stream")
		req.Header.Set("Accept-Language", api.lang)
		resp, requestErr := api.client.Do(req)
		if requestErr != nil {
			last = requestErr
			continue
		}
		if resp.StatusCode != http.StatusOK {
			last = fmt.Errorf("binary endpoint returned HTTP %d", resp.StatusCode)
			_ = resp.Body.Close()
			continue
		}
		if resp.ContentLength > 256<<20 {
			last = errors.New("agent binary exceeds the 256 MiB download limit")
			_ = resp.Body.Close()
			continue
		}
		_, copyErr := io.Copy(file, io.LimitReader(resp.Body, 256<<20+1))
		closeErr := resp.Body.Close()
		if err = errors.Join(copyErr, closeErr); err != nil {
			last = err
			continue
		}
		if resp.ContentLength < 0 {
			info, e := file.Stat()
			if e != nil || info.Size() > 256<<20 {
				if e != nil {
					last = e
				} else {
					last = errors.New("agent binary exceeds the 256 MiB download limit")
				}
				continue
			}
		}
		if err = file.Sync(); err != nil {
			return "", runDir, err
		}
		if err = file.Close(); err != nil {
			return "", runDir, err
		}
		return path, runDir, nil
	}
	_ = file.Close()
	_ = os.Remove(path)
	if last == nil {
		last = errors.New("no server node returned an agent binary")
	}
	_ = os.Remove(runDir)
	return "", runDir, last
}

func replaceAgentBinary(downloadPath string) error {
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	current, err := update.ValidateInstallTarget(executable)
	if err != nil {
		return fmt.Errorf("validate installed agent: %w", err)
	}
	info, err := os.Lstat(current)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return errors.New("installed agent path is not a regular binary")
	}
	dir := filepath.Dir(current)
	backup := current + ".previous"
	if _, err := os.Lstat(backup); err == nil {
		return errors.New("an earlier agent binary backup still exists")
	} else if !os.IsNotExist(err) {
		return err
	}
	staged, err := os.CreateTemp(dir, ".casspeed-agent-update-*.tmp")
	if err != nil {
		return fmt.Errorf("cannot write update in install directory %s: %w", dir, err)
	}
	stagedPath := staged.Name()
	defer func() { _ = os.Remove(stagedPath) }()
	if err = staged.Chmod(info.Mode().Perm()); err != nil {
		_ = staged.Close()
		return err
	}
	source, err := os.Open(downloadPath)
	if err != nil {
		_ = staged.Close()
		return err
	}
	_, copyErr := io.Copy(staged, source)
	sourceErr := source.Close()
	syncErr := staged.Sync()
	closeErr := staged.Close()
	if err = errors.Join(copyErr, sourceErr, syncErr, closeErr); err != nil {
		return err
	}
	if err = os.Rename(current, backup); err != nil {
		return fmt.Errorf("preserve current agent binary: %w", err)
	}
	if err = os.Rename(stagedPath, current); err != nil {
		restoreErr := os.Rename(backup, current)
		return errors.Join(fmt.Errorf("replace agent binary: %w", err), restoreErr)
	}
	if err = syncUpdateDirectory(dir); err != nil {
		return err
	}
	return nil
}

func syncUpdateDirectory(path string) (resultErr error) {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, dir.Close()) }()
	if err = dir.Sync(); err != nil && runtime.GOOS != "windows" {
		return err
	}
	return nil
}
func writeUpdateCompletion(path, oldVersion, newVersion string) error {
	return writePrivateJSON(path, map[string]string{"previous_version": oldVersion, "version": newVersion})
}
func writePrivateJSON(path string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".agent-update-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if err = tmp.Chmod(0600); err == nil {
		_, err = tmp.Write(data)
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(name, path)
}
func updateFailed(stage string, err error) error {
	if agentLogger != nil {
		agentLogger.Error("agent.update_failed", "stage", stage, "error", err.Error())
	}
	return err
}
func logAgentUpdateCompletion(logger *slog.Logger, path string) {
	if logger == nil {
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var event struct {
		PreviousVersion string `json:"previous_version"`
		Version         string `json:"version"`
	}
	if json.Unmarshal(data, &event) != nil || event.Version == "" {
		return
	}
	if event.Version != Version {
		logger.Warn("agent.update_start_version_mismatch", "expected_version", event.Version, "running_version", Version)
		return
	}
	logger.Info("agent.update_completed", "previous_version", event.PreviousVersion, "version", event.Version)
	if executable, err := os.Executable(); err == nil {
		backup := executable + ".previous"
		if info, e := os.Lstat(backup); e == nil {
			if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
				logger.Error("agent.update_backup_invalid")
				return
			}
			if e = os.Remove(backup); e != nil {
				logger.Warn("agent.update_backup_cleanup_failed", "error", e.Error())
				return
			}
		} else if !os.IsNotExist(e) {
			logger.Warn("agent.update_backup_cleanup_failed", "error", e.Error())
			return
		}
	}
	_ = os.Remove(path)
}
