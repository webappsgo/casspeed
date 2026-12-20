package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Config holds update configuration
type Config struct {
	Enabled    bool
	RepoOwner  string
	RepoName   string
	Branch     string
	CurrentVer string
	BuildEpoch int64
	BinaryPath string
}

// Release represents a release version
type Release struct {
	Version       string
	TagName       string
	Prerelease    bool
	PublishedAt   time.Time
	NewestVersion string
	Eligible      bool
	Deferred      bool
	CommitID      string
	BuildDate     string
	DownloadURL   string
	ChecksumURL   string
	Changelog     string
}

// Service manages update operations
type Service struct {
	config *Config
}

// NewService creates a new update service
func NewService(cfg *Config) *Service {
	return &Service{config: cfg}
}

// CheckForUpdates checks if a new version is available
func (s *Service) CheckForUpdates() (*Release, error) {
	return s.CheckForUpdatesForChannel(s.config.Branch, 0, false, time.Now().UTC())
}

// CheckForUpdatesForChannel selects the newest release in a cumulative update channel.
// Scheduled checks may defer stable and beta candidates; manual checks pass scheduled=false.
func (s *Service) CheckForUpdatesForChannel(branch string, deferDays int, scheduled bool, now time.Time) (*Release, error) {
	return s.CheckForUpdatesForChannelContext(context.Background(), branch, deferDays, scheduled, now)
}

// CheckForUpdatesForChannelContext selects a channel candidate within the caller's deadline.
func (s *Service) CheckForUpdatesForChannelContext(parent context.Context, branch string, deferDays int, scheduled bool, now time.Time) (*Release, error) {
	if !s.config.Enabled {
		return nil, fmt.Errorf("updates not enabled")
	}
	if s.config.RepoOwner == "" || s.config.RepoName == "" {
		return nil, errors.New("project owner and name are required for update checks")
	}
	channel, err := normalizeChannel(branch)
	if err != nil {
		return nil, err
	}
	if deferDays < 0 || deferDays > 365 {
		return nil, errors.New("update defer days must be between 0 and 365")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	ctx, cancel := context.WithTimeout(parent, 2*time.Minute)
	defer cancel()
	releases, err := s.fetchReleases(ctx)
	if err != nil {
		return nil, err
	}
	candidates := make([]releaseCandidate, 0, len(releases))
	eligible := make([]releaseCandidate, 0, len(releases))
	recognizedRelease := false
	channelCandidate := false
	missingAsset := false
	minimumAge := time.Duration(deferDays) * 24 * time.Hour
	for _, release := range releases {
		candidate, kind, ok := parseReleaseCandidate(release)
		if !ok {
			continue
		}
		recognizedRelease = true
		candidate.kind = kind
		switch channel {
		case "stable":
			if kind != "stable" {
				continue
			}
		case "beta":
			if kind != "stable" && kind != "beta" {
				continue
			}
		case "devel":
			if kind != "stable" && kind != "beta" && kind != "devel" {
				continue
			}
		}
		channelCandidate = true
		if !releaseHasAsset(release, s.getAssetName()) || !releaseHasAsset(release, "sha256.txt") {
			missingAsset = true
			continue
		}
		candidate.Release.DownloadURL = releaseAssetURL(release, s.getAssetName())
		candidates = append(candidates, candidate)
		if !scheduled || channel == "devel" || deferDays == 0 || now.Sub(candidate.Release.PublishedAt) >= minimumAge {
			eligible = append(eligible, candidate)
		}
	}
	if len(candidates) == 0 {
		if len(releases) > 0 && (!recognizedRelease || channelCandidate && missingAsset) {
			return nil, errors.New("GitHub releases contain no valid candidate with the current platform asset")
		}
		return nil, nil
	}
	newest := selectChannelCandidate(candidates, channel)
	if len(eligible) == 0 {
		newest.Release.NewestVersion = newest.Release.Version
		newest.Release.Eligible = false
		newest.Release.Deferred = true
		return newest.Release, nil
	}
	selected := selectChannelCandidate(eligible, channel)
	if s.config.CurrentVer != "" && !candidateIsNewer(s.config.CurrentVer, selected, candidates, s.config.BuildEpoch) {
		return nil, nil
	}
	selected.Release.NewestVersion = newest.Release.Version
	selected.Release.Eligible = true
	return selected.Release, nil
}

func candidateIsNewer(current string, candidate releaseCandidate, candidates []releaseCandidate, buildEpoch int64) bool {
	currentTag := strings.TrimSpace(current)
	if candidate.kind != "devel" && (candidate.Release.TagName == currentTag || candidate.Release.Version == strings.TrimPrefix(currentTag, "v")) {
		return false
	}
	currentStable, currentIsStable := parseStableTag(currentTag)
	if !currentIsStable {
		currentStable, currentIsStable = parseStableTag("v" + strings.TrimPrefix(currentTag, "v"))
	}
	if candidate.kind == "stable" && currentIsStable {
		return compareSemVer(candidate.stable, currentStable) > 0
	}
	currentBeta, currentIsBeta := parseBetaTag(currentTag)
	if candidate.kind == "beta" && currentIsBeta {
		return candidate.beta > currentBeta
	}
	var currentPublishedAt time.Time
	if currentTag != "devel" {
		for _, release := range candidates {
			if release.Release.TagName == currentTag || release.Release.Version == strings.TrimPrefix(currentTag, "v") {
				currentPublishedAt = release.Release.PublishedAt
				break
			}
		}
	}
	if currentPublishedAt.IsZero() {
		if buildEpoch <= 0 {
			return false
		}
		currentPublishedAt = time.Unix(buildEpoch, 0).UTC()
	}
	minimumAge := time.Duration(0)
	if candidate.kind == "devel" {
		minimumAge = time.Hour
	}
	if currentPublishedAt.IsZero() {
		return false
	}
	return candidate.Release.PublishedAt.After(currentPublishedAt.Add(minimumAge))
}

type githubRelease struct {
	TagName     string `json:"tag_name"`
	Prerelease  bool   `json:"prerelease"`
	PublishedAt string `json:"published_at"`
	Body        string `json:"body"`
	Assets      []struct {
		Name               string `json:"name"`
		BrowserDownloadURL string `json:"browser_download_url"`
	} `json:"assets"`
}

type releaseCandidate struct {
	Release *Release
	kind    string
	stable  [3]uint64
	beta    uint64
}

func (s *Service) fetchReleases(ctx context.Context) ([]githubRelease, error) {
	const maxPages = 100
	endpoint := fmt.Sprintf("https://api.github.com/repos/%s/%s/releases", s.config.RepoOwner, s.config.RepoName)
	releases := make([]githubRelease, 0)
	for page := 1; page <= maxPages; page++ {
		url := endpoint + "?per_page=100&page=" + strconv.Itoa(page)
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, fmt.Errorf("creating release request: %w", err)
		}
		request.Header.Set("Accept", "application/vnd.github+json")
		request.Header.Set("User-Agent", "casspeed-update-check")
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			return nil, fmt.Errorf("fetching release information: %w", err)
		}
		if response.StatusCode == http.StatusNotFound {
			_ = response.Body.Close()
			if page == 1 {
				return nil, nil
			}
			return nil, fmt.Errorf("GitHub release page %d returned 404", page)
		}
		if response.StatusCode != http.StatusOK {
			status := response.StatusCode
			_ = response.Body.Close()
			return nil, fmt.Errorf("GitHub API returned status %d", status)
		}
		var batch []githubRelease
		decodeErr := json.NewDecoder(io.LimitReader(response.Body, 10*1024*1024)).Decode(&batch)
		closeErr := response.Body.Close()
		if err := errors.Join(decodeErr, closeErr); err != nil {
			return nil, fmt.Errorf("parsing release page %d: %w", page, err)
		}
		releases = append(releases, batch...)
		if !hasNextPage(response.Header.Get("Link")) {
			return releases, nil
		}
	}
	return nil, fmt.Errorf("GitHub release listing exceeds %d pages", maxPages)
}

func hasNextPage(linkHeader string) bool {
	for _, entry := range strings.Split(linkHeader, ",") {
		if strings.Contains(entry, `rel="next"`) {
			return true
		}
	}
	return false
}

func normalizeChannel(branch string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(branch)) {
	case "", "stable":
		return "stable", nil
	case "beta":
		return "beta", nil
	case "devel", "daily", "rolling", "dev", "development":
		return "devel", nil
	default:
		return "", fmt.Errorf("invalid update channel %q", branch)
	}
}

func parseReleaseCandidate(release githubRelease) (releaseCandidate, string, bool) {
	published, err := time.Parse(time.RFC3339, release.PublishedAt)
	if err != nil {
		return releaseCandidate{}, "", false
	}
	candidate := releaseCandidate{Release: &Release{
		Version: strings.TrimPrefix(release.TagName, "v"), TagName: release.TagName,
		Prerelease: release.Prerelease, PublishedAt: published.UTC(), BuildDate: release.PublishedAt,
		Changelog: release.Body, Eligible: true, ChecksumURL: releaseAssetURL(release, "sha256.txt"),
	}}
	if semanticVersion, ok := parseStableTag(release.TagName); ok && !release.Prerelease {
		candidate.stable = semanticVersion
		return candidate, "stable", true
	}
	if timestamp, ok := parseBetaTag(release.TagName); ok && release.Prerelease {
		candidate.beta = timestamp
		return candidate, "beta", true
	}
	if release.TagName == "devel" && release.Prerelease {
		return candidate, "devel", true
	}
	return releaseCandidate{}, "", false
}

func parseStableTag(tag string) ([3]uint64, bool) {
	var version [3]uint64
	if !strings.HasPrefix(tag, "v") {
		return version, false
	}
	parts := strings.Split(strings.TrimPrefix(tag, "v"), ".")
	if len(parts) != 3 {
		return version, false
	}
	for index, part := range parts {
		if part == "" || (len(part) > 1 && part[0] == '0') {
			return version, false
		}
		value, err := strconv.ParseUint(part, 10, 64)
		if err != nil {
			return version, false
		}
		version[index] = value
	}
	return version, true
}

func parseBetaTag(tag string) (uint64, bool) {
	if len(tag) != len("20060102150405-beta") || !strings.HasSuffix(tag, "-beta") {
		return 0, false
	}
	parsed, err := time.Parse("20060102150405-beta", tag)
	if err != nil {
		return 0, false
	}
	return uint64(parsed.UTC().Unix()), true
}

func releaseHasAsset(release githubRelease, expectedName string) bool {
	for _, asset := range release.Assets {
		if asset.Name == expectedName && strings.TrimSpace(asset.BrowserDownloadURL) != "" {
			return true
		}
	}
	return false
}

func releaseAssetURL(release githubRelease, expectedName string) string {
	for _, asset := range release.Assets {
		if asset.Name == expectedName {
			return asset.BrowserDownloadURL
		}
	}
	return ""
}

func selectChannelCandidate(candidates []releaseCandidate, channel string) releaseCandidate {
	if channel == "stable" {
		sort.Slice(candidates, func(i, j int) bool { return compareSemVer(candidates[i].stable, candidates[j].stable) > 0 })
		return candidates[0]
	}
	if channel == "beta" {
		var newestStable, newestBeta *releaseCandidate
		for index := range candidates {
			candidate := &candidates[index]
			if candidate.kind == "stable" && (newestStable == nil || compareSemVer(candidate.stable, newestStable.stable) > 0) {
				newestStable = candidate
			}
			if candidate.kind == "beta" && (newestBeta == nil || candidate.beta > newestBeta.beta) {
				newestBeta = candidate
			}
		}
		if newestStable == nil {
			return *newestBeta
		}
		if newestBeta == nil || !newestBeta.Release.PublishedAt.After(newestStable.Release.PublishedAt) {
			return *newestStable
		}
		return *newestBeta
	}
	sort.Slice(candidates, func(i, j int) bool {
		left, right := candidates[i], candidates[j]
		if !left.Release.PublishedAt.Equal(right.Release.PublishedAt) {
			return left.Release.PublishedAt.After(right.Release.PublishedAt)
		}
		priority := map[string]int{"devel": 3, "beta": 2, "stable": 1}
		return priority[left.kind] > priority[right.kind]
	})
	return candidates[0]
}

func compareSemVer(left, right [3]uint64) int {
	for index := range left {
		if left[index] < right[index] {
			return -1
		}
		if left[index] > right[index] {
			return 1
		}
	}
	return 0
}

// PerformUpdate downloads and installs an update
func (s *Service) PerformUpdate(release *Release) error {
	if release == nil || strings.TrimSpace(release.DownloadURL) == "" {
		return errors.New("update release has no binary download URL")
	}
	if strings.TrimSpace(release.ChecksumURL) == "" {
		return errors.New("update release has no sha256.txt asset; refusing unverified update")
	}
	currentPath, err := s.installTarget()
	if err != nil {
		return fmt.Errorf("validating update installation target: %w", err)
	}
	// Download new binary
	tmpFile, err := s.downloadBinary(release.DownloadURL)
	if err != nil {
		return fmt.Errorf("downloading update: %w", err)
	}
	defer func() { _ = os.RemoveAll(filepath.Dir(tmpFile)) }()
	checksumCtx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	expectedHash, err := fetchChecksum(checksumCtx, release.ChecksumURL, filepath.Base(s.getAssetName()))
	if err != nil {
		return fmt.Errorf("fetching update checksum: %w", err)
	}
	if err := verifyChecksum(tmpFile, expectedHash); err != nil {
		return fmt.Errorf("verifying update checksum: %w", err)
	}

	// Verify binary
	if err := s.verifyBinary(tmpFile); err != nil {
		return fmt.Errorf("verifying binary: %w", err)
	}

	// Replace current binary
	if err := s.replaceBinaryAt(tmpFile, currentPath); err != nil {
		return fmt.Errorf("replacing binary: %w", err)
	}

	return nil
}

func fetchChecksum(ctx context.Context, checksumURL, assetName string) (string, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, checksumURL, nil)
	if err != nil {
		return "", fmt.Errorf("creating checksum request: %w", err)
	}
	request.Header.Set("User-Agent", "casspeed-update-check")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return "", fmt.Errorf("downloading checksum manifest: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("checksum download returned HTTP %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return "", fmt.Errorf("reading checksum manifest: %w", err)
	}
	for _, line := range strings.Split(string(body), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 || fields[1] != assetName {
			continue
		}
		if len(fields[0]) != sha256.Size*2 {
			return "", errors.New("checksum manifest contains an invalid SHA-256 digest")
		}
		if _, err := hex.DecodeString(fields[0]); err != nil {
			return "", errors.New("checksum manifest contains an invalid SHA-256 digest")
		}
		return strings.ToLower(fields[0]), nil
	}
	return "", fmt.Errorf("checksum manifest has no entry for %s", assetName)
}

func verifyChecksum(path, expectedHash string) error {
	expected, err := hex.DecodeString(strings.TrimSpace(expectedHash))
	if err != nil || len(expected) != sha256.Size {
		return errors.New("expected checksum is not a valid SHA-256 digest")
	}
	file, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("opening update binary for checksum: %w", err)
	}
	defer func() { _ = file.Close() }()
	digest := sha256.New()
	if _, err := io.Copy(digest, file); err != nil {
		return fmt.Errorf("hashing update binary: %w", err)
	}
	if !strings.EqualFold(hex.EncodeToString(digest.Sum(nil)), hex.EncodeToString(expected)) {
		return errors.New("update binary checksum does not match the release manifest")
	}
	return nil
}

// downloadBinary downloads a binary to a temporary file
func (s *Service) downloadBinary(url string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", fmt.Errorf("creating update download request: %w", err)
	}
	resp, err := http.DefaultClient.Do(request)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download failed with status %d", resp.StatusCode)
	}

	if s.config.RepoOwner == "" || s.config.RepoName == "" {
		return "", errors.New("project owner and name are required for update staging")
	}
	projectTempRoot := os.Getenv("PROJECT_TMP_DIR")
	if projectTempRoot == "" {
		base := os.Getenv("TMPDIR")
		if base == "" {
			home, err := os.UserHomeDir()
			if err != nil {
				return "", fmt.Errorf("resolve home directory for update temp root: %w", err)
			}
			base = filepath.Join(home, ".local", "tmp")
		}
		projectTempRoot = filepath.Join(base, s.config.RepoOwner, s.config.RepoName)
	}
	runsDir := filepath.Join(projectTempRoot, "runs")
	if err := os.MkdirAll(runsDir, 0700); err != nil {
		return "", fmt.Errorf("create update run directory: %w", err)
	}
	tempDir, err := os.MkdirTemp(runsDir, s.config.RepoName+"-")
	if err != nil {
		return "", fmt.Errorf("create update temp directory: %w", err)
	}
	if err := os.Chmod(tempDir, 0700); err != nil {
		_ = os.RemoveAll(tempDir)
		return "", fmt.Errorf("protect update temp directory: %w", err)
	}
	tmpFile := filepath.Join(tempDir, "update.tmp")
	out, err := os.OpenFile(tmpFile, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0700)
	if err != nil {
		_ = os.RemoveAll(tempDir)
		return "", err
	}
	defer func() { _ = out.Close() }()

	if _, err := io.Copy(out, resp.Body); err != nil {
		_ = out.Close()
		_ = os.RemoveAll(tempDir)
		return "", err
	}
	if err := out.Close(); err != nil {
		_ = os.RemoveAll(tempDir)
		return "", fmt.Errorf("close downloaded update: %w", err)
	}

	// Make executable
	if err := os.Chmod(tmpFile, 0755); err != nil {
		_ = os.RemoveAll(tempDir)
		return "", err
	}

	return tmpFile, nil
}

// verifyBinary checks if a binary is valid
func (s *Service) verifyBinary(path string) error {
	// Run --version to verify it works
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "--version")
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("binary verification failed: %w", err)
	}

	// Check output contains version info
	if !strings.Contains(string(output), "casspeed") {
		return fmt.Errorf("binary verification failed: unexpected output")
	}

	return nil
}

// replaceBinary replaces the current binary with a new one
func (s *Service) replaceBinary(newPath string) error {
	currentPath, err := s.installTarget()
	if err != nil {
		return fmt.Errorf("validating update installation target: %w", err)
	}
	return s.replaceBinaryAt(newPath, currentPath)
}

func (s *Service) installTarget() (string, error) {
	currentPath := s.config.BinaryPath
	if currentPath == "" {
		// Use current executable path
		exe, err := os.Executable()
		if err != nil {
			return "", err
		}
		currentPath = exe
	}
	return validateInstallTarget(currentPath)
}

func (s *Service) replaceBinaryAt(newPath, currentPath string) error {
	validatedPath, err := validateInstallTarget(currentPath)
	if err != nil {
		return fmt.Errorf("validating update installation target: %w", err)
	}
	currentPath = validatedPath
	// Backup current binary
	backupPath := currentPath + ".backup"
	if err := os.Rename(currentPath, backupPath); err != nil {
		return fmt.Errorf("backing up current binary: %w", err)
	}

	// Copy new binary
	if err := copyFile(newPath, currentPath); err != nil {
		// Restore backup on failure
		return errors.Join(fmt.Errorf("installing new binary: %w", err), os.Rename(backupPath, currentPath))
	}

	// Remove backup
	if err := os.Remove(backupPath); err != nil {
		return fmt.Errorf("removing update backup: %w", err)
	}

	return nil
}

// getAssetName returns the expected asset name for current platform
func (s *Service) getAssetName() string {
	os := runtime.GOOS
	arch := runtime.GOARCH

	name := fmt.Sprintf("casspeed-%s-%s", os, arch)
	if os == "windows" {
		name += ".exe"
	}

	return name
}

// copyFile copies a file from src to dst
func copyFile(src, dst string) error {
	source, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = source.Close() }()

	dest, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer func() { _ = dest.Close() }()

	if _, err := io.Copy(dest, source); err != nil {
		return err
	}

	// Preserve permissions
	srcInfo, err := os.Stat(src)
	if err != nil {
		return err
	}

	return os.Chmod(dst, srcInfo.Mode())
}

// GetCurrentVersion returns the current version
func (s *Service) GetCurrentVersion() string {
	return s.config.CurrentVer
}

// SetBranch sets the update branch
func (s *Service) SetBranch(branch string) {
	s.config.Branch = branch
}

// GetBranch returns the current update branch
func (s *Service) GetBranch() string {
	return s.config.Branch
}
