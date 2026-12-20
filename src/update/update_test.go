package update

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func withHTTPTransport(t *testing.T, transport http.RoundTripper) {
	t.Helper()
	previous := http.DefaultTransport
	http.DefaultTransport = transport
	t.Cleanup(func() { http.DefaultTransport = previous })
}

// ---- NewService tests ----------------------------------------------------

func TestNewService_StoresConfig(t *testing.T) {
	cfg := &Config{
		Enabled:    true,
		RepoOwner:  "casapps",
		RepoName:   "casspeed",
		Branch:     "main",
		CurrentVer: "1.2.3",
	}
	svc := NewService(cfg)
	if svc == nil {
		t.Fatal("NewService returned nil")
	}
	if svc.config != cfg {
		t.Error("config not stored correctly")
	}
}

// ---- GetCurrentVersion tests ---------------------------------------------

func TestGetCurrentVersion(t *testing.T) {
	svc := NewService(&Config{CurrentVer: "2.0.0"})
	if got := svc.GetCurrentVersion(); got != "2.0.0" {
		t.Errorf("GetCurrentVersion() = %q, want '2.0.0'", got)
	}
}

func TestGetCurrentVersion_Empty(t *testing.T) {
	svc := NewService(&Config{})
	if got := svc.GetCurrentVersion(); got != "" {
		t.Errorf("GetCurrentVersion() = %q, want empty", got)
	}
}

// ---- GetBranch / SetBranch tests ----------------------------------------

func TestGetBranch_Default(t *testing.T) {
	svc := NewService(&Config{Branch: "main"})
	if got := svc.GetBranch(); got != "main" {
		t.Errorf("GetBranch() = %q, want 'main'", got)
	}
}

func TestSetBranch(t *testing.T) {
	svc := NewService(&Config{Branch: "main"})
	svc.SetBranch("develop")
	if got := svc.GetBranch(); got != "develop" {
		t.Errorf("GetBranch() after SetBranch = %q, want 'develop'", got)
	}
}

// ---- getAssetName tests --------------------------------------------------

func TestGetAssetName_ContainsPlatform(t *testing.T) {
	svc := NewService(&Config{})
	name := svc.getAssetName()

	if !strings.Contains(name, runtime.GOOS) {
		t.Errorf("asset name %q should contain OS %q", name, runtime.GOOS)
	}
	if !strings.Contains(name, runtime.GOARCH) {
		t.Errorf("asset name %q should contain arch %q", name, runtime.GOARCH)
	}
}

func TestGetAssetName_StartsWithBinaryName(t *testing.T) {
	svc := NewService(&Config{})
	name := svc.getAssetName()
	if !strings.HasPrefix(name, "casspeed-") {
		t.Errorf("asset name %q should start with 'casspeed-'", name)
	}
}

// ---- CheckForUpdates when disabled --------------------------------------

func TestCheckForUpdates_Disabled(t *testing.T) {
	svc := NewService(&Config{Enabled: false})
	_, err := svc.CheckForUpdates()
	if err == nil {
		t.Error("expected error when updates are disabled")
	}
}

func TestCheckForUpdates_FindsCurrentPlatformAsset(t *testing.T) {
	svc := NewService(&Config{Enabled: true, RepoOwner: "example", RepoName: "casspeed", CurrentVer: "1.0.0"})
	payload, err := json.Marshal([]map[string]interface{}{{
		"tag_name":     "v1.2.0",
		"body":         "Bug fixes",
		"published_at": "2025-01-02T03:04:05Z",
		"assets": []map[string]string{{
			"name":                 svc.getAssetName(),
			"browser_download_url": "https://downloads.example/casspeed",
		}, {
			"name":                 "sha256.txt",
			"browser_download_url": "https://downloads.example/sha256.txt",
		}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	withHTTPTransport(t, roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "api.github.com" {
			t.Errorf("request host = %q, want api.github.com", req.URL.Host)
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader(string(payload))),
			Header:     make(http.Header),
			Request:    req,
		}, nil
	}))

	release, err := svc.CheckForUpdates()
	if err != nil {
		t.Fatalf("CheckForUpdates: %v", err)
	}
	if release.Version != "1.2.0" || release.DownloadURL != "https://downloads.example/casspeed" || release.ChecksumURL != "https://downloads.example/sha256.txt" || release.Changelog != "Bug fixes" {
		t.Errorf("release = %#v", release)
	}
}

func TestCheckForUpdatesForChannelSelectionAndDeferral(t *testing.T) {
	const nowText = "2025-01-10T00:00:00Z"
	now, _ := time.Parse(time.RFC3339, nowText)
	svc := NewService(&Config{Enabled: true, RepoOwner: "example", RepoName: "casspeed"})
	assets := []map[string]string{{"name": svc.getAssetName(), "browser_download_url": "https://downloads.example/update"}, {"name": "sha256.txt", "browser_download_url": "https://downloads.example/sha256.txt"}}
	fixture := func(tag, published string, prerelease bool) map[string]interface{} {
		return map[string]interface{}{"tag_name": tag, "published_at": published, "prerelease": prerelease, "assets": assets}
	}
	payload, err := json.Marshal([]map[string]interface{}{
		fixture("v1.9.0", "2025-01-01T00:00:00Z", false),
		fixture("v2.0.0", "2025-01-09T00:00:00Z", false),
		fixture("20250110000000-beta", "2025-01-10T00:00:00Z", true),
		fixture("devel", "2025-01-10T00:00:00Z", true),
	})
	if err != nil {
		t.Fatal(err)
	}
	withHTTPTransport(t, roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(string(payload))), Header: make(http.Header), Request: req}, nil
	}))

	t.Run("stable ignores nonstable and chooses highest semver", func(t *testing.T) {
		release, err := svc.CheckForUpdatesForChannel("stable", 0, false, now)
		if err != nil || release == nil || release.Version != "2.0.0" {
			t.Fatalf("release=%#v err=%v, want v2.0.0", release, err)
		}
	})
	t.Run("current stable release is not reported as an update", func(t *testing.T) {
		current := NewService(&Config{Enabled: true, RepoOwner: "example", RepoName: "casspeed", CurrentVer: "2.0.0"})
		release, err := current.CheckForUpdatesForChannel("stable", 0, false, now)
		if err != nil || release != nil {
			t.Fatalf("release=%#v err=%v, want no update", release, err)
		}
	})
	t.Run("beta selects newest eligible stable or beta by publication time", func(t *testing.T) {
		release, err := svc.CheckForUpdatesForChannel("beta", 0, false, now)
		if err != nil || release == nil || release.TagName != "20250110000000-beta" {
			t.Fatalf("release=%#v err=%v, want beta", release, err)
		}
	})
	t.Run("devel selects latest publication", func(t *testing.T) {
		current := NewService(&Config{Enabled: true, RepoOwner: "example", RepoName: "casspeed", CurrentVer: "devel", BuildEpoch: now.Add(-2 * time.Hour).Unix()})
		release, err := current.CheckForUpdatesForChannel("devel", 30, true, now)
		if err != nil || release == nil || release.TagName != "devel" {
			t.Fatalf("release=%#v err=%v, want devel", release, err)
		}
	})
	t.Run("scheduled deferral reports raw latest and older eligible release", func(t *testing.T) {
		release, err := svc.CheckForUpdatesForChannel("stable", 5, true, now)
		if err != nil || release == nil || release.TagName != "v1.9.0" || release.NewestVersion != "2.0.0" || !release.Eligible || release.Deferred {
			t.Fatalf("release=%#v err=%v, want older eligible and latest recorded", release, err)
		}
	})
	t.Run("when every release is deferred, report latest as ineligible", func(t *testing.T) {
		release, err := svc.CheckForUpdatesForChannel("stable", 30, true, now)
		if err != nil || release == nil || release.TagName != "v2.0.0" || release.NewestVersion != "2.0.0" || release.Eligible || !release.Deferred {
			t.Fatalf("release=%#v err=%v, want deferred latest", release, err)
		}
	})
}

func TestCandidateIsNewerUsesBuildEpochForRollingDevel(t *testing.T) {
	published := time.Unix(4000, 0).UTC()
	devel := releaseCandidate{kind: "devel", Release: &Release{Version: "devel", TagName: "devel", PublishedAt: published}}
	if !candidateIsNewer("devel", devel, []releaseCandidate{devel}, 100) {
		t.Fatal("newer rolling devel release was not offered")
	}
	if candidateIsNewer("devel", devel, []releaseCandidate{devel}, 4000) {
		t.Fatal("devel release at the running build epoch was offered")
	}
	if candidateIsNewer("devel", devel, []releaseCandidate{devel}, 0) {
		t.Fatal("devel release without current build metadata was offered")
	}
}

func TestDevelCandidateRequiresOneHourAcrossReleaseFormats(t *testing.T) {
	current := releaseCandidate{kind: "stable", Release: &Release{Version: "1.2.3", TagName: "v1.2.3", PublishedAt: time.Unix(100, 0).UTC()}}
	devel := releaseCandidate{kind: "devel", Release: &Release{Version: "devel", TagName: "devel", PublishedAt: time.Unix(3701, 0).UTC()}}
	if !candidateIsNewer("1.2.3", devel, []releaseCandidate{current, devel}, 9999) {
		t.Fatal("devel candidate more than one hour after current release metadata was not offered")
	}
	devel.Release.PublishedAt = time.Unix(3700, 0).UTC()
	if candidateIsNewer("1.2.3", devel, []releaseCandidate{current, devel}, 0) {
		t.Fatal("devel candidate at exactly one hour after current release metadata was offered")
	}
}

func TestCandidateIsNewerUsesExactCurrentReleaseMetadataAcrossFormats(t *testing.T) {
	current := releaseCandidate{kind: "stable", Release: &Release{Version: "1.2.3", TagName: "v1.2.3", PublishedAt: time.Unix(100, 0).UTC()}}
	candidate := releaseCandidate{kind: "beta", Release: &Release{Version: "20250101000000-beta", TagName: "20250101000000-beta", PublishedAt: time.Unix(150, 0).UTC()}}
	if !candidateIsNewer("1.2.3", candidate, []releaseCandidate{current, candidate}, 200) {
		t.Fatal("cross-format candidate newer than exact current release metadata was not offered")
	}
	if candidateIsNewer("2.0.0", candidate, []releaseCandidate{candidate}, 0) {
		t.Fatal("cross-format candidate was offered without release metadata or build epoch")
	}
}

func TestCheckForUpdatesRejectsBadResponses(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
	}{
		{name: "HTTP failure", status: http.StatusServiceUnavailable, body: `{}`},
		{name: "invalid JSON", status: http.StatusOK, body: `{`},
		{name: "missing platform asset", status: http.StatusOK, body: `{"tag_name":"v2","assets":[]}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			withHTTPTransport(t, roundTripFunc(func(req *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: tt.status,
					Body:       io.NopCloser(strings.NewReader(tt.body)),
					Header:     make(http.Header),
					Request:    req,
				}, nil
			}))
			svc := NewService(&Config{Enabled: true, RepoOwner: "example", RepoName: "casspeed"})
			if _, err := svc.CheckForUpdates(); err == nil {
				t.Fatal("CheckForUpdates should reject invalid release responses")
			}
		})
	}
}

func TestCheckForUpdatesTransportFailure(t *testing.T) {
	withHTTPTransport(t, roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("connection unavailable")
	}))
	svc := NewService(&Config{Enabled: true, RepoOwner: "example", RepoName: "casspeed"})
	if _, err := svc.CheckForUpdates(); err == nil || !strings.Contains(err.Error(), "connection unavailable") {
		t.Fatalf("CheckForUpdates error = %v, want transport failure", err)
	}
}

// ---- copyFile tests -----------------------------------------------------

func TestCopyFile_CopiesContent(t *testing.T) {
	src := t.TempDir() + "/src.bin"
	dst := t.TempDir() + "/dst.bin"

	if err := os.WriteFile(src, []byte("hello casspeed"), 0644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	if err := copyFile(src, dst); err != nil {
		t.Fatalf("copyFile error: %v", err)
	}

	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if string(got) != "hello casspeed" {
		t.Errorf("copyFile content = %q, want 'hello casspeed'", string(got))
	}
}

func TestCopyFile_MissingSource(t *testing.T) {
	err := copyFile("/nonexistent/src.bin", t.TempDir()+"/dst.bin")
	if err == nil {
		t.Error("expected error for missing source file")
	}
}

func TestCopyFile_BadDestination(t *testing.T) {
	src := t.TempDir() + "/src.bin"
	if err := os.WriteFile(src, []byte("data"), 0644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	err := copyFile(src, "/nonexistent/path/dst.bin")
	if err == nil {
		t.Error("expected error for invalid destination path")
	}
}

func TestReplaceBinarySuccess(t *testing.T) {
	dir := t.TempDir()
	current := filepath.Join(dir, "casspeed")
	newBinary := filepath.Join(dir, "casspeed-new")
	if err := os.WriteFile(current, []byte("old"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(newBinary, []byte("new"), 0750); err != nil {
		t.Fatal(err)
	}

	svc := NewService(&Config{BinaryPath: current})
	if err := svc.replaceBinary(newBinary); err != nil {
		t.Fatalf("replaceBinary: %v", err)
	}
	data, err := os.ReadFile(current)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "new" {
		t.Errorf("installed binary = %q, want new", data)
	}
	if _, err := os.Stat(current + ".backup"); !os.IsNotExist(err) {
		t.Errorf("backup should be removed after success, stat error = %v", err)
	}
}

func TestReplaceBinaryBackupFailureLeavesCurrentPathUntouched(t *testing.T) {
	dir := t.TempDir()
	current := filepath.Join(dir, "missing-casspeed")
	newBinary := filepath.Join(dir, "casspeed-new")
	if err := os.WriteFile(newBinary, []byte("new"), 0700); err != nil {
		t.Fatal(err)
	}
	svc := NewService(&Config{BinaryPath: current})
	if err := svc.replaceBinary(newBinary); err == nil {
		t.Fatal("replaceBinary should fail when it cannot back up the current binary")
	}
	if _, err := os.Stat(current); !os.IsNotExist(err) {
		t.Errorf("current path should remain absent after backup failure, stat error = %v", err)
	}
	if _, err := os.Stat(newBinary); err != nil {
		t.Errorf("new binary should remain available after backup failure: %v", err)
	}
}

func TestReplaceBinaryRestoresBackupAfterCopyFailure(t *testing.T) {
	dir := t.TempDir()
	current := filepath.Join(dir, "casspeed")
	if err := os.WriteFile(current, []byte("old"), 0700); err != nil {
		t.Fatal(err)
	}

	svc := NewService(&Config{BinaryPath: current})
	if err := svc.replaceBinary(filepath.Join(dir, "missing-binary")); err == nil {
		t.Fatal("replaceBinary should fail when the update file is missing")
	}
	data, err := os.ReadFile(current)
	if err != nil {
		t.Fatalf("current binary should be restored: %v", err)
	}
	if string(data) != "old" {
		t.Errorf("restored binary = %q, want old", data)
	}
}

func TestVerifyBinary(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("test binary scripts require a Unix shell")
	}
	path := filepath.Join(t.TempDir(), "version-check")
	if err := os.WriteFile(path, []byte("#!/bin/sh\necho 'casspeed v1.0.0'\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := NewService(&Config{}).verifyBinary(path); err != nil {
		t.Errorf("verifyBinary accepted output should succeed: %v", err)
	}
	if err := os.WriteFile(path, []byte("#!/bin/sh\necho unrelated\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := NewService(&Config{}).verifyBinary(path); err == nil {
		t.Error("verifyBinary should reject output without casspeed identity")
	}
}

func TestPerformUpdateDownloadsVerifiesAndReplacesBinary(t *testing.T) {
	t.Setenv("PROJECT_TMP_DIR", t.TempDir())
	binary := []byte("#!/bin/sh\necho 'casspeed v2.0.0'\n")
	digest := sha256.Sum256(binary)
	checksum := fmt.Sprintf("%x  %s\n", digest, NewService(&Config{}).getAssetName())
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/sha256.txt" {
			_, _ = io.WriteString(w, checksum)
			return
		}
		_, _ = w.Write(binary)
	}))
	defer server.Close()
	current := filepath.Join(t.TempDir(), "casspeed")
	if err := os.WriteFile(current, []byte("old binary"), 0700); err != nil {
		t.Fatal(err)
	}
	service := NewService(&Config{RepoOwner: "casapps", RepoName: "casspeed", BinaryPath: current})
	if err := service.PerformUpdate(&Release{DownloadURL: server.URL + "/casspeed", ChecksumURL: server.URL + "/sha256.txt"}); err != nil {
		t.Fatalf("PerformUpdate() error = %v", err)
	}
	contents, err := os.ReadFile(current)
	if err != nil || string(contents) != string(binary) {
		t.Fatalf("updated binary = %q, %v", contents, err)
	}
}

func TestPerformUpdateRejectsDownloadAndVerificationFailures(t *testing.T) {
	for _, test := range []struct {
		name   string
		status int
		body   string
	}{
		{name: "download failure", status: http.StatusServiceUnavailable, body: "unavailable"},
		{name: "invalid binary", status: http.StatusOK, body: "#!/bin/sh\necho unrelated\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("PROJECT_TMP_DIR", t.TempDir())
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(test.status)
				_, _ = io.WriteString(w, test.body)
			}))
			defer server.Close()
			current := filepath.Join(t.TempDir(), "casspeed")
			if err := os.WriteFile(current, []byte("original"), 0700); err != nil {
				t.Fatal(err)
			}
			checksumServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				digest := sha256.Sum256([]byte(test.body))
				_, _ = fmt.Fprintf(w, "%x  %s\n", digest, NewService(&Config{}).getAssetName())
			}))
			defer checksumServer.Close()
			service := NewService(&Config{RepoOwner: "casapps", RepoName: "casspeed", BinaryPath: current})
			if err := service.PerformUpdate(&Release{DownloadURL: server.URL, ChecksumURL: checksumServer.URL}); err == nil {
				t.Fatal("PerformUpdate() accepted an invalid update")
			}
			contents, err := os.ReadFile(current)
			if err != nil || string(contents) != "original" {
				t.Fatalf("failed update changed current binary to %q, %v", contents, err)
			}
		})
	}
}

func TestPerformUpdateRejectsChecksumMismatchWithoutChangingInstalledBinary(t *testing.T) {
	t.Setenv("PROJECT_TMP_DIR", t.TempDir())
	binary := []byte("#!/bin/sh\necho 'casspeed v2.0.0'\n")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/sha256.txt" {
			_, _ = fmt.Fprintf(w, "%064x  %s\n", 1, NewService(&Config{}).getAssetName())
			return
		}
		_, _ = w.Write(binary)
	}))
	defer server.Close()
	current := filepath.Join(t.TempDir(), "casspeed")
	if err := os.WriteFile(current, []byte("original"), 0700); err != nil {
		t.Fatal(err)
	}
	service := NewService(&Config{RepoOwner: "casapps", RepoName: "casspeed", BinaryPath: current})
	if err := service.PerformUpdate(&Release{DownloadURL: server.URL + "/casspeed", ChecksumURL: server.URL + "/sha256.txt"}); err == nil {
		t.Fatal("PerformUpdate() accepted an update with a mismatched checksum")
	}
	contents, err := os.ReadFile(current)
	if err != nil || string(contents) != "original" {
		t.Fatalf("checksum failure changed installed binary to %q, %v", contents, err)
	}
}

func TestValidateInstallTargetRejectsDirectories(t *testing.T) {
	if _, err := validateInstallTarget(t.TempDir()); err == nil {
		t.Fatal("validateInstallTarget accepted a directory")
	}
}

func TestReplaceBinaryRejectsSymlinkTarget(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating symlinks may require elevated privileges on Windows")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	link := filepath.Join(dir, "casspeed")
	newBinary := filepath.Join(dir, "casspeed-new")
	if err := os.WriteFile(target, []byte("old"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(newBinary, []byte("new"), 0700); err != nil {
		t.Fatal(err)
	}
	service := NewService(&Config{BinaryPath: link})
	if err := service.replaceBinary(newBinary); err == nil {
		t.Fatal("replaceBinary accepted a symlink target")
	}
	contents, err := os.ReadFile(target)
	if err != nil || string(contents) != "old" {
		t.Fatalf("symlink target changed to %q, %v", contents, err)
	}
}

func TestFetchChecksumRejectsMissingOrMalformedEntries(t *testing.T) {
	for _, test := range []struct {
		name string
		body string
	}{
		{name: "missing asset", body: fmt.Sprintf("%064x  another-binary\n", 1)},
		{name: "malformed digest", body: "not-a-digest  casspeed-linux-amd64\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, test.body)
			}))
			defer server.Close()
			if _, err := fetchChecksum(context.Background(), server.URL, "casspeed-linux-amd64"); err == nil {
				t.Fatal("fetchChecksum accepted a missing or malformed manifest entry")
			}
		})
	}
}
