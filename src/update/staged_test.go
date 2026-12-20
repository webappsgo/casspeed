package update

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestMarkReadyWritesMatchingVersionMarker(t *testing.T) {
	dataDir := t.TempDir()
	if err := MarkReady(dataDir, "v2.3.4"); err != nil {
		t.Fatalf("MarkReady() error = %v", err)
	}
	path := filepath.Join(dataDir, "update", "v2.3.4.ready")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat readiness marker: %v", err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		t.Fatalf("readiness marker mode = %v, want regular 0600 file", info.Mode())
	}
	if err := validateReadyMarker(path, "v2.3.4"); err != nil {
		t.Fatalf("validateReadyMarker() error = %v", err)
	}
	if !IsReady(dataDir, "v2.3.4") || IsReady(dataDir, "v2.3.5") {
		t.Fatal("IsReady did not require a matching candidate readiness marker")
	}
	if err := validateReadyMarker(path, "v2.3.5"); err == nil {
		t.Fatal("validateReadyMarker() accepted a different version")
	}
}

func TestStagedVersionRequiresPrivateMetadataAndRegularBinary(t *testing.T) {
	dataDir := t.TempDir()
	stageDir := filepath.Join(dataDir, "update")
	if err := os.Mkdir(stageDir, 0700); err != nil {
		t.Fatal(err)
	}
	version, err := StagedVersion(dataDir, "casspeed")
	if err != nil || version != "" {
		t.Fatalf("missing staged version = %q, %v", version, err)
	}
	binaryPath := filepath.Join(stageDir, "casspeed.new")
	if err := os.WriteFile(binaryPath, []byte("candidate"), 0600); err != nil {
		t.Fatal(err)
	}
	metadata, err := json.Marshal(stageRecord{Tag: "v2.3.4", Version: "v2.3.4", StagedAt: time.Now().UTC()})
	if err != nil {
		t.Fatal(err)
	}
	metadataPath := binaryPath + ".json"
	if err := os.WriteFile(metadataPath, metadata, 0600); err != nil {
		t.Fatal(err)
	}
	version, err = StagedVersion(dataDir, "casspeed")
	if err != nil || version != "v2.3.4" {
		t.Fatalf("staged version = %q, %v", version, err)
	}
	if err := os.Chmod(metadataPath, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := StagedVersion(dataDir, "casspeed"); err == nil {
		t.Fatal("StagedVersion() accepted public metadata permissions")
	}
}

func TestMarkReadyRejectsPathLikeVersion(t *testing.T) {
	if err := MarkReady(t.TempDir(), "../v2.3.4"); err == nil {
		t.Fatal("MarkReady() accepted a path-like version")
	}
}

func TestStageUpdateRejectsInvalidInputsBeforeWriting(t *testing.T) {
	dataDir := t.TempDir()
	service := NewService(&Config{RepoOwner: "webappsgo", RepoName: "casspeed"})
	valid := &Release{TagName: "v2.3.4", Version: "v2.3.4", DownloadURL: "https://updates.example/casspeed", ChecksumURL: "https://updates.example/checksums"}
	tests := []struct {
		name    string
		service *Service
		release *Release
		dataDir string
	}{
		{name: "nil release", service: service, dataDir: dataDir},
		{name: "missing version", service: service, release: &Release{TagName: "v2.3.4", DownloadURL: valid.DownloadURL, ChecksumURL: valid.ChecksumURL}, dataDir: dataDir},
		{name: "missing service config", release: valid, dataDir: dataDir},
		{name: "missing data directory", service: service, release: valid},
		{name: "non-HTTPS binary URL", service: service, release: &Release{TagName: valid.TagName, Version: valid.Version, DownloadURL: "http://updates.example/casspeed", ChecksumURL: valid.ChecksumURL}, dataDir: dataDir},
		{name: "non-HTTPS checksum URL", service: service, release: &Release{TagName: valid.TagName, Version: valid.Version, DownloadURL: valid.DownloadURL, ChecksumURL: "http://updates.example/checksums"}, dataDir: dataDir},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := test.service.StageUpdate(context.Background(), test.release, test.dataDir); err == nil {
				t.Fatal("StageUpdate() accepted invalid input")
			}
		})
	}
	if entries, err := os.ReadDir(dataDir); err != nil || len(entries) != 0 {
		t.Fatalf("invalid stage requests changed the data directory: entries=%v, err=%v", entries, err)
	}
}

func TestProcessStartupHandlesMissingAndUnsafeStageState(t *testing.T) {
	dataDir := t.TempDir()
	service := NewService(&Config{RepoOwner: "webappsgo", RepoName: "casspeed", BinaryPath: os.Args[0]})
	result, err := service.ProcessStartup(context.Background(), dataDir, os.Geteuid(), true)
	if err != nil || result == nil || result.Event != "" {
		t.Fatalf("startup without a pending update = %#v, %v", result, err)
	}

	stageDir := filepath.Join(dataDir, "update")
	if err := os.Mkdir(stageDir, 0700); err != nil {
		t.Fatal(err)
	}
	stagePath := filepath.Join(stageDir, "casspeed.new")
	if err := os.WriteFile(stagePath, []byte("untrusted candidate"), 0600); err != nil {
		t.Fatal(err)
	}
	result, err = service.ProcessStartup(context.Background(), dataDir, -1, true)
	if err != nil || result == nil || result.Event != "update.failed" || result.FailureStage != "service_identity" {
		t.Fatalf("startup with unavailable service identity = %#v, %v", result, err)
	}
	if _, err := os.Lstat(stagePath); !os.IsNotExist(err) {
		t.Fatalf("untrusted staged binary was not removed: %v", err)
	}
}

func TestProcessStartupFinalizesReadyUpdate(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	stageDir := filepath.Join(dataDir, "update")
	if err := os.MkdirAll(stageDir, 0700); err != nil {
		t.Fatal(err)
	}
	installPath := filepath.Join(root, "casspeed")
	if err := os.WriteFile(installPath, []byte("updated binary"), 0700); err != nil {
		t.Fatal(err)
	}
	pending := pendingRecord{PreviousVersion: "v2.3.3", AttemptedVersion: "v2.3.4", InstallPath: installPath}
	writePendingRecord(t, installPath, pending)
	if err := MarkReady(dataDir, pending.AttemptedVersion); err != nil {
		t.Fatal(err)
	}
	service := NewService(&Config{RepoName: "casspeed", CurrentVer: pending.AttemptedVersion, BinaryPath: installPath})
	result, err := service.ProcessStartup(context.Background(), dataDir, os.Geteuid(), true)
	if err != nil || result == nil || result.Event != "update.installed" || result.AttemptedVersion != pending.AttemptedVersion {
		t.Fatalf("ready update startup = %#v, %v", result, err)
	}
	for _, path := range []string{installPath + ".update-pending.json", filepath.Join(stageDir, pending.AttemptedVersion+".ready")} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Errorf("finalized update left %q behind: %v", path, err)
		}
	}
}

func TestProcessStartupRollsBackUpdateWithoutReadiness(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	stageDir := filepath.Join(dataDir, "update")
	if err := os.MkdirAll(stageDir, 0700); err != nil {
		t.Fatal(err)
	}
	installPath := filepath.Join(root, "casspeed")
	previousPath := installPath + ".previous"
	if err := os.WriteFile(installPath, []byte("candidate binary"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(previousPath, []byte("previous binary"), 0700); err != nil {
		t.Fatal(err)
	}
	pending := pendingRecord{PreviousVersion: "v2.3.3", AttemptedVersion: "v2.3.4", InstallPath: installPath}
	writePendingRecord(t, installPath, pending)
	t.Setenv(updateAttemptEnvName("casspeed"), "")
	service := NewService(&Config{RepoName: "casspeed", CurrentVer: pending.AttemptedVersion, BinaryPath: installPath})
	result, err := service.ProcessStartup(context.Background(), dataDir, os.Geteuid(), true)
	if err != nil || result == nil || result.Event != "update.rolled_back" || result.FailureStage != "readiness" {
		t.Fatalf("unready update startup = %#v, %v", result, err)
	}
	installed, err := os.ReadFile(installPath)
	if err != nil || string(installed) != "previous binary" {
		t.Fatalf("restored installed binary = %q, %v", installed, err)
	}
	if !VersionPreviouslyFailed(dataDir, pending.AttemptedVersion) {
		t.Fatal("rolled back release was not marked as failed")
	}
}

func TestProcessStartupRejectsUnsafeStageDirectory(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(dataDir, "update")); err != nil {
		t.Fatal(err)
	}
	service := NewService(&Config{RepoName: "casspeed", BinaryPath: os.Args[0]})
	result, err := service.ProcessStartup(context.Background(), dataDir, os.Geteuid(), true)
	if err != nil || result == nil || result.Event != "update.failed" || result.FailureStage != "stage_directory" {
		t.Fatalf("unsafe update directory startup = %#v, %v", result, err)
	}
}

func writePendingRecord(t *testing.T, installPath string, pending pendingRecord) {
	t.Helper()
	encoded, err := json.Marshal(pending)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(installPath+".update-pending.json", append(encoded, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestUpdateFailureMarkersAndAttemptEnvironment(t *testing.T) {
	dataDir := t.TempDir()
	if VersionPreviouslyFailed(dataDir, "v2.3.4") || VersionPreviouslyFailed(dataDir, "../v2.3.4") {
		t.Fatal("missing or invalid failure marker was reported")
	}
	if err := MarkVersionFailed(dataDir, "v2.3.4"); err != nil {
		t.Fatal(err)
	}
	if !VersionPreviouslyFailed(dataDir, "v2.3.4") {
		t.Fatal("valid failure marker was not reported")
	}
	if err := MarkVersionFailed(dataDir, "../v2.3.5"); err == nil {
		t.Fatal("path-like failed version was accepted")
	}
	t.Setenv(updateAttemptEnvName("casspeed"), "v2.3.4")
	if got := AttemptedVersion("casspeed"); got != "v2.3.4" {
		t.Fatalf("AttemptedVersion() = %q, want v2.3.4", got)
	}
	if got := AttemptedVersion(" "); got != "" {
		t.Fatalf("AttemptedVersion() for an unset project = %q", got)
	}
}

func TestValidateReleaseAssetURLRequiresVerifiedHTTPS(t *testing.T) {
	tests := []struct {
		name string
		url  string
		want bool
	}{
		{name: "valid", url: "https://updates.example/casspeed"},
		{name: "relative", url: "/casspeed", want: true},
		{name: "HTTP", url: "http://updates.example/casspeed", want: true},
		{name: "credentials", url: "https://user:password@updates.example/casspeed", want: true},
		{name: "malformed", url: "https://%zz", want: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := validateReleaseAssetURL(test.url)
			if (err != nil) != test.want {
				t.Fatalf("validateReleaseAssetURL(%q) error = %v, want error %t", test.url, err, test.want)
			}
		})
	}
}
