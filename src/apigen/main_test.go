package main

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestGenerateWritesBothAPIContracts(t *testing.T) {
	output := t.TempDir()
	if err := generate(output); err != nil {
		t.Fatalf("generate() error = %v", err)
	}
	for _, name := range []string{"src/swagger/openapi.json", "src/graphql/schema.graphql"} {
		path := filepath.Join(output, name)
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat %s: %v", name, err)
		}
		if !info.Mode().IsRegular() || info.Mode().Perm() != 0644 {
			t.Errorf("generated %s mode = %v, want regular 0644 file", name, info.Mode())
		}
		content, err := os.ReadFile(path)
		if err != nil || len(content) == 0 || content[len(content)-1] != '\n' {
			t.Errorf("generated %s is empty or lacks a final newline: %v", name, err)
		}
	}
}

func TestGenerateRejectsFileAsOutputRoot(t *testing.T) {
	root := filepath.Join(t.TempDir(), "output")
	if err := os.WriteFile(root, []byte("file"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := generate(root); err == nil {
		t.Fatal("generate() accepted a regular file as its output root")
	}
}

func TestSnapshotCandidateUsesPrivateRunDirectoryAndCleanup(t *testing.T) {
	projectTemp := t.TempDir()
	candidate, cleanup, err := newSnapshotCandidate(projectTemp)
	if err != nil {
		t.Fatalf("newSnapshotCandidate() error = %v", err)
	}
	if filepath.Base(candidate) != "generated-api" || filepath.Base(filepath.Dir(candidate)) == "" {
		t.Fatalf("candidate path = %q", candidate)
	}
	info, err := os.Stat(candidate)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		t.Fatalf("candidate directory = %v, %v", info, err)
	}
	runDirectory := filepath.Dir(candidate)
	cleanup()
	if _, err := os.Lstat(runDirectory); !os.IsNotExist(err) {
		t.Fatalf("cleanup left run directory behind: %v", err)
	}
}

func TestCheckSnapshotsRequiresTempAndMatchesRepositorySnapshots(t *testing.T) {
	t.Setenv("PROJECT_TMP_DIR", "")
	if err := checkSnapshots(); err == nil {
		t.Fatal("checkSnapshots() accepted a missing project temp directory")
	}
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("resolve test source path")
	}
	projectRoot := filepath.Clean(filepath.Join(filepath.Dir(source), "../.."))
	previousDirectory, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(projectRoot); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chdir(previousDirectory); err != nil {
			t.Errorf("restore working directory: %v", err)
		}
	})
	projectTemp := t.TempDir()
	t.Setenv("PROJECT_TMP_DIR", projectTemp)
	if err := checkSnapshots(); err != nil {
		t.Fatalf("checkSnapshots() rejected current generated snapshots: %v", err)
	}
	runsDirectory := filepath.Join(projectTemp, "runs")
	entries, err := os.ReadDir(runsDirectory)
	if err != nil || len(entries) != 0 {
		t.Fatalf("snapshot check did not clean its run directory: entries=%v, err=%v", entries, err)
	}
}

func TestNewSnapshotCandidateRejectsInvalidTempRoot(t *testing.T) {
	root := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(root, []byte("file"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, cleanup, err := newSnapshotCandidate(root); err == nil {
		cleanup()
		t.Fatal("newSnapshotCandidate() accepted a regular file as its temp root")
	}
}
