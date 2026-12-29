package server

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestFinishRemotePGPRestoreKeepsLiveFilesAndReportsArchivedFiles(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	securityDir := filepath.Join(configDir, "security")
	dataDir := filepath.Join(root, "data")
	if err := os.MkdirAll(securityDir, 0700); err != nil {
		t.Fatal(err)
	}
	server := &Server{ConfigPath: filepath.Join(configDir, "server.yml"), DataDir: dataDir}
	preserved := map[string]backupRestoreFile{
		"pgp.priv.asc.enc": {data: []byte("live private"), mode: 0600},
		"pgp.pub.asc":      {data: []byte("live public"), mode: 0600},
		"keyservers.state": {data: []byte("live state"), mode: 0600},
	}
	skipped := map[string][]byte{
		"pgp.priv.asc.enc": []byte("archived private"),
		"pgp.pub.asc":      []byte("archived public"),
	}
	report, err := server.finishRemotePGPRestore(preserved, skipped)
	if err != nil {
		t.Fatal(err)
	}
	if report.directory == "" || len(report.files) != 2 {
		t.Fatalf("restore report = %#v", report)
	}
	for name, expected := range map[string][]byte{"pgp.priv.asc.enc": []byte("live private"), "pgp.pub.asc": []byte("live public"), "keyservers.state": []byte("live state")} {
		content, err := os.ReadFile(filepath.Join(securityDir, name))
		if err != nil || !bytes.Equal(content, expected) {
			t.Fatalf("live file %s = %q, %v", name, content, err)
		}
	}
	skippedDir := filepath.Join(dataDir, filepath.FromSlash(report.directory))
	info, err := os.Stat(skippedDir)
	if err != nil || info.Mode().Perm() != 0700 {
		t.Fatalf("skipped directory mode = %v, %v", info, err)
	}
	for name, expected := range skipped {
		content, err := os.ReadFile(filepath.Join(skippedDir, name))
		if err != nil || !bytes.Equal(content, expected) {
			t.Fatalf("skipped file %s = %q, %v", name, content, err)
		}
		fileInfo, err := os.Stat(filepath.Join(skippedDir, name))
		if err != nil || fileInfo.Mode().Perm() != 0600 {
			t.Fatalf("skipped file %s mode = %v, %v", name, fileInfo, err)
		}
	}
}

func TestFinishRemotePGPRestoreRemovesArchiveFilesWhenNoLiveFilesExist(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	securityDir := filepath.Join(configDir, "security")
	if err := os.MkdirAll(securityDir, 0700); err != nil {
		t.Fatal(err)
	}
	for name := range map[string]bool{"pgp.priv.asc.enc": true, "pgp.pub.asc": true, "keyservers.state": true} {
		if err := os.WriteFile(filepath.Join(securityDir, name), []byte("archive"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	server := &Server{ConfigPath: filepath.Join(configDir, "server.yml"), DataDir: filepath.Join(root, "data")}
	report, err := server.finishRemotePGPRestore(nil, nil)
	if err != nil || report.directory != "" || len(report.files) != 0 {
		t.Fatalf("empty skipped restore report = %#v, %v", report, err)
	}
	for _, name := range []string{"pgp.priv.asc.enc", "pgp.pub.asc", "keyservers.state"} {
		if _, err := os.Lstat(filepath.Join(securityDir, name)); !os.IsNotExist(err) {
			t.Fatalf("archive file %s remains active: %v", name, err)
		}
	}
}
