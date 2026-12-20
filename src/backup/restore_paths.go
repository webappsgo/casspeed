package backup

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// RestoreBackupToPaths verifies and stages every archived root before replacing
// any live path. A failed install restores all roots already moved aside.
func (s *Service) RestoreBackupToPaths(backupFile, password string, destinations map[string]string) error {
	if len(destinations) == 0 {
		return errors.New("restore requires at least one destination")
	}
	workspace, err := newTempWorkspace("casspeed-restore-paths-")
	if err != nil {
		return fmt.Errorf("creating restore workspace: %w", err)
	}
	defer func() { _ = os.RemoveAll(workspace) }()

	archive, err := s.readArchiveFile(backupFile)
	if err != nil {
		return fmt.Errorf("reading backup: %w", err)
	}
	if strings.HasSuffix(backupFile, ".enc") {
		archive, err = s.decryptBytesWithPassword(archive, password)
		if err != nil {
			return fmt.Errorf("decrypting backup: %w", err)
		}
	}
	verified := filepath.Join(workspace, "verified")
	if err := os.Mkdir(verified, 0700); err != nil {
		return err
	}
	if err := s.extractArchiveReader(bytes.NewReader(archive), verified); err != nil {
		return fmt.Errorf("extracting backup: %w", err)
	}
	if err := verifyManifest(verified); err != nil {
		return fmt.Errorf("verifying backup: %w", err)
	}
	manifestBody, err := os.ReadFile(filepath.Join(verified, "manifest.json"))
	if err != nil {
		return err
	}
	var manifest backupManifest
	if err := json.Unmarshal(manifestBody, &manifest); err != nil {
		return fmt.Errorf("reading backup manifest: %w", err)
	}
	if manifest.Type == "incremental" {
		archive, err = s.expandIncrementalBackup(backupFile, archive, manifest, workspace, password)
		if err != nil {
			return err
		}
		verified = filepath.Join(workspace, "expanded")
		if err := os.Mkdir(verified, 0700); err != nil {
			return err
		}
		if err := s.extractArchiveReader(bytes.NewReader(archive), verified); err != nil {
			return fmt.Errorf("extracting expanded backup: %w", err)
		}
		if err := verifyManifest(verified); err != nil {
			return fmt.Errorf("verifying expanded backup: %w", err)
		}
	}

	type replacement struct {
		name, destination, stage, previous string
		oldMoved, installed                bool
	}
	replacements := make([]replacement, 0, len(destinations))
	defer func() {
		for _, item := range replacements {
			_ = os.RemoveAll(item.stage)
		}
	}()
	names := make([]string, 0, len(destinations))
	for name := range destinations {
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool {
		left, _ := filepath.Abs(destinations[names[i]])
		right, _ := filepath.Abs(destinations[names[j]])
		return len(left) < len(right)
	})
	for _, name := range names {
		destination := destinations[name]
		if name == "" || !filepath.IsLocal(name) || filepath.Clean(name) != name || strings.Contains(name, "\\") {
			return fmt.Errorf("invalid restore root %q", name)
		}
		source := filepath.Join(verified, name)
		info, err := os.Lstat(source)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("restore root %q is not a directory", name)
		}
		absolute, err := filepath.Abs(destination)
		if err != nil {
			return fmt.Errorf("resolving restore destination %q: %w", name, err)
		}
		parent := filepath.Dir(absolute)
		nested := false
		for i := range replacements {
			ancestor := &replacements[i]
			relative, err := filepath.Rel(ancestor.destination, absolute)
			if err != nil || relative == "." || !filepath.IsLocal(relative) {
				continue
			}
			if err := copySnapshotTree(source, filepath.Join(ancestor.stage, relative), nil); err != nil {
				return fmt.Errorf("staging nested restore root %q: %w", name, err)
			}
			nested = true
			break
		}
		if nested {
			continue
		}
		if err := os.MkdirAll(parent, 0700); err != nil {
			return fmt.Errorf("creating restore destination parent: %w", err)
		}
		stage, err := os.MkdirTemp(parent, ".casspeed-restore-stage-")
		if err != nil {
			return fmt.Errorf("creating restore stage: %w", err)
		}
		if err := os.Remove(stage); err != nil {
			_ = os.RemoveAll(stage)
			return err
		}
		if err := copySnapshotTree(source, stage, nil); err != nil {
			_ = os.RemoveAll(stage)
			return fmt.Errorf("staging restore root %q: %w", name, err)
		}
		replacements = append(replacements, replacement{name: name, destination: absolute, stage: stage})
	}
	if len(replacements) == 0 {
		return errors.New("backup contains none of the requested restore roots")
	}
	rollback := func() error {
		var rollbackErr error
		for i := len(replacements) - 1; i >= 0; i-- {
			item := &replacements[i]
			if item.installed {
				rollbackErr = errors.Join(rollbackErr, os.RemoveAll(item.destination))
			}
			if item.oldMoved {
				rollbackErr = errors.Join(rollbackErr, os.Rename(item.previous, item.destination))
			}
		}
		return rollbackErr
	}
	for i := range replacements {
		item := &replacements[i]
		if _, err := os.Lstat(item.destination); err == nil {
			item.previous = item.destination + ".casspeed-restore-previous"
			if _, err := os.Lstat(item.previous); err == nil {
				return errors.Join(fmt.Errorf("restore rollback path already exists for %q", item.name), rollback())
			} else if !errors.Is(err, os.ErrNotExist) {
				return errors.Join(fmt.Errorf("checking restore rollback path for %q: %w", item.name, err), rollback())
			}
			if err := os.Rename(item.destination, item.previous); err != nil {
				return errors.Join(fmt.Errorf("preserving current restore root %q: %w", item.name, err), rollback())
			}
			item.oldMoved = true
		} else if !errors.Is(err, os.ErrNotExist) {
			return errors.Join(fmt.Errorf("checking current restore root %q: %w", item.name, err), rollback())
		}
		if err := os.Rename(item.stage, item.destination); err != nil {
			return errors.Join(fmt.Errorf("installing restore root %q: %w", item.name, err), rollback())
		}
		item.installed = true
	}
	for _, item := range replacements {
		if item.oldMoved {
			if err := os.RemoveAll(item.previous); err != nil {
				return fmt.Errorf("removing replaced restore root %q: %w", item.name, err)
			}
		}
	}
	return nil
}
