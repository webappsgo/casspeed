package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/casapps/casspeed/src/client/tui"
)

type clientTUIDraftStore struct {
	path string
}

func newClientTUIDraftStore(configPath string) tui.DraftStore {
	return clientTUIDraftStore{path: filepath.Join(filepath.Dir(configPath), "draft", "tui.json")}
}

func (s clientTUIDraftStore) Load() (tui.Draft, error) {
	var draft tui.Draft
	info, err := os.Lstat(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return draft, nil
	}
	if err != nil {
		return draft, fmt.Errorf("inspect TUI draft: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return draft, errors.New("TUI draft must be a regular file")
	}
	if err := validatePrivatePath(s.path, info); err != nil {
		return draft, fmt.Errorf("TUI draft has unsafe permissions: %w", err)
	}
	file, err := os.Open(s.path)
	if err != nil {
		return draft, fmt.Errorf("open TUI draft: %w", err)
	}
	defer func() { _ = file.Close() }()
	if err := json.NewDecoder(io.LimitReader(file, 1<<20)).Decode(&draft); err != nil {
		return draft, fmt.Errorf("decode TUI draft: %w", err)
	}
	return draft, nil
}

func (s clientTUIDraftStore) Save(draft tui.Draft) error {
	directory := filepath.Dir(s.path)
	if err := os.MkdirAll(directory, 0700); err != nil {
		return fmt.Errorf("create TUI draft directory: %w", err)
	}
	if err := securePrivatePath(directory, true); err != nil {
		return fmt.Errorf("secure TUI draft directory: %w", err)
	}
	encoded, err := json.Marshal(draft)
	if err != nil {
		return fmt.Errorf("encode TUI draft: %w", err)
	}
	temporary, err := os.CreateTemp(directory, ".tui-draft-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary TUI draft: %w", err)
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("secure temporary TUI draft: %w", err)
	}
	if _, err := temporary.Write(append(encoded, '\n')); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("write temporary TUI draft: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("sync temporary TUI draft: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close temporary TUI draft: %w", err)
	}
	if err := replacePrivateFile(temporaryPath, s.path); err != nil {
		return fmt.Errorf("install TUI draft: %w", err)
	}
	return securePrivatePath(s.path, false)
}

func (s clientTUIDraftStore) Clear() error {
	if err := os.Remove(s.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove TUI draft: %w", err)
	}
	return nil
}
