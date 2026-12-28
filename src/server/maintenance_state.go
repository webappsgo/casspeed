package server

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"
)

type maintenanceEpisode struct {
	EpisodeID string    `json:"episode_id"`
	Reason    string    `json:"reason"`
	Since     time.Time `json:"since"`
	Phase     string    `json:"phase"`
	Cause     string    `json:"cause,omitempty"`
}

func maintenanceStatePath(dataDir string) string {
	return filepath.Join(dataDir, "maintenance-state.json")
}

func readMaintenanceEpisode(dataDir string) (maintenanceEpisode, error) {
	var episode maintenanceEpisode
	contents, err := os.ReadFile(maintenanceStatePath(dataDir))
	if err != nil {
		return episode, err
	}
	if err := json.Unmarshal(contents, &episode); err != nil {
		return episode, fmt.Errorf("decode maintenance state: %w", err)
	}
	id, err := uuid.Parse(episode.EpisodeID)
	if err != nil || id.Version() != uuid.Version(7) || episode.Reason == "" || episode.Since.IsZero() || !validMaintenanceEpisodePhase(episode) {
		return maintenanceEpisode{}, errors.New("maintenance state is invalid")
	}
	return episode, nil
}

func validMaintenanceEpisodePhase(episode maintenanceEpisode) bool {
	switch episode.Phase {
	case "open":
		return episode.Cause == ""
	case "notification_suppressed", "notification_attempted":
		return episode.Cause == "self_healing" || episode.Cause == "operator_restart"
	default:
		return false
	}
}

func restoreMaintenanceEpisode(server *Server, operatorRestart bool) error {
	episode, err := readMaintenanceEpisode(server.DataDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if episode.Phase != "open" {
		return removeMaintenanceEpisode(server.DataDir)
	}
	server.maintenanceEpisodeID = episode.EpisodeID
	server.maintenanceEpisodePhase = episode.Phase
	server.maintenanceReason = episode.Reason
	server.maintenanceSince = episode.Since.UTC()
	if operatorRestart {
		server.maintenanceRecoveryCause = "operator_restart"
	}
	server.maintenanceEntryRecorded = true
	return nil
}

func writeMaintenanceEpisode(dataDir string, episode maintenanceEpisode) error {
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		return fmt.Errorf("create maintenance state directory: %w", err)
	}
	contents, err := json.Marshal(episode)
	if err != nil {
		return fmt.Errorf("encode maintenance state: %w", err)
	}
	file, err := os.CreateTemp(dataDir, ".maintenance-state-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary maintenance state: %w", err)
	}
	tempPath := file.Name()
	defer os.Remove(tempPath)
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return fmt.Errorf("set maintenance state permissions: %w", err)
	}
	if _, err := file.Write(contents); err != nil {
		_ = file.Close()
		return fmt.Errorf("write maintenance state: %w", err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return fmt.Errorf("sync maintenance state: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close maintenance state: %w", err)
	}
	if err := os.Rename(tempPath, maintenanceStatePath(dataDir)); err != nil {
		return fmt.Errorf("publish maintenance state: %w", err)
	}
	directory, err := os.Open(dataDir)
	if err != nil {
		return fmt.Errorf("open maintenance state directory: %w", err)
	}
	defer directory.Close()
	if err := directory.Sync(); err != nil {
		return fmt.Errorf("sync maintenance state directory: %w", err)
	}
	return nil
}

func removeMaintenanceEpisode(dataDir string) error {
	path := maintenanceStatePath(dataDir)
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove maintenance state: %w", err)
	}
	directory, err := os.Open(dataDir)
	if err != nil {
		return fmt.Errorf("open maintenance state directory: %w", err)
	}
	defer directory.Close()
	if err := directory.Sync(); err != nil {
		return fmt.Errorf("sync maintenance state removal: %w", err)
	}
	return nil
}

func maintenanceExitRecorded(logDir, filename, episodeID string) (bool, error) {
	if filepath.Base(filename) != filename || filename == "." || filename == string(filepath.Separator) {
		return false, errors.New("audit filename is not a basename")
	}
	paths := []string{filepath.Join(logDir, filename)}
	archives, err := filepath.Glob(filepath.Join(logDir, filename+".*"))
	if err != nil {
		return false, fmt.Errorf("list retained audit files: %w", err)
	}
	paths = append(paths, archives...)
	for _, path := range paths {
		info, err := os.Stat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return false, fmt.Errorf("stat audit file: %w", err)
		}
		if !info.Mode().IsRegular() {
			continue
		}
		file, err := os.Open(path)
		if err != nil {
			return false, fmt.Errorf("open audit file: %w", err)
		}
		var reader io.Reader = file
		var compressed *gzip.Reader
		if strings.HasSuffix(path, ".gz") {
			compressed, err = gzip.NewReader(file)
			if err != nil {
				_ = file.Close()
				return false, fmt.Errorf("read compressed audit file: %w", err)
			}
			reader = compressed
		}
		scanner := bufio.NewScanner(reader)
		for scanner.Scan() {
			var entry struct {
				Event   string         `json:"event"`
				Details map[string]any `json:"details"`
			}
			if json.Unmarshal(scanner.Bytes(), &entry) == nil && entry.Event == "server.maintenance_exited" && entry.Details["episode_id"] == episodeID {
				if compressed != nil {
					_ = compressed.Close()
				}
				_ = file.Close()
				return true, nil
			}
		}
		scanErr := scanner.Err()
		if compressed != nil {
			_ = compressed.Close()
		}
		closeErr := file.Close()
		if scanErr != nil {
			return false, fmt.Errorf("scan audit file: %w", scanErr)
		}
		if closeErr != nil {
			return false, fmt.Errorf("close audit file: %w", closeErr)
		}
	}
	return false, nil
}
