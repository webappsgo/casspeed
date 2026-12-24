package securitydata

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// NVDUpdater downloads verified NVD JSON feeds and atomically updates the index.
type NVDUpdater struct {
	Directory   string
	Source      string
	Client      *http.Client
	PageTimeout time.Duration
	FirstYear   int
	Now         func() time.Time
	Wait        func(context.Context, time.Duration) error
	Warnf       func(string, ...any)
}

// IsRetryable reports whether an NVD failure can succeed on another attempt.
func IsRetryable(err error) bool {
	var failure *nvdFeedFailure
	if errors.As(err, &failure) {
		return failure.retryable
	}
	return false
}

// Update downloads complete NVD feeds before replacing the last-known-good data.
func (updater *NVDUpdater) Update(ctx context.Context) error {
	err := updateNVDFeeds(ctx, updater)
	if strings.TrimSpace(updater.Directory) == "" {
		return err
	}
	errorPath := filepath.Join(updater.Directory, ".last_error")
	if err != nil {
		kind := "transient"
		var failure *nvdFeedFailure
		if errors.As(err, &failure) && (failure.kind == "gone" || failure.kind == "configuration") {
			kind = failure.kind
		}
		if writeErr := writeNVDAtomic(errorPath, []byte(kind+"\n")); writeErr != nil {
			return errors.Join(err, fmt.Errorf("record NVD failure state: %w", writeErr))
		}
		return err
	}
	if removeErr := os.Remove(errorPath); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
		return fmt.Errorf("clear NVD failure state: %w", removeErr)
	}
	return nil
}

func (updater *NVDUpdater) wait(ctx context.Context, duration time.Duration) error {
	if updater.Wait != nil {
		return updater.Wait(ctx, duration)
	}
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func readNVDRecords(path string) (map[string]json.RawMessage, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var values []json.RawMessage
	if err := json.Unmarshal(data, &values); err != nil {
		return nil, err
	}
	records := make(map[string]json.RawMessage, len(values))
	for _, raw := range values {
		var cve struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(raw, &cve); err != nil || strings.TrimSpace(cve.ID) == "" {
			return nil, errors.New("existing NVD data contains an invalid CVE record")
		}
		records[cve.ID] = append(json.RawMessage(nil), raw...)
	}
	return records, nil
}

func readNVDMarker(path string) (time.Time, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return time.Time{}, err
	}
	value, err := time.Parse(time.RFC3339, strings.TrimSpace(string(data)))
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid RFC 3339 timestamp: %w", err)
	}
	return value.UTC(), nil
}

func writeNVDRecordsAtomic(path string, records map[string]json.RawMessage) error {
	ids := make([]string, 0, len(records))
	for id := range records {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	values := make([]json.RawMessage, 0, len(ids))
	for _, id := range ids {
		if !json.Valid(records[id]) {
			return fmt.Errorf("CVE %s contains invalid JSON", id)
		}
		values = append(values, records[id])
	}
	data, err := json.Marshal(values)
	if err != nil {
		return err
	}
	return writeNVDAtomic(path, data)
}

func writeNVDMarkerAtomic(path string, updated time.Time) error {
	return writeNVDAtomic(path, []byte(updated.UTC().Format(time.RFC3339)+"\n"))
}

func writeNVDAtomic(path string, data []byte) error {
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0700); err != nil {
		return err
	}
	if err := os.Chmod(directory, 0700); err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".nvd-*.tmp")
	if err != nil {
		return err
	}
	temporary := file.Name()
	defer func() { _ = os.Remove(temporary) }()
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return err
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(temporary, path)
}
