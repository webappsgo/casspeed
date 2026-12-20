package securitydata

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	defaultNVDSource   = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	nvdPageSize        = 2000
	nvdPageReadTimeout = 5 * time.Minute
	nvdWindowSize      = 120 * 24 * time.Hour
	nvdMaximumBodySize = 64 << 20
)

type retryableError struct{ error }

func (err retryableError) Unwrap() error { return err.error }

// IsRetryable reports whether an NVD failure can succeed on another attempt.
func IsRetryable(err error) bool {
	var retryable retryableError
	return errors.As(err, &retryable)
}

// NVDUpdater atomically downloads and merges the NVD CVE feed.
type NVDUpdater struct {
	Directory   string
	Source      string
	APIKey      string
	Client      *http.Client
	PageTimeout time.Duration
	Now         func() time.Time
	Wait        func(context.Context, time.Duration) error
}

type nvdEnvelope struct {
	ResultsPerPage  int               `json:"resultsPerPage"`
	StartIndex      int               `json:"startIndex"`
	TotalResults    int               `json:"totalResults"`
	Vulnerabilities []json.RawMessage `json:"vulnerabilities"`
}

// Update downloads complete full or incremental date windows before replacing
// the last-known-good JSON data and its freshness marker.
func (updater *NVDUpdater) Update(ctx context.Context) error {
	if strings.TrimSpace(updater.Directory) == "" {
		return errors.New("NVD data directory is required")
	}
	source := strings.TrimSpace(updater.Source)
	if source == "" {
		source = defaultNVDSource
	}
	parsedSource, err := url.Parse(source)
	if err != nil || parsedSource.Scheme != "https" || parsedSource.Host == "" {
		return errors.New("NVD source must be an HTTPS URL")
	}
	client := updater.Client
	if client == nil {
		client = http.DefaultClient
	}
	timeout := updater.PageTimeout
	if timeout <= 0 {
		timeout = nvdPageReadTimeout
	}
	now := time.Now
	if updater.Now != nil {
		now = updater.Now
	}
	finishedAt := now().UTC()
	hasRequested := false
	path := filepath.Join(updater.Directory, "nvd.json")
	markerPath := filepath.Join(updater.Directory, ".last_updated")
	records, err := readNVDRecords(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read existing NVD data: %w", err)
	}
	lastUpdated, markerErr := readNVDMarker(markerPath)
	if markerErr != nil && !errors.Is(markerErr, os.ErrNotExist) {
		return fmt.Errorf("read NVD freshness marker: %w", markerErr)
	}
	if markerErr != nil || records == nil {
		records = make(map[string]json.RawMessage)
		if err := updater.downloadWindow(ctx, client, parsedSource, timeout, records, nil, &hasRequested); err != nil {
			return err
		}
	} else if lastUpdated.Before(finishedAt) {
		start := lastUpdated
		for start.Before(finishedAt) {
			end := start.Add(nvdWindowSize)
			if end.After(finishedAt) {
				end = finishedAt
			}
			if err := updater.downloadWindow(ctx, client, parsedSource, timeout, records, &nvdDateWindow{start: start, end: end}, &hasRequested); err != nil {
				return err
			}
			start = end
		}
	}
	if len(records) == 0 {
		return errors.New("NVD update produced no CVE records")
	}
	if err := writeNVDRecordsAtomic(path, records); err != nil {
		return fmt.Errorf("replace NVD data: %w", err)
	}
	if err := writeNVDMarkerAtomic(markerPath, finishedAt); err != nil {
		return fmt.Errorf("write NVD freshness marker: %w", err)
	}
	return nil
}

type nvdDateWindow struct {
	start time.Time
	end   time.Time
}

func (updater *NVDUpdater) downloadWindow(ctx context.Context, client *http.Client, source *url.URL, timeout time.Duration, records map[string]json.RawMessage, window *nvdDateWindow, hasRequested *bool) error {
	total := -1
	for startIndex := 0; total < 0 || startIndex < total; {
		if *hasRequested {
			if err := updater.wait(ctx, updater.requestInterval()); err != nil {
				return err
			}
		}
		*hasRequested = true
		query := source.Query()
		query.Set("resultsPerPage", strconv.Itoa(nvdPageSize))
		query.Set("startIndex", strconv.Itoa(startIndex))
		if window != nil {
			query.Set("lastModStartDate", window.start.UTC().Format(time.RFC3339))
			query.Set("lastModEndDate", window.end.UTC().Format(time.RFC3339))
		}
		pageURL := *source
		pageURL.RawQuery = query.Encode()
		page, err := updater.fetchPage(ctx, client, pageURL.String(), timeout)
		if err != nil {
			return err
		}
		if page.StartIndex != startIndex || page.ResultsPerPage < len(page.Vulnerabilities) || page.TotalResults < 0 {
			return fmt.Errorf("NVD page at startIndex %d has inconsistent pagination metadata", startIndex)
		}
		if total < 0 {
			total = page.TotalResults
		} else if page.TotalResults != total {
			return retryableError{fmt.Errorf("NVD pagination changed from %d to %d results", total, page.TotalResults)}
		}
		for _, raw := range page.Vulnerabilities {
			var cve struct {
				CVE json.RawMessage `json:"cve"`
			}
			if err := json.Unmarshal(raw, &cve); err != nil || len(cve.CVE) == 0 {
				return fmt.Errorf("NVD page contains a CVE without a valid id")
			}
			var record struct {
				ID string `json:"id"`
			}
			if err := json.Unmarshal(cve.CVE, &record); err != nil || strings.TrimSpace(record.ID) == "" {
				return fmt.Errorf("NVD page contains a CVE without a valid id")
			}
			records[record.ID] = append(json.RawMessage(nil), cve.CVE...)
		}
		if len(page.Vulnerabilities) == 0 && startIndex < total {
			return fmt.Errorf("NVD pagination stopped at %d of %d results", startIndex, total)
		}
		startIndex += len(page.Vulnerabilities)
	}
	return nil
}

func (updater *NVDUpdater) fetchPage(parent context.Context, client *http.Client, address string, timeout time.Duration) (nvdEnvelope, error) {
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nvdEnvelope{}, fmt.Errorf("create NVD request: %w", err)
	}
	request.Header.Set("Accept", "application/json")
	if updater.APIKey != "" {
		request.Header.Set("apiKey", updater.APIKey)
	}
	response, err := client.Do(request)
	if err != nil {
		return nvdEnvelope{}, retryableError{fmt.Errorf("NVD page request: %w", err)}
	}
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(response.Body, nvdMaximumBodySize+1))
	if err != nil {
		return nvdEnvelope{}, retryableError{fmt.Errorf("read NVD page body: %w", err)}
	}
	if int64(len(body)) > nvdMaximumBodySize {
		return nvdEnvelope{}, errors.New("NVD page exceeds the 64 MiB size limit")
	}
	if response.ContentLength >= 0 && int64(len(body)) < response.ContentLength {
		return nvdEnvelope{}, retryableError{fmt.Errorf("NVD page body is short: received %d of %d bytes", len(body), response.ContentLength)}
	}
	if response.StatusCode != http.StatusOK {
		statusErr := fmt.Errorf("NVD page returned HTTP %d", response.StatusCode)
		if response.StatusCode == http.StatusForbidden || response.StatusCode == http.StatusTooManyRequests || response.StatusCode >= 500 {
			return nvdEnvelope{}, retryableError{statusErr}
		}
		return nvdEnvelope{}, statusErr
	}
	var page nvdEnvelope
	if err := json.Unmarshal(body, &page); err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) || strings.Contains(err.Error(), "unexpected end of JSON input") {
			return nvdEnvelope{}, retryableError{fmt.Errorf("NVD page body is truncated: %w", err)}
		}
		return nvdEnvelope{}, fmt.Errorf("decode NVD page: %w", err)
	}
	if page.ResultsPerPage <= 0 && page.TotalResults > 0 || page.StartIndex < 0 || page.TotalResults < 0 {
		return nvdEnvelope{}, errors.New("NVD page has invalid pagination metadata")
	}
	return page, nil
}

func (updater *NVDUpdater) requestInterval() time.Duration {
	if updater.APIKey != "" {
		return 600 * time.Millisecond
	}
	return 6 * time.Second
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
	file, err := os.CreateTemp(filepath.Dir(path), ".nvd-*")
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
