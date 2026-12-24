package securitydata

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	defaultNVDFeedSource = "https://nvd.nist.gov/feeds/json/cve/2.0"
	nvdFeedTimeout       = 5 * time.Minute
	nvdFeedMaximumSize   = int64(8 << 30)
	nvdMetaMaximumSize   = int64(1 << 20)
)

type nvdFeedMeta struct {
	SHA256 string
	Raw    []byte
}

type nvdFeedFailure struct {
	message    string
	kind       string
	retryable  bool
	repeatable bool
	retryAfter time.Duration
	cause      error
}

func (failure *nvdFeedFailure) Error() string {
	if failure.cause != nil {
		return failure.message + ": " + failure.cause.Error()
	}
	return failure.message
}

func (failure *nvdFeedFailure) Unwrap() error { return failure.cause }

func updateNVDFeeds(ctx context.Context, updater *NVDUpdater) error {
	if strings.TrimSpace(updater.Directory) == "" {
		return errors.New("NVD data directory is required")
	}
	source := strings.TrimRight(strings.TrimSpace(updater.Source), "/")
	if source == "" {
		source = defaultNVDFeedSource
	}
	base, err := url.Parse(source)
	if err != nil || base.Scheme != "https" || base.Host == "" || base.User != nil || base.RawQuery != "" || base.Fragment != "" {
		return &nvdFeedFailure{message: "NVD feed source must be an HTTPS base URL without credentials, query, or fragment", kind: "configuration"}
	}
	if err := os.MkdirAll(filepath.Join(updater.Directory, "feeds"), 0700); err != nil {
		return fmt.Errorf("create NVD feed directory: %w", err)
	}
	if err := os.Chmod(filepath.Join(updater.Directory, "feeds"), 0700); err != nil {
		return fmt.Errorf("secure NVD feed directory: %w", err)
	}
	client := updater.Client
	if client == nil {
		client = http.DefaultClient
	}
	timeout := updater.PageTimeout
	if timeout <= 0 {
		timeout = nvdFeedTimeout
	}
	now := time.Now
	if updater.Now != nil {
		now = updater.Now
	}
	finishedAt := now().UTC()
	dataPath := filepath.Join(updater.Directory, "nvd.json")
	markerPath := filepath.Join(updater.Directory, ".last_updated")
	records, dataErr := readNVDRecords(dataPath)
	if dataErr != nil && !errors.Is(dataErr, os.ErrNotExist) {
		return fmt.Errorf("read existing NVD data: %w", dataErr)
	}
	lastUpdated, markerErr := readNVDMarker(markerPath)
	if markerErr != nil && !errors.Is(markerErr, os.ErrNotExist) {
		return fmt.Errorf("read NVD freshness marker: %w", markerErr)
	}
	firstLoad := records == nil || markerErr != nil
	if records == nil {
		records = make(map[string]json.RawMessage)
	}
	feedNames := make([]string, 0)
	firstYear := updater.FirstYear
	if firstYear <= 0 {
		firstYear = 2002
	}
	if firstLoad {
		for year := firstYear; year <= finishedAt.Year(); year++ {
			feedNames = append(feedNames, strconv.Itoa(year))
		}
	}
	staleBackfill := !firstLoad && finishedAt.Sub(lastUpdated) > 7*24*time.Hour
	modifiedMeta, err := readRemoteNVDMeta(ctx, updater, client, base, timeout, "modified")
	if err != nil {
		return err
	}
	if staleBackfill {
		for year := firstYear; year <= finishedAt.Year(); year++ {
			name := strconv.Itoa(year)
			meta, err := readRemoteNVDMeta(ctx, updater, client, base, timeout, name)
			if err != nil {
				return err
			}
			local, readErr := readLocalNVDMeta(updater.Directory, name)
			if readErr != nil || local.SHA256 != meta.SHA256 {
				if err := ensureNVDFeed(ctx, updater, client, base, timeout, name, meta); err != nil {
					return err
				}
				feedNames = append(feedNames, name)
			}
		}
	}
	if firstLoad || !staleBackfill || !sameAppliedNVDModified(updater.Directory, modifiedMeta.SHA256) {
		if err := ensureNVDFeed(ctx, updater, client, base, timeout, "modified", modifiedMeta); err != nil {
			return err
		}
		if !firstLoad && !sameAppliedNVDModified(updater.Directory, modifiedMeta.SHA256) {
			feedNames = append(feedNames, "modified")
		}
	}
	if firstLoad {
		for _, name := range feedNames {
			meta, err := readRemoteNVDMeta(ctx, updater, client, base, timeout, name)
			if err != nil {
				return err
			}
			if err := ensureNVDFeed(ctx, updater, client, base, timeout, name, meta); err != nil {
				return err
			}
		}
	}
	if !firstLoad && sameAppliedNVDModified(updater.Directory, modifiedMeta.SHA256) && !staleBackfill {
		return writeNVDMarkerAtomic(markerPath, finishedAt)
	}
	if firstLoad {
		feedNames = append(feedNames, "modified")
	}
	seen := make(map[string]struct{}, len(feedNames))
	for _, name := range feedNames {
		if _, exists := seen[name]; exists {
			continue
		}
		seen[name] = struct{}{}
		feedPath := filepath.Join(updater.Directory, "feeds", "nvdcve-2.0-"+name+".json")
		count, skipped, firstInvalid, err := mergeNVDFeedFile(feedPath, records)
		if err != nil {
			return fmt.Errorf("read NVD feed %s: %w", name, err)
		}
		if count == 0 && fileHasContent(feedPath) {
			return fmt.Errorf("NVD feed %s is non-empty but has no valid CVE records", name)
		}
		if skipped > 0 && updater.Warnf != nil {
			updater.Warnf("NVD feed %s skipped %d CVE records with invalid timestamps or identifiers; first id %s", name, skipped, firstInvalid)
		}
	}
	if len(records) == 0 {
		return errors.New("NVD update produced no CVE records")
	}
	if err := writeNVDRecordsAtomic(dataPath, records); err != nil {
		return fmt.Errorf("replace NVD data: %w", err)
	}
	if err := writeNVDAtomic(filepath.Join(updater.Directory, ".modified.sha256"), []byte(modifiedMeta.SHA256+"\n")); err != nil {
		return fmt.Errorf("write applied NVD modified-feed checksum: %w", err)
	}
	return writeNVDMarkerAtomic(markerPath, finishedAt)
}

func readRemoteNVDMeta(ctx context.Context, updater *NVDUpdater, client *http.Client, base *url.URL, timeout time.Duration, name string) (nvdFeedMeta, error) {
	address := *base
	address.Path = strings.TrimRight(address.Path, "/") + "/nvdcve-2.0-" + name + ".meta"
	body, _, err := requestNVDFeed(ctx, updater, client, address.String(), timeout, nvdMetaMaximumSize)
	if err != nil {
		return nvdFeedMeta{}, fmt.Errorf("read NVD %s metadata: %w", name, err)
	}
	meta, err := parseNVDFeedMeta(body)
	if err != nil {
		return nvdFeedMeta{}, &nvdFeedFailure{message: "invalid NVD feed metadata", kind: "transient", retryable: true, cause: err}
	}
	return meta, nil
}

func parseNVDFeedMeta(data []byte) (nvdFeedMeta, error) {
	values := make(map[string]string)
	for _, line := range strings.Split(string(data), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		values[strings.ToLower(strings.TrimSpace(key))] = strings.TrimSpace(value)
	}
	digest := strings.ToLower(values["sha256"])
	decoded, err := hex.DecodeString(digest)
	if err != nil || len(decoded) != sha256.Size {
		return nvdFeedMeta{}, errors.New("metadata SHA-256 is missing or malformed")
	}
	return nvdFeedMeta{SHA256: digest, Raw: append([]byte(nil), data...)}, nil
}

func readLocalNVDMeta(directory, name string) (nvdFeedMeta, error) {
	path := filepath.Join(directory, "feeds", "nvdcve-2.0-"+name+".meta")
	data, err := os.ReadFile(path)
	if err != nil {
		return nvdFeedMeta{}, err
	}
	return parseNVDFeedMeta(data)
}

func sameAppliedNVDModified(directory, digest string) bool {
	data, err := os.ReadFile(filepath.Join(directory, ".modified.sha256"))
	return err == nil && strings.TrimSpace(string(data)) == digest
}

func ensureNVDFeed(ctx context.Context, updater *NVDUpdater, client *http.Client, base *url.URL, timeout time.Duration, name string, meta nvdFeedMeta) error {
	local, err := readLocalNVDMeta(updater.Directory, name)
	feedPath := filepath.Join(updater.Directory, "feeds", "nvdcve-2.0-"+name+".json")
	if err == nil && local.SHA256 == meta.SHA256 {
		if verifyErr := verifyNVDFeedFile(feedPath, meta.SHA256); verifyErr == nil {
			return nil
		}
	}
	address := *base
	address.Path = strings.TrimRight(address.Path, "/") + "/nvdcve-2.0-" + name + ".json.gz"
	var lastErr error
	for attempt := 0; attempt <= 3; attempt++ {
		retryAfter, err := downloadNVDFeed(ctx, updater, client, address.String(), timeout, feedPath, meta.SHA256)
		if err == nil {
			if err := writeNVDAtomic(filepath.Join(updater.Directory, "feeds", "nvdcve-2.0-"+name+".meta"), meta.Raw); err != nil {
				return fmt.Errorf("save NVD %s metadata: %w", name, err)
			}
			return nil
		}
		lastErr = err
		var failure *nvdFeedFailure
		if !errors.As(err, &failure) || !failure.repeatable || attempt == 3 {
			return err
		}
		delay := retryAfter
		if delay <= 0 {
			delay = failure.retryAfter
		}
		if delay <= 0 {
			delay = 30 * time.Second
		}
		if delay > 5*time.Minute {
			delay = 5 * time.Minute
		}
		if err := updater.wait(ctx, delay); err != nil {
			return err
		}
	}
	return lastErr
}

func verifyNVDFeedFile(path, expectedDigest string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	hasher := sha256.New()
	written, err := io.Copy(hasher, io.LimitReader(file, nvdFeedMaximumSize+1))
	if err != nil {
		return err
	}
	if written == 0 || written > nvdFeedMaximumSize || hex.EncodeToString(hasher.Sum(nil)) != expectedDigest {
		return errors.New("cached NVD feed does not match its metadata checksum")
	}
	return nil
}

func downloadNVDFeed(ctx context.Context, updater *NVDUpdater, client *http.Client, address string, timeout time.Duration, destination, expectedDigest string) (time.Duration, error) {
	requestCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	request, err := http.NewRequestWithContext(requestCtx, http.MethodGet, address, nil)
	if err != nil {
		return 0, err
	}
	response, err := client.Do(request)
	if err != nil {
		return 0, &nvdFeedFailure{message: "NVD feed request failed", kind: "transient", retryable: true, repeatable: true, cause: err}
	}
	defer func() { _ = response.Body.Close() }()
	retryAfter := parseNVDRetryAfter(response.Header.Get("Retry-After"), time.Now())
	if response.StatusCode != http.StatusOK {
		return retryAfter, nvdHTTPFailure(response.StatusCode, "NVD feed", retryAfter)
	}
	reader, err := gzip.NewReader(response.Body)
	if err != nil {
		return retryAfter, &nvdFeedFailure{message: "NVD feed gzip is invalid", kind: "transient", retryable: true, cause: err}
	}
	defer func() { _ = reader.Close() }()
	temporary, err := os.CreateTemp(filepath.Dir(destination), ".nvd-*.tmp")
	if err != nil {
		return 0, err
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return 0, err
	}
	hasher := sha256.New()
	written, copyErr := io.Copy(io.MultiWriter(temporary, hasher), io.LimitReader(reader, nvdFeedMaximumSize+1))
	if copyErr != nil {
		_ = temporary.Close()
		return 0, &nvdFeedFailure{message: "read NVD feed", kind: "transient", retryable: true, repeatable: true, cause: copyErr}
	}
	if written == 0 || written > nvdFeedMaximumSize {
		_ = temporary.Close()
		return 0, &nvdFeedFailure{message: "NVD feed is empty or exceeds the size limit", kind: "transient", retryable: true}
	}
	if hex.EncodeToString(hasher.Sum(nil)) != expectedDigest {
		_ = temporary.Close()
		return 0, &nvdFeedFailure{message: "NVD feed SHA-256 does not match metadata", kind: "transient", retryable: true}
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return 0, err
	}
	if err := temporary.Close(); err != nil {
		return 0, err
	}
	if err := os.Rename(temporaryPath, destination); err != nil {
		return 0, err
	}
	return retryAfter, nil
}

func requestNVDFeed(ctx context.Context, updater *NVDUpdater, client *http.Client, address string, timeout time.Duration, maximum int64) ([]byte, time.Duration, error) {
	var lastErr error
	for attempt := 0; attempt <= 3; attempt++ {
		requestCtx, cancel := context.WithTimeout(ctx, timeout)
		request, err := http.NewRequestWithContext(requestCtx, http.MethodGet, address, nil)
		if err != nil {
			cancel()
			return nil, 0, err
		}
		response, err := client.Do(request)
		if err != nil {
			cancel()
			lastErr = &nvdFeedFailure{message: "NVD request failed", kind: "transient", retryable: true, repeatable: true, cause: err}
		} else {
			delay := parseNVDRetryAfter(response.Header.Get("Retry-After"), time.Now())
			body, readErr := io.ReadAll(io.LimitReader(response.Body, maximum+1))
			closeErr := response.Body.Close()
			cancel()
			if readErr != nil || closeErr != nil {
				lastErr = &nvdFeedFailure{message: "read NVD response", kind: "transient", retryable: true, repeatable: true, cause: errors.Join(readErr, closeErr)}
			} else if int64(len(body)) > maximum {
				return nil, delay, errors.New("NVD metadata exceeds the size limit")
			} else if response.StatusCode == http.StatusOK {
				return body, delay, nil
			} else {
				lastErr = nvdHTTPFailure(response.StatusCode, "NVD", delay)
			}
		}
		var failure *nvdFeedFailure
		if !errors.As(lastErr, &failure) || !failure.repeatable || attempt == 3 {
			return nil, 0, lastErr
		}
		delay := failure.retryAfter
		if delay <= 0 {
			delay = 30 * time.Second
		}
		if delay > 5*time.Minute {
			delay = 5 * time.Minute
		}
		if err := updater.wait(ctx, delay); err != nil {
			return nil, 0, err
		}
	}
	return nil, 0, lastErr
}

func nvdHTTPFailure(status int, source string, retryAfter time.Duration) *nvdFeedFailure {
	failure := &nvdFeedFailure{
		message:    fmt.Sprintf("%s request returned HTTP %d", source, status),
		kind:       "transient",
		retryable:  true,
		retryAfter: retryAfter,
	}
	switch status {
	case http.StatusNotFound, http.StatusGone:
		failure.kind = "gone"
		failure.retryable = false
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusMethodNotAllowed:
		failure.kind = "configuration"
		failure.retryable = false
	case http.StatusRequestTimeout, http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		failure.repeatable = true
	}
	return failure
}

func parseNVDRetryAfter(value string, now time.Time) time.Duration {
	if seconds, err := strconv.Atoi(strings.TrimSpace(value)); err == nil && seconds >= 0 {
		if seconds > int((5*time.Minute)/time.Second) {
			return 5 * time.Minute
		}
		return time.Duration(seconds) * time.Second
	}
	if retryAt, err := http.ParseTime(value); err == nil {
		if delay := retryAt.Sub(now); delay > 0 {
			if delay > 5*time.Minute {
				return 5 * time.Minute
			}
			return delay
		}
	}
	return 0
}

func mergeNVDFeedFile(path string, records map[string]json.RawMessage) (int, int, string, error) {
	file, err := os.Open(path)
	if err != nil {
		return 0, 0, "", err
	}
	defer func() { _ = file.Close() }()
	decoder := json.NewDecoder(file)
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return 0, 0, "", errors.New("feed is not a JSON object")
	}
	count, skipped, firstInvalid := 0, 0, ""
	found := false
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return 0, 0, "", err
		}
		key, ok := token.(string)
		if !ok {
			return 0, 0, "", errors.New("feed property name is not a string")
		}
		if key != "vulnerabilities" {
			var ignored json.RawMessage
			if err := decoder.Decode(&ignored); err != nil {
				return 0, 0, "", err
			}
			continue
		}
		found = true
		arrayToken, err := decoder.Token()
		if err != nil || arrayToken != json.Delim('[') {
			return 0, 0, "", errors.New("vulnerabilities is not an array")
		}
		for decoder.More() {
			var item struct {
				CVE json.RawMessage `json:"cve"`
			}
			if err := decoder.Decode(&item); err != nil {
				return 0, 0, "", err
			}
			var cve struct {
				ID           string `json:"id"`
				Published    string `json:"published"`
				LastModified string `json:"lastModified"`
			}
			if len(item.CVE) == 0 || json.Unmarshal(item.CVE, &cve) != nil || strings.TrimSpace(cve.ID) == "" || parseNVDTimestamp(cve.Published).IsZero() || parseNVDTimestamp(cve.LastModified).IsZero() {
				skipped++
				if firstInvalid == "" {
					firstInvalid = cve.ID
					if firstInvalid == "" {
						firstInvalid = "unknown"
					}
				}
				continue
			}
			records[cve.ID] = append(json.RawMessage(nil), item.CVE...)
			count++
		}
		if _, err := decoder.Token(); err != nil {
			return 0, 0, "", err
		}
	}
	if _, err := decoder.Token(); err != nil {
		return 0, 0, "", err
	}
	if !found {
		return 0, 0, "", errors.New("feed has no vulnerabilities array")
	}
	var trailing json.RawMessage
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return 0, 0, "", errors.New("feed has trailing JSON data")
		}
		return 0, 0, "", err
	}
	return count, skipped, firstInvalid, nil
}

func parseNVDTimestamp(value string) time.Time {
	value = strings.TrimSpace(value)
	if value == "" {
		return time.Time{}
	}
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.000", "2006-01-02T15:04:05"} {
		if parsed, err := time.Parse(layout, value); err == nil {
			return parsed.UTC()
		}
	}
	for _, layout := range []string{"2006-01-02T15:04:05.000", "2006-01-02T15:04:05"} {
		if parsed, err := time.ParseInLocation(layout, value, time.UTC); err == nil {
			return parsed.UTC()
		}
	}
	return time.Time{}
}

func fileHasContent(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Size() > 0
}
