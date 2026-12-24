package securitydata

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNVDFeedFirstLoadDownloadsAndMergesVerifiedFeeds(t *testing.T) {
	directory := t.TempDir()
	feeds := map[string][]byte{
		"2030":     []byte(`{"vulnerabilities":[{"cve":{"id":"CVE-2030-0001","published":"2030-01-02T03:04:05.000","lastModified":"2030-01-03T03:04:05.000"}}]}`),
		"modified": []byte(`{"vulnerabilities":[{"cve":{"id":"CVE-2030-0001","published":"2030-01-02T03:04:05.000","lastModified":"2030-01-04T03:04:05.000"}},{"cve":{"id":"CVE-2030-0002","published":"2030-01-02T03:04:05Z","lastModified":"2030-01-04T03:04:05+00:00"}}]}`),
	}
	server := nvdFeedServer(t, feeds)
	defer server.Close()
	now := time.Date(2030, 2, 3, 4, 5, 6, 0, time.UTC)
	var warnings []string
	updater := &NVDUpdater{Directory: directory, Source: server.URL, Client: server.Client(), FirstYear: 2030, Now: func() time.Time { return now }, Wait: func(context.Context, time.Duration) error { return nil }, Warnf: func(format string, values ...any) { warnings = append(warnings, fmt.Sprintf(format, values...)) }}
	if err := updater.Update(context.Background()); err != nil {
		t.Fatalf("first NVD feed update: %v", err)
	}
	records, err := readNVDRecords(filepath.Join(directory, "nvd.json"))
	if err != nil || len(records) != 2 || !strings.Contains(string(records["CVE-2030-0001"]), "2030-01-04T03:04:05.000") {
		t.Fatalf("merged CVEs = %#v, error = %v", records, err)
	}
	if len(warnings) != 0 {
		t.Fatalf("unexpected NVD warnings: %v", warnings)
	}
	for _, name := range []string{"2030", "modified"} {
		for _, suffix := range []string{".json", ".meta"} {
			if info, err := os.Stat(filepath.Join(directory, "feeds", "nvdcve-2.0-"+name+suffix)); err != nil || info.Size() == 0 {
				t.Errorf("verified NVD %s feed artifact missing: %v", name+suffix, err)
			}
		}
	}
	marker, err := os.ReadFile(filepath.Join(directory, ".last_updated"))
	if err != nil || strings.TrimSpace(string(marker)) != now.Format(time.RFC3339) {
		t.Fatalf("freshness marker = %q, error = %v", marker, err)
	}
}

func TestNVDFeedStaleUpdateRefreshesChangedYearAndModifiedFeeds(t *testing.T) {
	directory := t.TempDir()
	feeds := map[string][]byte{
		"2030":     []byte(`{"vulnerabilities":[{"cve":{"id":"CVE-2030-0001","published":"2030-01-02T03:04:05.000","lastModified":"2030-01-03T03:04:05.000"}}]}`),
		"modified": []byte(`{"vulnerabilities":[{"cve":{"id":"CVE-2030-0001","published":"2030-01-02T03:04:05.000","lastModified":"2030-01-04T03:04:05.000"}}]}`),
	}
	server := nvdFeedServer(t, feeds)
	defer server.Close()
	now := time.Date(2030, 2, 3, 4, 5, 6, 0, time.UTC)
	updater := &NVDUpdater{Directory: directory, Source: server.URL, Client: server.Client(), FirstYear: 2030, Now: func() time.Time { return now }, Wait: func(context.Context, time.Duration) error { return nil }}
	if err := updater.Update(context.Background()); err != nil {
		t.Fatalf("initial NVD update: %v", err)
	}
	feeds["2030"] = []byte(`{"vulnerabilities":[{"cve":{"id":"CVE-2030-0001","published":"2030-01-02T03:04:05.000","lastModified":"2030-02-10T03:04:05.000"}}]}`)
	feeds["modified"] = []byte(`{"vulnerabilities":[{"cve":{"id":"CVE-2030-0002","published":"2030-02-10T03:04:05.000","lastModified":"2030-02-10T03:04:05.000"}}]}`)
	now = now.Add(8 * 24 * time.Hour)
	if err := updater.Update(context.Background()); err != nil {
		t.Fatalf("stale NVD update: %v", err)
	}
	records, err := readNVDRecords(filepath.Join(directory, "nvd.json"))
	if err != nil || len(records) != 2 || !strings.Contains(string(records["CVE-2030-0001"]), "2030-02-10T03:04:05.000") || len(records["CVE-2030-0002"]) == 0 {
		t.Fatalf("stale backfill records = %#v, error = %v", records, err)
	}
	marker, err := readNVDMarker(filepath.Join(directory, ".last_updated"))
	if err != nil || !marker.Equal(now) {
		t.Fatalf("stale backfill freshness = %s, error = %v", marker, err)
	}
}

func TestNVDFeedUnchangedDailyUpdateSkipsVerifiedFeedDownloads(t *testing.T) {
	directory := t.TempDir()
	feed := []byte(`{"vulnerabilities":[{"cve":{"id":"CVE-2030-0001","published":"2030-01-02T03:04:05.000","lastModified":"2030-01-03T03:04:05.000"}}]}`)
	feeds := map[string][]byte{"2030": feed, "modified": feed}
	requests := make(map[string]int)
	server := nvdFeedServerWithCounts(t, feeds, requests)
	defer server.Close()
	now := time.Date(2030, 2, 3, 4, 5, 6, 0, time.UTC)
	updater := &NVDUpdater{Directory: directory, Source: server.URL, Client: server.Client(), FirstYear: 2030, Now: func() time.Time { return now }, Wait: func(context.Context, time.Duration) error { return nil }}
	if err := updater.Update(context.Background()); err != nil {
		t.Fatalf("initial NVD update: %v", err)
	}
	now = now.Add(24 * time.Hour)
	if err := updater.Update(context.Background()); err != nil {
		t.Fatalf("unchanged daily NVD update: %v", err)
	}
	for _, name := range []string{"2030", "modified"} {
		key := "nvdcve-2.0-" + name + ".json.gz"
		if requests[key] != 1 {
			t.Errorf("unchanged daily run downloaded %s %d times, want once", key, requests[key])
		}
	}
	marker, err := readNVDMarker(filepath.Join(directory, ".last_updated"))
	if err != nil || !marker.Equal(now) {
		t.Fatalf("unchanged run freshness = %s, error = %v", marker, err)
	}
}

func TestNVDFeedFailedFirstLoadResumesVerifiedYearArtifact(t *testing.T) {
	directory := t.TempDir()
	feeds := map[string][]byte{
		"2030":     []byte(`{"vulnerabilities":[{"cve":{"id":"CVE-2030-0001","published":"2030-01-02T03:04:05.000","lastModified":"2030-01-03T03:04:05.000"}}]}`),
		"modified": []byte(`{"vulnerabilities":[{"cve":{"id":"CVE-2030-0002","published":"2030-01-02T03:04:05.000","lastModified":"2030-01-04T03:04:05.000"}}]}`),
	}
	failModifiedDownloads := 4
	requests := make(map[string]int)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(r.URL.Path), "nvdcve-2.0-"), ".meta")
		if strings.HasSuffix(r.URL.Path, ".json.gz") {
			name = strings.TrimSuffix(name, ".json.gz")
			requests[name]++
			if name == "modified" && failModifiedDownloads > 0 {
				failModifiedDownloads--
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			content := feeds[name]
			var compressed bytes.Buffer
			writer := gzip.NewWriter(&compressed)
			if _, err := writer.Write(content); err != nil {
				t.Fatal(err)
			}
			if err := writer.Close(); err != nil {
				t.Fatal(err)
			}
			_, _ = w.Write(compressed.Bytes())
			return
		}
		content := feeds[name]
		digest := sha256.Sum256(content)
		_, _ = fmt.Fprintf(w, "lastModifiedDate: 2030-01-01T00:00:00Z\nsize: %d\nsha256: %s\n", len(content), hex.EncodeToString(digest[:]))
	}))
	defer server.Close()
	now := time.Date(2030, 2, 3, 4, 5, 6, 0, time.UTC)
	updater := &NVDUpdater{Directory: directory, Source: server.URL, Client: server.Client(), FirstYear: 2030, Now: func() time.Time { return now }, Wait: func(context.Context, time.Duration) error { return nil }}
	if err := updater.Update(context.Background()); err == nil {
		t.Fatal("first load succeeded after all modified-feed retries failed")
	}
	if fileHasContent(filepath.Join(directory, "nvd.json")) || fileHasContent(filepath.Join(directory, ".last_updated")) {
		t.Fatal("failed first load committed a dataset or freshness marker")
	}
	if !fileHasContent(filepath.Join(directory, "feeds", "nvdcve-2.0-2030.json")) {
		t.Fatal("verified year feed was not retained for resume")
	}
	if err := updater.Update(context.Background()); err != nil {
		t.Fatalf("resumed NVD first load: %v", err)
	}
	if requests["2030"] != 1 || requests["modified"] != 5 {
		t.Fatalf("resumed feed download counts = %#v, want year once and modified five times", requests)
	}
	records, err := readNVDRecords(filepath.Join(directory, "nvd.json"))
	if err != nil || len(records) != 2 {
		t.Fatalf("resumed dataset records = %#v, error = %v", records, err)
	}
}

func TestNVDFeedFailurePreservesAppliedDataAndMarker(t *testing.T) {
	directory := t.TempDir()
	feed := []byte(`{"vulnerabilities":[{"cve":{"id":"CVE-2030-0001","published":"2030-01-02T03:04:05.000","lastModified":"2030-01-03T03:04:05.000"}}]}`)
	server := nvdFeedServer(t, map[string][]byte{"2030": feed, "modified": feed})
	defer server.Close()
	now := time.Date(2030, 2, 3, 4, 5, 6, 0, time.UTC)
	updater := &NVDUpdater{Directory: directory, Source: server.URL, Client: server.Client(), FirstYear: 2030, Now: func() time.Time { return now }, Wait: func(context.Context, time.Duration) error { return nil }}
	if err := updater.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(directory, ".last_error")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("successful NVD update retained failure state: %v", err)
	}
	dataPath := filepath.Join(directory, "nvd.json")
	markerPath := filepath.Join(directory, ".last_updated")
	oldData, err := os.ReadFile(dataPath)
	if err != nil {
		t.Fatal(err)
	}
	oldMarker, err := os.ReadFile(markerPath)
	if err != nil {
		t.Fatal(err)
	}
	broken := nvdFeedServer(t, map[string][]byte{})
	defer broken.Close()
	updater.Source = broken.URL
	updater.Now = func() time.Time { return now.Add(24 * time.Hour) }
	if err := updater.Update(context.Background()); err == nil {
		t.Fatal("update succeeded after a required year feed returned 404")
	}
	if got, err := os.ReadFile(dataPath); err != nil || !bytes.Equal(got, oldData) {
		t.Errorf("failed update changed NVD data: err=%v", err)
	}
	if got, err := os.ReadFile(markerPath); err != nil || !bytes.Equal(got, oldMarker) {
		t.Errorf("failed update changed freshness marker: err=%v", err)
	}
	if got, err := os.ReadFile(filepath.Join(directory, ".last_error")); err != nil || string(got) != "gone\n" {
		t.Errorf("failed update state = %q, err=%v; want gone", got, err)
	}
}

func TestNVDFeedRetriesRetryAfterAndClassifiesPermanentFailures(t *testing.T) {
	for _, test := range []struct {
		name       string
		status     int
		wantKind   string
		wantTries  int
		wantRetry  bool
		wantWaited time.Duration
	}{
		{name: "retry after then success", status: http.StatusTooManyRequests, wantTries: 2, wantWaited: 2 * time.Second},
		{name: "gone is final", status: http.StatusNotFound, wantKind: "gone", wantTries: 1},
		{name: "configuration is final", status: http.StatusForbidden, wantKind: "configuration", wantTries: 1},
		{name: "server error is retryable by scheduler", status: http.StatusInternalServerError, wantKind: "transient", wantTries: 1, wantRetry: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			attempts := 0
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				attempts++
				if test.name == "retry after then success" && attempts == 1 {
					w.Header().Set("Retry-After", "2")
					w.WriteHeader(test.status)
					return
				}
				if test.name == "retry after then success" {
					_, _ = w.Write([]byte("lastModifiedDate: now\nsha256: " + strings.Repeat("a", 64) + "\n"))
					return
				}
				w.WriteHeader(test.status)
			}))
			defer server.Close()
			var waited time.Duration
			updater := &NVDUpdater{Wait: func(_ context.Context, duration time.Duration) error { waited += duration; return nil }}
			_, _, err := requestNVDFeed(context.Background(), updater, server.Client(), server.URL, time.Second, 1024)
			if test.name == "retry after then success" {
				if err != nil || attempts != test.wantTries || waited != test.wantWaited {
					t.Fatalf("request result: err=%v attempts=%d waited=%s", err, attempts, waited)
				}
				return
			}
			var failure *nvdFeedFailure
			if !errors.As(err, &failure) || failure.kind != test.wantKind || failure.retryable != test.wantRetry || attempts != test.wantTries {
				t.Fatalf("failure=%#v attempts=%d err=%v", failure, attempts, err)
			}
		})
	}
}

func TestNVDFeedSkipsInvalidTimestampRecordsAndParsesUTC(t *testing.T) {
	path := filepath.Join(t.TempDir(), "feed.json")
	contents := `{"vulnerabilities":[{"cve":{"id":"CVE-2030-0001","published":"invalid","lastModified":"2030-01-01T00:00:00.000"}},{"cve":{"id":"CVE-2030-0002","published":"2030-01-01T00:00:00.000","lastModified":"2030-01-02T00:00:00.000"}}]}`
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	records := make(map[string]json.RawMessage)
	count, skipped, firstInvalid, err := mergeNVDFeedFile(path, records)
	if err != nil || count != 1 || skipped != 1 || firstInvalid != "CVE-2030-0001" {
		t.Fatalf("merge results count=%d skipped=%d first=%q err=%v", count, skipped, firstInvalid, err)
	}
	parsed := parseNVDTimestamp("2030-01-01T00:00:00.000")
	if parsed.IsZero() || parsed.Location() != time.UTC || parsed.Hour() != 0 {
		t.Fatalf("timestamp without zone was not parsed as UTC: %v", parsed)
	}
}

func TestVerifyCachedNVDFeedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "feed.json")
	contents := []byte(`{"vulnerabilities":[]}`)
	digest := sha256.Sum256(contents)
	if err := os.WriteFile(path, contents, 0600); err != nil {
		t.Fatal(err)
	}
	if err := verifyNVDFeedFile(path, hex.EncodeToString(digest[:])); err != nil {
		t.Fatalf("valid cached feed was rejected: %v", err)
	}
	if err := os.WriteFile(path, []byte(`{"vulnerabilities":[`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := verifyNVDFeedFile(path, hex.EncodeToString(digest[:])); err == nil {
		t.Fatal("corrupt cached feed matched its metadata checksum")
	}
}

func nvdTestTempDir(t *testing.T) string {
	t.Helper()
	return t.TempDir()
}

func nvdFeedServer(t *testing.T, feeds map[string][]byte) *httptest.Server {
	return nvdFeedServerWithCounts(t, feeds, nil)
}

func nvdFeedServerWithCounts(t *testing.T, feeds map[string][]byte, requests map[string]int) *httptest.Server {
	t.Helper()
	return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		base := filepath.Base(r.URL.Path)
		if requests != nil {
			requests[base]++
		}
		name := strings.TrimSuffix(strings.TrimPrefix(base, "nvdcve-2.0-"), ".meta")
		if strings.HasSuffix(base, ".json.gz") {
			name = strings.TrimSuffix(name, ".json.gz")
			content, ok := feeds[name]
			if !ok {
				http.NotFound(w, r)
				return
			}
			var compressed bytes.Buffer
			writer := gzip.NewWriter(&compressed)
			if _, err := writer.Write(content); err != nil {
				t.Fatal(err)
			}
			if err := writer.Close(); err != nil {
				t.Fatal(err)
			}
			_, _ = w.Write(compressed.Bytes())
			return
		}
		content, ok := feeds[name]
		if !ok {
			http.NotFound(w, r)
			return
		}
		digest := sha256.Sum256(content)
		_, _ = fmt.Fprintf(w, "lastModifiedDate: 2030-01-01T00:00:00Z\nsize: %d\nsha256: %s\n", len(content), hex.EncodeToString(digest[:]))
	}))
}
