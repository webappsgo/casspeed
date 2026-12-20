package securitydata

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNVDUpdaterCommitsCompletePagesAndFreshness(t *testing.T) {
	temp := nvdTestTempDir(t)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("resultsPerPage") != "2000" || r.URL.Query().Get("startIndex") != "0" {
			t.Errorf("NVD query = %s", r.URL.RawQuery)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"resultsPerPage":1,"startIndex":0,"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2030-0001","descriptions":[]}}]}`))
	}))
	defer server.Close()
	updated := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	updater := &NVDUpdater{Directory: temp, Source: server.URL, Client: server.Client(), Now: func() time.Time { return updated }, Wait: func(context.Context, time.Duration) error { return nil }}
	if err := updater.Update(context.Background()); err != nil {
		t.Fatalf("update NVD: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(temp, "nvd.json"))
	if err != nil {
		t.Fatal(err)
	}
	var records []map[string]any
	if err := json.Unmarshal(data, &records); err != nil || len(records) != 1 || records[0]["id"] != "CVE-2030-0001" {
		t.Fatalf("stored CVEs = %s, error = %v", data, err)
	}
	marker, err := os.ReadFile(filepath.Join(temp, ".last_updated"))
	if err != nil || strings.TrimSpace(string(marker)) != updated.Format(time.RFC3339) {
		t.Fatalf("freshness marker = %q, error = %v", marker, err)
	}
}

func TestNVDUpdaterTreatsChangingPaginationAsRetryable(t *testing.T) {
	directory := nvdTestTempDir(t)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("startIndex") == "0" {
			_, _ = w.Write([]byte(`{"resultsPerPage":1,"startIndex":0,"totalResults":2,"vulnerabilities":[{"cve":{"id":"CVE-2030-0001"}}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"resultsPerPage":1,"startIndex":1,"totalResults":3,"vulnerabilities":[{"cve":{"id":"CVE-2030-0002"}}]}`))
	}))
	defer server.Close()
	updater := &NVDUpdater{Directory: directory, Source: server.URL, Client: server.Client(), Wait: func(context.Context, time.Duration) error { return nil }}
	if err := updater.Update(context.Background()); err == nil || !IsRetryable(err) {
		t.Fatalf("Update() error = %v, want retryable pagination change", err)
	}
	if _, err := os.Stat(filepath.Join(directory, "nvd.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("incomplete first download left nvd.json behind: %v", err)
	}
}

func TestNVDUpdaterIncrementalWindowMergesAndKeepsLastGoodOnFailure(t *testing.T) {
	directory := nvdTestTempDir(t)
	previous := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	now := previous.Add(48 * time.Hour)
	dataPath := filepath.Join(directory, "nvd.json")
	markerPath := filepath.Join(directory, ".last_updated")
	if err := os.WriteFile(dataPath, []byte(`[{"id":"CVE-2029-0001"}]`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(markerPath, []byte(previous.Format(time.RFC3339)), 0600); err != nil {
		t.Fatal(err)
	}
	var start, end string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start = r.URL.Query().Get("lastModStartDate")
		end = r.URL.Query().Get("lastModEndDate")
		_, _ = w.Write([]byte(`{"resultsPerPage":1,"startIndex":0,"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2030-0002"}}]}`))
	}))
	defer server.Close()
	updater := &NVDUpdater{Directory: directory, Source: server.URL, Client: server.Client(), Now: func() time.Time { return now }, Wait: func(context.Context, time.Duration) error { return nil }}
	if err := updater.Update(context.Background()); err != nil {
		t.Fatalf("incremental Update() error = %v", err)
	}
	if start != previous.Format(time.RFC3339) || end != now.Format(time.RFC3339) {
		t.Fatalf("incremental window = %q..%q", start, end)
	}
	records, err := readNVDRecords(dataPath)
	if err != nil || len(records) != 2 {
		t.Fatalf("merged NVD records = %#v, %v", records, err)
	}

	oldData, err := os.ReadFile(dataPath)
	if err != nil {
		t.Fatal(err)
	}
	oldMarker, err := os.ReadFile(markerPath)
	if err != nil {
		t.Fatal(err)
	}
	badServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"resultsPerPage":0,"startIndex":-1,"totalResults":1,"vulnerabilities":[]}`))
	}))
	defer badServer.Close()
	updater.Source = badServer.URL
	updater.Now = func() time.Time { return now.Add(24 * time.Hour) }
	if err := updater.Update(context.Background()); err == nil {
		t.Fatal("Update() accepted inconsistent pagination metadata")
	}
	if got, err := os.ReadFile(dataPath); err != nil || string(got) != string(oldData) {
		t.Errorf("failed update changed NVD data to %q, %v", got, err)
	}
	if got, err := os.ReadFile(markerPath); err != nil || string(got) != string(oldMarker) {
		t.Errorf("failed update changed marker to %q, %v", got, err)
	}
}

func TestNVDUpdaterRejectsInvalidInputsAndPreservesExistingData(t *testing.T) {
	directory := nvdTestTempDir(t)
	for _, test := range []struct {
		name    string
		updater NVDUpdater
	}{
		{name: "missing directory", updater: NVDUpdater{Source: "https://example.test/feed"}},
		{name: "non-HTTPS source", updater: NVDUpdater{Directory: directory, Source: "http://example.test/feed"}},
		{name: "malformed source", updater: NVDUpdater{Directory: directory, Source: "://bad"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := test.updater.Update(context.Background()); err == nil {
				t.Fatal("Update() unexpectedly accepted invalid configuration")
			}
		})
	}

	for _, test := range []struct {
		name      string
		status    int
		body      string
		wantRetry bool
	}{
		{name: "rate limited", status: http.StatusTooManyRequests, wantRetry: true},
		{name: "forbidden", status: http.StatusForbidden, wantRetry: true},
		{name: "server error", status: http.StatusServiceUnavailable, wantRetry: true},
		{name: "client error", status: http.StatusBadRequest},
		{name: "invalid JSON", status: http.StatusOK, body: "not JSON"},
		{name: "truncated JSON", status: http.StatusOK, body: "{\"resultsPerPage\":1,\"startIndex\":0,\"totalResults\":1,\"vulnerabilities\":[", wantRetry: true},
		{name: "invalid pagination", status: http.StatusOK, body: `{"resultsPerPage":0,"startIndex":-1,"totalResults":1}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("apiKey") != "unit-test-key" {
					t.Errorf("apiKey header = %q", r.Header.Get("apiKey"))
				}
				if test.status != 0 {
					w.WriteHeader(test.status)
				}
				_, _ = w.Write([]byte(test.body))
			}))
			defer server.Close()
			updater := &NVDUpdater{APIKey: "unit-test-key"}
			page, err := updater.fetchPage(context.Background(), server.Client(), server.URL, time.Second)
			if err == nil {
				t.Fatalf("fetchPage() unexpectedly succeeded: %#v", page)
			}
			if IsRetryable(err) != test.wantRetry {
				t.Errorf("IsRetryable(%v) = %t, want %t", err, IsRetryable(err), test.wantRetry)
			}
		})
	}

	if IsRetryable(errors.New("permanent failure")) {
		t.Fatal("IsRetryable() classified an ordinary error as retryable")
	}
}

func TestNVDStoredDataAndMarkerValidation(t *testing.T) {
	directory := nvdTestTempDir(t)
	dataPath := filepath.Join(directory, "nvd.json")
	for _, contents := range []string{"{", `[{}]`, `[{"id":"  "}]`} {
		if err := os.WriteFile(dataPath, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := readNVDRecords(dataPath); err == nil {
			t.Errorf("readNVDRecords(%q) unexpectedly succeeded", contents)
		}
	}
	valid := []byte(`[{"id":"CVE-2030-0001"}]`)
	if err := os.WriteFile(dataPath, valid, 0600); err != nil {
		t.Fatal(err)
	}
	records, err := readNVDRecords(dataPath)
	if err != nil || string(records["CVE-2030-0001"]) != `{"id":"CVE-2030-0001"}` {
		t.Fatalf("readNVDRecords() = %#v, %v", records, err)
	}
	markerPath := filepath.Join(directory, "marker")
	if err := os.WriteFile(markerPath, []byte("invalid timestamp"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readNVDMarker(markerPath); err == nil {
		t.Fatal("readNVDMarker() accepted malformed timestamp")
	}
	want := time.Date(2030, 2, 3, 4, 5, 6, 0, time.FixedZone("test", 3600)).UTC()
	if err := os.WriteFile(markerPath, []byte(want.Format(time.RFC3339)), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := readNVDMarker(markerPath)
	if err != nil || !got.Equal(want) || got.Location() != time.UTC {
		t.Fatalf("readNVDMarker() = %v, %v; want UTC %v", got, err, want)
	}
	if err := writeNVDRecordsAtomic(dataPath, map[string]json.RawMessage{"bad": []byte("not JSON")}); err == nil {
		t.Fatal("writeNVDRecordsAtomic() accepted invalid CVE JSON")
	}
}

func TestNVDUpdaterTimeoutCoversResponseBody(t *testing.T) {
	temp := nvdTestTempDir(t)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
		<-r.Context().Done()
	}))
	defer server.Close()
	updater := &NVDUpdater{
		Directory: temp, Source: server.URL, Client: server.Client(), PageTimeout: 40 * time.Millisecond,
		Wait: func(context.Context, time.Duration) error { return nil },
	}
	if err := updater.Update(context.Background()); err == nil {
		t.Fatal("body read timeout unexpectedly succeeded")
	} else if !IsRetryable(err) {
		t.Fatalf("body read timeout is not retryable: %v", err)
	}
	for _, name := range []string{"nvd.json", ".last_updated"} {
		if _, err := os.Stat(filepath.Join(temp, name)); !os.IsNotExist(err) {
			t.Errorf("failed update left %s behind, stat error = %v", name, err)
		}
	}
}

func nvdTestTempDir(t *testing.T) string {
	t.Helper()
	return t.TempDir()
}
