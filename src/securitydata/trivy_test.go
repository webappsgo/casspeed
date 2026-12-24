package securitydata

import (
	"archive/tar"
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
	"testing"
	"time"
)

func TestParseOCIReference(t *testing.T) {
	for _, test := range []struct {
		name, source, host, repository, reference string
		wantError                                 bool
	}{
		{name: "tag", source: "ghcr.io/aquasecurity/trivy-db:2", host: "ghcr.io", repository: "aquasecurity/trivy-db", reference: "2"},
		{name: "default tag", source: "registry.example/repo/db", host: "registry.example", repository: "repo/db", reference: "latest"},
		{name: "port", source: "localhost:5000/repo/db:2", host: "localhost:5000", repository: "repo/db", reference: "2"},
		{name: "traversal", source: "ghcr.io/repo/../db:2", wantError: true},
		{name: "missing repository", source: "ghcr.io", wantError: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			host, repository, reference, err := parseOCIReference(test.source)
			if test.wantError {
				if err == nil {
					t.Fatal("expected an invalid OCI reference to fail")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if host != test.host || repository != test.repository || reference != test.reference {
				t.Fatalf("reference parsed as %q %q %q", host, repository, reference)
			}
		})
	}
}

func TestTrivyUpdaterPullsAndSkipsFreshDatabase(t *testing.T) {
	const nextUpdate = int64(1_900_000_000)
	now := time.Unix(1_800_000_000, 0).UTC()
	layer := makeTrivyTestLayer(t, []byte(`{"NextUpdate":1900000000}`), []byte("valid trivy db"))
	layerDigest := fmt.Sprintf("sha256:%x", sha256.Sum256(layer))
	var manifestRequests, blobRequests int
	registry := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			_, _ = w.Write([]byte(`{"token":"test-token"}`))
			return
		}
		if r.Header.Get("Authorization") != "Bearer test-token" {
			w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm="https://%s/token",service="test",scope="repository:aquasecurity/trivy-db:pull"`, r.Host))
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/v2/aquasecurity/trivy-db/manifests/2":
			manifestRequests++
			w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
			_, _ = fmt.Fprintf(w, `{"layers":[{"mediaType":%q,"digest":%q}]}`, trivyLayerMediaType, layerDigest)
		case "/v2/aquasecurity/trivy-db/blobs/" + layerDigest:
			blobRequests++
			_, _ = w.Write(layer)
		case "/invalid":
			_, _ = w.Write([]byte("invalid gzip layer"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer registry.Close()
	client := registry.Client()
	directory := filepath.Join(nvdTestTempDir(t), "trivy")
	updater := &TrivyUpdater{
		Directory: directory,
		Source:    registry.Listener.Addr().String() + "/aquasecurity/trivy-db:2",
		Client:    client,
		Now:       func() time.Time { return now },
	}
	if err := updater.Update(context.Background()); err != nil {
		t.Fatalf("Update: %v", err)
	}
	database, err := os.ReadFile(filepath.Join(directory, "trivy.db"))
	if err != nil || string(database) != "valid trivy db" {
		t.Fatalf("database = %q, err = %v", database, err)
	}
	metadata, err := os.ReadFile(filepath.Join(directory, "metadata.json"))
	if err != nil || !json.Valid(metadata) {
		t.Fatalf("metadata = %q, err = %v", metadata, err)
	}
	marker, err := os.ReadFile(filepath.Join(directory, ".last_updated"))
	if err != nil || string(marker) != now.Format(time.RFC3339)+"\n" {
		t.Fatalf("freshness marker = %q, err = %v", marker, err)
	}
	if err := updater.downloadLayer(context.Background(), client, registry.URL+"/invalid", now.Add(time.Hour)); err == nil {
		t.Fatal("invalid replacement layer unexpectedly succeeded")
	}
	database, err = os.ReadFile(filepath.Join(directory, "trivy.db"))
	if err != nil || string(database) != "valid trivy db" {
		t.Fatalf("failed update changed the active database to %q, err = %v", database, err)
	}
	marker, err = os.ReadFile(filepath.Join(directory, ".last_updated"))
	if err != nil || string(marker) != now.Format(time.RFC3339)+"\n" {
		t.Fatalf("failed update changed freshness marker to %q, err = %v", marker, err)
	}
	if err := updater.Update(context.Background()); err != nil {
		t.Fatalf("fresh database update: %v", err)
	}
	if manifestRequests != 1 || blobRequests != 1 {
		t.Fatalf("fresh database made extra registry requests: manifests=%d blobs=%d", manifestRequests, blobRequests)
	}
	if got, err := readTrivyNextUpdate(filepath.Join(directory, "metadata.json")); err != nil || got != time.Unix(nextUpdate, 0).UTC() {
		t.Fatalf("NextUpdate = %v, err = %v", got, err)
	}
}

func TestTrivyUpdaterRejectsCorruptGzipTrailerWithoutReplacingData(t *testing.T) {
	directory := filepath.Join(nvdTestTempDir(t), "trivy")
	if err := os.MkdirAll(directory, 0700); err != nil {
		t.Fatal(err)
	}
	for name, contents := range map[string]string{
		"trivy.db":      "previous database",
		"metadata.json": "{\"NextUpdate\":1900000000}",
		".last_updated": "2030-01-01T00:00:00Z\n",
	} {
		if err := os.WriteFile(filepath.Join(directory, name), []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	layer := makeTrivyTestLayer(t, []byte("{\"NextUpdate\":2000000000}"), []byte("replacement database"))
	layer[len(layer)-1] ^= 0xff
	digest := sha256.Sum256(layer)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(layer)
	}))
	defer server.Close()
	updater := &TrivyUpdater{Directory: directory}
	address := server.URL + "/blobs/sha256:" + hex.EncodeToString(digest[:])
	if err := updater.downloadLayer(context.Background(), server.Client(), address, time.Now().UTC()); err == nil {
		t.Fatal("corrupt gzip trailer unexpectedly succeeded")
	}
	for name, want := range map[string]string{
		"trivy.db":      "previous database",
		".last_updated": "2030-01-01T00:00:00Z\n",
	} {
		got, err := os.ReadFile(filepath.Join(directory, name))
		if err != nil || string(got) != want {
			t.Errorf("%s after failed update = %q, %v; want %q", name, got, err, want)
		}
	}
}

func TestTrivyUpdaterPersistsFailureHealthAndRetriesTransientErrors(t *testing.T) {
	now := time.Unix(1_800_000_000, 0).UTC()
	layer := makeTrivyTestLayer(t, []byte(`{"NextUpdate":1900000000}`), []byte("valid trivy db"))
	layerDigest := fmt.Sprintf("sha256:%x", sha256.Sum256(layer))
	status := http.StatusNotFound
	registry := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v2/aquasecurity/trivy-db/manifests/2" {
			if status != http.StatusOK {
				w.WriteHeader(status)
				return
			}
			w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
			_, _ = fmt.Fprintf(w, `{"layers":[{"mediaType":%q,"digest":%q}]}`, trivyLayerMediaType, layerDigest)
			return
		}
		if r.URL.Path == "/v2/aquasecurity/trivy-db/blobs/"+layerDigest {
			_, _ = w.Write(layer)
			return
		}
		http.NotFound(w, r)
	}))
	defer registry.Close()
	directory := filepath.Join(nvdTestTempDir(t), "trivy")
	updater := &TrivyUpdater{Directory: directory, Source: registry.Listener.Addr().String() + "/aquasecurity/trivy-db:2", Client: registry.Client(), Now: func() time.Time { return now }}
	if err := updater.Update(context.Background()); err == nil || IsRetryable(err) {
		t.Fatalf("gone registry response error=%v retryable=%t", err, IsRetryable(err))
	}
	markerPath := filepath.Join(directory, ".last_error")
	if got, err := os.ReadFile(markerPath); err != nil || string(got) != "gone\n" {
		t.Fatalf("gone source state=%q, err=%v", got, err)
	}
	status = http.StatusServiceUnavailable
	if err := updater.Update(context.Background()); err == nil || !IsRetryable(err) {
		t.Fatalf("transient registry response error=%v retryable=%t", err, IsRetryable(err))
	}
	if got, err := os.ReadFile(markerPath); err != nil || string(got) != "transient\n" {
		t.Fatalf("transient source state=%q, err=%v", got, err)
	}
	status = http.StatusOK
	if err := updater.Update(context.Background()); err != nil {
		t.Fatalf("valid Trivy update: %v", err)
	}
	if _, err := os.Stat(markerPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("successful Trivy update retained failure state: %v", err)
	}
	if err := ValidateTrivyDatabase(directory); err != nil {
		t.Fatalf("valid Trivy database after recovery: %v", err)
	}
}

func makeTrivyTestLayer(t *testing.T, metadata, database []byte) []byte {
	t.Helper()
	var compressed bytes.Buffer
	zipWriter := gzip.NewWriter(&compressed)
	tarWriter := tar.NewWriter(zipWriter)
	for name, contents := range map[string][]byte{"db/trivy.db": database, "db/metadata.json": metadata} {
		if err := tarWriter.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: int64(len(contents)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tarWriter.Write(contents); err != nil {
			t.Fatal(err)
		}
	}
	if err := tarWriter.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zipWriter.Close(); err != nil {
		t.Fatal(err)
	}
	return compressed.Bytes()
}
