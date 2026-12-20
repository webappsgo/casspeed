package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestAgentUpdateStateSetAndGet(t *testing.T) {
	var state agentUpdateState
	if got := state.get(); got != (agentUpdateStatus{}) {
		t.Fatalf("zero update state = %#v", got)
	}
	release := &agentRelease{Version: "2.0.0", SHA256: strings.Repeat("a", 64)}
	want := agentUpdateStatus{Available: "2.0.0", Required: "1.5.0", Release: release}
	state.set(want)
	got := state.get()
	if got.Available != want.Available || got.Required != want.Required || got.Release != release {
		t.Fatalf("update state = %#v, want %#v", got, want)
	}
}

func TestRunAgentStopsCleanlyWhenContextIsCanceled(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	base, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	config := runtimeConfig{
		dataPath:       t.TempDir(),
		timeout:        time.Second,
		interval:       time.Minute,
		healthInterval: time.Minute,
		updateInterval: time.Hour,
	}
	api := agentAPI{base: base, version: "v1", token: "usr_" + strings.Repeat("a", 32), client: server.Client()}
	if err := runAgent(ctx, api, config); err != nil {
		t.Fatalf("runAgent() returned an error after cancellation: %v", err)
	}
}

func TestRunAgentPollsPolicyWhenHealthReportingIsDisabled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var policyCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/autodiscover":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true,"data":{"agent_versions":{}}}`))
		case "/api/v1/users/agents/policy":
			policyCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true,"data":[]}`))
			cancel()
		default:
			t.Errorf("unexpected agent request: %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	base, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	config := defaultConfig()
	config.Health.Enabled = false
	config.Collection.Enabled = false
	api := agentAPI{base: base, version: "v1", token: "usr_" + strings.Repeat("a", 32), client: server.Client()}
	runtime := runtimeConfig{
		config:         config,
		dataPath:       t.TempDir(),
		timeout:        time.Second,
		healthInterval: 10 * time.Millisecond,
		updateInterval: time.Hour,
	}
	if err := runAgent(ctx, api, runtime); err != nil {
		t.Fatalf("runAgent() returned an error after policy cancellation: %v", err)
	}
	if got := policyCalls.Load(); got != 1 {
		t.Fatalf("policy polls = %d, want one", got)
	}
}

func TestRunAgentFlushesBufferedSamplesAfterContextCancellation(t *testing.T) {
	var reported atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/users/agents/report" {
			http.NotFound(w, r)
			return
		}
		reported.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()
	base, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	dataPath := t.TempDir()
	bufferPath := filepath.Join(dataPath, "agent-buffer.json")
	if err := appendSample(bufferPath, metricSample{RecordedAt: "2026-12-06T12:00:00Z"}, 10); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	api := agentAPI{base: base, version: "v1", token: "usr_" + strings.Repeat("a", 32), client: server.Client()}
	agentConfig := defaultConfig()
	agentConfig.Collection.Enabled = true
	agentConfig.Collection.BatchSize = 10
	config := runtimeConfig{
		config:         agentConfig,
		dataPath:       dataPath,
		timeout:        2 * time.Second,
		interval:       time.Minute,
		healthInterval: time.Minute,
		updateInterval: time.Hour,
	}
	if err := runAgent(ctx, api, config); err != nil {
		t.Fatalf("runAgent() returned an error after cancellation: %v", err)
	}
	if got := reported.Load(); got != 1 {
		t.Fatalf("report requests = %d, want one final shutdown flush", got)
	}
	if _, err := os.Stat(bufferPath); !os.IsNotExist(err) {
		t.Fatalf("successfully flushed buffer remains: stat error = %v", err)
	}
}

func TestRefreshAgentUpdateStoresRequiredMinimumVersion(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/autodiscover" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"data":{"agent_versions":{},"agent_min_version":"v999.0.0"}}`))
	}))
	defer server.Close()
	base, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	api := agentAPI{base: base, version: "v1", token: "usr_" + strings.Repeat("a", 32), client: server.Client()}
	config := runtimeConfig{timeout: time.Second}
	var state agentUpdateState
	if err := refreshAgentUpdate(context.Background(), api, config, &state); err != nil {
		t.Fatalf("refreshAgentUpdate() error = %v", err)
	}
	if got := state.get().Required; got != "v999.0.0" {
		t.Fatalf("required agent version = %q, want v999.0.0", got)
	}
}

func TestMeasureHostRejectsMissingIDAndFailedDownload(t *testing.T) {
	for _, test := range []struct {
		name string
		body string
	}{
		{name: "missing ID", body: `{"ok":true,"data":{"duration_seconds":1}}`},
		{name: "failed download", body: `{"ok":true,"data":{"test_id":"test-id","duration_seconds":1}}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost && r.URL.Path == "/api/v1/speed-tests" {
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write([]byte(test.body))
					return
				}
				w.WriteHeader(http.StatusBadGateway)
			}))
			defer server.Close()
			base, err := url.Parse(server.URL)
			if err != nil {
				t.Fatal(err)
			}
			api := agentAPI{base: base, version: "v1", client: server.Client()}
			if _, err := measureHost(context.Background(), api); err == nil {
				t.Fatal("measureHost() accepted a missing test ID or failed transfer")
			}
		})
	}
}

func TestSendResultRejectsUnsupportedScheme(t *testing.T) {
	if err := sendResult(context.Background(), http.DefaultClient, url.URL{Scheme: "file"}, "v1", "test", map[string]any{}); err == nil {
		t.Fatal("sendResult() accepted a non-HTTP scheme")
	}
}

func TestMaxDuration(t *testing.T) {
	for _, test := range []struct {
		name string
		a    time.Duration
		b    time.Duration
		want time.Duration
	}{
		{name: "first is larger", a: 5 * time.Second, b: time.Second, want: 5 * time.Second},
		{name: "second is larger", a: time.Second, b: 5 * time.Second, want: 5 * time.Second},
		{name: "equal", a: time.Second, b: time.Second, want: time.Second},
		{name: "zero values", want: 0},
		{name: "negative values", a: -time.Second, b: -2 * time.Second, want: -time.Second},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := maxDuration(test.a, test.b); got != test.want {
				t.Fatalf("maxDuration(%s, %s) = %s, want %s", test.a, test.b, got, test.want)
			}
		})
	}
}

func TestAppendSamplePersistsPrivateBufferAndReportsErrors(t *testing.T) {
	path := filepath.Join(t.TempDir(), "buffer.json")
	for _, recordedAt := range []string{"first", "second", "third"} {
		if err := appendSample(path, metricSample{RecordedAt: recordedAt}, 2); err != nil {
			t.Fatalf("appendSample(%q): %v", recordedAt, err)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var saved bufferedSamples
	if err := json.Unmarshal(data, &saved); err != nil {
		t.Fatal(err)
	}
	if len(saved.Samples) != 2 || saved.Samples[0].RecordedAt != "second" || saved.Samples[1].RecordedAt != "third" {
		t.Fatalf("bounded buffer samples = %#v", saved.Samples)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("buffer mode = %v, stat error = %v; want 0600", info, err)
	}

	corrupt := filepath.Join(t.TempDir(), "corrupt.json")
	if err := os.WriteFile(corrupt, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := appendSample(corrupt, metricSample{}, 5); err == nil || !strings.Contains(err.Error(), "read agent buffer") {
		t.Fatalf("appendSample() corrupt-buffer error = %v", err)
	}
	if err := appendSample(filepath.Join(t.TempDir(), "missing", "buffer.json"), metricSample{}, 1); err == nil {
		t.Fatal("appendSample() accepted a missing parent directory")
	}
}

func TestFlushSamplesBatchesReportsAndRemovesBuffer(t *testing.T) {
	var requests int32
	var reports [][]string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/service/api/v1/users/agents/report" || r.Method != http.MethodPost {
			t.Errorf("report request = %s %s", r.Method, r.URL.Path)
		}
		var body struct {
			Samples []metricSample `json:"samples"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode report request: %v", err)
		}
		batch := make([]string, 0, len(body.Samples))
		for _, sample := range body.Samples {
			batch = append(batch, sample.RecordedAt)
		}
		reports = append(reports, batch)
		atomic.AddInt32(&requests, 1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()

	path := filepath.Join(t.TempDir(), "buffer.json")
	for _, value := range []string{"one", "two", "three", "four", "five"} {
		if err := appendSample(path, metricSample{RecordedAt: value}, 10); err != nil {
			t.Fatal(err)
		}
	}
	if err := flushSamples(context.Background(), testAgentAPI(server, "usr_secret"), path, 2); err != nil {
		t.Fatal(err)
	}
	if got := atomic.LoadInt32(&requests); got != 3 {
		t.Fatalf("report request count = %d, want 3", got)
	}
	if fmt.Sprint(reports) != "[[one two] [three four] [five]]" {
		t.Fatalf("report batches = %#v", reports)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("successfully flushed buffer remains: stat error = %v", err)
	}
}

func TestFlushSamplesPreservesUnsentDataOnReportFailure(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()
	path := filepath.Join(t.TempDir(), "buffer.json")
	for _, value := range []string{"one", "two", "three"} {
		if err := appendSample(path, metricSample{RecordedAt: value}, 10); err != nil {
			t.Fatal(err)
		}
	}
	if err := flushSamples(context.Background(), testAgentAPI(server, "usr_secret"), path, 2); err == nil {
		t.Fatal("flushSamples() accepted a failed report")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("unsent buffer was removed: %v", err)
	}
	var saved bufferedSamples
	if err := json.Unmarshal(data, &saved); err != nil {
		t.Fatal(err)
	}
	if len(saved.Samples) != 3 || saved.Samples[0].RecordedAt != "one" {
		t.Fatalf("failed first batch altered buffer: %#v", saved.Samples)
	}
}

func TestFlushSamplesHandlesMissingEmptyMalformedAndClampedBatches(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.json")
	if err := flushSamples(context.Background(), agentAPI{}, missing, 10); err != nil {
		t.Fatalf("missing buffer error = %v", err)
	}
	empty := filepath.Join(t.TempDir(), "empty.json")
	if err := os.WriteFile(empty, []byte(`{"samples":[]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := flushSamples(context.Background(), agentAPI{}, empty, 10); err != nil {
		t.Fatalf("empty buffer error = %v", err)
	}
	malformed := filepath.Join(t.TempDir(), "malformed.json")
	if err := os.WriteFile(malformed, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := flushSamples(context.Background(), agentAPI{}, malformed, 10); err == nil || !strings.Contains(err.Error(), "parse agent buffer") {
		t.Fatalf("malformed buffer error = %v", err)
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Samples []metricSample `json:"samples"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode report request: %v", err)
		}
		if len(body.Samples) > 1000 {
			t.Errorf("oversized batch has %d samples", len(body.Samples))
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	defer server.Close()
	path := filepath.Join(t.TempDir(), "clamped.json")
	samples := make([]metricSample, 1001)
	for index := range samples {
		samples[index].RecordedAt = fmt.Sprint(index)
	}
	data, err := json.Marshal(bufferedSamples{Samples: samples})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := flushSamples(context.Background(), testAgentAPI(server, "usr_secret"), path, 1001); err != nil {
		t.Fatal(err)
	}
}

func TestPlainRequestHeadersJSONStatusAndDecodeErrors(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cache-Control") != "no-store" || r.Header.Get("Accept-Language") != "de" {
			t.Errorf("request headers = %#v", r.Header)
		}
		if r.Method == http.MethodPost {
			if r.Header.Get("Content-Type") != "application/json" {
				t.Errorf("content type = %q", r.Header.Get("Content-Type"))
			}
			var body map[string]string
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body["name"] != "agent" {
				t.Errorf("request JSON = %#v, error = %v", body, err)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()

	var response struct {
		OK bool `json:"ok"`
	}
	if err := plainRequest(context.Background(), server.Client(), http.MethodGet, server.URL, nil, &response, "de"); err != nil || !response.OK {
		t.Fatalf("plainRequest() = %#v, %v", response, err)
	}
	if err := plainRequest(context.Background(), server.Client(), http.MethodPost, server.URL, map[string]string{"name": "agent"}, nil, "de"); err != nil {
		t.Fatalf("plainRequest() without response target: %v", err)
	}
	if err := plainRequest(context.Background(), server.Client(), http.MethodGet, "://invalid", nil, nil); err == nil {
		t.Fatal("plainRequest() accepted malformed endpoint")
	}
	if err := plainRequest(context.Background(), server.Client(), http.MethodPost, server.URL, func() {}, nil); err == nil {
		t.Fatal("plainRequest() accepted an unmarshalable request body")
	}

	statusServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }))
	defer statusServer.Close()
	if err := plainRequest(context.Background(), statusServer.Client(), http.MethodGet, statusServer.URL, nil, nil); err == nil || !strings.Contains(err.Error(), "HTTP 403") {
		t.Fatalf("plainRequest() status error = %v", err)
	}
	malformedServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("not-json")) }))
	defer malformedServer.Close()
	if err := plainRequest(context.Background(), malformedServer.Client(), http.MethodGet, malformedServer.URL, nil, &response); err == nil {
		t.Fatal("plainRequest() accepted malformed response JSON")
	}
}

func TestMeasurePhaseDownloadsUploadsAndRejectsFailures(t *testing.T) {
	var downloads, uploads int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cache-Control") != "no-store" || r.Header.Get("Accept-Language") != "it" || r.URL.Query().Get("bytes") != "1048576" {
			t.Errorf("transfer request = %s %s headers=%#v", r.Method, r.URL.String(), r.Header)
		}
		if r.Method == http.MethodGet {
			atomic.AddInt32(&downloads, 1)
			_, _ = w.Write(make([]byte, 2048))
			return
		}
		atomic.AddInt32(&uploads, 1)
		if r.Header.Get("Content-Type") != "application/octet-stream" {
			t.Errorf("upload content type = %q", r.Header.Get("Content-Type"))
		}
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
			t.Errorf("read upload: %v", err)
		}
		_, _ = w.Write([]byte(`{"data":{"bytes":1048576}}`))
	}))
	defer server.Close()

	down, err := measurePhase(context.Background(), server.Client(), server.URL, false, 10*time.Millisecond, "it")
	if err != nil || down <= 0 {
		t.Fatalf("download measurement = %f, %v", down, err)
	}
	up, err := measurePhase(context.Background(), server.Client(), server.URL, true, time.Second, "it")
	if err != nil || up <= 0 {
		t.Fatalf("upload measurement = %f, %v", up, err)
	}
	if atomic.LoadInt32(&downloads) == 0 || atomic.LoadInt32(&uploads) == 0 {
		t.Fatalf("transfer counts = downloads %d, uploads %d", downloads, uploads)
	}

	if _, err := measurePhase(context.Background(), server.Client(), server.URL, false, 0, "it"); err == nil || !strings.Contains(err.Error(), "transferred no data") {
		t.Fatalf("zero-duration measurement error = %v", err)
	}
	failureServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) }))
	defer failureServer.Close()
	if _, err := measurePhase(context.Background(), failureServer.Client(), failureServer.URL, false, time.Second, "it"); err == nil || !strings.Contains(err.Error(), "HTTP 502") {
		t.Fatalf("failed transfer error = %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := measurePhase(ctx, server.Client(), server.URL, false, time.Second); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled transfer error = %v, want context canceled", err)
	}
}

func TestMeasureLatencyReportsSuccessAndFailureRates(t *testing.T) {
	var requests int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&requests, 1)
		if r.Header.Get("Accept-Language") != "es" || r.Header.Get("Cache-Control") != "no-store" {
			t.Errorf("latency request headers = %#v", r.Header)
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer server.Close()
	ping, jitter, loss := measureLatency(context.Background(), server.Client(), server.URL, "es")
	if atomic.LoadInt32(&requests) != 10 || ping <= 0 || jitter < 0 || loss != 0 {
		t.Fatalf("successful latency = ping %f, jitter %f, loss %f, requests %d", ping, jitter, loss, requests)
	}

	failureServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }))
	defer failureServer.Close()
	ping, jitter, loss = measureLatency(context.Background(), failureServer.Client(), failureServer.URL)
	if ping != 0 || jitter != 0 || loss != 100 {
		t.Fatalf("failed latency = ping %f, jitter %f, loss %f", ping, jitter, loss)
	}
}
