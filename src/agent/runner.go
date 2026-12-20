package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

type bufferedSamples struct {
	Samples []metricSample `json:"samples"`
}
type agentUpdateState struct {
	mu     sync.RWMutex
	status agentUpdateStatus
}
type discoveredCluster struct {
	primary string
	nodes   []string
}

func (s *agentUpdateState) set(value agentUpdateStatus) { s.mu.Lock(); s.status = value; s.mu.Unlock() }
func (s *agentUpdateState) get() agentUpdateStatus {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.status
}

func runAgent(ctx context.Context, api agentAPI, c runtimeConfig) error {
	started := time.Now()
	bufferPath := filepath.Join(c.dataPath, "agent-buffer.json")
	if err := os.MkdirAll(c.dataPath, 0700); err != nil {
		return err
	}
	if info, err := os.Lstat(bufferPath); err == nil && (info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0) {
		return errors.New("agent buffer file must be a private regular file")
	}
	if c.Collection.Enabled {
		if err := flushSamples(ctx, api, bufferPath, c.Collection.BatchSize); err != nil {
			if agentLogger != nil {
				agentLogger.Warn("agent.buffer_flush_failed", "error", err.Error())
			}
		}
	}
	var mu sync.Mutex
	updateState := &agentUpdateState{}
	if status, err := fetchAgentUpdates(ctx, api); err == nil {
		updateState.set(status)
		if c.Update.Auto && status.Release != nil {
			if err := installAgentUpdate(ctx, api, c, *status.Release); err != nil {
				return err
			}
			return errAgentRestart
		}
		if status.Required != "" && agentLogger != nil {
			agentLogger.Warn("agent.update_forced", "required_version", status.Required)
		}
	} else if agentLogger != nil {
		agentLogger.Warn("agent.update_check_failed", "error", err.Error())
	}
	reconnected := make(chan discoveredCluster, 1)
	policyCtx, cancelPolicy := context.WithTimeout(ctx, c.timeout)
	if err := api.pollPolicy(policyCtx); err != nil && agentLogger != nil {
		agentLogger.Warn("agent.policy_poll_failed", "error", err.Error())
	}
	cancelPolicy()
	go func() {
		interval := c.healthInterval
		if interval <= 0 {
			interval = 30 * time.Second
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				callCtx, cancel := context.WithTimeout(ctx, c.timeout)
				if err := api.pollPolicy(callCtx); err != nil && agentLogger != nil {
					agentLogger.Warn("agent.policy_poll_failed", "error", err.Error())
				}
				cancel()
			}
		}
	}()
	go func() {
		if !c.Health.Enabled {
			return
		}
		ticker := time.NewTicker(c.healthInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				callCtx, cancel := context.WithTimeout(ctx, c.timeout)
				state := updateState.get()
				err := api.health(callCtx, c, int64(time.Since(started).Seconds()), state.Available, state.Required)
				if err != nil {
					if primary, nodes, discoveryErr := api.discoverCluster(callCtx); discoveryErr == nil {
						select {
						case reconnected <- discoveredCluster{primary: primary, nodes: nodes}:
						default:
						}
					} else if agentLogger != nil {
						agentLogger.Warn("agent.connection_failed", "error", err.Error())
					}
				}
				cancel()
			}
		}
	}()
	var ticker *time.Ticker
	var collect <-chan time.Time
	if c.Collection.Enabled {
		ticker = time.NewTicker(c.interval)
		defer ticker.Stop()
		collect = ticker.C
	}
	updateTicker := time.NewTicker(c.updateInterval)
	defer updateTicker.Stop()
	for {
		select {
		case <-ctx.Done():
			flushAgentBufferOnShutdown(api, bufferPath, c)
			return nil
		case cluster := <-reconnected:
			applyDiscoveredCluster(&c, api, cluster.primary, cluster.nodes)
			if err := refreshAgentUpdate(ctx, api, c, updateState); errors.Is(err, errAgentRestart) {
				return errAgentRestart
			} else if err != nil && agentLogger != nil {
				agentLogger.Warn("agent.update_check_failed", "error", err.Error())
			}
		case <-updateTicker.C:
			if err := refreshAgentUpdate(ctx, api, c, updateState); errors.Is(err, errAgentRestart) {
				return errAgentRestart
			} else if err != nil && agentLogger != nil {
				agentLogger.Warn("agent.update_check_failed", "error", err.Error())
			}
		case <-collect:
			state := updateState.get()
			if state.Required != "" {
				continue
			}
			runCtx, cancel := context.WithTimeout(ctx, maxDuration(3*c.interval+time.Minute, 3*time.Minute))
			sample, err := measureHost(runCtx, api)
			cancel()
			if err != nil {
				if agentLogger != nil {
					agentLogger.Warn("agent.collection_failed", "error", err.Error())
				}
				continue
			}
			mu.Lock()
			err = appendSample(bufferPath, sample, c.Collection.BufferSize)
			if err == nil {
				err = flushSamples(ctx, api, bufferPath, c.Collection.BatchSize)
			}
			mu.Unlock()
			if err != nil {
				if agentLogger != nil {
					agentLogger.Warn("agent.report_failed", "error", err.Error())
				}
				continue
			}
			if agentLogger != nil {
				agentLogger.Info("agent.sample_reported", "recorded_at", sample.RecordedAt)
			}
		}
	}
}

func flushAgentBufferOnShutdown(api agentAPI, bufferPath string, c runtimeConfig) {
	if !c.Collection.Enabled {
		return
	}
	timeout := c.timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	flushCtx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if err := flushSamples(flushCtx, api, bufferPath, c.Collection.BatchSize); err != nil && agentLogger != nil {
		agentLogger.Warn("agent.shutdown_flush_failed", "error", err.Error())
	}
}

func refreshAgentUpdate(ctx context.Context, api agentAPI, c runtimeConfig, state *agentUpdateState) error {
	callCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	status, err := fetchAgentUpdates(callCtx, api)
	if err != nil {
		return err
	}
	state.set(status)
	if status.Required != "" && agentLogger != nil {
		agentLogger.Warn("agent.update_forced", "required_version", status.Required)
	}
	if c.Update.Auto && status.Release != nil {
		if err = installAgentUpdate(callCtx, api, c, *status.Release); err != nil {
			return err
		}
		return errAgentRestart
	}
	return nil
}

func maxDuration(a, b time.Duration) time.Duration {
	if a > b {
		return a
	}
	return b
}
func appendSample(path string, s metricSample, limit int) error {
	var b bufferedSamples
	if raw, err := os.ReadFile(path); err == nil {
		if err = json.Unmarshal(raw, &b); err != nil {
			return fmt.Errorf("read agent buffer: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	b.Samples = append(b.Samples, s)
	if len(b.Samples) > limit {
		b.Samples = append([]metricSample(nil), b.Samples[len(b.Samples)-limit:]...)
	}
	encoded, err := json.Marshal(b)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".agent-buffer-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if err = tmp.Chmod(0600); err == nil {
		_, err = tmp.Write(encoded)
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmpPath, path)
}
func flushSamples(ctx context.Context, api agentAPI, path string, batchSize int) error {
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var b bufferedSamples
	if err = json.Unmarshal(raw, &b); err != nil {
		return fmt.Errorf("parse agent buffer: %w", err)
	}
	if len(b.Samples) == 0 {
		return nil
	}
	max := batchSize
	if max < 1 {
		max = 100
	}
	if max > 1000 {
		max = 1000
	}
	for len(b.Samples) > 0 {
		end := max
		if end > len(b.Samples) {
			end = len(b.Samples)
		}
		callCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		err = api.report(callCtx, b.Samples[:end])
		cancel()
		if err != nil {
			return err
		}
		b.Samples = b.Samples[end:]
		encoded, e := json.Marshal(b)
		if e != nil {
			return e
		}
		if e = os.WriteFile(path, encoded, 0600); e != nil {
			return e
		}
	}
	return os.Remove(path)
}

func measureHost(ctx context.Context, api agentAPI) (metricSample, error) {
	base := *api.currentBase()
	var start struct {
		OK   bool `json:"ok"`
		Data struct {
			TestID   string `json:"test_id"`
			Duration int    `json:"duration_seconds"`
		} `json:"data"`
	}
	err := plainRequest(ctx, api.client, http.MethodPost, endpointAt(&base, "/speed-tests", api.version), nil, &start, api.lang)
	if err != nil {
		return metricSample{}, err
	}
	if start.Data.TestID == "" {
		return metricSample{}, errors.New("server returned no speed-test ID")
	}
	duration := time.Duration(start.Data.Duration) * time.Second
	if duration < time.Second || duration > 2*time.Minute {
		duration = 10 * time.Second
	}
	down, err := measurePhase(ctx, api.client, endpointAt(&base, "/speed-tests/"+url.PathEscape(start.Data.TestID)+"/download", api.version), false, duration, api.lang)
	if err != nil {
		return metricSample{}, err
	}
	up, err := measurePhase(ctx, api.client, endpointAt(&base, "/speed-tests/"+url.PathEscape(start.Data.TestID)+"/uploads", api.version), true, duration, api.lang)
	if err != nil {
		return metricSample{}, err
	}
	ping, jitter, loss := measureLatency(ctx, api.client, endpointAt(&base, "/server/healthz", api.version), api.lang)
	result := map[string]any{"type": "result", "download_mbps": down, "upload_mbps": up, "ping_ms": ping, "jitter_ms": jitter, "packet_loss": loss}
	if err = sendResult(ctx, api.client, base, api.version, start.Data.TestID, result, api.lang); err != nil {
		return metricSample{}, err
	}
	s := collectHostMetrics(ctx)
	s.RecordedAt = time.Now().UTC().Format(time.RFC3339Nano)
	s.CustomMetrics = map[string]any{"download_mbps": down, "upload_mbps": up, "ping_ms": ping, "jitter_ms": jitter, "packet_loss": loss}
	return s, nil
}

func plainRequest(ctx context.Context, client *http.Client, method, endpoint string, body any, dst any, languages ...string) error {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, r)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Cache-Control", "no-store")
	if len(languages) > 0 && languages[0] != "" {
		req.Header.Set("Accept-Language", languages[0])
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return errors.Join(fmt.Errorf("speed-test request returned HTTP %d", resp.StatusCode), resp.Body.Close())
	}
	var resultErr error
	if dst != nil {
		resultErr = json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(dst)
	} else {
		_, resultErr = io.Copy(io.Discard, resp.Body)
	}
	return errors.Join(resultErr, resp.Body.Close())
}

func measurePhase(ctx context.Context, client *http.Client, endpoint string, upload bool, duration time.Duration, languages ...string) (float64, error) {
	const block = 1 << 20
	var payload []byte
	if upload {
		payload = make([]byte, block)
		if _, err := rand.Read(payload); err != nil {
			return 0, err
		}
	}
	deadline := time.Now().Add(duration)
	requestDeadline := deadline.Add(30 * time.Second)
	var total int64
	for time.Now().Before(deadline) {
		callCtx, cancel := context.WithDeadline(ctx, requestDeadline)
		var r io.Reader
		if upload {
			r = bytes.NewReader(payload)
		}
		req, err := http.NewRequestWithContext(callCtx, map[bool]string{true: http.MethodPost, false: http.MethodGet}[upload], endpoint+"?bytes="+fmt.Sprint(block), r)
		if err != nil {
			cancel()
			return 0, err
		}
		if upload {
			req.Header.Set("Content-Type", "application/octet-stream")
		}
		req.Header.Set("Cache-Control", "no-store")
		if len(languages) > 0 && languages[0] != "" {
			req.Header.Set("Accept-Language", languages[0])
		}
		started := time.Now()
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			if ctx.Err() != nil {
				return 0, ctx.Err()
			}
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			closeErr := resp.Body.Close()
			cancel()
			return 0, errors.Join(fmt.Errorf("speed-test transfer returned HTTP %d", resp.StatusCode), closeErr)
		}
		if upload {
			var answer struct {
				Data struct {
					Bytes int64 `json:"bytes"`
				} `json:"data"`
			}
			err = json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&answer)
			if err == nil {
				total += answer.Data.Bytes
			}
		} else {
			n, e := io.Copy(io.Discard, io.LimitReader(resp.Body, block+1))
			total += n
			err = e
		}
		closeErr := resp.Body.Close()
		cancel()
		if err = errors.Join(err, closeErr); err != nil {
			return 0, err
		}
		if time.Since(started) > duration+30*time.Second {
			return 0, errors.New("speed-test transfer exceeded its deadline")
		}
	}
	if duration <= 0 || total == 0 {
		return 0, errors.New("speed test transferred no data")
	}
	return float64(total) * 8 / duration.Seconds() / 1_000_000, nil
}

func measureLatency(ctx context.Context, client *http.Client, endpoint string, languages ...string) (float64, float64, float64) {
	const count = 10
	latencies := make([]float64, 0, count)
	failed := 0
	for i := 0; i < count; i++ {
		callCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		req, err := http.NewRequestWithContext(callCtx, http.MethodGet, endpoint, nil)
		if err != nil {
			failed++
			cancel()
			continue
		}
		req.Header.Set("Cache-Control", "no-store")
		if len(languages) > 0 && languages[0] != "" {
			req.Header.Set("Accept-Language", languages[0])
		}
		start := time.Now()
		resp, err := client.Do(req)
		if err != nil {
			failed++
		} else {
			_, readErr := io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			closeErr := resp.Body.Close()
			if readErr != nil || closeErr != nil || resp.StatusCode < 200 || resp.StatusCode >= 500 {
				failed++
			} else {
				latencies = append(latencies, float64(time.Since(start).Microseconds())/1000)
			}
		}
		cancel()
	}
	if len(latencies) == 0 {
		return 0, 0, 100
	}
	sum := 0.0
	for _, n := range latencies {
		sum += n
	}
	mean := sum / float64(len(latencies))
	variance := 0.0
	for _, n := range latencies {
		variance += (n - mean) * (n - mean)
	}
	if len(latencies) > 1 {
		variance /= float64(len(latencies) - 1)
	}
	return mean, math.Sqrt(variance), float64(failed) / count * 100
}

func sendResult(ctx context.Context, client *http.Client, base url.URL, version, testID string, result map[string]any, languages ...string) (resultErr error) {
	wsURL := base
	switch wsURL.Scheme {
	case "https":
		wsURL.Scheme = "wss"
	case "http":
		wsURL.Scheme = "ws"
	default:
		return errors.New("unsupported websocket scheme")
	}
	wsURL.Path = strings.TrimRight(wsURL.Path, "/") + "/api/" + version + "/speed-tests/" + url.PathEscape(testID) + "/status"
	var dialer websocket.Dialer
	dialer.Jar = client.Jar
	dialer.HandshakeTimeout = 10 * time.Second
	var headers http.Header
	if len(languages) > 0 && languages[0] != "" {
		headers = http.Header{"Accept-Language": []string{languages[0]}}
	}
	conn, _, err := dialer.DialContext(ctx, wsURL.String(), headers)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, conn.Close()) }()
	_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if err = conn.WriteJSON(result); err != nil {
		return err
	}
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	var response map[string]any
	return conn.ReadJSON(&response)
}
