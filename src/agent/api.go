package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"time"
)

type agentAPI struct {
	base       *url.URL
	fallback   *url.URL
	version    string
	adminPath  string
	lang       string
	client     *http.Client
	token      string
	retry      int
	retryDelay time.Duration
	connection *agentConnection
}
type agentConnection struct {
	mu     sync.RWMutex
	active *url.URL
	nodes  []*url.URL
}
type httpStatusError struct {
	code    int
	message string
}

func (e httpStatusError) Error() string   { return e.message }
func (e httpStatusError) StatusCode() int { return e.code }

func (a agentAPI) routeBase() string {
	if strings.HasPrefix(a.token, "adm_") {
		return "/server/" + url.PathEscape(a.adminPath) + "/agents"
	}
	return "/users/agents"
}
func endpointAt(base *url.URL, path, version string) string {
	route, err := url.ParseRequestURI(path)
	if err != nil {
		return ""
	}
	u := *base
	basePath := strings.TrimRight(u.Path, "/")
	baseEscapedPath := strings.TrimRight(u.EscapedPath(), "/")
	u.Path = basePath + "/api/" + version + route.Path
	u.RawPath = baseEscapedPath + "/api/" + version + route.EscapedPath()
	u.RawQuery = route.RawQuery
	u.ForceQuery = route.ForceQuery
	u.Fragment = ""
	return u.String()
}
func (a agentAPI) request(ctx context.Context, method, path string, body any, dst any) error {
	var encoded []byte
	var err error
	if body != nil {
		encoded, err = json.Marshal(body)
		if err != nil {
			return err
		}
	}
	attempts := a.retry + 1
	if attempts < 1 {
		attempts = 1
	}
	if attempts > 21 {
		attempts = 21
	}
	candidates := a.candidates()
	if len(candidates) == 0 {
		return errors.New("no server cluster nodes are configured")
	}
	for _, base := range candidates {
		for attempt := 0; attempt < attempts; attempt++ {
			var r io.Reader
			if encoded != nil {
				r = bytes.NewReader(encoded)
			}
			req, e := http.NewRequestWithContext(ctx, method, endpointAt(base, path, a.version), r)
			if e != nil {
				return e
			}
			req.Header.Set("Accept", "application/json")
			req.Header.Set("Accept-Language", a.lang)
			if body != nil {
				req.Header.Set("Content-Type", "application/json")
			}
			req.Header.Set("Authorization", "Bearer "+a.token)
			resp, e := a.client.Do(req)
			if e != nil {
				err = e
			} else if resp.StatusCode < 200 || resp.StatusCode >= 300 {
				data, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
				_ = resp.Body.Close()
				statusErr := httpStatusError{code: resp.StatusCode, message: fmt.Sprintf("server returned HTTP %d", resp.StatusCode) + sanitizeServerMessage(data)}
				if resp.StatusCode < 500 {
					return statusErr
				}
				err = statusErr
			} else {
				if dst == nil {
					_, err = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
					_ = resp.Body.Close()
				} else {
					err = json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(dst)
					_ = resp.Body.Close()
					if err != nil {
						return fmt.Errorf("decode server response: %w", err)
					}
				}
				if err == nil {
					a.setActive(base)
					return nil
				}
			}
			if attempt+1 < attempts {
				delay := a.retryDelay
				if delay < 0 {
					delay = 0
				}
				timer := time.NewTimer(delay)
				select {
				case <-ctx.Done():
					timer.Stop()
					return ctx.Err()
				case <-timer.C:
				}
			}
		}
	}
	return err
}

func (a agentAPI) candidates() []*url.URL {
	result := make([]*url.URL, 0, 2)
	seen := make(map[string]bool)
	if a.base != nil {
		result = append(result, a.base)
		seen[a.base.String()] = true
	}
	if a.connection != nil {
		a.connection.mu.RLock()
		active := a.connection.active
		nodes := append([]*url.URL(nil), a.connection.nodes...)
		a.connection.mu.RUnlock()
		if active != nil && !seen[active.String()] {
			result = append(result, active)
			seen[active.String()] = true
		}
		for _, node := range nodes {
			if node != nil && !seen[node.String()] {
				result = append(result, node)
				seen[node.String()] = true
			}
		}
	}
	if a.fallback != nil && !seen[a.fallback.String()] {
		result = append(result, a.fallback)
	}
	return result
}
func (a agentAPI) setActive(base *url.URL) {
	if a.connection == nil {
		return
	}
	a.connection.mu.Lock()
	copyURL := *base
	a.connection.active = &copyURL
	a.connection.mu.Unlock()
}
func (a agentAPI) currentBase() *url.URL {
	if a.connection != nil {
		a.connection.mu.RLock()
		active := a.connection.active
		a.connection.mu.RUnlock()
		if active != nil {
			return active
		}
	}
	return a.base
}

type healthResponse struct {
	OK   bool `json:"ok"`
	Data struct {
		Cluster struct {
			Primary string   `json:"primary"`
			Nodes   []string `json:"nodes"`
		} `json:"cluster"`
	} `json:"data"`
}

func (a agentAPI) discoverCluster(ctx context.Context) (string, []string, error) {
	var last error
	for _, base := range a.candidates() {
		var response healthResponse
		err := plainRequest(ctx, a.client, http.MethodGet, endpointAt(base, "/server/healthz", a.version), nil, &response, a.lang)
		if err != nil {
			last = err
			continue
		}
		if !response.OK {
			last = errors.New("server health response is invalid")
			continue
		}
		a.setActive(base)
		return response.Data.Cluster.Primary, response.Data.Cluster.Nodes, nil
	}
	if last == nil {
		last = errors.New("no server cluster nodes are configured")
	}
	return "", nil, last
}
func (a agentAPI) replaceNodes(nodes []string) {
	if a.connection == nil {
		return
	}
	parsed := make([]*url.URL, 0, len(nodes))
	seen := map[string]bool{}
	for _, node := range nodes {
		candidate, err := url.Parse(strings.TrimSpace(node))
		if err != nil || candidate.Host == "" || (candidate.Scheme != "http" && candidate.Scheme != "https") || candidate.User != nil || candidate.RawQuery != "" || candidate.Fragment != "" {
			continue
		}
		normalized := strings.TrimRight(candidate.String(), "/")
		if seen[normalized] {
			continue
		}
		seen[normalized] = true
		candidate.Path = strings.TrimRight(candidate.Path, "/")
		parsed = append(parsed, candidate)
	}
	a.connection.mu.Lock()
	a.connection.nodes = parsed
	a.connection.mu.Unlock()
}
func sanitizeServerMessage(data []byte) string {
	var e struct {
		Message string `json:"message"`
	}
	if json.Unmarshal(data, &e) == nil && e.Message != "" {
		m := strings.Map(func(r rune) rune {
			if r < ' ' {
				return -1
			}
			return r
		}, e.Message)
		if len(m) > 180 {
			m = m[:180]
		}
		return ": " + m
	}
	return ""
}

type registrationResponse struct {
	OK   bool `json:"ok"`
	Data struct {
		AgentID    string    `json:"agent_id"`
		Name       string    `json:"name"`
		ServerTime time.Time `json:"server_time"`
	} `json:"data"`
}

func (a agentAPI) register(ctx context.Context, c runtimeConfig) (registrationResponse, error) {
	var out registrationResponse
	body := map[string]any{"hostname": c.Identity.Hostname, "os": runtime.GOOS, "arch": runtime.GOARCH, "version": Version, "tags": c.Identity.Tags, "interval_seconds": int(c.interval.Seconds())}
	if c.Identity.DisplayName != "" {
		body["display_name"] = c.Identity.DisplayName
	}
	err := a.request(ctx, http.MethodPost, a.routeBase()+"/register", body, &out)
	if err != nil {
		return out, err
	}
	if !out.OK || out.Data.AgentID == "" {
		return out, errors.New("server returned an invalid registration response")
	}
	return out, nil
}
func (a agentAPI) health(ctx context.Context, c runtimeConfig, uptime int64, updates ...string) error {
	var response json.RawMessage
	body := map[string]any{"uptime_seconds": uptime, "interval_seconds": int(c.interval.Seconds()), "version": Version}
	if len(updates) > 0 && updates[0] != "" {
		body["update_available"] = updates[0]
	}
	if len(updates) > 1 && updates[1] != "" {
		body["update_required"] = updates[1]
	}
	return a.request(ctx, http.MethodPost, a.routeBase()+"/heartbeat", body, &response)
}

func (a agentAPI) pollPolicy(ctx context.Context) error {
	var response struct {
		OK   bool              `json:"ok"`
		Data []json.RawMessage `json:"data"`
	}
	if err := a.request(ctx, http.MethodGet, a.routeBase()+"/policy?after_seq=0", nil, &response); err != nil {
		return err
	}
	if !response.OK || response.Data == nil {
		return errors.New("server returned an invalid agent policy response")
	}
	if len(response.Data) != 0 {
		return errors.New("server returned unsupported agent instructions")
	}
	return nil
}

type metricSample struct {
	RecordedAt       string         `json:"recorded_at"`
	CPUPercent       *float64       `json:"cpu_percent,omitempty"`
	MemoryPercent    *float64       `json:"memory_percent,omitempty"`
	MemoryUsedBytes  *int64         `json:"memory_used_bytes,omitempty"`
	MemoryTotalBytes *int64         `json:"memory_total_bytes,omitempty"`
	DiskPercent      *float64       `json:"disk_percent,omitempty"`
	DiskUsedBytes    *int64         `json:"disk_used_bytes,omitempty"`
	DiskTotalBytes   *int64         `json:"disk_total_bytes,omitempty"`
	NetworkRXBytes   *int64         `json:"network_rx_bytes,omitempty"`
	NetworkTXBytes   *int64         `json:"network_tx_bytes,omitempty"`
	Load1            *float64       `json:"load_1,omitempty"`
	Load5            *float64       `json:"load_5,omitempty"`
	Load15           *float64       `json:"load_15,omitempty"`
	CustomMetrics    map[string]any `json:"custom_metrics,omitempty"`
}

func (a agentAPI) report(ctx context.Context, samples []metricSample) error {
	var response json.RawMessage
	return a.request(ctx, http.MethodPost, a.routeBase()+"/report", map[string]any{"samples": samples}, &response)
}

func validateAgentToken(token string) error {
	if len(token) < 36 || (!strings.HasPrefix(token, "usr_") && !strings.HasPrefix(token, "adm_")) {
		return errors.New("agent token must use the adm_ or usr_ prefix and contain at least 32 random characters")
	}
	return nil
}
func newRunID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", b), nil
}
