package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type clientHealthCluster struct {
	Primary string    `json:"primary"`
	Nodes   *[]string `json:"nodes"`
}

type clientHealthResponse struct {
	Cluster clientHealthCluster `json:"cluster"`
}

func normalizeClusterURLs(urls []string, primary string) []string {
	seen := make(map[string]struct{}, len(urls)+1)
	result := make([]string, 0, len(urls)+1)
	for _, candidate := range append([]string{primary}, urls...) {
		candidate = strings.TrimRight(strings.TrimSpace(candidate), "/")
		if !validServerURL(candidate) {
			continue
		}
		if _, ok := seen[candidate]; ok {
			continue
		}
		seen[candidate] = struct{}{}
		result = append(result, candidate)
	}
	return result
}

func clientAPIVersionPath(version, path string) string {
	if version == "" {
		version = "v1"
	}
	if !strings.HasPrefix(path, "/api/v1/") {
		return path
	}
	return "/api/" + version + strings.TrimPrefix(path, "/api/v1")
}

func refreshCLICluster(client *http.Client, primary *url.URL, token string, versions ...string) ([]string, bool, error) {
	if client == nil || primary == nil {
		return nil, false, errors.New("server URL is unavailable")
	}
	version := "v1"
	if len(versions) > 0 && versions[0] != "" {
		version = versions[0]
	}
	if resolved, err := resolveCLIAPIVersion(version); err != nil {
		return nil, false, err
	} else {
		version = resolved
	}
	endpoint := strings.TrimRight(primary.String(), "/") + "/api/" + version + "/server/healthz"
	request, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, false, fmt.Errorf("create cluster health request: %w", err)
	}
	request.Header.Set("Accept", "application/json")
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, false, fmt.Errorf("request cluster health: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	if invalidTokenResponse(response) {
		return nil, false, tokenInvalidError{}
	}
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		return nil, false, fmt.Errorf("cluster health returned %s", response.Status)
	}
	var health clientHealthResponse
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&health); err != nil {
		return nil, false, fmt.Errorf("decode cluster health: %w", err)
	}
	if health.Cluster.Nodes == nil {
		return nil, false, nil
	}
	advertised := normalizeClusterURLs(*health.Cluster.Nodes, "")
	advertisedPrimary := strings.TrimRight(strings.TrimSpace(health.Cluster.Primary), "/")
	if advertisedPrimary == "" {
		return advertised, true, nil
	}
	for _, candidate := range advertised {
		if candidate == advertisedPrimary {
			return normalizeClusterURLs(advertised, advertisedPrimary), true, nil
		}
	}
	return advertised, true, nil
}

type clientRetrySettings struct {
	attempts int
	delay    time.Duration
}

func requestWithClusterFailover(ctx context.Context, client *http.Client, primary *url.URL, method, path string, body []byte, headers http.Header, clusterURLs []string, settings ...clientRetrySettings) (*http.Response, *url.URL, error) {
	if primary == nil {
		return nil, nil, errors.New("server URL is unavailable")
	}
	retry := clientRetrySettings{attempts: 2}
	if len(settings) > 0 {
		retry = settings[0]
	}
	if retry.attempts < 1 {
		retry.attempts = 1
	}
	primaryURL := strings.TrimRight(primary.String(), "/")
	urls := normalizeClusterURLs(clusterURLs, primaryURL)
	lastErr := errors.New("no cluster URLs are configured")
	for _, candidate := range urls {
		parsed, err := url.Parse(candidate)
		if err != nil {
			lastErr = err
			continue
		}
		var requestErr error
		for attempt := 0; attempt < retry.attempts; attempt++ {
			target := strings.TrimRight(candidate, "/") + path
			request, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(body))
			if err != nil {
				requestErr = err
				break
			}
			request.Header = headers.Clone()
			response, err := client.Do(request)
			if err != nil {
				if response != nil {
					_ = response.Body.Close()
				}
				requestErr = err
				if attempt+1 < retry.attempts && !waitClientRetry(ctx, retry.delay) {
					return nil, nil, ctx.Err()
				}
				continue
			}
			if response.StatusCode < http.StatusInternalServerError {
				return response, parsed, nil
			}
			requestErr = fmt.Errorf("server returned %s", response.Status)
			_ = response.Body.Close()
			if attempt+1 < retry.attempts && !waitClientRetry(ctx, retry.delay) {
				return nil, nil, ctx.Err()
			}
		}
		lastErr = requestErr
	}
	return nil, nil, fmt.Errorf("cannot reach casspeed server at any of %d configured URLs (last error: %v)", len(urls), lastErr)
}

func waitClientRetry(ctx context.Context, delay time.Duration) bool {
	if delay <= 0 {
		return true
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}

func clusterPromotionDue(primaryDownSince time.Time, now time.Time) bool {
	return !primaryDownSince.IsZero() && now.Sub(primaryDownSince) > 5*time.Minute
}
