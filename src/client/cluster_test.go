package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRefreshCLIClusterUsesOnlyAdvertisedURLs(t *testing.T) {
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"status":"healthy","cluster":{"enabled":true,"primary":"https://not-advertised.example","nodes":["https://peer.example","invalid","https://peer.example/"]}}`)
	}))
	defer peer.Close()
	base, err := url.Parse(peer.URL)
	if err != nil {
		t.Fatal(err)
	}
	got, present, err := refreshCLICluster(peer.Client(), base, "")
	if err != nil {
		t.Fatal(err)
	}
	if !present || len(got) != 1 || got[0] != "https://peer.example" {
		t.Fatalf("cluster URLs = %#v, present = %t; want only advertised valid URL", got, present)
	}
}

func TestRefreshCLIClusterUsesConfiguredAPIVersion(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v7/server/healthz" {
			t.Errorf("health path = %q, want /api/v7/server/healthz", r.URL.Path)
		}
		_, _ = io.WriteString(w, `{"cluster":{"nodes":["https://peer.example"]}}`)
	}))
	defer server.Close()
	base, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	urls, present, err := refreshCLICluster(server.Client(), base, "", "v7")
	if err != nil || !present || len(urls) != 1 || urls[0] != "https://peer.example" {
		t.Fatalf("cluster refresh = %#v, present=%t, err=%v", urls, present, err)
	}
}

func TestRefreshCLIClusterPrefersAdvertisedPrimary(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"cluster":{"primary":"https://node2.example/","nodes":["https://node1.example","https://node2.example"]}}`)
	}))
	defer server.Close()
	base, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	urls, present, err := refreshCLICluster(server.Client(), base, "")
	if err != nil {
		t.Fatal(err)
	}
	if !present || len(urls) != 2 || urls[0] != "https://node2.example" || urls[1] != "https://node1.example" {
		t.Fatalf("cluster URLs = %#v, present = %t; want advertised primary first", urls, present)
	}
}

func TestClientAPIVersionPathOnlyReplacesVersionedAPIPaths(t *testing.T) {
	for _, test := range []struct{ version, path, want string }{
		{version: "v2", path: "/api/v1/speed-tests", want: "/api/v2/speed-tests"},
		{version: "", path: "/api/v1/speed-tests", want: "/api/v1/speed-tests"},
		{version: "v2", path: "/api/healthz", want: "/api/healthz"},
		{version: "v2", path: "/server/healthz", want: "/server/healthz"},
	} {
		if got := clientAPIVersionPath(test.version, test.path); got != test.want {
			t.Errorf("clientAPIVersionPath(%q, %q) = %q, want %q", test.version, test.path, got, test.want)
		}
	}
}

func TestRequestWithClusterFailoverRetriesPrimaryAndUsesListedPeer(t *testing.T) {
	primaryCalls := 0
	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		primaryCalls++
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))
	defer primary.Close()
	peerCalls := 0
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		peerCalls++
		if r.Header.Get("Authorization") != "Bearer usr_test" {
			t.Errorf("authorization header = %q", r.Header.Get("Authorization"))
		}
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer peer.Close()
	base, err := url.Parse(primary.URL)
	if err != nil {
		t.Fatal(err)
	}
	response, reached, err := requestWithClusterFailover(context.Background(), primary.Client(), base, http.MethodGet, "/api/healthz", nil, http.Header{"Authorization": []string{"Bearer usr_test"}}, []string{peer.URL})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK || reached.String() != peer.URL {
		t.Fatalf("response = %d at %q; want 200 from listed peer", response.StatusCode, reached)
	}
	if primaryCalls != 2 || peerCalls != 1 {
		t.Fatalf("calls primary=%d peer=%d; want 2 and 1", primaryCalls, peerCalls)
	}
}

func TestRequestWithClusterFailoverDoesNotRetryClientErrors(t *testing.T) {
	primaryCalls := 0
	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		primaryCalls++
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	}))
	defer primary.Close()
	peerCalls := 0
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		peerCalls++
		w.WriteHeader(http.StatusOK)
	}))
	defer peer.Close()
	base, err := url.Parse(primary.URL)
	if err != nil {
		t.Fatal(err)
	}
	response, reached, err := requestWithClusterFailover(context.Background(), primary.Client(), base, http.MethodGet, "/api/healthz", nil, make(http.Header), []string{peer.URL})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusUnauthorized || reached.String() != primary.URL || primaryCalls != 1 || peerCalls != 0 {
		t.Fatalf("response=%d reached=%q calls primary=%d peer=%d", response.StatusCode, reached, primaryCalls, peerCalls)
	}
}

func TestRequestWithClusterFailoverHonorsConfiguredRetryCountAndDelay(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))
	defer server.Close()
	base, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	_, _, err = requestWithClusterFailover(context.Background(), server.Client(), base, http.MethodGet, "/", nil, make(http.Header), nil, clientRetrySettings{attempts: 3, delay: 10 * time.Millisecond})
	if err == nil {
		t.Fatal("unavailable server unexpectedly succeeded")
	}
	if calls != 3 {
		t.Fatalf("request attempts = %d, want 3", calls)
	}
	if time.Since(started) < 20*time.Millisecond {
		t.Fatalf("retry delay was not applied: %s", time.Since(started))
	}
}

func TestRequestWithClusterFailoverAcceptsSingleAttemptSetting(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))
	defer server.Close()
	base, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = requestWithClusterFailover(context.Background(), server.Client(), base, http.MethodGet, "/", nil, make(http.Header), nil, clientRetrySettings{attempts: 1})
	if err == nil || calls != 1 {
		t.Fatalf("error=%v attempts=%d, want error and one attempt", err, calls)
	}
}

func TestRequestWithClusterFailoverReportsTotalFailure(t *testing.T) {
	primary, err := url.Parse("http://127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	peer, err := url.Parse("http://127.0.0.1:2")
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = requestWithClusterFailover(context.Background(), &http.Client{Timeout: 100 * time.Millisecond}, primary, http.MethodGet, "/api/healthz", nil, make(http.Header), []string{peer.String()})
	if err == nil || !strings.Contains(err.Error(), "at any of 2 configured URLs") || !strings.Contains(err.Error(), "last error:") {
		t.Fatalf("total failure = %v", err)
	}
}

func TestClusterPersistenceAndPromotionPreserveOtherConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cli.yml")
	if err := os.WriteFile(path, []byte("auth:\n  token: usr_saved\nserver:\n  primary: https://old.example\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := saveServerCluster(path, []string{"https://old.example", "https://peer.example"}); err != nil {
		t.Fatal(err)
	}
	if err := promoteServerPrimary(path, "https://peer.example"); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadCLIConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Primary != "https://peer.example" || len(cfg.Server.Cluster) != 2 || cfg.Server.Cluster[0] != "https://old.example" || cfg.Auth.Token != "usr_saved" {
		t.Fatalf("promoted config = %#v", cfg)
	}
}

func TestClusterPromotionWaitsForFiveMinutes(t *testing.T) {
	now := time.Now()
	if clusterPromotionDue(time.Time{}, now) || clusterPromotionDue(now.Add(-5*time.Minute), now) || !clusterPromotionDue(now.Add(-5*time.Minute-time.Second), now) {
		t.Fatal("promotion timer did not enforce a delay greater than five minutes")
	}
}
