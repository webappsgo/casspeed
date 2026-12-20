package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/config"
)

func TestBaseURLMiddlewareStripsConfiguredPrefixAndPreservesGeneratedPrefix(t *testing.T) {
	server := minimalServer()
	server.Config = config.Default()
	server.Config.Server.BaseURL = "/myproject"
	var gotPath, gotPrefix string
	handler := server.baseURLMiddleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotPrefix = requestPathPrefix(r)
	}))
	request := httptest.NewRequest(http.MethodGet, "/myproject/server/healthz", nil)
	handler.ServeHTTP(httptest.NewRecorder(), request)
	if gotPath != "/server/healthz" || gotPrefix != "/myproject" {
		t.Fatalf("configured prefix routing: path=%q prefix=%q", gotPath, gotPrefix)
	}
}

func TestBaseURLMiddlewareSupportsProxyStrippedPath(t *testing.T) {
	server := minimalServer()
	server.Config = config.Default()
	server.Config.Server.BaseURL = "/configured"
	var gotPath, gotPrefix string
	withTrustedProxy := trustedProxyMiddleware(config.TrustedProxyConfig{Additional: []string{"127.0.0.1/32"}})(server.baseURLMiddleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotPrefix = requestPathPrefix(r)
	})))
	request := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	request.RemoteAddr = "127.0.0.1:4567"
	request.Header.Set("X-Forwarded-Prefix", "/proxy")
	withTrustedProxy.ServeHTTP(httptest.NewRecorder(), request)
	if gotPath != "/server/healthz" || gotPrefix != "/proxy" {
		t.Fatalf("proxy prefix precedence: path=%q prefix=%q", gotPath, gotPrefix)
	}
}

func TestNormalizeDomainEntryStripsSchemePathPortAndTrailingDot(t *testing.T) {
	for _, test := range []struct{ input, want string }{
		{"https://EXAMPLE.test:8443/path", "example.test"},
		{"http://example.test./healthz", "example.test"},
		{"example.test:8080/path", "example.test"},
		{"https://*.example.test/path", "*.example.test"},
		{"bad host/path", ""},
	} {
		if got := normalizeDomainEntry(test.input); got != test.want {
			t.Errorf("normalizeDomainEntry(%q) = %q, want %q", test.input, got, test.want)
		}
	}
}

func TestRequestDomainsUsesNormalizedEntries(t *testing.T) {
	t.Setenv("DOMAIN", "https://speed.example.test:8443/path,api.example.test.")
	domains := requestDomains()
	for _, want := range []string{"speed.example.test", "api.example.test", "*.example.test"} {
		if !containsString(domains, want) {
			t.Errorf("requestDomains() = %#v, missing %q", domains, want)
		}
	}
}

func TestLearnedDomainWildcardHonorsSamplesAndWindow(t *testing.T) {
	s := minimalServer()
	s.Config = config.Default()
	s.Config.Server.URLDetection.MinSamples = 3
	s.Config.Server.URLDetection.SampleWindow = "5m"
	now := time.Now().UTC()
	s.learnedOriginSamples = []learnedOriginSample{
		{host: "example.test", observedAt: now.Add(-time.Minute)},
		{host: "www.example.test", observedAt: now.Add(-30 * time.Second)},
		{host: "api.example.test", observedAt: now},
	}
	if got := s.learnedDomainPatterns(); len(got) != 1 || got[0] != "*.example.test" {
		t.Fatalf("learnedDomainPatterns() = %#v, want [*.example.test]", got)
	}
	s.learnedOriginSamples[0].observedAt = now.Add(-6 * time.Minute)
	if got := s.learnedDomainPatterns(); len(got) != 0 {
		t.Fatalf("learnedDomainPatterns() with expired sample = %#v, want none", got)
	}
}

func TestLearnedDomainWildcardRequiresDistinctHosts(t *testing.T) {
	s := minimalServer()
	s.Config = config.Default()
	now := time.Now().UTC()
	s.learnedOriginSamples = []learnedOriginSample{
		{host: "www.example.test", observedAt: now},
		{host: "www.example.test", observedAt: now},
		{host: "www.example.test", observedAt: now},
	}
	if got := s.learnedDomainPatterns(); len(got) != 0 {
		t.Fatalf("learnedDomainPatterns() = %#v, want none for a single host", got)
	}
}

func TestLearnedDomainSamplesAreBoundedToNewestObservations(t *testing.T) {
	s := minimalServer()
	s.Config = config.Default()
	now := time.Now().UTC()
	s.learnedOriginSamples = make([]learnedOriginSample, maxLearnedOriginSamples+1)
	for i := range s.learnedOriginSamples {
		s.learnedOriginSamples[i] = learnedOriginSample{host: "old.example.test", observedAt: now.Add(time.Duration(i) * time.Nanosecond)}
	}
	s.learnedOriginSamples[len(s.learnedOriginSamples)-1].host = "api.example.test"

	s.originMutex.Lock()
	s.pruneLearnedOriginSamplesLocked(now)
	s.originMutex.Unlock()

	if len(s.learnedOriginSamples) != maxLearnedOriginSamples {
		t.Fatalf("retained %d samples, want %d", len(s.learnedOriginSamples), maxLearnedOriginSamples)
	}
	if got := s.learnedDomainPatterns(); len(got) != 1 || got[0] != "*.example.test" {
		t.Fatalf("learnedDomainPatterns() = %#v, want [*.example.test]", got)
	}
}

func TestTrustedProxySchemeIsRememberedWithoutLiveReload(t *testing.T) {
	t.Setenv("DOMAIN", "")
	s := minimalServer()
	s.Config.Server.TrustedProxies.Additional = []string{"203.0.113.10"}
	s.Config.Server.URLDetection.LiveReload = false
	request := httptest.NewRequest(http.MethodGet, "http://backend/", nil)
	request.RemoteAddr = "203.0.113.10:12345"
	request.Header.Set("X-Forwarded-Host", "speed.example.test")
	request.Header.Set("X-Forwarded-Proto", "https")
	handler := trustedProxyMiddleware(s.Config.Server.TrustedProxies)(s.learnProxyOrigins(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})))
	handler.ServeHTTP(httptest.NewRecorder(), request)
	if got := s.schemeWithoutRequest(); got != "https" {
		t.Fatalf("schemeWithoutRequest() = %q, want remembered https", got)
	}
	if len(s.learnedOrigins) != 0 {
		t.Fatalf("live-reload-disabled request changed live origins: %#v", s.learnedOrigins)
	}
}
