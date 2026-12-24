package server

import (
	"bytes"
	"context"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/logging"
)

func TestGeoIPCountryPolicy(t *testing.T) {
	tests := []struct {
		name      string
		config    config.GeoIPConfig
		country   string
		found     bool
		wantBlock bool
	}{
		{name: "deny country", config: config.GeoIPConfig{DenyCountries: []string{"CN"}}, country: "CN", found: true, wantBlock: true},
		{name: "allow country", config: config.GeoIPConfig{DenyCountries: []string{"CN"}}, country: "US", found: true},
		{name: "allowlist takes precedence", config: config.GeoIPConfig{DenyCountries: []string{"US"}, AllowCountries: []string{"US", "CA"}}, country: "US", found: true},
		{name: "country outside allowlist", config: config.GeoIPConfig{AllowCountries: []string{"US"}}, country: "CA", found: true, wantBlock: true},
		{name: "unknown allows by default", config: config.GeoIPConfig{UnknownBehavior: "allow"}},
		{name: "unknown can be blocked", config: config.GeoIPConfig{UnknownBehavior: "block"}, wantBlock: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := geoIPCountryBlocked(test.config, test.country, test.found); got != test.wantBlock {
				t.Fatalf("blocked = %t, want %t", got, test.wantBlock)
			}
		})
	}
}

func TestGeoIPMiddlewareFailsOpenAndHonorsAllowlist(t *testing.T) {
	server := minimalServer()
	server.Config.Server.GeoIP.UnknownBehavior = "block"
	server.geoIPCountryLookup = func(net.IP) (string, bool, bool) { return "", false, false }
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	wrapped := server.geoIPMiddleware(next)
	request := httptest.NewRequest(http.MethodGet, "http://casspeed.test/", nil)
	request.RemoteAddr = "8.8.8.8:1234"
	response := httptest.NewRecorder()
	wrapped.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("unavailable database status = %d, want fail-open %d", response.Code, http.StatusNoContent)
	}

	server.geoIPCountryLookup = func(net.IP) (string, bool, bool) { return "CN", true, true }
	server.Config.Server.GeoIP.DenyCountries = []string{"CN"}
	request = httptest.NewRequest(http.MethodGet, "http://casspeed.test/", nil)
	request.RemoteAddr = "8.8.8.8:1234"
	request = request.WithContext(contextWithAllowlisted(request.Context()))
	response = httptest.NewRecorder()
	wrapped.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("allowlisted status = %d, want %d", response.Code, http.StatusNoContent)
	}
}

func TestGeoIPMiddlewareBlocksConfiguredCountryAfterLookup(t *testing.T) {
	server := minimalServer()
	server.Config.Server.GeoIP.DenyCountries = []string{"CN"}
	server.geoIPCountryLookup = func(net.IP) (string, bool, bool) { return "CN", true, true }
	wrapped := server.geoIPMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	request := httptest.NewRequest(http.MethodGet, "http://casspeed.test/", nil)
	request.RemoteAddr = "8.8.8.8:1234"
	response := httptest.NewRecorder()
	wrapped.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("denied country status = %d, want %d", response.Code, http.StatusForbidden)
	}
}

func TestGeoIPMiddlewareAppliesUnknownPolicyToMissingClientAddress(t *testing.T) {
	server := minimalServer()
	server.Config.Server.GeoIP.UnknownBehavior = "block"
	var lookupCalled bool
	server.geoIPCountryLookup = func(address net.IP) (string, bool, bool) {
		lookupCalled = true
		if address != nil {
			t.Fatalf("missing client address was parsed as %q", address)
		}
		return "", true, false
	}
	wrapped := server.geoIPMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	request := httptest.NewRequest(http.MethodGet, "http://casspeed.test/", nil)
	request.RemoteAddr = "invalid"
	response := httptest.NewRecorder()
	wrapped.ServeHTTP(response, request)
	if !lookupCalled || response.Code != http.StatusForbidden {
		t.Fatalf("missing-address GeoIP response = %d, lookup called = %t; want forbidden with lookup", response.Code, lookupCalled)
	}
}

func TestGeoIPMiddlewareDoesNotApplyUnknownPolicyToPrivateAddress(t *testing.T) {
	server := minimalServer()
	server.Config.Server.GeoIP.UnknownBehavior = "block"
	lookupCalled := false
	server.geoIPCountryLookup = func(net.IP) (string, bool, bool) {
		lookupCalled = true
		return "", true, false
	}
	wrapped := server.geoIPMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	request := httptest.NewRequest(http.MethodGet, "http://casspeed.test/", nil)
	request.RemoteAddr = "10.0.0.1:1234"
	response := httptest.NewRecorder()
	wrapped.ServeHTTP(response, request)
	if lookupCalled || response.Code != http.StatusNoContent {
		t.Fatalf("private-address GeoIP response = %d, lookup called = %t; want allowed without lookup", response.Code, lookupCalled)
	}
}

func TestGeoIPRiskSignalContextAccess(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "http://casspeed.test/", nil)
	if _, ok := GeoIPRiskSignalFromContext(request.Context()); ok {
		t.Fatal("GeoIP risk signal unexpectedly exists before lookup")
	}
	want := GeoIPRiskSignal{CountryCode: "US", City: "Example", ASN: 64500, Organization: "Example Network"}
	request = request.WithContext(context.WithValue(request.Context(), geoIPRiskSignalContextKey{}, want))
	if got, ok := GeoIPRiskSignalFromContext(request.Context()); !ok || got != want {
		t.Fatalf("GeoIPRiskSignalFromContext() = %#v, %t; want %#v, true", got, ok, want)
	}
}

func TestGeoIPUnavailableIsLoggedAtMostOncePerMinute(t *testing.T) {
	var output bytes.Buffer
	server := minimalServer()
	server.Logger = &logging.Logger{Error: log.New(&output, "", 0)}
	first := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	server.logGeoIPUnavailableAt(first)
	server.logGeoIPUnavailableAt(first.Add(59 * time.Second))
	if got := output.String(); got != "geoip_unavailable: country database is unavailable; country restrictions are failing open\n" {
		t.Fatalf("GeoIP unavailable logs before the interval = %q", got)
	}
	server.logGeoIPUnavailableAt(first.Add(time.Minute))
	if got := output.String(); got != "geoip_unavailable: country database is unavailable; country restrictions are failing open\ngeoip_unavailable: country database is unavailable; country restrictions are failing open\n" {
		t.Fatalf("GeoIP unavailable logs after the interval = %q", got)
	}
}

func contextWithAllowlisted(ctx context.Context) context.Context {
	return context.WithValue(ctx, allowlistedRequestContextKey{}, true)
}
