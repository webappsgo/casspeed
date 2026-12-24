package securitydata

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestGeoIPCountryLookupErrorFailsOpenButUnlistedAddressIsUnknown(t *testing.T) {
	if country, available, found := geoIPCountryResult("", errors.New("lookup failed")); country != "" || available || found {
		t.Fatalf("failed lookup = %q, %t, %t; want unavailable and not found", country, available, found)
	}
	if country, available, found := geoIPCountryResult("", nil); country != "" || !available || found {
		t.Fatalf("unlisted address = %q, %t, %t; want available and unknown", country, available, found)
	}
	if country, available, found := geoIPCountryResult(" us ", nil); country != "US" || !available || !found {
		t.Fatalf("located address = %q, %t, %t; want US and found", country, available, found)
	}
}

func TestGeoIPDatabaseIDsUseIndependentCityFamilies(t *testing.T) {
	want := []string{"asn", "country", "city_ipv4", "city_ipv6"}
	if got := GeoIPDatabaseIDs(); !reflect.DeepEqual(got, want) {
		t.Fatalf("GeoIP database IDs = %#v, want %#v", got, want)
	}
}

func TestGeoIPFileIdentityInvalidatesSameSizeAndModTimeReplacement(t *testing.T) {
	directory := t.TempDir()
	originalPath := filepath.Join(directory, "original.mmdb")
	replacementPath := filepath.Join(directory, "replacement.mmdb")
	if err := os.WriteFile(originalPath, []byte("same bytes"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(replacementPath, []byte("same bytes"), 0600); err != nil {
		t.Fatal(err)
	}
	fixedTime := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, path := range []string{originalPath, replacementPath} {
		if err := os.Chtimes(path, fixedTime, fixedTime); err != nil {
			t.Fatal(err)
		}
	}
	original, err := os.Stat(originalPath)
	if err != nil {
		t.Fatal(err)
	}
	replacement, err := os.Stat(replacementPath)
	if err != nil {
		t.Fatal(err)
	}
	if original.Size() != replacement.Size() || !original.ModTime().Equal(replacement.ModTime()) {
		t.Fatalf("fixture metadata differ: original size/time = %d/%s, replacement = %d/%s", original.Size(), original.ModTime(), replacement.Size(), replacement.ModTime())
	}
	if !geoIPFileInfoMatches(original, original) {
		t.Fatal("same database file did not match its cached identity")
	}
	if geoIPFileInfoMatches(original, replacement) {
		t.Fatal("distinct same-size, same-modtime files matched the cached identity")
	}
}

func TestGeoIPSourcesMatchAIContract(t *testing.T) {
	want := map[string]geoIPSource{
		"asn": {
			ID: "asn", Filename: "origin-asn.mmdb",
			URL:  "https://github.com/sapics/ip-location-db/releases/download/latest/origin-asn.mmdb",
			Type: "ASN (compat=GeoLite2-ASN)", Address: "8.8.8.8",
		},
		"country": {
			ID: "country", Filename: "user-country.mmdb",
			URL:  "https://github.com/sapics/ip-location-db/releases/download/latest/user-country.mmdb",
			Type: "Country (compat=GeoLite2-Country)", Address: "8.8.8.8",
		},
		"city_ipv4": {
			ID: "city_ipv4", Filename: "dbip-city-ipv4.mmdb",
			URL:  "https://github.com/sapics/ip-location-db/releases/download/latest/dbip-city-ipv4.mmdb",
			Type: "city ipv4", Address: "8.8.8.8",
		},
		"city_ipv6": {
			ID: "city_ipv6", Filename: "dbip-city-ipv6.mmdb",
			URL:  "https://github.com/sapics/ip-location-db/releases/download/latest/dbip-city-ipv6.mmdb",
			Type: "city ipv6", Address: "2001:4860:4860::8888",
		},
	}
	for id, expected := range want {
		var actual geoIPSource
		for _, source := range geoIPSources {
			if source.ID == id {
				actual = source
				break
			}
		}
		if actual != expected {
			t.Errorf("%s source = %#v, want %#v", id, actual, expected)
		}
	}
}

func TestGeoIPCurrentUpstreamDatabases(t *testing.T) {
	if os.Getenv("CASSPEED_TEST_GEOIP_UPSTREAM") != "1" {
		t.Skip("set CASSPEED_TEST_GEOIP_UPSTREAM=1 to verify live upstream databases")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Minute)
	defer cancel()
	directory := t.TempDir()
	if err := UpdateGeoIP(ctx, directory, nil); err != nil {
		t.Fatalf("download current upstream GeoIP databases: %v", err)
	}
	for _, id := range GeoIPDatabaseIDs() {
		t.Run(id, func(t *testing.T) {
			metadata, known := GeoIPDatabaseMetadata(directory, id)
			wantType, typeKnown := GeoIPDatabaseType(id)
			if !known || !typeKnown {
				t.Fatalf("GeoIP database %q has no registered metadata", id)
			}
			if metadata.File == "" || metadata.Size <= 0 || metadata.BuildEpoch <= 0 || metadata.DatabaseType != wantType {
				t.Fatalf("downloaded database metadata = %#v, want type %q and positive size/build epoch", metadata, wantType)
			}
			if status := GeoIPDatabaseHealth(directory, id, time.Now().UTC()); status != "ok" {
				t.Fatalf("downloaded database health = %q, want ok", status)
			}
		})
	}
}

func TestGeoIPLookupHandlesPrivateAndUnavailableAddresses(t *testing.T) {
	service := NewGeoIPService(nvdTestTempDir(t))
	defer service.Close()
	for _, address := range []net.IP{nil, net.ParseIP("127.0.0.1"), net.ParseIP("10.0.0.1"), net.ParseIP("169.254.1.1"), net.ParseIP("224.0.0.1")} {
		country, available, found := service.Country(address)
		if country != "" || !available || found {
			t.Errorf("Country(%v) = %q, %t, %t", address, country, available, found)
		}
		if record, available := service.Lookup(address); available || record != (GeoIPRecord{}) {
			t.Errorf("Lookup(%v) = %#v, %t", address, record, available)
		}
	}
	country, available, found := service.Country(net.ParseIP("8.8.8.8"))
	if country != "" || available || found {
		t.Fatalf("Country() without a database = %q, %t, %t", country, available, found)
	}
	if record, available := service.Lookup(net.ParseIP("8.8.8.8")); available || record != (GeoIPRecord{}) {
		t.Fatalf("Lookup() without databases = %#v, %t", record, available)
	}
	if _, ok := service.reader("unknown"); ok {
		t.Fatal("reader() returned a database for an unknown ID")
	}
}

func TestUpdateGeoIPReportsIndependentSourceFailures(t *testing.T) {
	if err := UpdateGeoIP(context.Background(), " ", nil); err == nil {
		t.Fatal("UpdateGeoIP() accepted an empty directory")
	}
	client := &http.Client{Transport: geoIPRoundTripper(func(request *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader("missing")),
			Header: make(http.Header), Request: request,
		}, nil
	})}
	err := UpdateGeoIP(context.Background(), nvdTestTempDir(t), client)
	if err == nil {
		t.Fatal("UpdateGeoIP() succeeded when every source returned HTTP 404")
	}
	for _, id := range GeoIPDatabaseIDs() {
		if !strings.Contains(err.Error(), id) {
			t.Errorf("joined update error %q omits source %q", err, id)
		}
	}
}

func TestGeoIPDownloadRejectsHTTPSDowngradeRedirect(t *testing.T) {
	redirectReached := false
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		redirectReached = true
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer upstream.Close()
	source := geoIPSources[0]
	source.URL = upstream.URL
	err := updateGeoIPSource(context.Background(), upstream.Client(), nvdTestTempDir(t), source)
	if err == nil || !strings.Contains(err.Error(), "must use HTTPS") {
		t.Fatalf("HTTP downgrade redirect error = %v", err)
	}
	if redirectReached {
		t.Fatal("GeoIP downloader followed a redirect to HTTP")
	}
}

type geoIPRoundTripper func(*http.Request) (*http.Response, error)

func (roundTrip geoIPRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	return roundTrip(request)
}

func TestGeoIPDatabaseHealthIsIndependentPerSource(t *testing.T) {
	directory := nvdTestTempDir(t)
	for _, id := range GeoIPDatabaseIDs() {
		if status := GeoIPDatabaseHealth(directory, id, time.Now().UTC()); status != "degraded" {
			t.Errorf("missing %s status = %q, want degraded", id, status)
		}
	}
	if status := GeoIPDatabaseHealth(directory, "unknown", time.Now().UTC()); status != "degraded" {
		t.Fatalf("unknown database status = %q, want degraded", status)
	}
}

func TestGeoIPMissingDatabaseIsDegraded(t *testing.T) {
	directory := nvdTestTempDir(t)
	if status := GeoIPDatabaseHealth(directory, "city_ipv6", time.Now().UTC()); status != "degraded" {
		t.Fatalf("missing GeoIP database status = %q, want degraded", status)
	}
}

func TestGeoIPMarkerFreshnessBoundaryAndInvalidValues(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		name   string
		marker string
		want   bool
	}{
		{name: "exact refresh boundary", marker: now.Add(-geoIPRefreshAge).Format(time.RFC3339), want: true},
		{name: "older than refresh boundary", marker: now.Add(-geoIPRefreshAge - time.Second).Format(time.RFC3339)},
		{name: "slightly future marker", marker: now.Add(time.Minute).Format(time.RFC3339), want: true},
		{name: "future marker", marker: now.Add(time.Minute + time.Second).Format(time.RFC3339)},
		{name: "malformed marker", marker: "yesterday"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := geoIPMarkerFresh([]byte(test.marker), now); got != test.want {
				t.Fatalf("geoIPMarkerFresh(%q) = %t, want %t", test.marker, got, test.want)
			}
		})
	}
}

func TestGeoIPInvalidDownloadPreservesDatabaseAndMarker(t *testing.T) {
	directory := nvdTestTempDir(t)
	source := geoIPSources[0]
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("not an MMDB"))
	}))
	defer server.Close()
	source.URL = server.URL
	path := filepath.Join(directory, source.Filename)
	markerPath := filepath.Join(directory, source.ID+".last_updated")
	if err := os.WriteFile(path, []byte("previous database"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(markerPath, []byte("previous marker"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := updateGeoIPSource(context.Background(), server.Client(), directory, source); err == nil {
		t.Fatal("invalid MMDB download unexpectedly succeeded")
	}
	for name, want := range map[string]string{path: "previous database", markerPath: "previous marker"} {
		got, err := os.ReadFile(name)
		if err != nil || string(got) != want {
			t.Errorf("%s = %q, err = %v; want %q", name, got, err, want)
		}
	}
}
