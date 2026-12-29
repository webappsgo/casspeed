package server

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
)

func TestFindPublicIPAddressesKeepsPublicFamiliesOnly(t *testing.T) {
	addresses := []net.Addr{
		&net.IPNet{IP: net.ParseIP("10.0.0.2")},
		&net.IPNet{IP: net.ParseIP("100.64.0.2")},
		&net.IPNet{IP: net.ParseIP("203.0.113.2")},
		&net.IPNet{IP: net.ParseIP("8.8.8.8")},
		&net.IPNet{IP: net.ParseIP("2606:4700:4700::1111")},
		&net.IPNet{IP: net.ParseIP("fd00::2")},
	}
	ipv4, ipv6 := findPublicIPAddresses(addresses)
	if ipv4 != "8.8.8.8" || ipv6 != "2606:4700:4700::1111" {
		t.Fatalf("public addresses = %q, %q", ipv4, ipv6)
	}
}

func TestCurrentPublicIPAddressesUsesLoadedSnapshot(t *testing.T) {
	publicIPCache.Lock()
	oldLoaded, oldIPv4, oldIPv6 := publicIPCache.loaded, publicIPCache.ipv4, publicIPCache.ipv6
	publicIPCache.loaded, publicIPCache.ipv4, publicIPCache.ipv6 = true, "8.8.4.4", "2606:4700:4700::1001"
	publicIPCache.Unlock()
	t.Cleanup(func() {
		publicIPCache.Lock()
		publicIPCache.loaded, publicIPCache.ipv4, publicIPCache.ipv6 = oldLoaded, oldIPv4, oldIPv6
		publicIPCache.Unlock()
	})
	ipv4, ipv6 := currentPublicIPAddresses()
	if ipv4 != "8.8.4.4" || ipv6 != "2606:4700:4700::1001" {
		t.Fatalf("cached addresses = %q, %q", ipv4, ipv6)
	}
}

func TestFirstPublicIPPrefersIPv4(t *testing.T) {
	publicIPCache.Lock()
	oldLoaded, oldIPv4, oldIPv6 := publicIPCache.loaded, publicIPCache.ipv4, publicIPCache.ipv6
	publicIPCache.loaded, publicIPCache.ipv4, publicIPCache.ipv6 = true, "8.8.4.4", "2606:4700:4700::1001"
	publicIPCache.Unlock()
	t.Cleanup(func() {
		publicIPCache.Lock()
		publicIPCache.loaded, publicIPCache.ipv4, publicIPCache.ipv6 = oldLoaded, oldIPv4, oldIPv6
		publicIPCache.Unlock()
	})
	if got := firstPublicIP(); got != "8.8.4.4" {
		t.Fatalf("firstPublicIP() = %q, want IPv4 address", got)
	}
}

func TestFetchIPRestrictsAddressFamilyAndRejectsPrivateResults(t *testing.T) {
	for _, test := range []struct {
		name string
		body string
		want string
	}{
		{name: "public IPv4", body: "8.8.8.8\n", want: "8.8.8.8"},
		{name: "IPv6 response to IPv4 lookup", body: "2606:4700:4700::1111\n"},
		{name: "private IPv4", body: "192.168.1.2\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(test.body))
			}))
			defer server.Close()
			got := fetchIP(server.URL, "tcp4")
			if test.want == "" {
				if got != nil {
					t.Fatalf("fetchIP() = %s, want nil", got)
				}
				return
			}
			if got == nil || got.String() != test.want {
				t.Fatalf("fetchIP() = %v, want %s", got, test.want)
			}
		})
	}
}

func TestSchedulerRegistersPublicIPRefresh(t *testing.T) {
	server := newRouteDriftServer(t)
	if err := server.initializeScheduler("UTC"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.Scheduler.Stop)
	task, err := server.Scheduler.GetTask("public_ip_refresh")
	if err != nil {
		t.Fatal(err)
	}
	if task.Schedule != "@every 12h" || !task.Enabled {
		t.Fatalf("public IP refresh task = %#v", task)
	}
	worker, err := server.Scheduler.GetTask("breach_notification_worker")
	if err != nil {
		t.Fatal(err)
	}
	if worker.Schedule != "*/1 * * * *" || !worker.Enabled {
		t.Fatalf("breach notification worker task = %#v", worker)
	}
	probe, err := server.Scheduler.GetTask("health_probe")
	if err != nil {
		t.Fatalf("health probe task is not registered under its required ID: %v", err)
	}
	if probe.Schedule != "@every 30s" || !probe.Enabled {
		t.Fatalf("health probe task = %#v", probe)
	}
}

func TestResolveSchedulerTimezoneFallbackWarnings(t *testing.T) {
	t.Run("unknown configured zone uses default with one warning", func(t *testing.T) {
		var warnings []string
		load := func(name string) (*time.Location, error) {
			if name == "America/New_York" {
				return time.FixedZone("default", -5*60*60), nil
			}
			return nil, errors.New("unknown timezone")
		}
		got := resolveSchedulerTimezone("Mars/Olympus_Mons", load, func(message string) { warnings = append(warnings, message) })
		if got != "America/New_York" || len(warnings) != 1 || !strings.Contains(warnings[0], "server.scheduler.timezone") || !strings.Contains(warnings[0], "America/New_York") {
			t.Fatalf("timezone = %q, warnings = %#v", got, warnings)
		}
	})
	t.Run("unavailable default falls back to UTC with warning", func(t *testing.T) {
		var warnings []string
		load := func(name string) (*time.Location, error) {
			if name == "UTC" {
				return time.UTC, nil
			}
			return nil, errors.New("timezone data unavailable")
		}
		got := resolveSchedulerTimezone("Mars/Olympus_Mons", load, func(message string) { warnings = append(warnings, message) })
		if got != "UTC" || len(warnings) != 1 || !strings.Contains(warnings[0], "Mars/Olympus_Mons") || !strings.Contains(warnings[0], "could not be loaded, using UTC") {
			t.Fatalf("timezone = %q, warnings = %#v", got, warnings)
		}
	})
	t.Run("missing default zone warns before UTC fallback", func(t *testing.T) {
		var warnings []string
		load := func(name string) (*time.Location, error) {
			if name == "UTC" {
				return time.UTC, nil
			}
			return nil, errors.New("timezone data unavailable")
		}
		got := resolveSchedulerTimezone("", load, func(message string) { warnings = append(warnings, message) })
		if got != "UTC" || len(warnings) != 1 || !strings.Contains(warnings[0], "default \"America/New_York\"") || !strings.Contains(warnings[0], "using UTC") {
			t.Fatalf("timezone = %q, warnings = %#v", got, warnings)
		}
	})
}

func TestGeoIPDatabasesDegradedWhenAnyRequiredDatabaseIsMissing(t *testing.T) {
	server := &Server{DataDir: t.TempDir()}
	if !server.geoIPDatabasesDegraded() {
		t.Fatal("GeoIP health reported current while required database files are absent")
	}
	server.DataDir = ""
	if !server.geoIPDatabasesDegraded() {
		t.Fatal("GeoIP health reported current without a data directory")
	}
}

func TestCleanupSessionsAppliesAnonymousResultRetention(t *testing.T) {
	st, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	ctx := context.Background()
	user := &model.User{ID: 0, Username: "history", Email: "history@example.com", PasswordHash: "hash"}
	if err := st.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	old := time.Now().UTC().Add(-48 * time.Hour)
	for _, test := range []*model.SpeedTest{
		{ID: "old-anonymous", Timestamp: old, ClientIPHash: "hash"},
		{ID: "recent-anonymous", Timestamp: time.Now().UTC(), ClientIPHash: "hash"},
		{ID: "old-account", UserID: model.UserIDString(user.ID), Timestamp: old, ClientIPHash: "hash"},
	} {
		if err := st.CreateSpeedTest(ctx, test); err != nil {
			t.Fatal(err)
		}
	}
	cfg := config.Default()
	cfg.Test.ResultsRetention = 1
	s := &Server{Config: cfg, Store: st}
	if err := s.cleanupSessions(ctx); err != nil {
		t.Fatal(err)
	}
	for id, wantPresent := range map[string]bool{"old-anonymous": false, "recent-anonymous": true, "old-account": true} {
		got, err := st.GetSpeedTest(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if (got != nil) != wantPresent {
			t.Errorf("result %q present = %t, want %t", id, got != nil, wantPresent)
		}
	}
}

func TestScheduledHealthCheckReportsServerMaintenance(t *testing.T) {
	server := newRouteDriftServer(t)
	if err := server.Store.Close(); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server.startListenerGeneration(listener, nil, server.httpTimeouts())
	t.Cleanup(func() { _ = server.closeListenerState(context.Background()) })
	if err := server.runScheduledHealthCheck(context.Background()); err != nil {
		t.Fatalf("health check rejected maintenance response: %v", err)
	}
}
