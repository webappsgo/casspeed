package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestRunManualAgentUpdateReportsAvailabilityAndCleansFailedDownload(t *testing.T) {
	previousTemp := os.Getenv("TMPDIR")
	tempRoot := t.TempDir()
	if err := os.Setenv("TMPDIR", tempRoot); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if previousTemp == "" {
			_ = os.Unsetenv("TMPDIR")
		} else {
			_ = os.Setenv("TMPDIR", previousTemp)
		}
	})

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/autodiscover" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"ok":true,"data":{"agent_versions":{"%s":{"version":"2.0.0","sha256":"%s"}}}}`, runtime.GOOS+"-"+runtime.GOARCH, strings.Repeat("a", 64))
			return
		}
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer server.Close()
	base, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	api := agentAPI{base: base, version: "v1", token: "usr_" + strings.Repeat("a", 32), client: server.Client()}
	config := runtimeConfig{dataPath: filepath.Join(tempRoot, "data")}

	var stdout, stderr strings.Builder
	if code := runManualAgentUpdate(context.Background(), api, config, "check", &stdout, &stderr); code != 0 {
		t.Fatalf("update check exit = %d; stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), "2.0.0") {
		t.Fatalf("update check output = %q; want available version", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := runManualAgentUpdate(context.Background(), api, config, "yes", &stdout, &stderr); code != 1 {
		t.Fatalf("failed update exit = %d; stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	runRoot := filepath.Join(tempRoot, "casapps", "casspeed", "runs")
	entries, err := os.ReadDir(runRoot)
	if err != nil || len(entries) != 0 {
		t.Fatalf("failed update left temporary run entries %#v; read error = %v", entries, err)
	}
}

func TestAgentUpdateStateFilesArePrivateAndValidated(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "update-complete.json")
	if err := writeUpdateCompletion(path, "1.2.3", "2.0.0"); err != nil {
		t.Fatalf("writeUpdateCompletion() error = %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("update completion mode = %04o, want 0600", info.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != `{"previous_version":"1.2.3","version":"2.0.0"}` {
		t.Fatalf("update completion contents = %s", data)
	}
	if err := writePrivateJSON(filepath.Join(root, "missing", "state.json"), "value"); err == nil {
		t.Fatal("writePrivateJSON() succeeded when its parent directory was missing")
	}
	if err := syncUpdateDirectory(root); err != nil {
		t.Fatalf("syncUpdateDirectory() error = %v", err)
	}
	if err := syncUpdateDirectory(filepath.Join(root, "missing")); err == nil {
		t.Fatal("syncUpdateDirectory() succeeded for a missing directory")
	}
}

func TestLogAgentUpdateCompletionValidatesAndConsumesMarker(t *testing.T) {
	previousVersion := Version
	Version = "2.0.0"
	t.Cleanup(func() { Version = previousVersion })
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	root := t.TempDir()
	marker := filepath.Join(root, "completion.json")
	for _, contents := range []string{"not-json", `{}`, `{"version":"1.0.0"}`} {
		if err := os.WriteFile(marker, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
		logAgentUpdateCompletion(logger, marker)
		if _, err := os.Stat(marker); err != nil {
			t.Fatalf("invalid or mismatched marker %q was removed: %v", contents, err)
		}
	}
	if err := os.WriteFile(marker, []byte(`{"previous_version":"1.2.3","version":"2.0.0"}`), 0600); err != nil {
		t.Fatal(err)
	}
	logAgentUpdateCompletion(logger, marker)
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("completed update marker remains, stat error = %v", err)
	}
	logAgentUpdateCompletion(nil, marker)
	logAgentUpdateCompletion(logger, filepath.Join(root, "missing"))
}

func TestAgentUpdateVersionValidationAndOrdering(t *testing.T) {
	tests := []struct {
		name  string
		value string
		valid bool
	}{
		{name: "semantic version", value: "1.2.3", valid: true},
		{name: "version prefix", value: "v1.2.3", valid: true},
		{name: "calendar beta", value: "20261204120000-beta", valid: true},
		{name: "development label", value: "devel", valid: true},
		{name: "development hash minimum", value: "0123456", valid: true},
		{name: "seven-character development hash", value: "a1b2c3d", valid: true},
		{name: "empty", value: "", valid: false},
		{name: "incomplete semantic version", value: "1.2", valid: false},
		{name: "extra semantic component", value: "1.2.3.4", valid: false},
		{name: "invalid beta date", value: "20260230120000-beta", valid: false},
		{name: "short development hash", value: "abcdef", valid: false},
		{name: "non-hex development hash", value: "abcdefg", valid: false},
		{name: "even development hash", value: "a1b2c3d4", valid: false},
		{name: "long development hash", value: strings.Repeat("a", 40), valid: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := validVersion(test.value); got != test.valid {
				t.Fatalf("validVersion(%q) = %t, want %t", test.value, got, test.valid)
			}
		})
	}

	for _, test := range []struct {
		name      string
		candidate string
		current   string
		want      bool
	}{
		{name: "patch increase", candidate: "1.2.4", current: "1.2.3", want: true},
		{name: "major decrease", candidate: "1.9.9", current: "2.0.0", want: false},
		{name: "equal", candidate: "1.2.3", current: "1.2.3", want: false},
		{name: "empty candidate", candidate: "", current: "1.2.3", want: false},
		{name: "later beta", candidate: "20261204120001-beta", current: "20261204120000-beta", want: true},
		{name: "earlier beta", candidate: "20261204120000-beta", current: "20261204120001-beta", want: false},
		{name: "different devel hash", candidate: "a1b2c3d", current: "b2c3d4e", want: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := versionNewer(test.candidate, test.current); got != test.want {
				t.Fatalf("versionNewer(%q, %q) = %t, want %t", test.candidate, test.current, got, test.want)
			}
		})
	}
}

func TestAgentVersionPartsAndDevelHashBoundaries(t *testing.T) {
	parts, ok := versionParts("v10.20.30")
	if !ok || parts != [3]uint64{10, 20, 30} {
		t.Fatalf("versionParts() = %v, %t", parts, ok)
	}
	for _, value := range []string{"1.2", "1.2.3.4", "1.x.3", "18446744073709551616.0.0"} {
		if _, ok := versionParts(value); ok {
			t.Errorf("versionParts(%q) accepted malformed version", value)
		}
	}
	for _, test := range []struct {
		value string
		want  bool
	}{
		{value: "0123456", want: true},
		{value: "a1b2c3d", want: true},
		{value: "012345", want: false},
		{value: "01234567", want: false},
		{value: strings.Repeat("a", 41), want: false},
		{value: "abcdefg!", want: false},
	} {
		if got := isDevelVersion(test.value); got != test.want {
			t.Errorf("isDevelVersion(%q) = %t, want %t", test.value, got, test.want)
		}
	}
}

func TestAgentUpdateChecksumValidation(t *testing.T) {
	for _, test := range []struct {
		name  string
		value string
		valid bool
	}{
		{name: "lowercase checksum", value: strings.Repeat("a", 64), valid: true},
		{name: "uppercase checksum", value: strings.Repeat("A", 64), valid: true},
		{name: "short checksum", value: strings.Repeat("a", 62), valid: false},
		{name: "invalid hex", value: strings.Repeat("z", 64), valid: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := validSHA256(test.value); got != test.valid {
				t.Fatalf("validSHA256() = %t, want %t", got, test.valid)
			}
		})
	}
}

func TestFetchAgentUpdatesValidatesReleaseAndMinimumVersion(t *testing.T) {
	previousVersion := Version
	Version = "1.0.0"
	t.Cleanup(func() { Version = previousVersion })

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/service/api/autodiscover" || r.Method != http.MethodGet {
			t.Errorf("autodiscover request = %s %s", r.Method, r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"ok":true,"data":{"agent_versions":{"%s":{"version":"1.2.0","sha256":"%s"}},"agent_min_version":"1.1.0"}}`, runtime.GOOS+"-"+runtime.GOARCH, strings.Repeat("a", 64))
	}))
	defer server.Close()

	api := testAgentAPI(server, "usr_secret")
	status, err := fetchAgentUpdates(context.Background(), api)
	if err != nil {
		t.Fatal(err)
	}
	if status.Available != "1.2.0" || status.Required != "1.1.0" || status.Release == nil || status.Release.SHA256 != strings.Repeat("a", 64) {
		t.Fatalf("fetchAgentUpdates() = %#v", status)
	}
}

func TestFetchAgentUpdatesIgnoresInvalidOrUnnecessaryVersions(t *testing.T) {
	previousVersion := Version
	Version = "1.2.0"
	t.Cleanup(func() { Version = previousVersion })

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, `{"ok":true,"data":{"agent_versions":{"%s":{"version":"2.0.0","sha256":"bad"}},"agent_min_version":"1.2.0"}}`, runtime.GOOS+"-"+runtime.GOARCH)
	}))
	defer server.Close()
	status, err := fetchAgentUpdates(context.Background(), testAgentAPI(server, "usr_secret"))
	if err != nil {
		t.Fatal(err)
	}
	if status.Available != "" || status.Required != "" || status.Release != nil {
		t.Fatalf("invalid checksum or equal minimum produced an update: %#v", status)
	}
}

func TestFetchAgentUpdatesRejectsInvalidDiscoveryAndUnavailableNodes(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"ok":false}`))
	}))
	defer server.Close()
	if _, err := fetchAgentUpdates(context.Background(), testAgentAPI(server, "usr_secret")); err == nil || err.Error() != "server autodiscover response is invalid" {
		t.Fatalf("invalid autodiscover error = %v", err)
	}
	if _, err := fetchAgentUpdates(context.Background(), agentAPI{}); err == nil || err.Error() != "no server nodes available for update discovery" {
		t.Fatalf("empty candidate error = %v", err)
	}
}
