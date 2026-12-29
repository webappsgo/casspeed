package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestDiscoverCLIReleaseAndUpdateCheck(t *testing.T) {
	digest := sha256.Sum256([]byte("binary"))
	var gotAuthorization string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/autodiscover" {
			http.NotFound(w, r)
			return
		}
		gotAuthorization = r.Header.Get("Authorization")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok": true,
			"data": map[string]any{
				"cli_versions":    map[string]any{runtime.GOOS + "-" + runtime.GOARCH: map[string]string{"version": "2.3.4", "sha256": hex.EncodeToString(digest[:])}},
				"cli_min_version": "2.0.0",
				"api":             map[string]string{"current_version": "v2"},
			},
		})
	}))
	defer server.Close()

	release, minimum, err := discoverCLIRelease(server.URL, "usr_update_test", runtime.GOOS, runtime.GOARCH)
	if err != nil {
		t.Fatal(err)
	}
	if release.Version != "2.3.4" || release.SHA256 != hex.EncodeToString(digest[:]) || release.APIVersion != "v2" || minimum != "2.0.0" {
		t.Fatalf("discovered release = %#v minimum=%q", release, minimum)
	}
	if gotAuthorization != "Bearer usr_update_test" {
		t.Fatalf("autodiscover authorization = %q", gotAuthorization)
	}

	var stdout, stderr strings.Builder
	code, updated := checkAndUpdateCLI(server.URL, "usr_update_test", "check", nil, strings.NewReader(""), &stdout, &stderr)
	if code != 0 || updated || !strings.Contains(stdout.String(), "CLI update available") {
		t.Fatalf("update check = code %d updated=%t stdout=%q stderr=%q", code, updated, stdout.String(), stderr.String())
	}
}

func TestValidateCLIProjectServerUsesAutodiscoverIdentity(t *testing.T) {
	_, projectName := moduleOrgAndName()
	for _, test := range []struct {
		name      string
		status    int
		bodyName  string
		wantError bool
	}{
		{name: "matching project", status: http.StatusOK, bodyName: projectName},
		{name: "other project", status: http.StatusOK, bodyName: "another-app", wantError: true},
		{name: "not found", status: http.StatusNotFound, bodyName: projectName, wantError: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/api/autodiscover" {
					t.Errorf("request path = %q", r.URL.Path)
				}
				w.WriteHeader(test.status)
				_, _ = fmt.Fprintf(w, `{"ok":true,"data":{"name":%q,"version":"1.2.3"}}`, test.bodyName)
			}))
			defer server.Close()
			err := validateCLIProjectServer(server.URL)
			if (err != nil) != test.wantError {
				t.Fatalf("validate server error = %v, wantError %t", err, test.wantError)
			}
		})
	}
}

func TestResolveCLIProjectServerChecksPriorityAndClusterFallback(t *testing.T) {
	var checked []string
	check := func(candidate string) error {
		checked = append(checked, candidate)
		if candidate == "configured" {
			return errors.New("unreachable")
		}
		return nil
	}
	server, err := resolveCLIProjectServer("", false, "", "", "configured", []string{"peer"}, check)
	if err != nil {
		t.Fatal(err)
	}
	if server != "peer" || strings.Join(checked, ",") != "configured,peer" {
		t.Fatalf("resolved server = %q, checked %v", server, checked)
	}
}

func TestResolveCLIProjectServerCandidatesUsesOfficialSiteLast(t *testing.T) {
	var checked []string
	server, tried, err := resolveCLIProjectServerCandidates("", false, "", "", "configured", []string{"peer"}, "official", func(candidate string) error {
		checked = append(checked, candidate)
		if candidate != "official" {
			return errors.New("unavailable")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"configured", "peer", "official"}
	if server != "official" || strings.Join(checked, ",") != strings.Join(want, ",") || strings.Join(tried, ",") != strings.Join(want, ",") {
		t.Fatalf("resolution = %q; checked=%v tried=%v, want %v", server, checked, tried, want)
	}
}

func TestPersistCLIFlagTokenRequiresAcceptedCheckAndReplacesOnlyRejectedToken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cli.yml")
	if err := os.WriteFile(path, []byte("auth:\n  token: usr_"+strings.Repeat("a", 32)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := securePrivatePath(path, false); err != nil {
		t.Fatal(err)
	}
	oldToken := "usr_" + strings.Repeat("a", 32)
	newToken := "usr_" + strings.Repeat("b", 32)
	check := func(_ string, token, _ string) (string, error) {
		if token == oldToken {
			return "", &cliTokenUnauthorizedError{}
		}
		return "operator", nil
	}
	persisted, err := persistCLIFlagToken(path, "https://speed.example", "v1", newToken, oldToken, check)
	if err != nil || !persisted {
		t.Fatalf("accepted replacement = %t, %v", persisted, err)
	}
	config, err := loadCLIConfig(path)
	if err != nil || config.Auth.Token != newToken {
		t.Fatalf("replacement config token = %q, %v", config.Auth.Token, err)
	}
}

func TestPersistCLIFlagTokenDoesNotReplaceAcceptedOrIndeterminateCredentials(t *testing.T) {
	oldToken := "usr_" + strings.Repeat("a", 32)
	newToken := "usr_" + strings.Repeat("b", 32)
	for _, test := range []struct {
		name      string
		oldErr    error
		newErr    error
		wantSaved bool
		wantToken string
	}{
		{name: "old token accepted", wantToken: oldToken},
		{name: "old check indeterminate", oldErr: errors.New("timeout"), wantToken: oldToken},
		{name: "new check rejected", oldErr: &cliTokenUnauthorizedError{}, newErr: &cliTokenUnauthorizedError{}, wantToken: oldToken},
		{name: "new check indeterminate", oldErr: &cliTokenUnauthorizedError{}, newErr: errors.New("timeout"), wantToken: oldToken},
		{name: "no existing token accepted", oldErr: errors.New("unused"), wantSaved: true, wantToken: newToken},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "cli.yml")
			if test.name != "no existing token accepted" {
				if err := os.WriteFile(path, []byte("auth:\n  token: "+oldToken+"\n"), 0600); err != nil {
					t.Fatal(err)
				}
				if err := securePrivatePath(path, false); err != nil {
					t.Fatal(err)
				}
			}
			check := func(_ string, token, _ string) (string, error) {
				if token == oldToken {
					if test.oldErr != nil {
						return "", test.oldErr
					}
					return "user", nil
				}
				if test.newErr != nil {
					return "", test.newErr
				}
				return "user", nil
			}
			persisted, err := persistCLIFlagToken(path, "https://speed.example", "v1", newToken, func() string {
				if test.name == "no existing token accepted" {
					return ""
				}
				return oldToken
			}(), check)
			if err != nil || persisted != test.wantSaved {
				t.Fatalf("persisted=%t error=%v, want persisted=%t", persisted, err, test.wantSaved)
			}
			config, err := loadCLIConfig(path)
			if err != nil || config.Auth.Token != test.wantToken {
				t.Fatalf("config token=%q error=%v, want %q", config.Auth.Token, err, test.wantToken)
			}
		})
	}
}

func TestCLIDomainServerURLUsesDocumentedPortBehavior(t *testing.T) {
	for _, test := range []struct {
		name   string
		domain string
		port   string
		want   string
		bad    bool
	}{
		{name: "default HTTPS", domain: "speed.example.test", want: "https://speed.example.test"},
		{name: "port 80 uses HTTP", domain: "speed.example.test", port: "80", want: "http://speed.example.test:80"},
		{name: "custom port", domain: "speed.example.test", port: "8443", want: "https://speed.example.test:8443"},
		{name: "full URL", domain: "https://speed.example.test", port: "9443", want: "https://speed.example.test:9443"},
		{name: "invalid port", domain: "speed.example.test", port: "70000", bad: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := cliDomainServerURL(test.domain, test.port)
			if (err != nil) != test.bad || got != test.want {
				t.Fatalf("cliDomainServerURL() = %q, %v; want %q, bad=%t", got, err, test.want, test.bad)
			}
		})
	}
}

func TestResponseCacheUsesTTLAndSeparatesAuthorization(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		_, _ = io.WriteString(w, r.Header.Get("Authorization"))
	}))
	defer server.Close()
	transport := responseCacheTransport{base: http.DefaultTransport, directory: t.TempDir(), ttl: time.Minute, maxSize: 1 << 20}
	for _, token := range []string{"Bearer usr_one", "Bearer usr_one", "Bearer usr_two"} {
		request, err := http.NewRequest(http.MethodGet, server.URL+"/history", nil)
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Authorization", token)
		response, err := transport.RoundTrip(request)
		if err != nil {
			t.Fatal(err)
		}
		contents, err := io.ReadAll(response.Body)
		_ = response.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if string(contents) != token {
			t.Fatalf("cached body = %q, want %q", contents, token)
		}
	}
	if calls != 2 {
		t.Fatalf("server calls = %d, want one call per token", calls)
	}
}

func TestResponseCacheSkipsPrivateAndUnboundedResponses(t *testing.T) {
	for _, test := range []struct {
		name    string
		header  http.Header
		maxSize int64
		body    string
	}{
		{name: "private", header: http.Header{"Cache-Control": []string{"private, max-age=60"}}, maxSize: 64, body: "private"},
		{name: "no-store", header: http.Header{"Cache-Control": []string{"no-store"}}, maxSize: 64, body: "secret"},
		{name: "unknown vary", header: http.Header{"Vary": []string{"X-User-Group"}}, maxSize: 64, body: "variant"},
		{name: "oversized", header: make(http.Header), maxSize: 3, body: "larger than cache limit"},
	} {
		t.Run(test.name, func(t *testing.T) {
			calls := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				calls++
				for key, values := range test.header {
					for _, value := range values {
						w.Header().Add(key, value)
					}
				}
				_, _ = io.WriteString(w, test.body)
			}))
			defer server.Close()
			transport := responseCacheTransport{base: http.DefaultTransport, directory: t.TempDir(), ttl: time.Minute, maxSize: test.maxSize}
			for range 2 {
				request, err := http.NewRequest(http.MethodGet, server.URL+"/resource", nil)
				if err != nil {
					t.Fatal(err)
				}
				response, err := transport.RoundTrip(request)
				if err != nil {
					t.Fatal(err)
				}
				body, err := io.ReadAll(response.Body)
				_ = response.Body.Close()
				if err != nil || string(body) != test.body {
					t.Fatalf("response body = %q, %v; want %q", body, err, test.body)
				}
			}
			if calls != 2 {
				t.Fatalf("server calls = %d, want 2", calls)
			}
		})
	}
}

func TestAdminConfigPatchUsesAuthenticatedSettingsAndBrandingRoutes(t *testing.T) {
	for _, test := range []struct {
		key      string
		value    string
		path     string
		contains string
	}{
		{key: "server.port", value: "64581", path: "/api/v1/server/manage/settings", contains: `"port":64581`},
		{key: "test.max_threads", value: "8", path: "/api/v1/server/manage/settings", contains: `"max_threads":8`},
		{key: "branding.title", value: "My Server", path: "/api/v1/server/manage/branding", contains: `"title":"My Server"`},
	} {
		t.Run(test.key, func(t *testing.T) {
			body, path, err := adminConfigPatch(test.key, test.value, "manage")
			if err != nil || path != test.path || !strings.Contains(string(body), test.contains) {
				t.Fatalf("admin patch = %s %s, error %v", path, body, err)
			}
		})
	}
}

func TestAdminConfigPatchRejectsUnsupportedAndInvalidValues(t *testing.T) {
	for _, test := range []struct {
		key   string
		value string
	}{
		{key: "registration.mode", value: "private"},
		{key: "server.port", value: "65536"},
		{key: "branding.theme", value: "neon"},
	} {
		if _, _, err := adminConfigPatch(test.key, test.value, "administration"); err == nil {
			t.Errorf("adminConfigPatch(%q, %q) unexpectedly succeeded", test.key, test.value)
		}
	}
}

func TestExecuteAdminConfigSetUsesAdminTokenAndPATCH(t *testing.T) {
	var gotMethod, gotPath, gotBody string
	request := func(_ context.Context, method, path string, body io.Reader) (*http.Response, error) {
		gotMethod, gotPath = method, path
		payload, err := io.ReadAll(body)
		if err != nil {
			return nil, err
		}
		gotBody = string(payload)
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"ok":true}`))}, nil
	}
	var stdout, stderr strings.Builder
	options := clientOptions{token: "adm_" + strings.Repeat("a", 32), adminPath: "administration"}
	code := executeAdminCommand([]string{"server", "config", "set", "branding.title", "Test Site"}, options, request, &stdout, &stderr)
	if code != 0 || gotMethod != http.MethodPatch || gotPath != "/api/v1/server/administration/branding" || !strings.Contains(gotBody, `"title":"Test Site"`) {
		t.Fatalf("admin config set code=%d request=%s %s %s stdout=%q stderr=%q", code, gotMethod, gotPath, gotBody, stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), "Updated branding.title on the server") {
		t.Fatalf("success output = %q", stdout.String())
	}
}

func TestExecuteAdminConfigSetRejectsUserTokenBeforeRequest(t *testing.T) {
	called := false
	request := func(context.Context, string, string, io.Reader) (*http.Response, error) {
		called = true
		return nil, errors.New("unexpected request")
	}
	var stdout, stderr strings.Builder
	code := executeAdminCommand([]string{"server", "config", "set", "server.mode", "production"}, clientOptions{token: "usr_" + strings.Repeat("a", 32)}, request, &stdout, &stderr)
	if code != 77 || called || !strings.Contains(stderr.String(), "requires a valid server admin token") {
		t.Fatalf("user token guard code=%d called=%t stderr=%q", code, called, stderr.String())
	}
}

func TestExecuteAdminConfigSetRejectsExtraArgument(t *testing.T) {
	called := false
	request := func(context.Context, string, string, io.Reader) (*http.Response, error) {
		called = true
		return nil, errors.New("unexpected request")
	}
	var stdout, stderr strings.Builder
	options := clientOptions{token: "adm_" + strings.Repeat("b", 32)}
	code := executeAdminCommand([]string{"server", "config", "set", "server.mode", "production", "extra"}, options, request, &stdout, &stderr)
	if code != 2 || called || !strings.Contains(stderr.String(), "config set <key> <value>") {
		t.Fatalf("extra-argument guard code=%d called=%t stderr=%q", code, called, stderr.String())
	}
}

func TestCLIFileLoggerWritesPrivatePlainText(t *testing.T) {
	root := t.TempDir()
	t.Setenv("HOME", root)
	if runtime.GOOS == "windows" {
		t.Setenv("USERPROFILE", root)
		t.Setenv("LOCALAPPDATA", filepath.Join(root, "Local"))
		root = filepath.Join(root, "Local")
	}
	path := filepath.Join(root, "logs", "cli.log")
	logger, err := newCLILogger("debug", path, "weekly,50MB", "none")
	if err != nil {
		t.Fatal(err)
	}
	logger.Log("info", "request completed")
	if err := logger.Close(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		t.Fatalf("log file mode = %04o, want 0600", info.Mode().Perm())
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(contents), " INFO request completed") || strings.ContainsAny(string(contents), "\x1b") {
		t.Fatalf("unexpected raw log contents %q", contents)
	}
}

func TestCLIFileLoggerRejectsSystemScopePath(t *testing.T) {
	root := t.TempDir()
	t.Setenv("HOME", root)
	if runtime.GOOS == "windows" {
		t.Setenv("USERPROFILE", root)
		t.Setenv("LOCALAPPDATA", filepath.Join(root, "Local"))
	}
	outside := filepath.Join(t.TempDir(), "system", "cli.log")
	if _, err := newCLILogger("warn", outside, "weekly,50MB", "none"); err == nil || !strings.Contains(err.Error(), "user-scope") {
		t.Fatalf("outside user-scope log path error = %v", err)
	}
}

func TestWriteResponseWithPagerFallsBackWhenDisabled(t *testing.T) {
	response := &http.Response{StatusCode: http.StatusOK, Status: "200 OK", Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"ok":true}`))}
	var stdout, stderr strings.Builder
	if code := writeResponseWithPager(response, "json", &stdout, &stderr, "never"); code != 0 || !strings.Contains(stdout.String(), `"ok":true`) {
		t.Fatalf("pager output code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
}

func TestWriteResponseJSONRemainsUnstyled(t *testing.T) {
	response := &http.Response{StatusCode: http.StatusOK, Status: "200 OK", Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"ok":true}`))}
	var stdout, stderr strings.Builder
	forceColor := true
	if code := writeResponseStyled(response, "json", &stdout, &stderr, clientOptions{forceColor: &forceColor}); code != 0 {
		t.Fatalf("JSON response code = %d: %s", code, stderr.String())
	}
	if strings.Contains(stdout.String(), "\x1b") || strings.Contains(stdout.String(), "✅") || !strings.Contains(stdout.String(), `"ok":true`) {
		t.Fatalf("JSON response was styled or changed: %q", stdout.String())
	}
}

func TestInvalidTokenCodeRecognizesBearerUnauthorized(t *testing.T) {
	for _, code := range []string{"TOKEN_INVALID", "TOKEN_EXPIRED", "TOKEN_REVOKED", "invalid_token"} {
		if !isInvalidTokenCode(code) {
			t.Errorf("isInvalidTokenCode(%q) = false", code)
		}
	}
	for _, code := range []string{"", "UNAUTHORIZED", "INSUFFICIENT_SCOPE"} {
		if isInvalidTokenCode(code) {
			t.Errorf("isInvalidTokenCode(%q) = true", code)
		}
	}
}

func TestDiscoverCLIReleaseRejectsInvalidResponses(t *testing.T) {
	key := runtime.GOOS + "-" + runtime.GOARCH
	for _, test := range []struct {
		name   string
		status int
		body   string
	}{
		{name: "server error", status: http.StatusServiceUnavailable, body: `{}`},
		{name: "invalid token", status: http.StatusUnauthorized, body: `{"error":"TOKEN_INVALID"}`},
		{name: "invalid JSON", status: http.StatusOK, body: "{"},
		{name: "unsuccessful envelope", status: http.StatusOK, body: `{"ok":false}`},
		{name: "invalid API version", status: http.StatusOK, body: `{"ok":true,"data":{"api":{"current_version":"v9"}}}`},
		{name: "invalid minimum version", status: http.StatusOK, body: `{"ok":true,"data":{"api":{"current_version":"v1"},"cli_min_version":"latest"}}`},
		{name: "invalid checksum", status: http.StatusOK, body: `{"ok":true,"data":{"api":{"current_version":"v1"},"cli_versions":{"` + key + `":{"version":"1.2.3","sha256":"bad"}}}}`},
		{name: "invalid release version", status: http.StatusOK, body: `{"ok":true,"data":{"api":{"current_version":"v1"},"cli_versions":{"` + key + `":{"version":"latest","sha256":"` + strings.Repeat("a", 64) + `"}}}}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(test.status)
				_, _ = io.WriteString(w, test.body)
			}))
			defer server.Close()
			if _, _, err := discoverCLIReleaseWithTimeout(server.URL, "", runtime.GOOS, runtime.GOARCH, time.Second); err == nil {
				t.Fatal("discoverCLIReleaseWithTimeout() accepted an invalid response")
			}
		})
	}
	if _, _, err := discoverCLIReleaseWithTimeout("https://user@example.test", "", runtime.GOOS, runtime.GOARCH, time.Second); err == nil {
		t.Fatal("CLI update discovery accepted URL credentials")
	}
}

func TestCLIUpdateCheckHandlesInvalidStoredToken(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "cli.yml")
	if err := os.WriteFile(configPath, []byte("auth:\n  token: usr_rejected\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := securePrivatePath(configPath, false); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"error":"TOKEN_INVALID"}`)
	}))
	defer server.Close()
	var stdout, stderr strings.Builder
	code, updated := checkAndUpdateCLI(server.URL, "usr_rejected", "check", nil, strings.NewReader(""), &stdout, &stderr, configPath, "config_token", configPath)
	if code != 77 || updated || !strings.Contains(stderr.String(), "your API token was rejected") {
		t.Fatalf("update invalid-token response = (%d, %t), stderr=%q", code, updated, stderr.String())
	}
	config, err := loadCLIConfig(configPath)
	if err != nil || config.Auth.Token != "" {
		t.Fatalf("rejected update token remains configured: %#v, %v", config.Auth, err)
	}
}

func TestCLIUpdateVersionComparisonAndAtomicReplacement(t *testing.T) {
	if compareSemver("1.2.4", "1.2.3") <= 0 || compareSemver("1.2.3-rc.1", "1.2.3") >= 0 || compareSemver("1.2.3", "1.2.3+build.2") != 0 {
		t.Fatal("semantic version comparison did not follow release precedence")
	}
	if _, ok := parseSemver("not-a-version"); ok {
		t.Fatal("invalid version parsed successfully")
	}

	directory := cliUpdateTestTempDir(t)
	target := filepath.Join(directory, "casspeed-cli")
	source := filepath.Join(directory, "cli.update.tmp")
	if err := os.WriteFile(target, []byte("old"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(source, []byte("verified new binary"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := replaceCLIExecutable(source, target); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(target)
	if err != nil || string(contents) != "verified new binary" {
		t.Fatalf("replaced binary = %q, %v", contents, err)
	}
	info, err := os.Stat(target)
	if err != nil || info.Mode().Perm() != 0700 {
		t.Fatalf("replacement permissions = %v, %v", info, err)
	}
}

func TestCLIInstallPathPreservesSymlinkForUpdaterValidation(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating symlinks may require elevated privileges on Windows")
	}
	directory := t.TempDir()
	target := filepath.Join(directory, "casspeed-cli-real")
	link := filepath.Join(directory, "casspeed-cli")
	if err := os.WriteFile(target, []byte("binary"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	originalArgs := os.Args
	os.Args = []string{link}
	t.Cleanup(func() { os.Args = originalArgs })

	got, err := cliInstallPath()
	if err != nil {
		t.Fatal(err)
	}
	if got != link {
		t.Fatalf("cliInstallPath() = %q, want symlink path %q", got, link)
	}
}

func TestCLIUpdateAuditLogAndRunDirectory(t *testing.T) {
	root := t.TempDir()
	t.Setenv("HOME", root)
	t.Setenv("TMPDIR", filepath.Join(root, "temp"))
	var stderr strings.Builder
	logCLIUpdateEvent(&stderr, "cli.update_forced", map[string]string{"current_version": "1.0.0", "minimum": "2.0.0"})
	if !strings.Contains(stderr.String(), `"event":"cli.update_forced"`) {
		t.Fatalf("stderr lacks audit-format event: %q", stderr.String())
	}
	logPath, err := cliLogPath()
	if err != nil {
		t.Fatal(err)
	}
	logged, err := os.ReadFile(logPath)
	if err != nil || !strings.Contains(string(logged), `"minimum":"2.0.0"`) {
		t.Fatalf("audit log = %q, %v", logged, err)
	}
	info, err := os.Stat(logPath)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("CLI log permissions = %v, %v", info, err)
	}
	projectOrg, projectName := moduleOrgAndName()
	runDir, err := cliUpdateRunDir(projectName)
	if err != nil {
		t.Fatal(err)
	}
	wantRoot := filepath.Join(root, "temp", projectOrg, projectName, "runs")
	if filepath.Dir(runDir) != wantRoot {
		t.Fatalf("CLI update run dir = %q, want parent %q", runDir, wantRoot)
	}
	runInfo, err := os.Stat(runDir)
	if err != nil || runInfo.Mode().Perm() != 0700 {
		t.Fatalf("CLI update run dir permissions = %v, %v", runInfo, err)
	}
}

func cliUpdateTestTempDir(t *testing.T) string {
	t.Helper()
	return t.TempDir()
}

func TestExecuteHealthHistoryAndShare(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer usr_test" {
			http.Error(w, "missing bearer token", http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodPost {
			if r.URL.Path != "/api/v1/speed-tests/test%2Fone/shares" && r.URL.Path != "/api/v1/speed-tests/test/one/shares" {
				http.NotFound(w, r)
				return
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"ok":true,"data":{"url":"/shares/code"}}`)
			return
		}
		_, _ = io.WriteString(w, `{"ok":true,"data":[]}`)
	}))
	defer server.Close()

	for _, command := range []string{"health", "history", "share"} {
		t.Run(command, func(t *testing.T) {
			var stdout, stderr strings.Builder
			args := []string(nil)
			if command == "share" {
				args = []string{"test/one"}
			}
			if code := execute(command, args, clientOptions{serverURL: server.URL, token: "usr_test", output: "json"}, &stdout, &stderr); code != 0 {
				t.Fatalf("execute returned %d: %s", code, stderr.String())
			}
			if !strings.Contains(stdout.String(), `"ok":true`) {
				t.Fatalf("unexpected output: %s", stdout.String())
			}
		})
	}
}

func TestExecuteGenericAPICommandUsesVersionAuthAndJSON(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v3/server/healthz" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"ok":true,"data":{"cluster":{"enabled":false,"nodes":[]}}}`)
			return
		}
		if r.Method != http.MethodPatch || r.URL.RequestURI() != "/api/v3/server/profile?notify=false" {
			t.Errorf("API request = %s %s, want PATCH /api/v3/server/profile?notify=false", r.Method, r.URL.RequestURI())
		}
		if r.Header.Get("Authorization") != "Bearer usr_test" || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("API request headers = %#v", r.Header)
		}
		body, err := io.ReadAll(r.Body)
		if err != nil || string(body) != `{"display_name":"Speed tester"}` {
			t.Errorf("API request body = %q, err = %v", body, err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true,"data":{"updated":true}}`)
	}))
	defer server.Close()

	var stdout, stderr strings.Builder
	options := clientOptions{serverURL: server.URL, token: "usr_test", apiVersion: "v3", output: "json", serverTimeout: time.Second, retryAttempts: 0}
	args := []string{"PATCH", "/api/v1/server/profile?notify=false", `{"display_name":"Speed tester"}`}
	if code := execute("api", args, options, &stdout, &stderr); code != 0 {
		t.Fatalf("execute returned %d: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), `"updated":true`) {
		t.Fatalf("API response missing from output: %s", stdout.String())
	}
}

func TestExecuteGenericAPICommandRejectsUnsafeInput(t *testing.T) {
	for _, test := range []struct {
		name string
		args []string
		want string
	}{
		{name: "absolute URL", args: []string{"GET", "https://example.test/api/v1/users"}, want: "relative API path"},
		{name: "path traversal", args: []string{"GET", "/api/v1/../admin"}, want: "traversal"},
		{name: "unsupported method", args: []string{"TRACE", "/api/v1/users"}, want: "method must be"},
		{name: "invalid JSON", args: []string{"PATCH", "/api/v1/users/settings", "{"}, want: "valid JSON"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var stdout, stderr strings.Builder
			code := execute("api", test.args, clientOptions{serverURL: "https://casspeed.test", output: "json"}, &stdout, &stderr)
			if code != 2 || !strings.Contains(stderr.String(), test.want) {
				t.Fatalf("execute returned %d with %q; want usage error containing %q", code, stderr.String(), test.want)
			}
		})
	}
}

func TestExecuteDebugDiagnosticsUseStderr(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"ok":true,"data":{"status":"ok"}}`)
	}))
	defer server.Close()
	var stdout, stderr strings.Builder
	if code := execute("health", nil, clientOptions{serverURL: server.URL, output: "json", debug: true}, &stdout, &stderr); code != 0 {
		t.Fatalf("execute returned %d: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), `"status":"ok"`) {
		t.Fatalf("health response missing from stdout: %s", stdout.String())
	}
	if !strings.Contains(stderr.String(), "debug: request GET /api/healthz") || !strings.Contains(stderr.String(), "debug: response 200 OK") {
		t.Fatalf("debug diagnostics missing from stderr: %s", stderr.String())
	}
}

func TestSubmitResultReportsWebSocketHTTPStatus(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "Forbidden", http.StatusForbidden)
	}))
	defer server.Close()
	base, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: time.Second}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	err = submitResult(base, client, jar, "", "test-id", speedResult{})
	if err == nil || !strings.Contains(err.Error(), "HTTP 403 Forbidden") {
		t.Fatalf("submitResult() error = %v, want WebSocket HTTP status", err)
	}
}

func TestSubmitResultPreservesBaseURLPrefix(t *testing.T) {
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/mount/api/v1/speed-tests/test-id/status" {
			http.NotFound(w, r)
			return
		}
		connection, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = connection.Close() }()
		var result map[string]any
		if err := connection.ReadJSON(&result); err != nil {
			return
		}
		_ = connection.WriteJSON(map[string]any{"stage": "complete"})
	}))
	defer server.Close()
	base, err := url.Parse(server.URL + "/mount")
	if err != nil {
		t.Fatal(err)
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := submitResult(base, server.Client(), jar, "", "test-id", speedResult{}); err != nil {
		t.Fatalf("submitResult() with base URL prefix: %v", err)
	}
}

func TestExecuteValidatesURLsCommandsAndArguments(t *testing.T) {
	for _, test := range []struct {
		name      string
		command   string
		args      []string
		serverURL string
	}{
		{name: "relative URL", command: "health", serverURL: "/relative"},
		{name: "unsupported scheme", command: "health", serverURL: "ftp://example.test"},
		{name: "URL credentials", command: "health", serverURL: "https://user:pass@example.test"}, // trufflehog:ignore -- synthetic invalid credential fixture
		{name: "too many login arguments", command: "login", args: []string{"one", "two"}, serverURL: "http://localhost"},
		{name: "missing login token", command: "login", serverURL: "http://localhost"},
		{name: "share needs an id", command: "share", serverURL: "http://localhost"},
		{name: "test rejects arguments", command: "test", args: []string{"unexpected"}, serverURL: "http://localhost"},
		{name: "unknown command", command: "unknown", serverURL: "http://localhost"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var stdout, stderr strings.Builder
			code := execute(test.command, test.args, clientOptions{serverURL: test.serverURL}, &stdout, &stderr)
			if code != 2 || stderr.Len() == 0 {
				t.Fatalf("execute() = %d, stdout=%q stderr=%q", code, stdout.String(), stderr.String())
			}
		})
	}
}

func TestExecuteLoginWritesPrivateToken(t *testing.T) {
	configRoot := filepath.Join(t.TempDir(), "config")
	t.Setenv("XDG_CONFIG_HOME", configRoot)
	var stdout, stderr strings.Builder
	if code := execute("login", []string{"usr_saved_token"}, clientOptions{serverURL: "http://localhost"}, &stdout, &stderr); code != 0 {
		t.Fatalf("login returned %d: %s", code, stderr.String())
	}
	path := filepath.Join(configRoot, "casapps", "casspeed", "token")
	token, err := readPrivateToken(path)
	if err != nil || token != "usr_saved_token" {
		t.Fatalf("saved token = %q, %v", token, err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("saved token mode = %v, %v", info, err)
	}
}

func TestExecuteLoginPromptsForTokenWhenInteractive(t *testing.T) {
	configRoot := filepath.Join(t.TempDir(), "config")
	t.Setenv("XDG_CONFIG_HOME", configRoot)
	previousInteractive := cliInteractive
	previousReadPassword := cliReadPassword
	cliInteractive = func() bool { return true }
	cliReadPassword = func() (string, error) { return "usr_prompted_token", nil }
	t.Cleanup(func() {
		cliInteractive = previousInteractive
		cliReadPassword = previousReadPassword
	})
	var stdout, stderr strings.Builder
	if code := execute("login", nil, clientOptions{}, &stdout, &stderr); code != 0 {
		t.Fatalf("interactive login returned %d: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "API token: ") {
		t.Fatalf("interactive login did not prompt for a token: %q", stdout.String())
	}
	path := filepath.Join(configRoot, "casapps", "casspeed", "token")
	token, err := readPrivateToken(path)
	if err != nil || token != "usr_prompted_token" {
		t.Fatalf("saved token = %q, %v", token, err)
	}
}

func TestExecuteLoginWithoutTokenRequiresInteractiveTerminal(t *testing.T) {
	previousInteractive := cliInteractive
	cliInteractive = func() bool { return false }
	t.Cleanup(func() { cliInteractive = previousInteractive })
	var stdout, stderr strings.Builder
	if code := execute("login", nil, clientOptions{}, &stdout, &stderr); code != 2 {
		t.Fatalf("noninteractive login returned %d, want 2: %s", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "interactive terminal") {
		t.Fatalf("noninteractive login error = %q", stderr.String())
	}
}

func TestWriteResponseHandlesExpiredTokensAndInvalidJSON(t *testing.T) {
	configRoot := filepath.Join(t.TempDir(), "config")
	t.Setenv("XDG_CONFIG_HOME", configRoot)
	path, err := defaultTokenPath()
	if err != nil {
		t.Fatal(err)
	}
	if err := writePrivateToken(path, "usr_expired"); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr strings.Builder
	response := &http.Response{
		StatusCode: http.StatusUnauthorized, Status: "401 Unauthorized",
		Body: io.NopCloser(strings.NewReader(`{"error":"TOKEN_EXPIRED"}`)),
	}
	if code := writeResponse(response, "json", &stdout, &stderr, "", "", "default_token_file", path); code != 77 {
		t.Fatalf("expired-token response returned %d: %q", code, stderr.String())
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("expired token was not deleted: %v", err)
	}
	response = &http.Response{StatusCode: http.StatusOK, Status: "200 OK", Body: io.NopCloser(strings.NewReader("{"))}
	if code := writeResponse(response, "table", &stdout, &stderr); code != 1 {
		t.Fatalf("invalid JSON response returned %d", code)
	}
}

func TestInvalidExplicitTokenPreservesOtherCredentials(t *testing.T) {
	configRoot := filepath.Join(t.TempDir(), "config")
	t.Setenv("XDG_CONFIG_HOME", configRoot)
	configPath, err := cliConfigPath("")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(configPath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, []byte("server:\n  primary: https://speed.example\nauth:\n  token: usr_cached\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := securePrivatePath(configPath, false); err != nil {
		t.Fatal(err)
	}
	tokenPath := filepath.Join(t.TempDir(), "credentials", "token")
	if err := writePrivateToken(tokenPath, "usr_expired"); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr strings.Builder
	response := &http.Response{
		StatusCode: http.StatusUnauthorized, Status: "401 Unauthorized",
		Body: io.NopCloser(strings.NewReader(`{"error":"TOKEN_INVALID"}`)),
	}
	if code := writeResponse(response, "json", &stdout, &stderr, configPath, tokenPath, "explicit_file", tokenPath); code != 77 {
		t.Fatalf("invalid-token response returned %d: %q", code, stderr.String())
	}
	want := "error: your API token was rejected (revoked, expired or no longer valid). Run 'casspeed-cli login' to re-authenticate.\n"
	if stderr.String() != want {
		t.Fatalf("invalid-token guidance = %q, want %q", stderr.String(), want)
	}
	if _, err := os.Stat(tokenPath); err != nil {
		t.Fatalf("explicit token file was removed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(configPath), "token")); !os.IsNotExist(err) {
		t.Fatalf("profile token file remains: %v", err)
	}
	config, err := loadCLIConfig(configPath)
	if err != nil || config.Auth.Token != "usr_cached" {
		t.Fatalf("unrelated config token = %q, %v", config.Auth.Token, err)
	}
}

func TestInvalidCommandLineTokenPreservesConfiguredCredential(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "cli.yml")
	if err := os.WriteFile(configPath, []byte("auth:\n  token: usr_stored\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := securePrivatePath(configPath, false); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr strings.Builder
	response := &http.Response{StatusCode: http.StatusUnauthorized, Status: "401 Unauthorized", Body: io.NopCloser(strings.NewReader(`{"error":"TOKEN_INVALID"}`))}
	if code := writeResponse(response, "json", &stdout, &stderr, configPath, "", "explicit", ""); code != 77 {
		t.Fatalf("invalid-token response returned %d: %q", code, stderr.String())
	}
	config, err := loadCLIConfig(configPath)
	if err != nil || config.Auth.Token != "usr_stored" {
		t.Fatalf("unrelated stored token = %q, %v", config.Auth.Token, err)
	}
}

func TestInvalidConfiguredTokenClearsOnlyItsConfigField(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "cli.yml")
	if err := os.WriteFile(configPath, []byte("auth:\n  token: usr_rejected\n  token_file: cached-token\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := securePrivatePath(configPath, false); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr strings.Builder
	response := &http.Response{StatusCode: http.StatusUnauthorized, Status: "401 Unauthorized", Body: io.NopCloser(strings.NewReader(`{"error":"TOKEN_INVALID"}`))}
	if code := writeResponse(response, "json", &stdout, &stderr, configPath, "", "config_token", configPath); code != 77 {
		t.Fatalf("invalid-token response returned %d: %q", code, stderr.String())
	}
	config, err := loadCLIConfig(configPath)
	if err != nil || config.Auth.Token != "" || config.Auth.TokenFile != "cached-token" {
		t.Fatalf("config after rejecting auth.token = %#v, %v", config.Auth, err)
	}
}

func TestExecuteReturnsPermissionExitForInvalidTokenWithoutRetry(t *testing.T) {
	configRoot := filepath.Join(t.TempDir(), "config")
	t.Setenv("XDG_CONFIG_HOME", configRoot)
	configPath, err := cliConfigPath("")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(configPath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, []byte("auth:\n  token: usr_expired\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := securePrivatePath(configPath, false); err != nil {
		t.Fatal(err)
	}
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"ok":false,"error":"TOKEN_INVALID","message":"invalid"}`))
	}))
	defer server.Close()
	var stdout, stderr strings.Builder
	options := clientOptions{
		serverURL: server.URL, token: "usr_expired", tokenSource: "config_token",
		tokenSourcePath: configPath, configPath: configPath,
	}
	code := execute("history", nil, options, &stdout, &stderr)
	want := "error: your API token was rejected (revoked, expired or no longer valid). Run 'casspeed-cli login' to re-authenticate.\n"
	if code != 77 || stderr.String() != want {
		t.Fatalf("invalid API request returned %d: %q", code, stderr.String())
	}
	if requests != 1 {
		t.Fatalf("invalid-token request count = %d, want 1", requests)
	}
	config, err := loadCLIConfig(configPath)
	if err != nil || config.Auth.Token != "" {
		t.Fatalf("cached config token = %q, %v", config.Auth.Token, err)
	}
}

func TestClientTokenFileSecurityAndResolution(t *testing.T) {
	t.Setenv("CASSPEED_TOKEN", "usr_environment")
	if token, err := resolveToken("usr_explicit", "ignored"); err != nil || token != "usr_explicit" {
		t.Fatalf("explicit token = %q, %v", token, err)
	}
	if token, err := resolveToken("", ""); err != nil || token != "usr_environment" {
		t.Fatalf("environment token = %q, %v", token, err)
	}
	path := filepath.Join(t.TempDir(), "private", "token")
	if err := writePrivateToken(path, " usr_saved "); err != nil {
		t.Fatal(err)
	}
	if token, err := readPrivateToken(path); err != nil || token != "usr_saved" {
		t.Fatalf("saved token = %q, %v", token, err)
	}
	if info, err := os.Stat(path); err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0600) {
		t.Fatalf("token permissions = %v, %v", info, err)
	}
	if err := makePrivatePathUnsafe(path); err != nil {
		t.Fatal(err)
	}
	if _, err := readPrivateToken(path); err == nil {
		t.Fatal("readPrivateToken accepted a group-readable token")
	}
	if err := writePrivateToken(path, " "); err == nil {
		t.Fatal("writePrivateToken accepted an empty token")
	}
}

func TestMeasureLatencyAndTransfer(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method == http.MethodPost {
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusCreated)
			return
		}
		_, _ = w.Write(make([]byte, 1024))
	}))
	defer server.Close()
	base, _ := url.Parse(server.URL)
	client := server.Client()
	ping, _, loss := measureLatency(base, client)
	if ping <= 0 || loss != 0 {
		t.Fatalf("latency measurements = ping %f, loss %f", ping, loss)
	}
	if got, err := measureTransfer(base, client, "test/id", "download", 10*time.Millisecond); err != nil || got <= 0 {
		t.Fatalf("download throughput = %f", got)
	}
	if got, err := measureTransfer(base, client, "test/id", "upload", 10*time.Millisecond); err != nil || got <= 0 {
		t.Fatalf("upload throughput = %f", got)
	}
}

func TestMeasureTransferUsesConfiguredAPIVersion(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v3/speed-tests/test-id/download" {
			t.Errorf("download path = %q", r.URL.Path)
		}
		calls++
		_, _ = w.Write(make([]byte, 1024))
	}))
	defer server.Close()
	base, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := measureTransferWithAPIVersion(base, server.Client(), "test-id", "download", 10*time.Millisecond, "v3"); err != nil {
		t.Fatal(err)
	}
	if calls == 0 {
		t.Fatal("configured API version did not issue a download request")
	}
}

func TestRunSpeedTestSubmitsWebSocketResult(t *testing.T) {
	var server *httptest.Server
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/speed-tests":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"ok":true,"data":{"test_id":"id-1","duration_seconds":1}}`)
		case "/healthz":
			w.WriteHeader(http.StatusNoContent)
		case "/api/v1/speed-tests/id-1/download":
			_, _ = w.Write(make([]byte, 128))
		case "/api/v1/speed-tests/id-1/uploads":
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusCreated)
		case "/api/v1/speed-tests/id-1/status":
			connection, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			defer func() { _ = connection.Close() }()
			var result map[string]any
			if connection.ReadJSON(&result) == nil {
				_ = connection.WriteJSON(map[string]any{"stage": "complete"})
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	base, _ := url.Parse(server.URL)
	jar, _ := cookiejar.New(nil)
	client := server.Client()
	request := func(ctx context.Context, method, path string, body io.Reader) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, method, base.String()+path, body)
		if err != nil {
			return nil, err
		}
		return client.Do(req)
	}
	result, err := runSpeedTest(base, client, jar, "", request)
	if err != nil {
		t.Fatal(err)
	}
	if result.TestID != "id-1" {
		t.Fatalf("test id = %q", result.TestID)
	}
}

func TestWriteResponseAndBearerTransport(t *testing.T) {
	response := &http.Response{StatusCode: http.StatusOK, Status: "200 OK", Body: io.NopCloser(strings.NewReader(`{"ok":true}`))}
	var stdout, stderr strings.Builder
	if code := writeResponse(response, "table", &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "ok") {
		t.Fatalf("writeResponse returned %d: output=%q error=%q", code, stdout.String(), stderr.String())
	}
	response = &http.Response{StatusCode: http.StatusBadRequest, Status: "400 Bad Request", Body: io.NopCloser(strings.NewReader(`{"message":"bad request"}`))}
	stdout.Reset()
	stderr.Reset()
	if code := writeResponse(response, "json", &stdout, &stderr); code != 1 || !strings.Contains(stderr.String(), "bad request") {
		t.Fatalf("writeResponse error returned %d: %q", code, stderr.String())
	}
	transport := bearerTransport{base: roundTripperFunc(func(request *http.Request) (*http.Response, error) {
		if request.Header.Get("Authorization") != "Bearer usr_test" {
			t.Fatalf("authorization header = %q", request.Header.Get("Authorization"))
		}
		return &http.Response{StatusCode: http.StatusNoContent, Body: io.NopCloser(strings.NewReader(""))}, nil
	}), token: "usr_test"}
	request, _ := http.NewRequest(http.MethodGet, "http://example.test", nil)
	if _, err := transport.RoundTrip(request); err != nil {
		t.Fatal(err)
	}
}

func TestWriteResponsePlainOutput(t *testing.T) {
	response := &http.Response{StatusCode: http.StatusOK, Status: "200 OK", Body: io.NopCloser(strings.NewReader(`{"ok":true,"data":{"status":"ok","count":3}}`))}
	var stdout, stderr strings.Builder
	if code := writeResponse(response, "plain", &stdout, &stderr); code != 0 {
		t.Fatalf("writeResponse returned %d: stderr=%q", code, stderr.String())
	}
	if stdout.String() != "count: 3\nstatus: ok\n" {
		t.Fatalf("plain output = %q", stdout.String())
	}
}

func TestCLIUpdateCheckVersionPolicy(t *testing.T) {
	previousVersion := Version
	Version = "1.0.0"
	t.Cleanup(func() { Version = previousVersion })
	for _, test := range []struct {
		name          string
		current       string
		minimum       string
		available     string
		wantCode      int
		wantOutput    string
		wantErrorText string
	}{
		{name: "new release available", minimum: "1.0.0", available: "1.2.0", wantOutput: "CLI update available: 1.0.0 → 1.2.0"},
		{name: "no platform release", minimum: "1.0.0", wantOutput: "No CLI update is available"},
		{name: "server minimum not available", minimum: "2.0.0", available: "1.9.0", wantCode: 1, wantErrorText: "minimum CLI version above the published release"},
		{name: "beta timestamp update", current: "20251205143022-beta", minimum: "20251205150000-beta", available: "20251205153000-beta", wantOutput: "20251205143022-beta → 20251205153000-beta"},
		{name: "devel exact ID update", current: "deadbee", minimum: "feedbee", available: "feedbee", wantOutput: "deadbee → feedbee"},
		{name: "published channel replaces another installed channel", current: "1.0.0", available: "20251205153000-beta", wantOutput: "CLI update available: 1.0.0 → 20251205153000-beta"},
	} {
		t.Run(test.name, func(t *testing.T) {
			Version = "1.0.0"
			if test.current != "" {
				Version = test.current
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				response := map[string]any{
					"ok": true,
					"data": map[string]any{
						"api":             map[string]string{"current_version": "v1"},
						"cli_min_version": test.minimum,
						"cli_versions":    map[string]any{},
					},
				}
				if test.available != "" {
					digest := sha256.Sum256([]byte("release"))
					response["data"].(map[string]any)["cli_versions"] = map[string]any{
						runtime.GOOS + "-" + runtime.GOARCH: map[string]string{"version": test.available, "sha256": hex.EncodeToString(digest[:])},
					}
				}
				if err := json.NewEncoder(w).Encode(response); err != nil {
					t.Errorf("encode autodiscover response: %v", err)
				}
			}))
			defer server.Close()
			var stdout, stderr strings.Builder
			code, updated := checkAndUpdateCLI(server.URL, "", "check", nil, strings.NewReader(""), &stdout, &stderr)
			if code != test.wantCode || updated {
				t.Fatalf("checkAndUpdateCLI() = (%d, %t), want (%d, false): stdout=%q stderr=%q", code, updated, test.wantCode, stdout.String(), stderr.String())
			}
			if test.wantOutput != "" && !strings.Contains(stdout.String(), test.wantOutput) {
				t.Errorf("stdout %q does not contain %q", stdout.String(), test.wantOutput)
			}
			if test.wantErrorText != "" && !strings.Contains(stderr.String(), test.wantErrorText) {
				t.Errorf("stderr %q does not contain %q", stderr.String(), test.wantErrorText)
			}
		})
	}
}

func TestCLIChannelVersionParsingAndComparison(t *testing.T) {
	for _, test := range []struct {
		version string
		channel cliChannel
		valid   bool
	}{
		{version: "1.2.3", channel: cliChannelStable, valid: true},
		{version: "20251205143022-beta", channel: cliChannelBeta, valid: true},
		{version: "deadbee", channel: cliChannelDevel, valid: true},
		{version: "20250230143022-beta"},
		{version: "deadbe", valid: false},
		{version: "DEADBEE", valid: false},
		{version: "devel", valid: false},
		{version: "1.2.3-rc.1", valid: false},
		{version: "1.2.3+build.2", valid: false},
		{version: "v1.2.3", valid: false},
	} {
		channel, err := cliVersionChannel(test.version)
		if (err == nil) != test.valid || test.valid && channel != test.channel {
			t.Errorf("cliVersionChannel(%q) = %q, %v; want %q valid=%t", test.version, channel, err, test.channel, test.valid)
		}
	}
	for _, test := range []struct {
		left, right string
		want        int
	}{
		{"20251205150000-beta", "20251205143022-beta", 1},
		{"20251205143022-beta", "20251205150000-beta", -1},
		{"20251205143022-beta", "20251205143022-beta", 0},
	} {
		if got := compareSemverOrBeta(test.left, test.right); got != test.want {
			t.Errorf("compare beta versions %q and %q = %d, want %d", test.left, test.right, got, test.want)
		}
	}
	if below, err := cliVersionBelowMinimum("deadbee", "feedbee"); err != nil || !below {
		t.Fatalf("devel exact minimum = %t, %v; want required", below, err)
	}
	if below, err := cliVersionBelowMinimum("feedbee", "feedbee"); err != nil || below {
		t.Fatalf("matching devel minimum = %t, %v; want satisfied", below, err)
	}
	if newer, err := newerCLIRelease("1.2.3", "deadbee"); err != nil || !newer {
		t.Fatalf("cross-channel published update = %t, %v; want update", newer, err)
	}
	if below, err := cliVersionBelowMinimum("1.2.3", "20251205143022-beta"); err != nil || !below {
		t.Fatalf("cross-channel minimum = %t, %v; want update required", below, err)
	}
}

func TestDiscoverCLIReleaseSupportsBetaAndDevelChannels(t *testing.T) {
	for _, test := range []struct {
		name      string
		version   string
		minimum   string
		wantError bool
	}{
		{name: "beta", version: "20251205143022-beta", minimum: "20251205143022-beta"},
		{name: "devel", version: "deadbee", minimum: "deadbee"},
		{name: "cross-channel minimum", version: "deadbee", minimum: "1.2.3", wantError: true},
		{name: "unpublished devel minimum", version: "deadbee", minimum: "feedbee", wantError: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			digest := sha256.Sum256([]byte("release"))
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				response := map[string]any{"ok": true, "data": map[string]any{
					"api":             map[string]string{"current_version": "v1"},
					"cli_min_version": test.minimum,
					"cli_versions": map[string]any{runtime.GOOS + "-" + runtime.GOARCH: map[string]string{
						"version": test.version, "sha256": hex.EncodeToString(digest[:]),
					}},
				}}
				_ = json.NewEncoder(w).Encode(response)
			}))
			defer server.Close()
			release, minimum, err := discoverCLIReleaseWithTimeout(server.URL, "", runtime.GOOS, runtime.GOARCH, time.Second)
			if (err != nil) != test.wantError {
				t.Fatalf("discover release = %#v, %q, %v", release, minimum, err)
			}
			if err == nil && (release.Version != test.version || minimum != test.minimum) {
				t.Fatalf("discovered release = %#v, minimum=%q", release, minimum)
			}
		})
	}
}

func TestCLIUpdateConfirmationAndAutomaticPreference(t *testing.T) {
	for _, test := range []struct {
		name  string
		input string
		want  bool
	}{
		{name: "yes", input: "YES\n", want: true},
		{name: "no", input: "no\n"},
		{name: "empty input"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var output strings.Builder
			if got := confirmCLIUpdate(strings.NewReader(test.input), &output, "2.0.0"); got != test.want {
				t.Fatalf("confirmCLIUpdate() = %t, want %t", got, test.want)
			}
			if !strings.Contains(output.String(), "2.0.0") {
				t.Fatalf("confirmation prompt omitted the release version: %q", output.String())
			}
		})
	}
	for _, test := range []struct {
		name        string
		action      string
		interactive bool
		automatic   bool
		input       string
		want        bool
	}{
		{name: "explicit yes bypasses interactive prompt", action: "yes", interactive: true, input: "no\n", want: true},
		{name: "interactive default prompts", interactive: true, input: "yes\n", want: true},
		{name: "noninteractive automatic preference", automatic: true, want: true},
		{name: "noninteractive default declines"},
	} {
		t.Run("approval "+test.name, func(t *testing.T) {
			var output strings.Builder
			if got := approveCLIUpdate(test.action, test.interactive, test.automatic, strings.NewReader(test.input), &output, "2.0.0"); got != test.want {
				t.Fatalf("approveCLIUpdate() = %t, want %t", got, test.want)
			}
			if test.action == "yes" && output.Len() != 0 {
				t.Fatalf("explicit update unexpectedly prompted: %q", output.String())
			}
		})
	}

	configRoot := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", configRoot)
	path := filepath.Join(configRoot, "casapps", "casspeed", "cli.yml")
	if cliUpdateAutoEnabled() {
		t.Fatal("missing CLI configuration enabled automatic updates")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	for _, content := range []struct {
		name string
		body string
		want bool
	}{
		{name: "enabled", body: "update:\n  auto: true\n", want: true},
		{name: "disabled", body: "update:\n  auto: false\n"},
		{name: "malformed", body: "update: [\n"},
	} {
		t.Run(content.name, func(t *testing.T) {
			if err := os.WriteFile(path, []byte(content.body), 0600); err != nil {
				t.Fatal(err)
			}
			if got := cliUpdateAutoEnabled(); got != content.want {
				t.Fatalf("cliUpdateAutoEnabled() = %t, want %t", got, content.want)
			}
		})
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func TestClientUserScopedPath(t *testing.T) {
	for _, test := range []struct {
		name, path, context, want string
		wantError                 string
	}{
		{name: "explicit user", path: "/api/v1/speed-tests?limit=5", context: "@alice", want: "/api/v1/users/alice/speed-tests?limit=5"},
		{name: "me keeps token owner route", path: "/api/v1/users/settings", context: "@me", want: "/api/v1/users/settings"},
		{name: "reject org", path: "/api/v1/repos", context: "+acme", wantError: "organizations"},
		{name: "reject nested scope", path: "/api/v1/users/settings", context: "alice", wantError: "already scoped"},
		{name: "escape path separator", path: "/api/v1/repos", context: "bad/name", wantError: "username"},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := clientUserScopedPath(test.path, test.context, "v1")
			if test.wantError != "" {
				if err == nil || !strings.Contains(err.Error(), test.wantError) {
					t.Fatalf("scoped path error = %v, want %q", err, test.wantError)
				}
				return
			}
			if err != nil || got != test.want {
				t.Fatalf("scoped path = %q, %v; want %q", got, err, test.want)
			}
		})
	}
}

func (f roundTripperFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}
