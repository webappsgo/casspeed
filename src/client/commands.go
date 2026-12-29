package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/gob"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/common/output"
	"github.com/casapps/casspeed/src/common/theme"
	"github.com/gorilla/websocket"
	"golang.org/x/term"
	"gopkg.in/yaml.v3"
)

const clientName = "casspeed-cli"

var cliInteractive = func() bool { return term.IsTerminal(int(os.Stdin.Fd())) }

var cliReadPassword = func() (string, error) {
	data, err := term.ReadPassword(int(os.Stdin.Fd()))
	return string(data), err
}

type cachedHTTPResponse struct {
	StatusCode int
	Status     string
	Header     http.Header
	Body       []byte
	Expires    time.Time
}

type responseCacheTransport struct {
	base      http.RoundTripper
	directory string
	ttl       time.Duration
	maxSize   int64
}

func (t responseCacheTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.Method != http.MethodGet || request.URL.Path == "/api/healthz" || strings.HasSuffix(request.URL.Path, "/server/healthz") || t.ttl <= 0 || t.maxSize <= 0 || request.Header.Get("Cache-Control") != "" || request.Header.Get("Range") != "" {
		return t.base.RoundTrip(request)
	}
	keyInput := request.URL.String() + "\x00" + request.Header.Get("Accept") + "\x00" + request.Header.Get("Accept-Language")
	for _, credential := range []string{request.Header.Get("Authorization"), request.Header.Get("Cookie")} {
		if credential == "" {
			continue
		}
		digest := sha256.Sum256([]byte(credential))
		keyInput += "\x00" + hex.EncodeToString(digest[:])
	}
	digest := sha256.Sum256([]byte(keyInput))
	path := filepath.Join(t.directory, hex.EncodeToString(digest[:])+".cache")
	if entry, err := readCachedHTTPResponse(path); err == nil && time.Now().Before(entry.Expires) {
		return &http.Response{StatusCode: entry.StatusCode, Status: entry.Status, Header: entry.Header.Clone(), Body: io.NopCloser(bytes.NewReader(entry.Body)), ContentLength: int64(len(entry.Body)), Request: request}, nil
	}
	response, err := t.base.RoundTrip(request)
	if err != nil || response == nil || response.StatusCode < 200 || response.StatusCode >= 300 || !cacheableCLIResponse(response.Header) {
		return response, err
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, t.maxSize+1))
	if err != nil {
		_ = response.Body.Close()
		return nil, err
	}
	if int64(len(body)) > t.maxSize {
		response.Body = io.NopCloser(io.MultiReader(bytes.NewReader(body), response.Body))
		return response, nil
	}
	_ = response.Body.Close()
	entry := cachedHTTPResponse{StatusCode: response.StatusCode, Status: response.Status, Header: response.Header.Clone(), Body: body, Expires: time.Now().Add(t.ttl)}
	_ = writeCachedHTTPResponse(path, entry)
	_ = pruneResponseCache(t.directory, t.maxSize, t.ttl)
	response.Body = io.NopCloser(bytes.NewReader(body))
	response.ContentLength = int64(len(body))
	return response, nil
}

func cacheableCLIResponse(header http.Header) bool {
	if header.Get("Set-Cookie") != "" || strings.Contains(strings.ToLower(header.Get("Content-Disposition")), "attachment") {
		return false
	}
	for _, directive := range strings.Split(header.Get("Cache-Control"), ",") {
		directive = strings.ToLower(strings.TrimSpace(strings.SplitN(directive, "=", 2)[0]))
		if directive == "no-store" || directive == "private" {
			return false
		}
	}
	for _, value := range header.Values("Vary") {
		for _, name := range strings.Split(value, ",") {
			switch strings.ToLower(strings.TrimSpace(name)) {
			case "", "accept", "accept-language", "authorization", "cookie":
			default:
				return false
			}
		}
	}
	return true
}

func cliCacheDirectory() (string, error) {
	base, err := os.UserCacheDir()
	if err != nil {
		return "", fmt.Errorf("locate user cache directory: %w", err)
	}
	org, name := moduleOrgAndName()
	dir := filepath.Join(base, org, name)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", fmt.Errorf("create CLI cache directory: %w", err)
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return "", err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return "", errors.New("CLI cache path is not a real directory")
	}
	if err := securePrivatePath(dir, true); err != nil {
		return "", fmt.Errorf("secure CLI cache directory: %w", err)
	}
	return dir, nil
}

func readCachedHTTPResponse(path string) (cachedHTTPResponse, error) {
	var entry cachedHTTPResponse
	info, err := os.Lstat(path)
	if err != nil {
		return entry, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return entry, errors.New("cached response is not a regular file")
	}
	if err := validatePrivatePath(path, info); err != nil {
		return entry, fmt.Errorf("cached response has unsafe permissions: %w", err)
	}
	file, err := os.Open(path)
	if err != nil {
		return entry, err
	}
	defer func() { _ = file.Close() }()
	err = gob.NewDecoder(io.LimitReader(file, 128<<20)).Decode(&entry)
	return entry, err
}

func writeCachedHTTPResponse(path string, entry cachedHTTPResponse) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".response-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := gob.NewEncoder(tmp).Encode(entry); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return replacePrivateFile(tmpPath, path)
}

func pruneResponseCache(directory string, maximum int64, ttl time.Duration) error {
	entries, err := os.ReadDir(directory)
	if err != nil {
		return err
	}
	type cacheFile struct {
		path     string
		size     int64
		modified time.Time
	}
	files := make([]cacheFile, 0, len(entries))
	var total int64
	for _, item := range entries {
		if item.IsDir() || filepath.Ext(item.Name()) != ".cache" {
			continue
		}
		info, err := item.Info()
		if err != nil {
			continue
		}
		if ttl > 0 && time.Since(info.ModTime()) > ttl {
			if err := os.Remove(filepath.Join(directory, item.Name())); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			continue
		}
		files = append(files, cacheFile{path: filepath.Join(directory, item.Name()), size: info.Size(), modified: info.ModTime()})
		total += info.Size()
	}
	sort.Slice(files, func(i, j int) bool { return files[i].modified.Before(files[j].modified) })
	for _, file := range files {
		if total <= maximum {
			break
		}
		if err := os.Remove(file.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		total -= file.size
	}
	return nil
}

type cliLogger struct {
	file   *os.File
	path   string
	level  string
	rotate string
	keep   string
}

func newCLILogger(level, configuredPath, rotation, retention string) (*cliLogger, error) {
	level = strings.ToLower(strings.TrimSpace(level))
	if level == "" {
		level = "warn"
	}
	path := strings.TrimSpace(configuredPath)
	if path == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		org, name := moduleOrgAndName()
		if runtime.GOOS == "windows" {
			path = filepath.Join(os.Getenv("LOCALAPPDATA"), org, name, "log", "cli.log")
		} else {
			path = filepath.Join(home, ".local", "log", org, name, "cli.log")
		}
	}
	userRoot, err := os.UserHomeDir()
	if err != nil {
		return nil, fmt.Errorf("locate user home directory: %w", err)
	}
	if runtime.GOOS == "windows" {
		userRoot = os.Getenv("LOCALAPPDATA")
		if userRoot == "" {
			return nil, errors.New("LOCALAPPDATA is required for CLI logs")
		}
	}
	if !filepath.IsAbs(path) {
		absolute, err := filepath.Abs(path)
		if err != nil {
			return nil, err
		}
		path = absolute
	}
	relative, err := filepath.Rel(userRoot, path)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(os.PathSeparator)) || filepath.IsAbs(relative) {
		return nil, errors.New("CLI log path must remain inside user-scope storage")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	dirInfo, err := os.Lstat(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
		return nil, errors.New("CLI log directory is not a real directory")
	}
	if err := securePrivatePath(filepath.Dir(path), true); err != nil {
		return nil, err
	}
	if err := verifyPrivateOwner(filepath.Dir(path)); err != nil {
		return nil, fmt.Errorf("verify CLI log directory owner: %w", err)
	}
	if info, statErr := os.Lstat(path); statErr == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return nil, errors.New("CLI log file is not a regular file")
		}
		if err := validatePrivatePath(path, info); err != nil {
			return nil, fmt.Errorf("CLI log file has unsafe permissions: %w", err)
		}
		if err := verifyPrivateOwner(path); err != nil {
			return nil, fmt.Errorf("verify CLI log file owner: %w", err)
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return nil, statErr
	}
	logger := &cliLogger{path: path, level: level, rotate: rotation, keep: retention}
	if logger.rotate == "" {
		logger.rotate = "weekly,50MB"
	}
	if logger.keep == "" {
		logger.keep = "none"
	}
	if logger.keep == "none" {
		if err := pruneLogs(filepath.Dir(path), filepath.Base(path)+".", logger.keep, time.Now()); err != nil {
			return nil, err
		}
	}
	if err := logger.rotateIfNeeded(time.Now()); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return nil, err
	}
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return nil, err
	}
	if err := verifyPrivateOwner(path); err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("verify CLI log file owner: %w", err)
	}
	logger.file = file
	return logger, nil
}

func (l *cliLogger) Log(level, message string) {
	if l == nil || l.file == nil {
		return
	}
	severity := map[string]int{"debug": 0, "info": 1, "warn": 2, "error": 3}
	if severity[level] < severity[l.level] {
		return
	}
	now := time.Now()
	if info, err := os.Stat(l.path); err == nil && l.shouldRotate(info, now) {
		_ = l.file.Close()
		l.file = nil
		if l.rotateIfNeeded(now) == nil {
			l.file, _ = os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
			if l.file != nil {
				_ = l.file.Chmod(0600)
			}
		}
	}
	if l.file != nil {
		message = strings.NewReplacer("\r", " ", "\n", " ").Replace(message)
		_, _ = fmt.Fprintf(l.file, "%s %s %s\n", now.UTC().Format(time.RFC3339Nano), strings.ToUpper(level), message)
	}
}

func (l *cliLogger) Close() error {
	if l == nil || l.file == nil {
		return nil
	}
	return l.file.Close()
}

func (l *cliLogger) rotateIfNeeded(now time.Time) error {
	info, err := os.Stat(l.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !l.shouldRotate(info, now) || info.Size() == 0 {
		return nil
	}
	archive := fmt.Sprintf("%s.%s", l.path, now.UTC().Format("2006-01-02"))
	for suffix := 1; ; suffix++ {
		if _, statErr := os.Stat(archive); errors.Is(statErr, os.ErrNotExist) {
			break
		} else if statErr != nil {
			return statErr
		}
		archive = fmt.Sprintf("%s.%s.%d", l.path, now.UTC().Format("2006-01-02"), suffix)
	}
	if err := os.Rename(l.path, archive); err != nil {
		return err
	}
	if l.keep == "none" {
		_ = os.Remove(archive)
	} else if l.keep != "forever" {
		_ = pruneLogs(filepath.Dir(l.path), filepath.Base(l.path)+".", l.keep, now)
	}
	return nil
}

func (l *cliLogger) shouldRotate(info os.FileInfo, now time.Time) bool {
	parts := strings.Split(l.rotate, ",")
	rotate := false
	for _, part := range parts {
		part = strings.TrimSpace(part)
		switch part {
		case "daily":
			rotate = rotate || !sameUTCDate(info.ModTime(), now)
		case "weekly":
			oldYear, oldWeek := info.ModTime().UTC().ISOWeek()
			newYear, newWeek := now.UTC().ISOWeek()
			rotate = rotate || oldYear != newYear || oldWeek != newWeek
		case "monthly":
			rotate = rotate || info.ModTime().UTC().Month() != now.UTC().Month() || info.ModTime().UTC().Year() != now.UTC().Year()
		case "yearly":
			rotate = rotate || info.ModTime().UTC().Year() != now.UTC().Year()
		default:
			if limit, parseErr := parseByteSize(part); parseErr == nil && info.Size() >= limit {
				rotate = true
			}
		}
	}
	return rotate
}

func pruneLogs(directory, prefix, retention string, now time.Time) error {
	if retention == "forever" {
		return nil
	}
	if retention != "none" && len(retention) < 2 {
		return nil
	}
	if retention == "none" {
		entries, err := os.ReadDir(directory)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasPrefix(entry.Name(), prefix) {
				continue
			}
			if err := os.Remove(filepath.Join(directory, entry.Name())); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
		return nil
	}
	amount, err := strconv.Atoi(retention[:len(retention)-1])
	if err != nil {
		return err
	}
	unit := retention[len(retention)-1]
	var cutoff time.Time
	switch unit {
	case 'd':
		cutoff = now.AddDate(0, 0, -amount)
	case 'w':
		cutoff = now.AddDate(0, 0, -7*amount)
	case 'm':
		cutoff = now.AddDate(0, -amount, 0)
	default:
		return errors.New("invalid log retention")
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasPrefix(entry.Name(), prefix) {
			continue
		}
		info, err := entry.Info()
		if err == nil && info.ModTime().Before(cutoff) {
			if removeErr := os.Remove(filepath.Join(directory, entry.Name())); removeErr != nil {
				return removeErr
			}
		}
	}
	return nil
}

func sameUTCDate(a, b time.Time) bool {
	ay, am, ad := a.UTC().Date()
	by, bm, bd := b.UTC().Date()
	return ay == by && am == bm && ad == bd
}

type clientOptions struct {
	serverURL          string
	clusterURLs        []string
	adminPath          string
	token              string
	tokenSource        string
	tokenSourcePath    string
	userContext        string
	configPath         string
	tokenFile          string
	apiVersion         string
	output             string
	language           string
	debug              bool
	quiet              bool
	verbose            bool
	pager              string
	serverTimeout      time.Duration
	retryAttempts      int
	retryDelay         time.Duration
	cacheEnabled       bool
	cacheTTL           time.Duration
	cacheMaxSize       int64
	logger             *cliLogger
	runtimePreferences bool
	forceColor         *bool
	terminalTheme      string
	loggingLevel       string
	loggingFile        string
	loggingRotate      string
	loggingKeep        string
	progress           func(string)
}

func clientStyle(value, paletteColor string, forceColor *bool) string {
	if !output.ColorEnabled(forceColor) {
		return value
	}
	return "\x1b[38;5;" + paletteColor + "m" + value + "\x1b[0m"
}

func executeAdminCommand(args []string, options clientOptions, request func(context.Context, string, string, io.Reader) (*http.Response, error), stdout, stderr io.Writer) int {
	if len(args) < 3 || args[0] != "server" || args[1] != "config" {
		_, _ = fmt.Fprintln(stderr, "usage: casspeed-cli --admin server config set <key> <value>")
		return 2
	}
	if args[2] == "--help" || args[2] == "-h" {
		_, _ = fmt.Fprintln(stdout, "Server configuration: set <key> <value>. Supported keys: server.port, server.mode, test.max_threads, test.default_duration, test.max_concurrent, branding.title, branding.tagline, branding.description, branding.logo, branding.favicon, branding.theme, branding.accent_color.")
		return 0
	}
	if args[2] != "set" {
		_, _ = fmt.Fprintln(stderr, "error: supported admin command is server config set")
		return 2
	}
	if options.userContext != "" {
		_, _ = fmt.Fprintln(stderr, "error: --user cannot be combined with --admin")
		return 2
	}
	if !strings.HasPrefix(options.token, "adm_") || !validCLIToken(options.token) {
		_, _ = fmt.Fprintln(stderr, "error: --admin requires a valid server admin token with the adm_ prefix")
		return 77
	}
	values := args[3:]
	if len(values) != 2 {
		_, _ = fmt.Fprintln(stderr, "usage: casspeed-cli --admin server config set <key> <value>")
		return 2
	}
	body, path, err := adminConfigPatch(values[0], values[1], options.adminPath)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	response, err := request(context.Background(), http.MethodPatch, path, strings.NewReader(string(body)))
	if err != nil {
		return reportError(stderr, err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		_, _ = fmt.Fprintf(stderr, "error: server rejected configuration update (HTTP %d)\n", response.StatusCode)
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "Updated %s on the server.\n", values[0])
	return 0
}

func adminConfigPatch(key, value, adminPath string) ([]byte, string, error) {
	if adminPath == "" {
		adminPath = "administration"
	}
	for _, character := range adminPath {
		if (character < 'a' || character > 'z') && (character < '0' || character > '9') && character != '-' {
			return nil, "", errors.New("configured admin path is invalid")
		}
	}
	if len(adminPath) == 0 {
		return nil, "", errors.New("configured admin path is invalid")
	}
	settingsPath := "/api/v1/server/" + adminPath + "/settings"
	if key == "server.port" || key == "server.mode" || strings.HasPrefix(key, "test.") {
		var payload map[string]any
		switch key {
		case "server.port":
			port, err := strconv.Atoi(value)
			if err != nil || port < 1 || port > 65535 {
				return nil, "", errors.New("server.port must be an integer from 1 to 65535")
			}
			payload = map[string]any{"server": map[string]any{"port": port}}
		case "server.mode":
			if value != "production" && value != "development" {
				return nil, "", errors.New("server.mode must be production or development")
			}
			payload = map[string]any{"server": map[string]any{"mode": value}}
		case "test.max_threads", "test.default_duration", "test.max_concurrent":
			setting, err := strconv.Atoi(value)
			if err != nil {
				return nil, "", errors.New("test setting value must be an integer")
			}
			limits := map[string]struct {
				field string
				min   int
				max   int
			}{"test.max_threads": {"max_threads", 1, 16}, "test.default_duration": {"default_duration", 1, 60}, "test.max_concurrent": {"max_concurrent", 1, 100}}
			limit := limits[key]
			if setting < limit.min || setting > limit.max {
				return nil, "", fmt.Errorf("%s must be between %d and %d", key, limit.min, limit.max)
			}
			payload = map[string]any{"test": map[string]any{limit.field: setting}}
		default:
			return nil, "", fmt.Errorf("unsupported server configuration key %q", key)
		}
		body, err := json.Marshal(payload)
		return body, settingsPath, err
	}
	brandField := map[string]string{"branding.title": "title", "branding.tagline": "tagline", "branding.description": "description", "branding.logo": "logo", "branding.favicon": "favicon", "branding.theme": "theme", "branding.accent_color": "accent_color"}[key]
	if brandField == "" {
		return nil, "", fmt.Errorf("unsupported server configuration key %q", key)
	}
	if key == "branding.theme" && value != "dark" && value != "light" && value != "auto" {
		return nil, "", errors.New("branding.theme must be dark, light, or auto")
	}
	body, err := json.Marshal(map[string]any{"branding": map[string]string{brandField: value}})
	return body, "/api/v1/server/" + adminPath + "/branding", err
}

type tokenInvalidError struct{}

func (tokenInvalidError) Error() string {
	return "your API token was rejected (revoked, expired or no longer valid). Run 'casspeed-cli login' to re-authenticate."
}

type speedResult struct {
	TestID     string  `json:"test_id"`
	Download   float64 `json:"download_mbps"`
	Upload     float64 `json:"upload_mbps"`
	Ping       float64 `json:"ping_ms"`
	Jitter     float64 `json:"jitter_ms"`
	PacketLoss float64 `json:"packet_loss"`
	ShareURL   string  `json:"share_url,omitempty"`
}

type apiEnvelope struct {
	OK      bool            `json:"ok"`
	Error   string          `json:"error"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data"`
}

func clientAPIMethodAllowed(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions:
		return true
	default:
		return false
	}
}

func validateClientAPIPath(value string) (string, error) {
	parsed, err := url.ParseRequestURI(strings.TrimSpace(value))
	if err != nil || parsed.IsAbs() || parsed.Host != "" || parsed.Fragment != "" || !strings.HasPrefix(parsed.Path, "/api/") {
		return "", errors.New("path must be a relative API path beginning with /api/")
	}
	for _, segment := range strings.Split(parsed.Path, "/") {
		if segment == "." || segment == ".." || strings.ContainsRune(segment, '\\') {
			return "", errors.New("path must not contain traversal segments or backslashes")
		}
	}
	return parsed.RequestURI(), nil
}

func clientUserScopedPath(path, context, apiVersion string) (string, error) {
	context = strings.TrimSpace(context)
	if context == "" {
		return path, nil
	}
	if strings.HasPrefix(context, "+") {
		return "", errors.New("organization context is unavailable because this project does not enable organizations")
	}
	context = strings.TrimPrefix(context, "@")
	if context == "me" {
		return path, nil
	}
	if context == "" || strings.HasPrefix(context, "@") || strings.HasPrefix(context, "+") || strings.ContainsAny(context, "/\\?#\x00") || strings.TrimSpace(context) != context {
		return "", errors.New("user context must be a username or @username")
	}
	versioned := clientAPIVersionPath(apiVersion, path)
	parsed, err := url.ParseRequestURI(versioned)
	if err != nil || !strings.HasPrefix(parsed.Path, "/api/"+apiVersion+"/") {
		return "", errors.New("user context requires a versioned API resource path")
	}
	resource := strings.TrimPrefix(parsed.Path, "/api/"+apiVersion+"/")
	if resource == "" || strings.HasPrefix(resource, "users/") || strings.HasPrefix(resource, "orgs/") {
		return "", errors.New("user context cannot be combined with an already scoped API path")
	}
	parsed.Path = "/api/" + apiVersion + "/users/" + url.PathEscape(context) + "/" + resource
	parsed.RawPath = ""
	return parsed.RequestURI(), nil
}

type bearerTransport struct {
	base     http.RoundTripper
	token    string
	language string
}

func (t bearerTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if (t.token != "" && request.Header.Get("Authorization") == "") || (t.language != "" && request.Header.Get("Accept-Language") == "") {
		request = request.Clone(request.Context())
		if t.token != "" && request.Header.Get("Authorization") == "" {
			request.Header.Set("Authorization", "Bearer "+t.token)
		}
		if t.language != "" && request.Header.Get("Accept-Language") == "" {
			request.Header.Set("Accept-Language", t.language)
		}
	}
	return t.base.RoundTrip(request)
}

func execute(command string, args []string, options clientOptions, stdout, stderr io.Writer) int {
	if options.userContext != "" && command != "api" {
		_, _ = fmt.Fprintln(stderr, "error: --user is supported with URL-scoped API requests; built-in commands use the authenticated account")
		return 2
	}
	if !options.runtimePreferences && options.serverTimeout <= 0 {
		options.serverTimeout = 30 * time.Second
	}
	if !options.runtimePreferences && options.retryAttempts < 0 {
		options.retryAttempts = 0
	}
	if !options.runtimePreferences && options.retryAttempts == 0 {
		options.retryAttempts = 3
	}
	if !options.runtimePreferences && options.retryDelay <= 0 {
		options.retryDelay = time.Second
	}
	if !options.runtimePreferences && options.cacheTTL <= 0 {
		options.cacheTTL = 5 * time.Minute
	}
	if !options.runtimePreferences && options.cacheMaxSize <= 0 {
		options.cacheMaxSize = 100 << 20
	}
	if options.configPath != "" {
		if config, configErr := loadCLIConfig(options.configPath); configErr == nil {
			if !options.runtimePreferences && config.Server.Timeout != "" {
				options.serverTimeout, _ = parseClientDuration(config.Server.Timeout)
			}
			if !options.runtimePreferences && config.Server.Retry != nil {
				options.retryAttempts = *config.Server.Retry
			}
			if !options.runtimePreferences && config.Server.RetryDelay != "" {
				options.retryDelay, _ = parseClientDuration(config.Server.RetryDelay)
			}
			if !options.runtimePreferences {
				options.cacheEnabled = configuredBool(config.Cache.Enabled, true)
			}
			if !options.runtimePreferences && config.Cache.TTL != "" {
				options.cacheTTL, _ = parseClientDuration(config.Cache.TTL)
			}
			if !options.runtimePreferences && config.Cache.MaxSize != "" {
				options.cacheMaxSize, _ = parseByteSize(config.Cache.MaxSize)
			}
			var loggerErr error
			level, file, rotate, keep := config.Logging.Level, config.Logging.File, config.Logging.Rotate, config.Logging.Keep
			if options.runtimePreferences {
				level, file, rotate, keep = options.loggingLevel, options.loggingFile, options.loggingRotate, options.loggingKeep
			}
			options.logger, loggerErr = newCLILogger(level, file, rotate, keep)
			if loggerErr != nil {
				_, _ = fmt.Fprintf(stderr, "warning: CLI logging is unavailable: %v\n", loggerErr)
			}
		}
	}
	if options.logger != nil {
		defer func() { _ = options.logger.Close() }()
	}
	base, err := url.Parse(strings.TrimRight(options.serverURL, "/"))
	if command != "login" && (err != nil || (base.Scheme != "http" && base.Scheme != "https") || base.Host == "" || base.User != nil) {
		_, _ = fmt.Fprintln(stderr, "error: server URL must be an absolute http or https URL")
		return 2
	}
	jar, _ := cookiejar.New(nil)
	transport := http.RoundTripper(bearerTransport{base: http.DefaultTransport, token: options.token, language: options.language})
	if options.cacheEnabled {
		cacheDir, cacheErr := cliCacheDirectory()
		if cacheErr == nil {
			transport = responseCacheTransport{base: transport, directory: cacheDir, ttl: options.cacheTTL, maxSize: options.cacheMaxSize}
		} else {
			_, _ = fmt.Fprintf(stderr, "warning: response cache is unavailable: %v\n", cacheErr)
		}
	}
	client := &http.Client{Timeout: options.serverTimeout, Jar: jar, Transport: transport}
	if options.verbose {
		_, _ = fmt.Fprintf(stderr, "server: %s\n", base)
	}
	clusterURLs := normalizeClusterURLs(options.clusterURLs, "")
	if base != nil {
		refreshed, present, refreshErr := refreshCLICluster(client, base, options.token, options.apiVersion)
		var invalid tokenInvalidError
		if errors.As(refreshErr, &invalid) {
			if clearErr := clearCachedCLIToken(options.configPath, options.tokenSource, options.tokenSourcePath); clearErr != nil {
				invalid = tokenInvalidError{}
				_, _ = fmt.Fprintf(stderr, "error: %v (could not clear cached token: %v)\n", invalid, clearErr)
			} else {
				_, _ = fmt.Fprintf(stderr, "error: %v\n", invalid)
			}
			return 77
		}
		if refreshErr == nil && present {
			clusterURLs = refreshed
			if options.configPath != "" {
				if err := saveServerCluster(options.configPath, clusterURLs); err != nil {
					_, _ = fmt.Fprintf(stderr, "warning: could not save server cluster list: %v\n", err)
				}
			}
		}
	}
	preferredBase := base
	configuredPrimary := ""
	if base != nil {
		configuredPrimary = base.String()
	}
	var primaryDownSince time.Time
	request := func(ctx context.Context, method, path string, body io.Reader) (*http.Response, error) {
		path = clientAPIVersionPath(options.apiVersion, path)
		started := time.Now()
		var payload []byte
		if body != nil {
			var err error
			payload, err = io.ReadAll(body)
			if err != nil {
				return nil, fmt.Errorf("read request body: %w", err)
			}
		}
		headers := make(http.Header)
		headers.Set("User-Agent", clientName+"/"+Version)
		headers.Set("Accept", "application/json")
		headers.Set("Accept-Language", options.language)
		if options.token != "" {
			headers.Set("Authorization", "Bearer "+options.token)
		}
		if body != nil {
			headers.Set("Content-Type", "application/json")
		}
		if options.debug {
			_, _ = fmt.Fprintf(stderr, "debug: request %s %s\n", method, path)
		}
		requestBase := preferredBase
		if options.logger != nil {
			options.logger.Log("debug", "request "+method+" "+path)
		}
		resp, reachedBase, err := requestWithClusterFailover(ctx, client, preferredBase, method, path, payload, headers, clusterURLs, clientRetrySettings{attempts: options.retryAttempts + 1, delay: options.retryDelay})
		if err == nil && reachedBase.String() != requestBase.String() {
			preferredBase = reachedBase
			*base = *reachedBase
			if reachedBase.String() != configuredPrimary && primaryDownSince.IsZero() {
				primaryDownSince = time.Now()
			}
		}
		if err == nil && preferredBase != nil && !primaryDownSince.IsZero() && clusterPromotionDue(primaryDownSince, time.Now()) {
			if promoteErr := promoteServerPrimary(options.configPath, preferredBase.String()); promoteErr != nil {
				_, _ = fmt.Fprintf(stderr, "warning: could not promote working cluster server: %v\n", promoteErr)
			} else {
				primaryDownSince = time.Time{}
			}
		}
		if err == nil && invalidTokenResponse(resp) {
			_ = resp.Body.Close()
			if clearErr := clearCachedCLIToken(options.configPath, options.tokenSource, options.tokenSourcePath); clearErr != nil {
				return nil, fmt.Errorf("%w (could not clear cached token: %v)", tokenInvalidError{}, clearErr)
			}
			return nil, tokenInvalidError{}
		}
		if options.debug {
			if err != nil {
				_, _ = fmt.Fprintf(stderr, "debug: request failed after %s: %v\n", time.Since(started).Round(time.Millisecond), err)
			} else {
				_, _ = fmt.Fprintf(stderr, "debug: response %s after %s\n", resp.Status, time.Since(started).Round(time.Millisecond))
			}
		}
		if options.logger != nil {
			if err != nil {
				options.logger.Log("error", "request failed: "+err.Error())
			} else {
				options.logger.Log("debug", "response "+resp.Status)
			}
		}
		return resp, err
	}
	switch command {
	case "admin":
		return executeAdminCommand(args, options, request, stdout, stderr)
	case "health":
		resp, err := request(context.Background(), http.MethodGet, "/api/healthz", nil)
		if err != nil {
			return reportError(stderr, err)
		}
		defer func() { _ = resp.Body.Close() }()
		return writeResponseWithPagerStyled(resp, options.output, stdout, stderr, options.pager, options, options.configPath, options.tokenFile, options.tokenSource, options.tokenSourcePath)
	case "api":
		if len(args) < 2 || len(args) > 3 {
			_, _ = fmt.Fprintln(stderr, "usage: casspeed-cli api METHOD /api/PATH [JSON]")
			return 2
		}
		method := strings.ToUpper(args[0])
		if !clientAPIMethodAllowed(method) {
			_, _ = fmt.Fprintln(stderr, "error: api method must be GET, HEAD, POST, PUT, PATCH, DELETE, or OPTIONS")
			return 2
		}
		path, err := validateClientAPIPath(args[1])
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "error: invalid API path: %v\n", err)
			return 2
		}
		path, err = clientUserScopedPath(path, options.userContext, options.apiVersion)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "error: invalid user context: %v\n", err)
			return 2
		}
		var body io.Reader
		if len(args) == 3 {
			if method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions {
				_, _ = fmt.Fprintln(stderr, "error: this API method does not accept a JSON body")
				return 2
			}
			if !json.Valid([]byte(args[2])) {
				_, _ = fmt.Fprintln(stderr, "error: API request body must be valid JSON")
				return 2
			}
			body = strings.NewReader(args[2])
		}
		resp, err := request(context.Background(), method, path, body)
		if err != nil {
			return reportError(stderr, err)
		}
		defer func() { _ = resp.Body.Close() }()
		return writeResponseWithPagerStyled(resp, options.output, stdout, stderr, options.pager, options, options.configPath, options.tokenFile, options.tokenSource, options.tokenSourcePath)
	case "history":
		resp, err := request(context.Background(), http.MethodGet, "/api/v1/speed-tests", nil)
		if err != nil {
			return reportError(stderr, err)
		}
		defer func() { _ = resp.Body.Close() }()
		return writeResponseWithPagerStyled(resp, options.output, stdout, stderr, options.pager, options, options.configPath, options.tokenFile, options.tokenSource, options.tokenSourcePath)
	case "login":
		if len(args) > 1 {
			_, _ = fmt.Fprintln(stderr, "usage: casspeed-cli login [TOKEN]")
			return 2
		}
		token := options.token
		if len(args) == 1 {
			token = args[0]
		}
		if token == "" {
			if !cliInteractive() {
				_, _ = fmt.Fprintln(stderr, "error: provide a token with --token or as the login argument, or run login from an interactive terminal")
				return 2
			}
			_, _ = fmt.Fprint(stdout, "API token: ")
			token, err = cliReadPassword()
			_, _ = fmt.Fprintln(stdout)
			if err != nil {
				return reportError(stderr, fmt.Errorf("read API token: %w", err))
			}
		}
		path, err := defaultTokenPath()
		if err != nil {
			return reportError(stderr, err)
		}
		if err := writePrivateToken(path, token); err != nil {
			return reportError(stderr, err)
		}
		if !options.quiet {
			_, _ = fmt.Fprintf(stdout, "Saved API token to %s\n", path)
		}
		return 0
	case "share":
		if len(args) != 1 {
			_, _ = fmt.Fprintln(stderr, "usage: casspeed-cli share TEST_ID")
			return 2
		}
		resp, err := request(context.Background(), http.MethodPost, "/api/v1/speed-tests/"+url.PathEscape(args[0])+"/shares", bytes.NewBufferString(`{"include_username":false}`))
		if err != nil {
			return reportError(stderr, err)
		}
		defer func() { _ = resp.Body.Close() }()
		return writeResponseWithPagerStyled(resp, options.output, stdout, stderr, options.pager, options, options.configPath, options.tokenFile, options.tokenSource, options.tokenSourcePath)
	case "test":
		if len(args) != 0 {
			_, _ = fmt.Fprintln(stderr, "usage: casspeed-cli test")
			return 2
		}
		progress := options.progress
		if progress == nil && options.output != "json" && !options.quiet {
			progress = func(message string) { _, _ = fmt.Fprintln(stderr, message) }
		}
		result, err := runSpeedTestWithAPIVersion(base, client, jar, options.token, request, options.apiVersion, []string{options.language, options.configPath, options.tokenFile, options.tokenSource, options.tokenSourcePath}, progress)
		if err != nil {
			return reportError(stderr, err)
		}
		if options.output == "json" {
			if err := json.NewEncoder(stdout).Encode(result); err != nil {
				_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
				return 1
			}
			return 0
		}
		if options.output == "plain" {
			line := fmt.Sprintf("%.2f Mbps down, %.2f Mbps up, %.2f ms ping, %.2f ms jitter, %.2f%% packet loss", result.Download, result.Upload, result.Ping, result.Jitter, result.PacketLoss)
			_, err := fmt.Fprintln(stdout, line)
			if err != nil {
				return reportError(stderr, err)
			}
			return 0
		}
		if output.EmojiEnabled() {
			_, _ = fmt.Fprintln(stdout, "✅ Speed test complete")
		}
		palette := theme.GetTerminalPalette(options.terminalTheme)
		_, _ = fmt.Fprintf(stdout, "%s\n%s\n%s\n%s\n%s\n%s\n", clientStyle("Test "+result.TestID, palette.Primary, options.forceColor), clientStyle(fmt.Sprintf("Download: %.2f Mbps", result.Download), palette.Success, options.forceColor), clientStyle(fmt.Sprintf("Upload: %.2f Mbps", result.Upload), palette.Success, options.forceColor), clientStyle(fmt.Sprintf("Ping: %.2f ms", result.Ping), palette.Info, options.forceColor), clientStyle(fmt.Sprintf("Jitter: %.2f ms", result.Jitter), palette.Muted, options.forceColor), clientStyle(fmt.Sprintf("Packet loss: %.2f%%", result.PacketLoss), palette.Warning, options.forceColor))
		return 0
	default:
		_, _ = fmt.Fprintf(stderr, "error: unknown command %q\n", command)
		return 2
	}
}

func runSpeedTest(base *url.URL, client *http.Client, jar http.CookieJar, token string, request func(context.Context, string, string, io.Reader) (*http.Response, error), languages ...string) (speedResult, error) {
	return runSpeedTestWithProgress(base, client, jar, token, request, languages, nil)
}

func runSpeedTestWithProgress(base *url.URL, client *http.Client, jar http.CookieJar, token string, request func(context.Context, string, string, io.Reader) (*http.Response, error), languages []string, progress func(string)) (speedResult, error) {
	return runSpeedTestWithAPIVersion(base, client, jar, token, request, "v1", languages, progress)
}

func runSpeedTestWithAPIVersion(base *url.URL, client *http.Client, jar http.CookieJar, token string, request func(context.Context, string, string, io.Reader) (*http.Response, error), apiVersion string, languages []string, progress func(string)) (speedResult, error) {
	var result speedResult
	response, err := request(context.Background(), http.MethodPost, "/api/v1/speed-tests", nil)
	if err != nil {
		return result, err
	}
	defer func() { _ = response.Body.Close() }()
	var envelope apiEnvelope
	if err := json.NewDecoder(response.Body).Decode(&envelope); err != nil {
		return result, err
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return result, fmt.Errorf("server returned %s: %s", response.Status, envelope.Message)
	}
	var initial struct {
		TestID   string `json:"test_id"`
		Duration int    `json:"duration_seconds"`
	}
	if err := json.Unmarshal(envelope.Data, &initial); err != nil || initial.TestID == "" {
		return result, errors.New("server returned an invalid speed test response")
	}
	result.TestID = initial.TestID
	duration := time.Duration(initial.Duration) * time.Second
	if duration <= 0 || duration > 2*time.Minute {
		duration = 10 * time.Second
	}
	cachePaths := cliCachePaths(languages)
	if progress != nil {
		progress("Measuring latency and jitter")
	}
	result.Ping, result.Jitter, result.PacketLoss = measureLatency(base, client)
	if progress != nil {
		progress(fmt.Sprintf("Latency complete: %.2f ms ping, %.2f ms jitter", result.Ping, result.Jitter))
		progress("Measuring download throughput")
	}
	result.Download, err = measureTransferWithAPIVersion(base, client, initial.TestID, "download", duration, apiVersion, cachePaths)
	if err != nil {
		return result, err
	}
	if progress != nil {
		progress("Measuring upload throughput")
	}
	result.Upload, err = measureTransferWithAPIVersion(base, client, initial.TestID, "upload", duration, apiVersion, cachePaths)
	if err != nil {
		return result, err
	}
	if progress != nil {
		progress("Saving test result")
	}
	if err := submitResultWithAPIVersion(base, client, jar, token, initial.TestID, result, apiVersion, languages...); err != nil {
		return result, err
	}
	return result, nil
}

func measureLatency(base *url.URL, client *http.Client) (float64, float64, float64) {
	const attempts = 10
	var samples []float64
	for i := 0; i < attempts; i++ {
		started := time.Now()
		response, err := client.Get(base.String() + "/healthz")
		if err == nil {
			_, _ = io.Copy(io.Discard, response.Body)
			_ = response.Body.Close()
			if response.StatusCode < 500 {
				samples = append(samples, float64(time.Since(started).Microseconds())/1000)
			}
		}
	}
	if len(samples) == 0 {
		return 0, 0, 100
	}
	var total, jitter float64
	for index, value := range samples {
		total += value
		if index > 0 {
			jitter += abs(value - samples[index-1])
		}
	}
	if len(samples) > 1 {
		jitter /= float64(len(samples) - 1)
	}
	return total / float64(len(samples)), jitter, 100 * float64(attempts-len(samples)) / attempts
}

func measureTransfer(base *url.URL, client *http.Client, testID, phase string, duration time.Duration, cachePaths ...[]string) (float64, error) {
	return measureTransferWithAPIVersion(base, client, testID, phase, duration, "v1", cachePaths...)
}

func measureTransferWithAPIVersion(base *url.URL, client *http.Client, testID, phase string, duration time.Duration, apiVersion string, cachePaths ...[]string) (float64, error) {
	const blockSize = 1 << 20
	deadline := time.Now().Add(duration)
	var transferred int64
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		started := time.Now()
		var response *http.Response
		var err error
		var request *http.Request
		if phase == "download" {
			request, err = http.NewRequestWithContext(ctx, http.MethodGet, base.String()+clientAPIVersionPath(apiVersion, "/api/v1/speed-tests/"+url.PathEscape(testID)+"/download")+"?bytes="+fmt.Sprint(blockSize), nil)
		} else {
			payload := make([]byte, blockSize)
			if _, err = rand.Read(payload); err == nil {
				request, err = http.NewRequestWithContext(ctx, http.MethodPost, base.String()+clientAPIVersionPath(apiVersion, "/api/v1/speed-tests/"+url.PathEscape(testID)+"/uploads"), bytes.NewReader(payload))
				if err == nil {
					request.Header.Set("Content-Type", "application/octet-stream")
				}
			}
		}
		if err == nil {
			response, err = client.Do(request)
		}
		if err == nil {
			if invalidTokenResponse(response) {
				_ = response.Body.Close()
				cancel()
				paths := []string(nil)
				if len(cachePaths) > 0 {
					paths = cachePaths[0]
				}
				if clearErr := clearCachedCLIToken(cachePath(paths, 0), cachePath(paths, 2), cachePath(paths, 3)); clearErr != nil {
					return 0, fmt.Errorf("%w (could not clear cached token: %v)", tokenInvalidError{}, clearErr)
				}
				return 0, tokenInvalidError{}
			}
			if response.StatusCode >= 200 && response.StatusCode < 300 {
				count, _ := io.Copy(io.Discard, response.Body)
				if phase == "download" {
					transferred += count
				} else {
					transferred += blockSize
				}
			} else {
				_, _ = io.Copy(io.Discard, response.Body)
			}
			_ = response.Body.Close()
		}
		cancel()
		if time.Since(started) > duration+30*time.Second {
			break
		}
		if err != nil {
			break
		}
	}
	seconds := duration.Seconds()
	if seconds <= 0 {
		return 0, nil
	}
	return float64(transferred*8) / seconds / 1_000_000, nil
}

func cachePath(paths []string, index int) string {
	if index >= len(paths) {
		return ""
	}
	return paths[index]
}

func cliCachePaths(values []string) []string {
	if len(values) < 2 {
		return nil
	}
	return values[1:]
}

func submitResult(base *url.URL, client *http.Client, jar http.CookieJar, token, testID string, result speedResult, languages ...string) error {
	return submitResultWithAPIVersion(base, client, jar, token, testID, result, "v1", languages...)
}

func submitResultWithAPIVersion(base *url.URL, client *http.Client, jar http.CookieJar, token, testID string, result speedResult, apiVersion string, languages ...string) error {
	wsURL := *base
	if wsURL.Scheme == "https" {
		wsURL.Scheme = "wss"
	} else {
		wsURL.Scheme = "ws"
	}
	wsURL.Path = strings.TrimRight(base.Path, "/") + clientAPIVersionPath(apiVersion, "/api/v1/speed-tests/"+url.PathEscape(testID)+"/status")
	header := make(http.Header)
	header.Set("Origin", base.Scheme+"://"+base.Host)
	header.Set("User-Agent", clientName+"/"+Version)
	if len(languages) > 0 && languages[0] != "" {
		header.Set("Accept-Language", languages[0])
	}
	if token != "" {
		header.Set("Authorization", "Bearer "+token)
	}
	for _, cookie := range jar.Cookies(base) {
		header.Add("Cookie", cookie.Name+"="+cookie.Value)
	}
	connection, response, err := websocket.DefaultDialer.Dial(wsURL.String(), header)
	if err != nil {
		if response != nil {
			if invalidTokenResponse(response) {
				_ = response.Body.Close()
				cachePaths := cliCachePaths(languages)
				if clearErr := clearCachedCLIToken(cachePath(cachePaths, 0), cachePath(cachePaths, 2), cachePath(cachePaths, 3)); clearErr != nil {
					return fmt.Errorf("%w (could not clear cached token: %v)", tokenInvalidError{}, clearErr)
				}
				return tokenInvalidError{}
			}
			if response.Body != nil {
				_ = response.Body.Close()
			}
			return fmt.Errorf("connect to test result endpoint: %w (HTTP %s)", err, response.Status)
		}
		return fmt.Errorf("connect to test result endpoint: %w", err)
	}
	defer func() { _ = connection.Close() }()
	if err := connection.WriteJSON(map[string]any{"type": "result", "download_mbps": result.Download, "upload_mbps": result.Upload, "ping_ms": result.Ping, "jitter_ms": result.Jitter, "packet_loss": result.PacketLoss}); err != nil {
		return err
	}
	var update map[string]any
	if err := connection.ReadJSON(&update); err != nil {
		return err
	}
	if update["stage"] != "complete" {
		return fmt.Errorf("server did not accept test result")
	}
	return nil
}

func writeResponse(response *http.Response, format string, stdout, stderr io.Writer, cachePaths ...string) int {
	return writeResponseStyled(response, format, stdout, stderr, clientOptions{}, cachePaths...)
}

func writeResponseStyled(response *http.Response, format string, stdout, stderr io.Writer, style clientOptions, cachePaths ...string) int {
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		var envelope apiEnvelope
		_ = json.NewDecoder(response.Body).Decode(&envelope)
		if response.StatusCode == http.StatusUnauthorized && isInvalidTokenCode(envelope.Error) {
			_ = clearCachedCLIToken(cachePath(cachePaths, 0), cachePath(cachePaths, 2), cachePath(cachePaths, 3))
			_, _ = fmt.Fprintf(stderr, "error: %s\n", tokenInvalidError{}.Error())
			return 77
		}
		_, _ = fmt.Fprintf(stderr, "error: server returned %s: %s\n", response.Status, envelope.Message)
		return 1
	}
	if format == "json" {
		_, err := io.Copy(stdout, response.Body)
		if err != nil {
			return reportError(stderr, err)
		}
		return 0
	}
	var body any
	if err := json.NewDecoder(response.Body).Decode(&body); err != nil {
		return reportError(stderr, err)
	}
	if format == "plain" {
		if envelope, ok := body.(map[string]any); ok {
			if data, exists := envelope["data"]; exists {
				body = data
			} else if message, ok := envelope["message"].(string); ok && message != "" {
				_, _ = fmt.Fprintln(stdout, message)
				return 0
			}
		}
		lines := make([]string, 0)
		appendPlainLines(&lines, "", body)
		if _, err := fmt.Fprintln(stdout, strings.Join(lines, "\n")); err != nil {
			return reportError(stderr, err)
		}
		return 0
	}
	encoded, err := json.MarshalIndent(body, "", "  ")
	if err != nil {
		return reportError(stderr, err)
	}
	text := string(encoded)
	if output.EmojiEnabled() {
		text = "✅ " + text
	}
	_, _ = fmt.Fprintln(stdout, clientStyle(text, theme.GetTerminalPalette(style.terminalTheme).Foreground, style.forceColor))
	return 0
}

func writeResponseWithPager(response *http.Response, format string, stdout, stderr io.Writer, mode string, cachePaths ...string) int {
	return writeResponseWithPagerStyled(response, format, stdout, stderr, mode, clientOptions{}, cachePaths...)
}

func writeResponseWithPagerStyled(response *http.Response, format string, stdout, stderr io.Writer, mode string, style clientOptions, cachePaths ...string) int {
	var rendered bytes.Buffer
	code := writeResponseStyled(response, format, &rendered, stderr, style, cachePaths...)
	if code != 0 || rendered.Len() == 0 {
		return code
	}
	if mode != "always" && mode != "auto" && mode != "never" {
		mode = "auto"
	}
	if mode == "never" || !term.IsTerminal(int(os.Stdout.Fd())) {
		if _, err := io.Copy(stdout, &rendered); err != nil {
			return reportError(stderr, err)
		}
		return 0
	}
	if mode == "auto" && !strings.Contains(rendered.String(), "\n\n") && bytes.Count(rendered.Bytes(), []byte("\n")) < 24 {
		if _, err := io.Copy(stdout, &rendered); err != nil {
			return reportError(stderr, err)
		}
		return 0
	}
	for _, name := range []string{"less", "more"} {
		path, err := exec.LookPath(name)
		if err != nil {
			continue
		}
		command := exec.Command(path)
		command.Stdin = &rendered
		command.Stdout = stdout
		command.Stderr = stderr
		if err := command.Run(); err == nil {
			return 0
		}
		break
	}
	if _, err := io.Copy(stdout, &rendered); err != nil {
		return reportError(stderr, err)
	}
	return 0
}

func invalidTokenResponse(response *http.Response) bool {
	if response == nil || response.StatusCode != http.StatusUnauthorized || response.Body == nil {
		return false
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	response.Body = io.NopCloser(bytes.NewReader(body))
	if err != nil {
		return false
	}
	var envelope apiEnvelope
	if json.Unmarshal(body, &envelope) != nil {
		return false
	}
	return isInvalidTokenCode(envelope.Error)
}

func isInvalidTokenCode(code string) bool {
	return code == "TOKEN_INVALID" || code == "TOKEN_EXPIRED" || code == "TOKEN_REVOKED" || code == "invalid_token"
}

func appendPlainLines(lines *[]string, prefix string, value any) {
	switch typed := value.(type) {
	case map[string]any:
		keys := make([]string, 0, len(typed))
		for key := range typed {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			label := key
			if prefix != "" {
				label = prefix + "." + key
			}
			appendPlainLines(lines, label, typed[key])
		}
	case []any:
		for index, item := range typed {
			appendPlainLines(lines, fmt.Sprintf("%s[%d]", prefix, index), item)
		}
	default:
		if prefix == "" {
			*lines = append(*lines, fmt.Sprint(value))
		} else {
			*lines = append(*lines, prefix+": "+fmt.Sprint(value))
		}
	}
}

func resolveToken(explicit, tokenFile string) (string, error) {
	configPath, err := cliConfigPath("")
	if err != nil {
		return "", err
	}
	cfg, err := loadCLIConfig(configPath)
	if err != nil {
		return "", err
	}
	return resolveTokenWithConfig(explicit, tokenFile, configPath, cfg.Auth.Token, cfg.Auth.TokenFile)
}

func resolveTokenWithConfig(explicit, tokenFile, configPath, configToken string, configuredTokenFiles ...string) (string, error) {
	token, _, _, err := resolveTokenWithSource(explicit, tokenFile, configPath, configToken, configuredTokenFiles...)
	return token, err
}

func resolveTokenWithSource(explicit, tokenFile, configPath, configToken string, configuredTokenFiles ...string) (string, string, string, error) {
	if explicit != "" {
		return explicit, "explicit", "", nil
	}
	if tokenFile != "" {
		token, err := readPrivateToken(tokenFile)
		return token, "explicit_file", tokenFile, err
	}
	if token := os.Getenv("CASSPEED_TOKEN"); token != "" {
		return token, "environment", "", nil
	}
	if configToken != "" {
		return configToken, "config_token", configPath, nil
	}
	if len(configuredTokenFiles) > 0 && strings.TrimSpace(configuredTokenFiles[0]) != "" {
		path := strings.TrimSpace(configuredTokenFiles[0])
		if !filepath.IsAbs(path) && configPath != "" {
			path = filepath.Join(filepath.Dir(configPath), path)
		}
		token, err := readPrivateToken(path)
		return token, "config_token_file", path, err
	}
	if configPath != "" {
		path := filepath.Join(filepath.Dir(configPath), "token")
		if token, err := readPrivateToken(path); err != nil || token != "" {
			return token, "profile_token_file", path, err
		}
	}
	path, err := defaultTokenPath()
	if err != nil {
		return "", "", "", err
	}
	token, err := readPrivateToken(path)
	if token == "" && err == nil {
		return token, "", "", nil
	}
	return token, "default_token_file", path, err
}

func validCLIToken(token string) bool {
	prefix, secret, found := strings.Cut(token, "_")
	if !found || (prefix != "adm" && prefix != "usr" && prefix != "org") || len(secret) != 32 {
		return false
	}
	for _, character := range secret {
		if (character < 'a' || character > 'z') && (character < 'A' || character > 'Z') && (character < '0' || character > '9') {
			return false
		}
	}
	return true
}

func saveCLITokenIfUnset(path, token string) error {
	return saveCLIToken(path, token, false)
}

type cliTokenUnauthorizedError struct{}

func (*cliTokenUnauthorizedError) Error() string {
	return "server rejected the API token (invalid token)"
}

func persistCLIFlagToken(path, serverURL, apiVersion, token, existing string, check func(string, string, string) (string, error)) (bool, error) {
	if !validCLIToken(token) {
		return false, errors.New("API token does not match the documented token format")
	}
	if check == nil {
		return false, errors.New("token validation is unavailable")
	}
	replace := false
	if validCLIToken(existing) {
		if _, err := check(serverURL, existing, apiVersion); err == nil {
			return false, nil
		} else {
			var unauthorized *cliTokenUnauthorizedError
			if !errors.As(err, &unauthorized) {
				return false, nil
			}
			replace = true
		}
	}
	if _, err := check(serverURL, token, apiVersion); err != nil {
		return false, nil
	}
	return true, saveCLIToken(path, token, replace)
}

func saveCLIToken(path, token string, replaceExisting bool) error {
	if !validCLIToken(token) {
		return errors.New("API token does not match the documented token format")
	}
	config, err := loadCLIConfig(path)
	if err != nil {
		return err
	}
	if validCLIToken(config.Auth.Token) && !replaceExisting {
		return nil
	}
	data := map[string]any{}
	if raw, err := os.ReadFile(path); err == nil {
		if err := yaml.Unmarshal(raw, &data); err != nil {
			return fmt.Errorf("parse CLI config before saving token: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read CLI config before saving token: %w", err)
	}
	auth, _ := data["auth"].(map[string]any)
	if auth == nil {
		auth = map[string]any{}
		data["auth"] = auth
	}
	if current, ok := auth["token"].(string); ok && validCLIToken(current) && !replaceExisting {
		return nil
	}
	auth["token"] = token
	encoded, err := yaml.Marshal(data)
	if err != nil {
		return fmt.Errorf("encode CLI config: %w", err)
	}
	return replaceCLIConfig(path, encoded)
}

func replaceCLIConfig(path string, encoded []byte) error {
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0700); err != nil {
		return fmt.Errorf("create CLI config directory: %w", err)
	}
	if err := securePrivatePath(directory, true); err != nil {
		return fmt.Errorf("secure CLI config directory: %w", err)
	}
	temporary, err := os.CreateTemp(directory, ".cli.yml-token-*")
	if err != nil {
		return fmt.Errorf("create temporary CLI config: %w", err)
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("secure temporary CLI config: %w", err)
	}
	if _, err := temporary.Write(encoded); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("write temporary CLI config: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("sync temporary CLI config: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close temporary CLI config: %w", err)
	}
	if err := securePrivatePath(temporaryPath, false); err != nil {
		return fmt.Errorf("secure temporary CLI config: %w", err)
	}
	if err := replacePrivateFile(temporaryPath, path); err != nil {
		return fmt.Errorf("install CLI config: %w", err)
	}
	if err := securePrivatePath(path, false); err != nil {
		return fmt.Errorf("secure CLI config: %w", err)
	}
	return verifyPrivateOwner(path)
}

func defaultTokenPath() (string, error) {
	configDir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("locate user config directory: %w", err)
	}
	return filepath.Join(configDir, "casapps", "casspeed", "token"), nil
}

func readPrivateToken(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return "", errors.New("token file must be a regular file")
	}
	if err := validatePrivatePath(path, info); err != nil {
		return "", fmt.Errorf("token file %s has unsafe permissions: %w", path, err)
	}
	if err := verifyPrivateOwner(path); err != nil {
		return "", fmt.Errorf("token file %s has unsafe ownership: %w", path, err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}

func writePrivateToken(path, token string) error {
	if strings.TrimSpace(token) == "" {
		return errors.New("token is empty")
	}
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0700); err != nil {
		return err
	}
	if err := securePrivatePath(directory, true); err != nil {
		return err
	}
	temporary, err := os.CreateTemp(directory, ".token-*")
	if err != nil {
		return fmt.Errorf("create temporary token file: %w", err)
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("secure temporary token file: %w", err)
	}
	if err := securePrivatePath(temporaryPath, false); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("secure temporary token file: %w", err)
	}
	if _, err := io.WriteString(temporary, strings.TrimSpace(token)+"\n"); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("write temporary token file: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("sync temporary token file: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close temporary token file: %w", err)
	}
	if err := replacePrivateFile(temporaryPath, path); err != nil {
		return fmt.Errorf("install token file: %w", err)
	}
	return securePrivatePath(path, false)
}

func clearCachedCLIToken(configPath, source, sourcePath string) error {
	if configPath == "" {
		configPath, _ = cliConfigPath("")
	}
	switch source {
	case "config_token":
		return clearCLIConfigTokenFields(configPath, "token")
	case "config_token_file":
		return clearCLIConfigTokenFields(configPath, "token_file")
	case "profile_token_file", "default_token_file":
		if sourcePath == "" {
			return errors.New("cached token path is unavailable")
		}
		return removeCachedTokenFile(sourcePath)
	case "explicit", "explicit_file", "environment", "":
		return nil
	default:
		return errors.New("cached token source is unknown")
	}
}

func removeCachedTokenFile(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove cached token file: %w", err)
	}
	return nil
}

func reportError(stderr io.Writer, err error) int {
	var invalid tokenInvalidError
	if errors.As(err, &invalid) {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 77
	}
	_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
	return 1
}

func abs(value float64) float64 {
	if value < 0 {
		return -value
	}
	return value
}

type cliRelease struct {
	Version    string `json:"version"`
	SHA256     string `json:"sha256"`
	APIVersion string `json:"-"`
}

type cliAutodiscover struct {
	OK   bool `json:"ok"`
	Data struct {
		Name          string                `json:"name"`
		Version       string                `json:"version"`
		CLIVersions   map[string]cliRelease `json:"cli_versions"`
		CLIMinVersion string                `json:"cli_min_version"`
		API           struct {
			CurrentVersion string `json:"current_version"`
		} `json:"api"`
	} `json:"data"`
}

type cliServerInfo struct {
	Name    string
	Version string
}

func discoverCLIProjectServer(serverURL string) (cliServerInfo, error) {
	parsed, err := url.Parse(strings.TrimSpace(serverURL))
	if err != nil || parsed == nil || parsed.Host == "" || parsed.User != nil || (parsed.Scheme != "https" && !isLocalHTTP(parsed)) {
		return cliServerInfo{}, errors.New("server URL must use HTTPS (HTTP is allowed only for localhost)")
	}
	origin := &url.URL{Scheme: parsed.Scheme, Host: parsed.Host}
	endpointURL := *parsed
	endpointURL.RawQuery = ""
	endpointURL.Fragment = ""
	endpointURL.Path = strings.TrimRight(endpointURL.Path, "/") + "/api/autodiscover"
	endpointURL.RawPath = ""
	client := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(request *http.Request, via []*http.Request) error {
		if request.URL.Scheme != origin.Scheme || !strings.EqualFold(request.URL.Host, origin.Host) {
			return errors.New("server discovery redirect changed origin")
		}
		if len(via) >= 5 {
			return errors.New("too many server discovery redirects")
		}
		return nil
	}}
	request, err := http.NewRequest(http.MethodGet, endpointURL.String(), nil)
	if err != nil {
		return cliServerInfo{}, fmt.Errorf("create server discovery request: %w", err)
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", clientName+"/"+Version)
	response, err := client.Do(request)
	if err != nil {
		return cliServerInfo{}, fmt.Errorf("check server %s: %w", origin, err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return cliServerInfo{}, fmt.Errorf("server %s autodiscover returned %s", origin, response.Status)
	}
	var discovery cliAutodiscover
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&discovery); err != nil {
		return cliServerInfo{}, fmt.Errorf("decode server %s autodiscover: %w", origin, err)
	}
	_, expectedName := moduleOrgAndName()
	if !discovery.OK || discovery.Data.Name != expectedName {
		return cliServerInfo{}, fmt.Errorf("server %s did not identify itself as %s", origin, expectedName)
	}
	if strings.TrimSpace(discovery.Data.Version) == "" {
		return cliServerInfo{}, fmt.Errorf("server %s did not report its version", origin)
	}
	return cliServerInfo{Name: discovery.Data.Name, Version: discovery.Data.Version}, nil
}

func validateCLIProjectServer(serverURL string) error {
	_, err := discoverCLIProjectServer(serverURL)
	return err
}

func resolveCLIProjectServer(flagValue string, flagSet bool, environment, domain, configured string, cluster []string, check func(string) error) (string, error) {
	server, _, err := resolveCLIProjectServerCandidates(flagValue, flagSet, environment, domain, configured, cluster, "", check)
	return server, err
}

func resolveCLIProjectServerCandidates(flagValue string, flagSet bool, environment, domain, configured string, cluster []string, officialSite string, check func(string) error) (string, []string, error) {
	_, expectedName := moduleOrgAndName()
	var tried []string
	if flagSet {
		tried = append(tried, flagValue)
		if err := check(flagValue); err != nil {
			return "", tried, fmt.Errorf("--server %q is not a valid %s server: %w", flagValue, expectedName, err)
		}
		return flagValue, tried, nil
	}
	if environment != "" {
		tried = append(tried, environment)
		if err := check(environment); err != nil {
			return "", tried, fmt.Errorf("CASSPEED_SERVER_PRIMARY %q is not a valid %s server: %w", environment, expectedName, err)
		}
		return environment, tried, nil
	}
	if domain != "" {
		tried = append(tried, domain)
		if err := check(domain); err != nil {
			return "", tried, fmt.Errorf("DOMAIN %q is not a valid %s server: %w", domain, expectedName, err)
		}
		return domain, tried, nil
	}
	candidates := append([]string{configured}, cluster...)
	candidates = append(candidates, officialSite)
	for _, candidate := range candidates {
		if strings.TrimSpace(candidate) == "" {
			continue
		}
		tried = append(tried, candidate)
		if err := check(candidate); err == nil {
			return candidate, tried, nil
		}
	}
	return "", tried, nil
}

func checkAndUpdateCLI(serverURL, token, action string, originalArgs []string, stdin io.Reader, stdout, stderr io.Writer, configPaths ...string) (int, bool) {
	timeout := 5 * time.Second
	if action != "" {
		timeout = 20 * time.Second
	}
	release, minimum, err := discoverCLIReleaseWithTimeout(serverURL, token, runtime.GOOS, runtime.GOARCH, timeout)
	if err != nil {
		var invalid tokenInvalidError
		if errors.As(err, &invalid) {
			if clearErr := clearCachedCLIToken(cachePath(configPaths, 0), cachePath(configPaths, 1), cachePath(configPaths, 2)); clearErr != nil {
				err = fmt.Errorf("%w (could not clear cached token: %v)", invalid, clearErr)
			}
			_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
			return 77, false
		}
		if action == "check" {
			_, _ = fmt.Fprintf(stderr, "error: unable to check for CLI updates: %v\n", err)
			return 1, false
		}
		return 0, false
	}
	currentVersion := Version
	releaseAvailable := release.Version != ""
	latestAvailable := false
	if releaseAvailable {
		newer, compareErr := newerCLIRelease(currentVersion, release.Version)
		if compareErr != nil {
			_, _ = fmt.Fprintf(stderr, "error: invalid CLI release metadata: %v\n", compareErr)
			return 1, false
		}
		latestAvailable = newer
	}
	minimumRequired, minimumErr := cliVersionBelowMinimum(currentVersion, minimum)
	if minimumErr != nil {
		_, _ = fmt.Fprintf(stderr, "error: invalid CLI minimum version: %v\n", minimumErr)
		return 1, false
	}
	if minimumRequired && releaseAvailable {
		channel, _ := cliVersionChannel(release.Version)
		if channel == cliChannelDevel && release.Version != minimum || channel != cliChannelDevel && compareSemverOrBeta(release.Version, minimum) < 0 {
			_, _ = fmt.Fprintf(stderr, "error: this server requires CLI version %s, but the highest available release is %s\n", minimum, release.Version)
			return 1, false
		}
	}
	if action == "check" {
		if latestAvailable {
			_, _ = fmt.Fprintf(stdout, "CLI update available: %s → %s\n", currentVersion, release.Version)
		} else if !releaseAvailable {
			_, _ = fmt.Fprintf(stdout, "No CLI update is available for %s-%s\n", runtime.GOOS, runtime.GOARCH)
		} else {
			_, _ = fmt.Fprintf(stdout, "CLI is up to date (%s)\n", currentVersion)
		}
		if minimumRequired && !latestAvailable {
			logCLIUpdateEvent(stderr, "cli.update_forced", map[string]string{"current_version": currentVersion, "minimum": minimum})
			_, _ = fmt.Fprintf(stderr, "error: this CLI is too old; the server requires %s — run '%s --update yes' to upgrade.\n", minimum, cliBinaryName())
			return 1, false
		}
		return 0, false
	}
	if !latestAvailable {
		if minimumRequired {
			logCLIUpdateEvent(stderr, "cli.update_forced", map[string]string{"current_version": currentVersion, "minimum": minimum})
			_, _ = fmt.Fprintf(stderr, "error: this CLI is too old; the server requires %s — run '%s --update yes' to upgrade.\n", minimum, cliBinaryName())
			return 1, false
		}
		return 0, false
	}

	interactive := cliInteractive()
	approved := approveCLIUpdate(action, interactive, cliUpdateAutoEnabled(configPaths...), stdin, stdout, release.Version)
	if !approved {
		if minimumRequired {
			logCLIUpdateEvent(stderr, "cli.update_forced", map[string]string{"current_version": currentVersion, "minimum": minimum})
			_, _ = fmt.Fprintf(stderr, "error: this CLI is too old; the server requires %s — run '%s --update yes' to upgrade.\n", minimum, cliBinaryName())
			return 1, false
		}
		if interactive {
			_, _ = fmt.Fprintln(stdout, "CLI update skipped")
		}
		return 0, false
	}

	if err := installCLIRelease(serverURL, token, runtime.GOOS, runtime.GOARCH, release.APIVersion, release); err != nil {
		if errors.Is(err, errCLIUpdateChecksumInvalid) {
			logCLIUpdateEvent(stderr, "cli.update_checksum_invalid", map[string]string{"current_version": currentVersion, "new_version": release.Version, "platform": runtime.GOOS + "-" + runtime.GOARCH})
		}
		_, _ = fmt.Fprintf(stderr, "error: CLI update failed: %v\n", err)
		return 1, false
	}
	if len(originalArgs) == 0 {
		originalArgs = append([]string{os.Args[0]}, os.Args[1:]...)
	}
	code, err := relaunchUpdatedCLI(originalArgs)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: CLI updated, but could not restart: %v\n", err)
		return 1, false
	}
	logCLIUpdateEvent(stderr, "cli.update_completed", map[string]string{"old_version": currentVersion, "new_version": release.Version, "platform": runtime.GOOS + "-" + runtime.GOARCH})
	return code, true
}

func approveCLIUpdate(action string, interactive, automatic bool, stdin io.Reader, stdout io.Writer, version string) bool {
	if action == "yes" {
		return true
	}
	if interactive {
		return confirmCLIUpdate(stdin, stdout, version)
	}
	return automatic
}

func cliLogPath() (string, error) {
	if runtime.GOOS == "windows" {
		base := os.Getenv("LOCALAPPDATA")
		if base == "" {
			return "", errors.New("locate user log directory")
		}
		return filepath.Join(base, "casapps", "casspeed", "log", "cli.log"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("locate user log directory: %w", err)
	}
	return filepath.Join(home, ".local", "log", "casapps", "casspeed", "cli.log"), nil
}

func logCLIUpdateEvent(stderr io.Writer, event string, fields map[string]string) {
	entry := map[string]any{"timestamp": time.Now().UTC().Format(time.RFC3339Nano), "event": event}
	for key, value := range fields {
		entry[key] = value
	}
	encoded, err := json.Marshal(entry)
	if err != nil {
		return
	}
	line := string(encoded) + "\n"
	if stderr != nil {
		_, _ = io.WriteString(stderr, line)
	}
	path, err := cliLogPath()
	if err != nil {
		if stderr != nil {
			_, _ = fmt.Fprintf(stderr, "warning: cannot write CLI audit log: %v\n", err)
		}
		return
	}
	if err = os.MkdirAll(filepath.Dir(path), 0700); err == nil {
		err = os.Chmod(filepath.Dir(path), 0700)
	}
	if err == nil {
		var file *os.File
		file, err = os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
		if err == nil {
			_, err = io.WriteString(file, line)
			if chmodErr := file.Chmod(0600); err == nil {
				err = chmodErr
			}
			if closeErr := file.Close(); err == nil {
				err = closeErr
			}
		}
	}
	if err != nil && stderr != nil {
		_, _ = fmt.Fprintf(stderr, "warning: cannot write CLI audit log: %v\n", err)
	}
}

func discoverCLIRelease(serverURL, token, goos, goarch string) (cliRelease, string, error) {
	return discoverCLIReleaseWithTimeout(serverURL, token, goos, goarch, 20*time.Second)
}

func discoverCLIReleaseWithTimeout(serverURL, token, goos, goarch string, timeout time.Duration) (cliRelease, string, error) {
	parsed, err := url.Parse(strings.TrimSpace(serverURL))
	if err != nil || parsed.Host == "" || parsed.User != nil || (parsed.Scheme != "https" && !isLocalHTTP(parsed)) {
		return cliRelease{}, "", errors.New("updates require an HTTPS server URL (HTTP is allowed only for localhost)")
	}
	origin := &url.URL{Scheme: parsed.Scheme, Host: parsed.Host}
	client := &http.Client{
		Timeout: timeout,
		CheckRedirect: func(request *http.Request, via []*http.Request) error {
			if request.URL.Scheme != origin.Scheme || !strings.EqualFold(request.URL.Host, origin.Host) {
				return errors.New("update redirect changed server origin")
			}
			if len(via) >= 5 {
				return errors.New("too many update redirects")
			}
			return nil
		},
	}
	request, err := http.NewRequest(http.MethodGet, origin.String()+"/api/autodiscover", nil)
	if err != nil {
		return cliRelease{}, "", fmt.Errorf("create autodiscover request: %w", err)
	}
	request.Header.Set("User-Agent", clientName+"/"+Version)
	request.Header.Set("Accept", "application/json")
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	response, err := client.Do(request)
	if err != nil {
		return cliRelease{}, "", fmt.Errorf("request autodiscover: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		if invalidTokenResponse(response) {
			return cliRelease{}, "", tokenInvalidError{}
		}
		return cliRelease{}, "", fmt.Errorf("autodiscover returned %s", response.Status)
	}
	var data cliAutodiscover
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&data); err != nil {
		return cliRelease{}, "", fmt.Errorf("decode autodiscover response: %w", err)
	}
	if !data.OK {
		return cliRelease{}, "", errors.New("autodiscover response was not successful")
	}
	apiVersion := data.Data.API.CurrentVersion
	if apiVersion != "v1" && apiVersion != "v2" {
		return cliRelease{}, "", errors.New("autodiscover returned an invalid API version")
	}
	if data.Data.CLIMinVersion != "" {
		if _, err := cliVersionChannel(data.Data.CLIMinVersion); err != nil {
			return cliRelease{}, "", errors.New("autodiscover returned an invalid minimum CLI version")
		}
	}
	release, ok := data.Data.CLIVersions[goos+"-"+goarch]
	if !ok {
		if data.Data.CLIMinVersion != "" {
			if _, err := cliVersionChannel(data.Data.CLIMinVersion); err != nil {
				return cliRelease{}, "", errors.New("autodiscover returned an invalid minimum CLI version")
			}
		}
		return cliRelease{APIVersion: apiVersion}, data.Data.CLIMinVersion, nil
	}
	if _, err := hex.DecodeString(release.SHA256); err != nil || len(release.SHA256) != sha256.Size*2 {
		return cliRelease{}, data.Data.CLIMinVersion, errors.New("autodiscover returned an invalid CLI checksum")
	}
	releaseChannel, err := cliVersionChannel(release.Version)
	if err != nil {
		return cliRelease{}, data.Data.CLIMinVersion, errors.New("autodiscover returned an invalid CLI version")
	}
	if data.Data.CLIMinVersion != "" {
		minimumChannel, _ := cliVersionChannel(data.Data.CLIMinVersion)
		if minimumChannel != releaseChannel {
			return cliRelease{}, data.Data.CLIMinVersion, errors.New("autodiscover returned a CLI minimum version for another channel")
		}
		if releaseChannel == cliChannelDevel && release.Version != data.Data.CLIMinVersion {
			return cliRelease{}, data.Data.CLIMinVersion, errors.New("autodiscover returned a devel minimum ID that is not published")
		}
		if releaseChannel != cliChannelDevel && compareSemverOrBeta(release.Version, data.Data.CLIMinVersion) < 0 {
			return cliRelease{}, data.Data.CLIMinVersion, errors.New("autodiscover returned a minimum CLI version above the published release")
		}
	}
	release.APIVersion = apiVersion
	return release, data.Data.CLIMinVersion, nil
}

func installCLIRelease(serverURL, token, goos, goarch, apiVersion string, release cliRelease) error {
	parsed, err := url.Parse(strings.TrimSpace(serverURL))
	if err != nil || parsed.Host == "" || parsed.User != nil || (parsed.Scheme != "https" && !isLocalHTTP(parsed)) {
		return errors.New("updates require an HTTPS server URL (HTTP is allowed only for localhost)")
	}
	origin := &url.URL{Scheme: parsed.Scheme, Host: parsed.Host}
	_, projectName := moduleOrgAndName()
	stageDir, err := cliUpdateRunDir(projectName)
	if err != nil {
		return fmt.Errorf("create update run directory: %w", err)
	}
	defer func() { _ = os.RemoveAll(stageDir) }()
	if err := os.Chmod(stageDir, 0700); err != nil {
		return fmt.Errorf("protect update staging directory: %w", err)
	}
	stagedBinary := filepath.Join(stageDir, "cli.update.tmp")
	filename := projectName + "-cli-" + goos + "-" + goarch
	if goos == "windows" {
		filename += ".exe"
	}
	if apiVersion != "v1" && apiVersion != "v2" {
		return errors.New("invalid API version for CLI binary download")
	}
	request, err := http.NewRequest(http.MethodGet, origin.String()+"/api/"+apiVersion+"/cli/binaries/"+url.PathEscape(filename), nil)
	if err != nil {
		return fmt.Errorf("create CLI binary request: %w", err)
	}
	request.Header.Set("User-Agent", clientName+"/"+Version)
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	client := &http.Client{
		Timeout: 2 * time.Minute,
		CheckRedirect: func(request *http.Request, via []*http.Request) error {
			if request.URL.Scheme != origin.Scheme || !strings.EqualFold(request.URL.Host, origin.Host) {
				return errors.New("binary redirect changed server origin")
			}
			if len(via) >= 5 {
				return errors.New("too many binary redirects")
			}
			return nil
		},
	}
	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("download CLI binary: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("CLI binary download returned %s", response.Status)
	}
	const maxBinarySize = int64(256 << 20)
	if response.ContentLength > maxBinarySize {
		return errors.New("CLI binary exceeds the 256 MiB size limit")
	}
	staged, err := os.OpenFile(stagedBinary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return fmt.Errorf("create staged CLI binary: %w", err)
	}
	hasher := sha256.New()
	written, copyErr := io.Copy(io.MultiWriter(staged, hasher), io.LimitReader(response.Body, maxBinarySize+1))
	syncErr := staged.Sync()
	closeErr := staged.Close()
	if copyErr != nil {
		return fmt.Errorf("write staged CLI binary: %w", copyErr)
	}
	if syncErr != nil {
		return fmt.Errorf("sync staged CLI binary: %w", syncErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close staged CLI binary: %w", closeErr)
	}
	if written == 0 || written > maxBinarySize {
		return errors.New("CLI binary is empty or exceeds the 256 MiB size limit")
	}
	expected, _ := hex.DecodeString(release.SHA256)
	if subtle.ConstantTimeCompare(hasher.Sum(nil), expected) != 1 {
		return errCLIUpdateChecksumInvalid
	}
	executable, err := cliInstallPath()
	if err != nil {
		return fmt.Errorf("locate current CLI binary: %w", err)
	}
	if err := replaceCLIExecutablePlatform(stagedBinary, executable); err != nil {
		if os.IsPermission(err) {
			return fmt.Errorf("you do not have permission to update %s; ask your admin or move the binary to a writable path", executable)
		}
		return fmt.Errorf("replace CLI binary at %s: %w", executable, err)
	}
	return nil
}

func cliInstallPath() (string, error) {
	path := os.Args[0]
	if path == "" {
		return "", errors.New("process argument vector has no executable path")
	}
	if !strings.ContainsAny(path, `/\\`) {
		resolved, err := exec.LookPath(path)
		if err != nil {
			return "", err
		}
		path = resolved
	}
	return filepath.Abs(path)
}

var errCLIUpdateChecksumInvalid = errors.New("CLI binary SHA-256 checksum did not match autodiscover")

func cliUpdateRunDir(projectName string) (string, error) {
	base := os.Getenv("TMPDIR")
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		base = filepath.Join(home, ".local", "tmp")
	}
	projectOrg, _ := moduleOrgAndName()
	runs := filepath.Join(base, projectOrg, projectName, "runs")
	if err := os.MkdirAll(runs, 0700); err != nil {
		return "", err
	}
	if err := os.Chmod(runs, 0700); err != nil {
		return "", err
	}
	return os.MkdirTemp(runs, "run-")
}

func replaceCLIExecutable(source, target string) error {
	return replaceCLIExecutablePlatform(source, target)
}

func relaunchUpdatedCLI(args []string) (int, error) {
	executable, err := os.Executable()
	if err != nil {
		return 1, fmt.Errorf("locate updated executable: %w", err)
	}
	if resolved, resolveErr := filepath.EvalSymlinks(executable); resolveErr == nil {
		executable = resolved
	}
	if len(args) == 0 {
		args = append([]string{executable}, os.Args[1:]...)
	}
	process, err := os.StartProcess(executable, args, &os.ProcAttr{Files: []*os.File{os.Stdin, os.Stdout, os.Stderr}, Env: os.Environ(), Dir: ""})
	if err != nil {
		return 1, err
	}
	state, err := process.Wait()
	if err != nil {
		return 1, err
	}
	return state.ExitCode(), nil
}

func confirmCLIUpdate(stdin io.Reader, stdout io.Writer, version string) bool {
	_, _ = fmt.Fprintf(stdout, "CLI version %s is available. Update now? [y/N] ", version)
	answer, err := bufio.NewReader(stdin).ReadString('\n')
	if err != nil && len(answer) == 0 {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(answer), "y") || strings.EqualFold(strings.TrimSpace(answer), "yes")
}

func cliUpdateAutoEnabled(configPaths ...string) bool {
	path := ""
	if len(configPaths) > 0 {
		path = configPaths[0]
	}
	if path == "" {
		var err error
		path, err = cliConfigPath("")
		if err != nil {
			return false
		}
	}
	cfg, err := loadCLIConfig(path)
	return err == nil && cfg.Update.Auto
}

func isLocalHTTP(parsed *url.URL) bool {
	if parsed.Scheme != "http" {
		return false
	}
	host := strings.ToLower(parsed.Hostname())
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func moduleOrgAndName() (string, string) {
	if buildInfo, ok := debug.ReadBuildInfo(); ok && buildInfo.Main.Path != "" {
		parts := strings.Split(strings.Trim(buildInfo.Main.Path, "/"), "/")
		if len(parts) >= 2 {
			return parts[len(parts)-2], parts[len(parts)-1]
		}
	}
	return "local", strings.TrimSuffix(clientName, "-cli")
}

func cliBinaryName() string {
	_, name := moduleOrgAndName()
	return name + "-cli"
}

type semanticVersion struct {
	core       [3]uint64
	prerelease []string
}

func parseSemver(value string) (semanticVersion, bool) {
	var parsed semanticVersion
	value = strings.TrimSpace(strings.TrimPrefix(value, "v"))
	if plus := strings.IndexByte(value, '+'); plus >= 0 {
		value = value[:plus]
	}
	core := value
	if dash := strings.IndexByte(value, '-'); dash >= 0 {
		core = value[:dash]
		parsed.prerelease = strings.Split(value[dash+1:], ".")
		if len(parsed.prerelease) == 0 || parsed.prerelease[0] == "" {
			return semanticVersion{}, false
		}
	}
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return semanticVersion{}, false
	}
	for index, part := range parts {
		if part == "" || len(part) > 1 && part[0] == '0' {
			return semanticVersion{}, false
		}
		number, err := strconv.ParseUint(part, 10, 64)
		if err != nil {
			return semanticVersion{}, false
		}
		parsed.core[index] = number
	}
	return parsed, true
}

type cliChannel string

const (
	cliChannelStable cliChannel = "stable"
	cliChannelBeta   cliChannel = "beta"
	cliChannelDevel  cliChannel = "devel"
)

func cliVersionChannel(value string) (cliChannel, error) {
	if isStableCLIVersion(value) {
		return cliChannelStable, nil
	}
	if len(value) == len("20060102150405-beta") && strings.HasSuffix(value, "-beta") {
		if _, err := time.Parse("20060102150405", strings.TrimSuffix(value, "-beta")); err == nil {
			return cliChannelBeta, nil
		}
	}
	if len(value) == 7 {
		if value == strings.ToLower(value) && isHexCommitID(value) {
			return cliChannelDevel, nil
		}
	}
	return "", fmt.Errorf("unsupported version format %q", value)
}

func isStableCLIVersion(value string) bool {
	if value != strings.TrimSpace(value) || strings.ContainsAny(value, "v+-") {
		return false
	}
	_, ok := parseSemver(value)
	return ok
}

func isHexCommitID(value string) bool {
	for _, character := range value {
		if (character < '0' || character > '9') && (character < 'a' || character > 'f') {
			return false
		}
	}
	return len(value) == 7
}

func compareSemverOrBeta(left, right string) int {
	channel, err := cliVersionChannel(left)
	if err != nil {
		return 0
	}
	if channel == cliChannelStable {
		return compareSemver(left, right)
	}
	if channel == cliChannelBeta {
		leftTime, _ := strconv.ParseUint(strings.TrimSuffix(left, "-beta"), 10, 64)
		rightTime, _ := strconv.ParseUint(strings.TrimSuffix(right, "-beta"), 10, 64)
		if leftTime > rightTime {
			return 1
		}
		if leftTime < rightTime {
			return -1
		}
	}
	return 0
}

func newerCLIRelease(current, published string) (bool, error) {
	publishedChannel, err := cliVersionChannel(published)
	if err != nil {
		return false, err
	}
	currentChannel, currentErr := cliVersionChannel(current)
	if current == "devel" || currentErr != nil {
		return true, nil
	}
	if currentChannel != publishedChannel {
		return true, nil
	}
	if publishedChannel == cliChannelDevel {
		return current != published, nil
	}
	return compareSemverOrBeta(published, current) > 0, nil
}

func cliVersionBelowMinimum(current, minimum string) (bool, error) {
	if minimum == "" {
		return false, nil
	}
	minimumChannel, err := cliVersionChannel(minimum)
	if err != nil {
		return false, err
	}
	currentChannel, currentErr := cliVersionChannel(current)
	if current == "devel" || currentErr != nil {
		return true, nil
	}
	if currentChannel != minimumChannel {
		return true, nil
	}
	if minimumChannel == cliChannelDevel {
		return current != minimum, nil
	}
	return compareSemverOrBeta(current, minimum) < 0, nil
}

func compareSemver(left, right string) int {
	a, okA := parseSemver(left)
	b, okB := parseSemver(right)
	if !okA || !okB {
		return 0
	}
	for index := range a.core {
		if a.core[index] > b.core[index] {
			return 1
		}
		if a.core[index] < b.core[index] {
			return -1
		}
	}
	if len(a.prerelease) == 0 && len(b.prerelease) > 0 {
		return 1
	}
	if len(a.prerelease) > 0 && len(b.prerelease) == 0 {
		return -1
	}
	for index := 0; index < len(a.prerelease) && index < len(b.prerelease); index++ {
		leftPart, rightPart := a.prerelease[index], b.prerelease[index]
		leftNumber, leftErr := strconv.ParseUint(leftPart, 10, 64)
		rightNumber, rightErr := strconv.ParseUint(rightPart, 10, 64)
		if leftErr == nil && rightErr == nil {
			if leftNumber > rightNumber {
				return 1
			}
			if leftNumber < rightNumber {
				return -1
			}
			continue
		}
		if leftErr == nil {
			return -1
		}
		if rightErr == nil {
			return 1
		}
		if leftPart > rightPart {
			return 1
		}
		if leftPart < rightPart {
			return -1
		}
	}
	if len(a.prerelease) > len(b.prerelease) {
		return 1
	}
	if len(a.prerelease) < len(b.prerelease) {
		return -1
	}
	return 0
}
