package logging

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/casapps/casspeed/src/config"
)

const (
	remoteRequestTimeout = 10 * time.Second
	remoteRetryLimit     = 5
	remoteRetryBase      = 250 * time.Millisecond
	remoteRetryMaximum   = 8 * time.Second
	warningInterval      = time.Minute
)

// RemoteEvent is one already-formatted application event sent to remote sinks.
// Kind must be one of access, server, error, audit, security, or debug.
type RemoteEvent struct {
	Kind      string
	Level     string
	Timestamp time.Time
	Message   string
	Fields    map[string]string
}

// RemoteSink accepts events without waiting for network delivery.
type RemoteSink interface {
	Enqueue(RemoteEvent) bool
	Dropped() uint64
	Close(context.Context) error
}

// RemoteWarning reports a rate-limited, local-only sink diagnostic. It must
// write directly to a local logger and must not enqueue another remote event.
type RemoteWarning func(string)

// RemoteSinkOptions enables debug forwarding explicitly. Debug log events are
// otherwise never sent to remote destinations.
type RemoteSinkOptions struct {
	IncludeDebug bool
}

type remoteSender func(context.Context, []RemoteEvent) error

type asyncRemoteSink struct {
	ctx          context.Context
	queue        chan RemoteEvent
	stop         chan struct{}
	done         chan struct{}
	cancel       context.CancelFunc
	mu           sync.Mutex
	closed       bool
	batchSize    int
	flushEvery   time.Duration
	secrets      []string
	includeDebug bool
	warn         RemoteWarning
	dropped      atomic.Uint64
	lastWarning  atomic.Int64
	send         remoteSender
}

// NewLokiSink creates a bounded asynchronous Loki sink. Secret values are
// redacted from every line before serialization or transport.
func NewLokiSink(cfg config.LokiLogConfig, secrets []string, warn RemoteWarning, options ...RemoteSinkOptions) (RemoteSink, error) {
	if !cfg.Enabled {
		return nil, fmt.Errorf("remote Loki sink is disabled")
	}
	if err := validateLokiSinkConfig(cfg); err != nil {
		return nil, err
	}
	flush, err := time.ParseDuration(cfg.FlushInterval)
	if err != nil || flush <= 0 {
		return nil, fmt.Errorf("invalid Loki flush interval")
	}
	client := &http.Client{Timeout: remoteRequestTimeout}
	sender := func(ctx context.Context, events []RemoteEvent) error {
		return sendLokiBatch(ctx, client, cfg, events, secrets)
	}
	return newAsyncRemoteSink(cfg.QueueCapacity, cfg.BatchSize, flush, secrets, warn, remoteDebugEnabled(options), sender)
}

// NewSyslogSink creates an asynchronous RFC 5424 UDP, TCP, or TLS sink. TLS
// material is resolved relative to configDir/ssl and validated before use.
func NewSyslogSink(cfg config.SyslogLogConfig, configDir string, secrets []string, warn RemoteWarning, options ...RemoteSinkOptions) (RemoteSink, error) {
	if err := validateSyslogSinkConfig(cfg); err != nil {
		return nil, err
	}
	address, err := syslogAddress(cfg.Address, cfg.Transport)
	if err != nil {
		return nil, err
	}
	var tlsConfig *tls.Config
	if cfg.Transport == "tls" {
		tlsConfig, err = syslogTLSConfig(cfg.TLS, configDir, address)
		if err != nil {
			return nil, err
		}
	}
	return newAsyncRemoteSink(10000, 1, 100*time.Millisecond, secrets, warn, remoteDebugEnabled(options), func(ctx context.Context, events []RemoteEvent) error {
		return sendSyslogBatch(ctx, cfg, address, tlsConfig, events, secrets)
	})
}

func remoteDebugEnabled(options []RemoteSinkOptions) bool {
	return len(options) > 0 && options[0].IncludeDebug
}

func newAsyncRemoteSink(queueCapacity, batchSize int, flush time.Duration, secrets []string, warn RemoteWarning, includeDebug bool, send remoteSender) (*asyncRemoteSink, error) {
	if queueCapacity <= 0 || batchSize <= 0 || flush <= 0 || send == nil {
		return nil, fmt.Errorf("invalid remote logging queue configuration")
	}
	ctx, cancel := context.WithCancel(context.Background())
	sink := &asyncRemoteSink{
		ctx: ctx, queue: make(chan RemoteEvent, queueCapacity), stop: make(chan struct{}), done: make(chan struct{}), cancel: cancel,
		batchSize: batchSize, flushEvery: flush, secrets: append([]string(nil), secrets...), includeDebug: includeDebug, warn: warn, send: send,
	}
	go sink.run()
	return sink, nil
}

func (s *asyncRemoteSink) Enqueue(event RemoteEvent) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || !forwardRemoteKind(event.Kind, s.includeDebug) {
		return false
	}
	if event.Timestamp.IsZero() {
		event.Timestamp = time.Now().UTC()
	} else {
		event.Timestamp = event.Timestamp.UTC()
	}
	event.Message = redactRemoteText(event.Message, s.secrets)
	if len(event.Fields) > 0 {
		fields := make(map[string]string, len(event.Fields))
		for key, value := range event.Fields {
			fields[key] = redactRemoteFieldValue(key, value, s.secrets)
		}
		event.Fields = fields
	}
	select {
	case s.queue <- event:
		return true
	default:
		s.dropped.Add(1)
		s.warnRateLimited("remote log queue is full; newest event dropped")
		return false
	}
}

func (s *asyncRemoteSink) Dropped() uint64 {
	if s == nil {
		return 0
	}
	return s.dropped.Load()
}

func (s *asyncRemoteSink) Close(ctx context.Context) error {
	if s == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		close(s.stop)
	}
	s.mu.Unlock()
	select {
	case <-s.done:
		s.cancel()
		return nil
	case <-ctx.Done():
		s.cancel()
		<-s.done
		return ctx.Err()
	}
}

func (s *asyncRemoteSink) run() {
	defer close(s.done)
	ticker := time.NewTicker(s.flushEvery)
	defer ticker.Stop()
	batch := make([]RemoteEvent, 0, s.batchSize)
	for {
		select {
		case <-s.stop:
			for {
				select {
				case event := <-s.queue:
					batch = append(batch, event)
					if len(batch) >= s.batchSize {
						s.deliver(batch)
						batch = make([]RemoteEvent, 0, s.batchSize)
					}
				default:
					s.deliver(batch)
					return
				}
			}
		case event := <-s.queue:
			batch = append(batch, event)
			if len(batch) >= s.batchSize {
				s.deliver(batch)
				batch = make([]RemoteEvent, 0, s.batchSize)
			}
		case <-ticker.C:
			if len(batch) > 0 {
				s.deliver(batch)
				batch = make([]RemoteEvent, 0, s.batchSize)
			}
		}
	}
}

func (s *asyncRemoteSink) deliver(events []RemoteEvent) {
	if len(events) == 0 {
		return
	}
	for attempt := 0; attempt <= remoteRetryLimit; attempt++ {
		if s.ctx.Err() != nil {
			return
		}
		ctx, cancel := context.WithTimeout(s.ctx, remoteRequestTimeout)
		err := s.send(ctx, events)
		cancel()
		if err == nil {
			return
		}
		var permanent *permanentRemoteError
		if errors.As(err, &permanent) {
			s.warnRateLimited("remote log delivery rejected: " + redactRemoteText(permanent.Error(), s.secrets))
			return
		}
		if attempt == remoteRetryLimit {
			s.warnRateLimited("remote log delivery failed after bounded retries: " + redactRemoteText(err.Error(), s.secrets))
			return
		}
		delay := remoteRetryBase << attempt
		if delay > remoteRetryMaximum {
			delay = remoteRetryMaximum
		}
		timer := time.NewTimer(delay)
		select {
		case <-s.ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func (s *asyncRemoteSink) warnRateLimited(message string) {
	if s.warn == nil {
		return
	}
	now := time.Now().UnixNano()
	previous := s.lastWarning.Load()
	if previous != 0 && now-previous < int64(warningInterval) {
		return
	}
	if s.lastWarning.CompareAndSwap(previous, now) {
		go s.warn(message)
	}
}

func forwardRemoteKind(kind string, includeDebug bool) bool {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "access", "server", "error", "audit", "security":
		return true
	case "debug":
		return includeDebug
	default:
		return false
	}
}

func validateLokiSinkConfig(cfg config.LokiLogConfig) error {
	u, err := url.ParseRequestURI(strings.TrimSpace(cfg.PushURL))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || !strings.HasSuffix(u.Path, "/loki/api/v1/push") {
		return fmt.Errorf("loki push URL must be an HTTP(S) URL ending in /loki/api/v1/push without credentials")
	}
	for key := range u.Query() {
		normalized := strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(key, "-", "_"), ".", "_"))
		if strings.Contains(normalized, "token") || strings.Contains(normalized, "secret") || strings.Contains(normalized, "password") || strings.Contains(normalized, "auth") || strings.Contains(normalized, "api_key") {
			return fmt.Errorf("loki credentials must not be placed in the push URL")
		}
	}
	switch cfg.Auth.Type {
	case "none":
		if cfg.Auth.BearerToken != "" || cfg.Auth.Username != "" || cfg.Auth.Password != "" {
			return fmt.Errorf("loki credentials require bearer or basic authentication")
		}
	case "bearer":
		if strings.TrimSpace(cfg.Auth.BearerToken) == "" || cfg.Auth.Username != "" || cfg.Auth.Password != "" {
			return fmt.Errorf("loki bearer authentication requires only a bearer token")
		}
	case "basic":
		if cfg.Auth.Username == "" || cfg.Auth.Password == "" || cfg.Auth.BearerToken != "" {
			return fmt.Errorf("loki basic authentication requires a username and password")
		}
	default:
		return fmt.Errorf("loki authentication type must be none, bearer, or basic")
	}
	if cfg.BatchSize <= 0 || cfg.QueueCapacity <= 0 {
		return fmt.Errorf("loki batch size and queue capacity must be positive")
	}
	if _, err := time.ParseDuration(cfg.FlushInterval); err != nil {
		return fmt.Errorf("invalid Loki flush interval: %w", err)
	}
	return nil
}

func sendLokiBatch(ctx context.Context, client *http.Client, cfg config.LokiLogConfig, events []RemoteEvent, secrets []string) error {
	type stream struct {
		Stream map[string]string `json:"stream"`
		Values [][2]string       `json:"values"`
	}
	streams := make(map[string]*stream)
	for _, event := range events {
		labels := lokiLabels(cfg.Labels, event.Level)
		encoded, err := json.Marshal(labels)
		if err != nil {
			return &permanentRemoteError{err: err}
		}
		key := string(encoded)
		current := streams[key]
		if current == nil {
			current = &stream{Stream: labels}
			streams[key] = current
		}
		line, err := json.Marshal(struct {
			Kind    string            `json:"kind"`
			Message string            `json:"message"`
			Fields  map[string]string `json:"fields,omitempty"`
		}{Kind: event.Kind, Message: redactRemoteText(event.Message, secrets), Fields: redactRemoteFields(event.Fields, secrets)})
		if err != nil {
			return &permanentRemoteError{err: err}
		}
		current.Values = append(current.Values, [2]string{strconv.FormatInt(event.Timestamp.UnixNano(), 10), string(line)})
	}
	keys := make([]string, 0, len(streams))
	for key := range streams {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	body := struct {
		Streams []*stream `json:"streams"`
	}{Streams: make([]*stream, 0, len(keys))}
	for _, key := range keys {
		body.Streams = append(body.Streams, streams[key])
	}
	encoded, err := json.Marshal(body)
	if err != nil {
		return &permanentRemoteError{err: err}
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.PushURL, strings.NewReader(string(encoded)))
	if err != nil {
		return &permanentRemoteError{err: err}
	}
	request.Header.Set("Content-Type", "application/json")
	if cfg.TenantID != "" {
		request.Header.Set("X-Scope-OrgID", cfg.TenantID)
	}
	switch cfg.Auth.Type {
	case "bearer":
		request.Header.Set("Authorization", "Bearer "+cfg.Auth.BearerToken)
	case "basic":
		request.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(cfg.Auth.Username+":"+cfg.Auth.Password)))
	}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer func() { _ = response.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
	if response.StatusCode >= 200 && response.StatusCode < 300 {
		return nil
	}
	statusErr := fmt.Errorf("loki returned HTTP %d", response.StatusCode)
	if response.StatusCode == http.StatusTooManyRequests || response.StatusCode >= 500 {
		return statusErr
	}
	return &permanentRemoteError{err: statusErr}
}

func lokiLabels(configured map[string]string, level string) map[string]string {
	labels := make(map[string]string)
	for key, value := range configured {
		key = strings.TrimSpace(key)
		if value == "" || !validLokiLabelName(key) || forbiddenLokiLabel(key) {
			continue
		}
		labels[key] = value
	}
	if len(labels) == 0 {
		labels["service"] = "casspeed"
	}
	if normalized := strings.ToLower(strings.TrimSpace(level)); normalized != "" {
		labels["level"] = normalized
	}
	return labels
}

func validLokiLabelName(value string) bool {
	if value == "" {
		return false
	}
	for index, r := range value {
		valid := r == '_' || r == ':' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || index > 0 && r >= '0' && r <= '9'
		if !valid {
			return false
		}
	}
	return true
}

func forbiddenLokiLabel(key string) bool {
	parts := strings.FieldsFunc(strings.ToLower(key), func(r rune) bool { return r == '_' || r == '-' || r == '.' || r == ':' })
	previous := ""
	for _, part := range parts {
		if part == "ip" || part == "path" || part == "url" || part == "query" || part == "method" || part == "target" || (part == "id" && (previous == "request" || previous == "user")) {
			return true
		}
		previous = part
	}
	return false
}

type permanentRemoteError struct{ err error }

func (e *permanentRemoteError) Error() string { return e.err.Error() }
func (e *permanentRemoteError) Unwrap() error { return e.err }

func validateSyslogSinkConfig(cfg config.SyslogLogConfig) error {
	if !cfg.Enabled {
		return fmt.Errorf("remote syslog sink is disabled")
	}
	if strings.TrimSpace(cfg.Address) == "" {
		return fmt.Errorf("remote syslog address is required")
	}
	switch cfg.Transport {
	case "udp", "tcp", "tls":
	default:
		return fmt.Errorf("remote syslog transport must be udp, tcp, or tls")
	}
	if !validSyslogFacility(cfg.Facility) {
		return fmt.Errorf("invalid remote syslog facility")
	}
	return nil
}

func syslogAddress(address, transport string) (string, error) {
	address = strings.TrimSpace(address)
	if _, _, err := net.SplitHostPort(address); err == nil {
		return address, nil
	}
	if strings.Contains(address, ":") && !strings.HasPrefix(address, "[") {
		if ip := net.ParseIP(address); ip == nil {
			return "", fmt.Errorf("remote syslog address must be host[:port]")
		}
	}
	port := "514"
	if transport == "tls" {
		port = "6514"
	}
	return net.JoinHostPort(strings.Trim(address, "[]"), port), nil
}

func syslogTLSConfig(cfg config.SyslogTLSConfig, configDir, address string) (*tls.Config, error) {
	base := filepath.Join(configDir, "ssl")
	settings := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: syslogHostname(address)}
	if cfg.VerifyPeer {
		settings.RootCAs = nil
	} else {
		settings.InsecureSkipVerify = true
	}
	if cfg.CAFile != "" {
		path, err := syslogTLSPath(base, cfg.CAFile)
		if err != nil {
			return nil, err
		}
		pem, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read remote syslog CA file: %w", err)
		}
		roots, err := x509.SystemCertPool()
		if err != nil || roots == nil {
			roots = x509.NewCertPool()
		}
		if !roots.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("remote syslog CA file contains no certificates")
		}
		settings.RootCAs = roots
	}
	if cfg.ClientCertFile != "" || cfg.ClientKeyFile != "" {
		certPath, err := syslogTLSPath(base, cfg.ClientCertFile)
		if err != nil {
			return nil, err
		}
		keyPath, err := syslogTLSPath(base, cfg.ClientKeyFile)
		if err != nil {
			return nil, err
		}
		keyInfo, err := os.Lstat(keyPath)
		if err != nil {
			return nil, fmt.Errorf("inspect remote syslog client key: %w", err)
		}
		if !keyInfo.Mode().IsRegular() || keyInfo.Mode().Perm() != 0600 {
			return nil, fmt.Errorf("remote syslog client private key must be a regular mode-0600 file")
		}
		certificate, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			return nil, fmt.Errorf("load remote syslog client certificate: %w", err)
		}
		settings.Certificates = []tls.Certificate{certificate}
	}
	return settings, nil
}

func syslogTLSPath(base, relative string) (string, error) {
	if filepath.IsAbs(relative) || filepath.Clean(relative) != relative || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("remote syslog TLS paths must stay inside config_dir/ssl")
	}
	path := filepath.Join(base, relative)
	resolvedBase, err := filepath.EvalSymlinks(base)
	if err != nil {
		return "", fmt.Errorf("resolve remote syslog TLS directory: %w", err)
	}
	resolvedPath, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", fmt.Errorf("resolve remote syslog TLS file: %w", err)
	}
	rel, err := filepath.Rel(resolvedBase, resolvedPath)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("remote syslog TLS paths must stay inside config_dir/ssl")
	}
	info, err := os.Stat(resolvedPath)
	if err != nil || !info.Mode().IsRegular() {
		return "", fmt.Errorf("remote syslog TLS path must reference a regular file")
	}
	return resolvedPath, nil
}

func syslogHostname(address string) string {
	host, _, err := net.SplitHostPort(address)
	if err == nil {
		return strings.Trim(host, "[]")
	}
	return strings.Trim(address, "[]")
}

func sendSyslogBatch(ctx context.Context, cfg config.SyslogLogConfig, address string, tlsConfig *tls.Config, events []RemoteEvent, secrets []string) error {
	network := cfg.Transport
	if network == "tls" {
		network = "tcp"
	}
	connection, err := (&net.Dialer{Timeout: remoteRequestTimeout}).DialContext(ctx, network, address)
	if err != nil {
		return err
	}
	defer func() { _ = connection.Close() }()
	if cfg.Transport == "tls" {
		secure := tls.Client(connection, tlsConfig.Clone())
		if err := secure.HandshakeContext(ctx); err != nil {
			return err
		}
		connection = secure
	}
	_ = connection.SetDeadline(time.Now().Add(remoteRequestTimeout))
	for _, event := range events {
		message := formatRFC5424(cfg, event, secrets)
		if cfg.Transport == "tcp" || cfg.Transport == "tls" {
			message = strconv.Itoa(len([]byte(message))) + " " + message
		}
		if _, err := io.WriteString(connection, message); err != nil {
			return err
		}
	}
	return nil
}

func formatRFC5424(cfg config.SyslogLogConfig, event RemoteEvent, secrets []string) string {
	severity := syslogSeverity(event.Level)
	pri := syslogFacility(cfg.Facility)*8 + severity
	stamp := event.Timestamp.UTC().Format(time.RFC3339Nano)
	if event.Timestamp.IsZero() {
		stamp = "-"
	}
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "-"
	}
	app := sanitizeSyslogToken(cfg.AppName, 48)
	if app == "" {
		app = "casspeed"
	}
	messageID := sanitizeSyslogToken(event.Kind, 32)
	if messageID == "" {
		messageID = "CASSPEED"
	}
	structured := "[meta@32473 kind=" + quoteStructuredData(event.Kind) + " level=" + quoteStructuredData(strings.ToLower(event.Level)) + "]"
	fieldNames := make([]string, 0, len(event.Fields))
	for key := range event.Fields {
		if validStructuredDataName(key) {
			fieldNames = append(fieldNames, key)
		}
	}
	sort.Strings(fieldNames)
	if len(fieldNames) > 0 {
		structured += "[fields@32473"
		for _, key := range fieldNames {
			structured += " " + key + "=" + quoteStructuredData(redactRemoteFieldValue(key, event.Fields[key], secrets))
		}
		structured += "]"
	}
	message := strings.TrimSpace(redactRemoteText(event.Message, secrets))
	message = strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == '\t' || r == 0 || r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, message)
	return fmt.Sprintf("<%d>1 %s %s %s %d %s %s %s", pri, stamp, sanitizeSyslogToken(host, 255), app, os.Getpid(), messageID, structured, message)
}

func validStructuredDataName(value string) bool {
	if value == "" || len(value) > 32 {
		return false
	}
	for _, r := range value {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && !strings.ContainsRune("_.@-", r) {
			return false
		}
	}
	return true
}

func syslogFacility(value string) int {
	facilities := map[string]int{"kern": 0, "user": 1, "mail": 2, "daemon": 3, "auth": 4, "syslog": 5, "lpr": 6, "news": 7, "uucp": 8, "cron": 9, "authpriv": 10, "ftp": 11, "local0": 16, "local1": 17, "local2": 18, "local3": 19, "local4": 20, "local5": 21, "local6": 22, "local7": 23}
	if facility, ok := facilities[strings.ToLower(strings.TrimSpace(value))]; ok {
		return facility
	}
	return facilities["user"]
}

func validSyslogFacility(value string) bool {
	value = strings.ToLower(strings.TrimSpace(value))
	_, ok := map[string]int{"kern": 0, "user": 1, "mail": 2, "daemon": 3, "auth": 4, "syslog": 5, "lpr": 6, "news": 7, "uucp": 8, "cron": 9, "authpriv": 10, "ftp": 11, "local0": 16, "local1": 17, "local2": 18, "local3": 19, "local4": 20, "local5": 21, "local6": 22, "local7": 23}[value]
	return ok
}

func syslogSeverity(level string) int {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "emergency", "emerg":
		return 0
	case "alert":
		return 1
	case "critical", "crit":
		return 2
	case "error", "err":
		return 3
	case "warn", "warning":
		return 4
	case "notice":
		return 5
	case "debug", "trace":
		return 7
	default:
		return 6
	}
}

func sanitizeSyslogToken(value string, limit int) string {
	value = strings.TrimSpace(value)
	var out strings.Builder
	for _, r := range value {
		if out.Len() >= limit {
			break
		}
		if r >= '!' && r <= '~' && r != '[' && r != ']' && r != '"' {
			out.WriteRune(r)
		}
	}
	if out.Len() == 0 {
		return "-"
	}
	return out.String()
}

func quoteStructuredData(value string) string {
	value = strings.NewReplacer("\\", "\\\\", "\"", "\\\"", "]", "\\]").Replace(value)
	return `"` + value + `"`
}

func redactRemoteText(value string, secrets []string) string {
	for _, secret := range secrets {
		if secret != "" {
			value = strings.ReplaceAll(value, secret, "xxxxx")
		}
	}
	value = remoteAuthHeaderPattern.ReplaceAllString(value, "${1}xxxxx")
	return remoteCredentialPattern.ReplaceAllString(value, "${1}xxxxx")
}

func redactRemoteFields(fields map[string]string, secrets []string) map[string]string {
	if len(fields) == 0 {
		return nil
	}
	redacted := make(map[string]string, len(fields))
	for key, value := range fields {
		redacted[key] = redactRemoteFieldValue(key, value, secrets)
	}
	return redacted
}

func redactRemoteFieldValue(key, value string, secrets []string) string {
	normalized := strings.ToLower(strings.NewReplacer("_", "", "-", "", ".", "").Replace(key))
	for _, marker := range []string{"password", "secret", "token", "apikey", "authorization", "credential", "privatekey"} {
		if strings.Contains(normalized, marker) {
			return "xxxxx"
		}
	}
	return redactRemoteText(value, secrets)
}

var remoteCredentialPattern = regexp.MustCompile(`(?i)(\b(?:token|password|secret|api[_-]?key|authorization)\b\s*[=:]\s*)[^\s,;&]+`)
var remoteAuthHeaderPattern = regexp.MustCompile(`(?i)(authorization:\s*(?:bearer|basic)\s+)[^\s]+`)
