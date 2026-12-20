package logging

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/config"
)

func TestLokiBatchUsesExpectedJSONAuthTenantAndRedaction(t *testing.T) {
	var received map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/loki/api/v1/push" {
			t.Errorf("request = %s %s", r.Method, r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer loki-secret" {
			t.Errorf("authorization = %q", got)
		}
		if got := r.Header.Get("X-Scope-OrgID"); got != "tenant-a" {
			t.Errorf("tenant = %q", got)
		}
		if got := r.Header.Get("Content-Type"); got != "application/json" {
			t.Errorf("content type = %q", got)
		}
		if err := json.NewDecoder(r.Body).Decode(&received); err != nil {
			t.Errorf("decode body: %v", err)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	cfg := config.LokiLogConfig{
		PushURL: server.URL + "/loki/api/v1/push", TenantID: "tenant-a",
		Auth:   config.LokiAuthConfig{Type: "bearer", BearerToken: "loki-secret"},
		Labels: map[string]string{"service": "casspeed", "request_id": "must-not-be-a-label", "path": "/private"},
	}
	event := RemoteEvent{Kind: "server", Level: "INFO", Timestamp: time.Unix(1, 2).UTC(), Message: "password=db-secret", Fields: map[string]string{"token": "hidden"}}
	if err := sendLokiBatch(context.Background(), server.Client(), cfg, []RemoteEvent{event}, []string{"db-secret"}); err != nil {
		t.Fatal(err)
	}
	streams, ok := received["streams"].([]any)
	if !ok || len(streams) != 1 {
		t.Fatalf("streams = %#v", received["streams"])
	}
	stream, ok := streams[0].(map[string]any)
	if !ok {
		t.Fatalf("stream = %#v", streams[0])
	}
	labels, ok := stream["stream"].(map[string]any)
	if !ok || labels["service"] != "casspeed" || labels["level"] != "info" || labels["request_id"] != nil || labels["path"] != nil {
		t.Fatalf("labels = %#v", stream["stream"])
	}
	values, ok := stream["values"].([]any)
	if !ok || len(values) != 1 || !strings.Contains(values[0].([]any)[1].(string), "xxxxx") {
		t.Fatalf("values = %#v", stream["values"])
	}
}

func TestLokiAuthenticationSupportsBasic(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		username, password, ok := r.BasicAuth()
		if !ok || username != "loki-user" || password != "loki-pass" {
			t.Errorf("basic auth = %q, %q, %v", username, password, ok)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	cfg := config.LokiLogConfig{PushURL: server.URL + "/loki/api/v1/push", Auth: config.LokiAuthConfig{Type: "basic", Username: "loki-user", Password: "loki-pass"}}
	if err := sendLokiBatch(context.Background(), server.Client(), cfg, []RemoteEvent{{Kind: "error", Timestamp: time.Now(), Message: "failed"}}, nil); err != nil {
		t.Fatal(err)
	}
}

func TestLokiStatusClassifiesTransientAndPermanentFailures(t *testing.T) {
	for _, test := range []struct {
		status    int
		permanent bool
	}{{http.StatusTooManyRequests, false}, {http.StatusServiceUnavailable, false}, {http.StatusUnauthorized, true}, {http.StatusBadRequest, true}} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(test.status) }))
		cfg := config.LokiLogConfig{PushURL: server.URL + "/loki/api/v1/push", Auth: config.LokiAuthConfig{Type: "none"}}
		err := sendLokiBatch(context.Background(), server.Client(), cfg, []RemoteEvent{{Kind: "server", Timestamp: time.Now()}}, nil)
		server.Close()
		var permanent *permanentRemoteError
		if got := errors.As(err, &permanent); got != test.permanent {
			t.Errorf("status %d permanent = %v, want %v (error %v)", test.status, got, test.permanent, err)
		}
	}
}

func TestRemoteQueueDropsNewestAndWarnsWithoutBlockingEnqueue(t *testing.T) {
	started := make(chan struct{}, 1)
	var warnings atomic.Int32
	sink, err := newAsyncRemoteSink(1, 1, time.Hour, nil, func(string) { warnings.Add(1) }, false, func(ctx context.Context, _ []RemoteEvent) error {
		started <- struct{}{}
		<-ctx.Done()
		return ctx.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	if !sink.Enqueue(RemoteEvent{Kind: "server", Message: "first"}) {
		t.Fatal("first event was not accepted")
	}
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("sender did not start")
	}
	if !sink.Enqueue(RemoteEvent{Kind: "server", Message: "queued"}) {
		t.Fatal("second event was not queued")
	}
	if sink.Enqueue(RemoteEvent{Kind: "server", Message: "dropped"}) {
		t.Fatal("full queue accepted newest event")
	}
	if sink.Enqueue(RemoteEvent{Kind: "server", Message: "also dropped"}) {
		t.Fatal("full queue accepted another newest event")
	}
	if got := sink.Dropped(); got != 2 {
		t.Fatalf("dropped count = %d, want 2", got)
	}
	warningDeadline := time.Now().Add(time.Second)
	for warnings.Load() == 0 && time.Now().Before(warningDeadline) {
		time.Sleep(time.Millisecond)
	}
	deadline, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := sink.Close(deadline); err == nil {
		t.Fatal("close should report its deadline while send is blocked")
	}
	if warnings.Load() != 1 {
		t.Fatalf("warning count = %d, want 1", warnings.Load())
	}
}

func TestDebugEventsRequireExplicitOptIn(t *testing.T) {
	var received atomic.Int32
	sink, err := newAsyncRemoteSink(2, 1, time.Millisecond, nil, nil, false, func(context.Context, []RemoteEvent) error {
		received.Add(1)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if sink.Enqueue(RemoteEvent{Kind: "debug", Message: "debug"}) {
		t.Fatal("debug event forwarded without opt-in")
	}
	if !sink.Enqueue(RemoteEvent{Kind: "audit", Message: "audit"}) {
		t.Fatal("audit event was not forwarded")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := sink.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if received.Load() != 1 {
		t.Fatalf("received batches = %d, want 1", received.Load())
	}
}

func TestRemoteRedactsConfiguredSecretsAndCredentials(t *testing.T) {
	got := redactRemoteText("password=literal Authorization: Bearer abc123 endpoint secret-value", []string{"secret-value"})
	for _, want := range []string{"password=xxxxx", "Authorization: xxxxx", "xxxxx"} {
		if !strings.Contains(got, want) {
			t.Errorf("redacted text %q does not contain %q", got, want)
		}
	}
	fields := redactRemoteFields(map[string]string{"refresh_token": "sensitive", "detail": "db-secret"}, []string{"db-secret"})
	if fields["refresh_token"] != "xxxxx" || fields["detail"] != "xxxxx" {
		t.Fatalf("remote fields were not redacted: %#v", fields)
	}
}

func TestConfiguredLoggerForwardsServerEventsToLoki(t *testing.T) {
	received := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Streams []struct {
				Values [][2]string `json:"values"`
			} `json:"streams"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode Loki payload: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if len(body.Streams) > 0 && len(body.Streams[0].Values) > 0 {
			received <- body.Streams[0].Values[0][1]
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	logs := config.LogsConfig{Remote: config.RemoteLogsConfig{Loki: config.LokiLogConfig{
		Enabled: true, PushURL: server.URL + "/loki/api/v1/push", Auth: config.LokiAuthConfig{Type: "none"},
		BatchSize: 1, FlushInterval: "10ms", QueueCapacity: 4,
	}}}
	logger, err := NewWithConfig(t.TempDir(), t.TempDir(), logs, nil)
	if err != nil {
		t.Fatal(err)
	}
	logger.Server.Print("remote integration marker")
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := logger.Close(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case payload := <-received:
		if !strings.Contains(payload, "remote integration marker") {
			t.Fatalf("Loki payload %q did not contain the logged event", payload)
		}
	case <-ctx.Done():
		t.Fatal("configured logger did not forward to Loki before shutdown")
	}
}

func TestSyslogAddressUsesTransportDefaults(t *testing.T) {
	for _, test := range []struct{ address, transport, want string }{
		{"collector", "udp", "collector:514"}, {"collector", "tcp", "collector:514"},
		{"collector", "tls", "collector:6514"}, {"collector:1514", "udp", "collector:1514"},
		{"2001:db8::1", "tls", "[2001:db8::1]:6514"},
	} {
		got, err := syslogAddress(test.address, test.transport)
		if err != nil || got != test.want {
			t.Errorf("syslogAddress(%q, %q) = %q, %v; want %q", test.address, test.transport, got, err, test.want)
		}
	}
	if _, err := syslogAddress("bad:address:port", "tcp"); err == nil {
		t.Fatal("expected malformed address to fail")
	}
}

func TestRFC5424FormatsEscapedStructuredDataAndSeverity(t *testing.T) {
	event := RemoteEvent{Kind: "security", Level: "WARN", Timestamp: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), Message: "token=abc123", Fields: map[string]string{"detail": `quote" bracket] slash\`}}
	message := formatRFC5424(config.SyslogLogConfig{AppName: "casspeed", Facility: "user"}, event, nil)
	if !strings.HasPrefix(message, "<12>1 2026-01-02T03:04:05Z ") {
		t.Fatalf("RFC5424 header = %q", message)
	}
	if !strings.Contains(message, `kind="security" level="warn"`) || !strings.Contains(message, `detail="quote\" bracket\] slash\\"`) || !strings.HasSuffix(message, "token=xxxxx") {
		t.Fatalf("RFC5424 content = %q", message)
	}
	if strings.Contains(message, "\n") || strings.Contains(message, "\r") {
		t.Fatalf("RFC5424 message contains a line break: %q", message)
	}
	if quoteStructuredData(`a\b"]`) != `"a\\b\"\]"` {
		t.Fatalf("structured data quoting = %q", quoteStructuredData(`a\b"]`))
	}
}

func TestSyslogUDPTransportSendsOneRFC5424Datagram(t *testing.T) {
	listener, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	address := listener.LocalAddr().String()
	cfg := config.SyslogLogConfig{Enabled: true, Address: address, Transport: "udp", AppName: "casspeed", Facility: "user"}
	message := "service started"
	err = sendSyslogBatch(context.Background(), cfg, address, nil, []RemoteEvent{{Kind: "server", Level: "info", Timestamp: time.Now(), Message: message}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = listener.SetReadDeadline(time.Now().Add(time.Second))
	buffer := make([]byte, 2048)
	n, _, err := listener.ReadFrom(buffer)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(buffer[:n]); !strings.Contains(got, " service started") || !strings.HasPrefix(got, "<14>1 ") {
		t.Fatalf("datagram = %q", got)
	}
}

func TestSyslogTCPUsesOctetCounting(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	accepted := make(chan string, 1)
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = connection.Close() }()
		frame, _ := io.ReadAll(connection)
		accepted <- string(frame)
	}()
	address := listener.Addr().String()
	cfg := config.SyslogLogConfig{Enabled: true, Address: address, Transport: "tcp", AppName: "casspeed", Facility: "user"}
	if err := sendSyslogBatch(context.Background(), cfg, address, nil, []RemoteEvent{{Kind: "server", Level: "error", Timestamp: time.Now(), Message: "failed"}}, nil); err != nil {
		t.Fatal(err)
	}
	select {
	case frame := <-accepted:
		lengthText, message, ok := strings.Cut(frame, " ")
		if !ok || lengthText != strconv.Itoa(len(message)) || !strings.HasPrefix(message, "<11>1 ") {
			t.Fatalf("octet-counted frame = %q", frame)
		}
	case <-time.After(time.Second):
		t.Fatal("TCP frame was not received")
	}
}

func TestSyslogTLSPathsRejectTraversalAndClientKeyMustBePrivate(t *testing.T) {
	root := t.TempDir()
	ssl := filepath.Join(root, "ssl")
	if err := os.Mkdir(ssl, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := syslogTLSPath(ssl, "../outside.pem"); err == nil {
		t.Fatal("expected path traversal rejection")
	}
	key := filepath.Join(ssl, "client.key")
	cert := filepath.Join(ssl, "client.crt")
	if err := os.WriteFile(key, []byte("invalid key"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cert, []byte("certificate placeholder"), 0600); err != nil {
		t.Fatal(err)
	}
	_, err := syslogTLSConfig(config.SyslogTLSConfig{ClientCertFile: "client.crt", ClientKeyFile: "client.key", VerifyPeer: true}, root, "localhost:6514")
	if err == nil || !strings.Contains(err.Error(), "mode-0600") {
		t.Fatalf("client key permissions error = %v", err)
	}
}

func TestSyslogTLSConfigUsesTLS12AndHostnameVerificationByDefault(t *testing.T) {
	settings, err := syslogTLSConfig(config.SyslogTLSConfig{VerifyPeer: true}, t.TempDir(), "logs.example.test:6514")
	if err != nil {
		t.Fatal(err)
	}
	if settings.MinVersion != tls.VersionTLS12 || settings.ServerName != "logs.example.test" || settings.InsecureSkipVerify {
		t.Fatalf("TLS config = %#v", settings)
	}
}

func TestLokiConfigRejectsCredentialsInURLAndInvalidEndpoint(t *testing.T) {
	base := config.LokiLogConfig{PushURL: "https://loki.example/loki/api/v1/push", Auth: config.LokiAuthConfig{Type: "none"}, BatchSize: 1000, QueueCapacity: 10000, FlushInterval: "1s"}
	if err := validateLokiSinkConfig(base); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	base.PushURL = "https://user:pass@loki.example/loki/api/v1/push" // trufflehog:ignore -- synthetic invalid credential fixture
	if err := validateLokiSinkConfig(base); err == nil {
		t.Fatal("URL credentials were accepted")
	}
	base.PushURL = "https://loki.example/push"
	if err := validateLokiSinkConfig(base); err == nil {
		t.Fatal("invalid Loki path was accepted")
	}
}
