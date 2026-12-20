package server

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/config"
)

func TestRequestLimitsMiddlewareRejectsBodiesAboveConfiguredMaximum(t *testing.T) {
	server := minimalServer()
	server.Config.Server.Limits.MaxBodySize = "1KB"
	handler := server.requestLimitsMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	request := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader(strings.Repeat("x", 1025)))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized request status = %d, want %d", response.Code, http.StatusRequestEntityTooLarge)
	}
	if !strings.Contains(response.Body.String(), `"error"`) {
		t.Fatalf("oversized request did not use the JSON error envelope: %s", response.Body.String())
	}
}

func TestRequestLimitsMiddlewareRejectsExcessConcurrentHandlers(t *testing.T) {
	server := minimalServer()
	limit := 1
	server.Config.Server.Limits.MaxActiveRequests = &limit
	entered := make(chan struct{})
	release := make(chan struct{})
	handler := server.requestLimitsMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(entered)
		<-release
		w.WriteHeader(http.StatusNoContent)
	}))
	firstResponse := httptest.NewRecorder()
	firstDone := make(chan struct{})
	go func() {
		handler.ServeHTTP(firstResponse, httptest.NewRequest(http.MethodGet, "/", nil))
		close(firstDone)
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("first handler did not enter")
	}
	secondResponse := httptest.NewRecorder()
	handler.ServeHTTP(secondResponse, httptest.NewRequest(http.MethodGet, "/", nil))
	if secondResponse.Code != http.StatusServiceUnavailable || secondResponse.Header().Get("Retry-After") != "1" {
		t.Fatalf("over-limit response = %d headers=%v body=%s", secondResponse.Code, secondResponse.Header(), secondResponse.Body.String())
	}
	close(release)
	select {
	case <-firstDone:
	case <-time.After(time.Second):
		t.Fatal("first handler did not finish")
	}
	if firstResponse.Code != http.StatusNoContent {
		t.Fatalf("first handler status = %d, want %d", firstResponse.Code, http.StatusNoContent)
	}
}

func TestEffectiveActiveRequestLimitUsesCPUScaledDefault(t *testing.T) {
	if got := effectiveActiveRequestLimit(nil); got < 32 || got > 4096 {
		t.Fatalf("CPU-scaled active request default = %d, want range [32, 4096]", got)
	}
	invalid := 0
	if got := effectiveActiveRequestLimit(&invalid); got < 32 || got > 4096 {
		t.Fatalf("invalid override fallback = %d, want range [32, 4096]", got)
	}
}

func TestHTTPTimeoutsUseValidatedValuesAndFallbacks(t *testing.T) {
	server := minimalServer()
	server.Config.Server.Limits = config.RequestLimitsConfig{
		MaxBodySize: "10MB", ReadTimeout: "2m", WriteTimeout: "invalid", IdleTimeout: "120s",
	}
	got := server.httpTimeouts()
	if got.read != 2*time.Minute || got.write != 30*time.Second || got.idle != 2*time.Minute {
		t.Fatalf("HTTP timeout settings = %#v", got)
	}
}

func TestHTTPTimeoutReloadKeepsBoundHTTPAndHTTPSListeners(t *testing.T) {
	server := minimalServer()
	httpListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	httpsListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = httpListener.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.closeListenerState(context.Background()) })
	server.startListenerGeneration(httpListener, httpsListener, server.httpTimeouts())
	firstHTTP, firstHTTPS := server.HTTP, server.HTTPS

	next := *server.Config
	next.Server.Limits.ReadTimeout = "45s"
	next.Server.Limits.WriteTimeout = "50s"
	next.Server.Limits.IdleTimeout = "180s"
	if _, err := server.ApplyConfigReload(&next); err != nil {
		t.Fatal(err)
	}

	server.listenerMu.Lock()
	state := server.listenerState
	server.listenerMu.Unlock()
	deadline := time.Now().Add(time.Second)
	var active *listenerGeneration
	for time.Now().Before(deadline) {
		state.mu.RLock()
		active = state.active
		state.mu.RUnlock()
		if active != nil && len(active.servers) > 0 && active.servers[0].ReadTimeout == 45*time.Second {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if active == nil || len(active.servers) != 2 {
		t.Fatalf("active listener generation = %#v, want HTTP and HTTPS servers", active)
	}
	if active.servers[0].ReadTimeout != 45*time.Second || active.servers[0].WriteTimeout != 50*time.Second || active.servers[0].IdleTimeout != 180*time.Second {
		t.Fatalf("HTTP generation timeouts = %s/%s/%s", active.servers[0].ReadTimeout, active.servers[0].WriteTimeout, active.servers[0].IdleTimeout)
	}
	if active.servers[1].ReadTimeout != 45*time.Second || active.servers[1].WriteTimeout != 50*time.Second || active.servers[1].IdleTimeout != 180*time.Second {
		t.Fatalf("HTTPS generation timeouts = %s/%s/%s", active.servers[1].ReadTimeout, active.servers[1].WriteTimeout, active.servers[1].IdleTimeout)
	}
	if server.HTTP != firstHTTP || server.HTTPS != firstHTTPS {
		t.Fatal("public server references changed during listener reload")
	}
	for _, listener := range []net.Listener{httpListener, httpsListener} {
		conn, err := net.DialTimeout("tcp", listener.Addr().String(), time.Second)
		if err != nil {
			t.Fatalf("bound listener %s was not retained after reload: %v", listener.Addr(), err)
		}
		_ = conn.Close()
	}
}
