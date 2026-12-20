package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/mode"
	"github.com/gorilla/websocket"
)

func TestDebugMiddlewareRecordsMetricsWhenDebugIsDisabled(t *testing.T) {
	requestCount := expRequestCount.Value()
	requestDuration := expRequestDuration.Value()
	server := &Server{Mode: &mode.State{Mode: mode.AppModeProduction}}
	handler := server.debugMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/health", nil))

	if got := expRequestCount.Value(); got != requestCount+1 {
		t.Errorf("request count = %d, want %d", got, requestCount+1)
	}
	if got := expRequestDuration.Value(); got <= requestDuration {
		t.Errorf("request duration = %f, want greater than %f", got, requestDuration)
	}
}

func TestDebugMiddlewarePreservesWebSocketUpgrade(t *testing.T) {
	server := &Server{Mode: &mode.State{Mode: mode.AppModeDevelopment, Debug: true}}
	upgrader := websocket.Upgrader{}
	handler := server.debugMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		connection, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = connection.Close() }()
		_ = connection.WriteMessage(websocket.TextMessage, []byte("connected"))
	}))
	serverHTTP := httptest.NewServer(handler)
	defer serverHTTP.Close()

	connection, response, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(serverHTTP.URL, "http"), nil)
	if err != nil {
		if response != nil {
			t.Fatalf("debug WebSocket upgrade returned HTTP %d: %v", response.StatusCode, err)
		}
		t.Fatalf("debug WebSocket upgrade failed: %v", err)
	}
	defer func() { _ = connection.Close() }()
	_ = connection.SetReadDeadline(time.Now().Add(time.Second))
	_, message, err := connection.ReadMessage()
	if err != nil || string(message) != "connected" {
		t.Fatalf("debug WebSocket message = %q, %v", message, err)
	}
}
