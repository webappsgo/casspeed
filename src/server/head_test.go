package server

import (
	"bufio"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	requestutil "github.com/casapps/casspeed/src/common/httputil"
	"github.com/gorilla/websocket"
)

type hijackTestResponseWriter struct {
	*httptest.ResponseRecorder
	connection net.Conn
	buffered   *bufio.ReadWriter
}

func (w hijackTestResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return w.connection, w.buffered, nil
}

func TestAllowHeadResponseWriterPreservesHijacking(t *testing.T) {
	serverSide, clientSide := net.Pipe()
	defer func() {
		_ = serverSide.Close()
		_ = clientSide.Close()
	}()
	buffered := bufio.NewReadWriter(bufio.NewReader(serverSide), bufio.NewWriter(serverSide))
	wrapped := allowHeadResponseWriter{ResponseWriter: hijackTestResponseWriter{
		ResponseRecorder: httptest.NewRecorder(),
		connection:       serverSide,
		buffered:         buffered,
	}}
	hijacker, ok := any(wrapped).(http.Hijacker)
	if !ok {
		t.Fatal("HEAD response wrapper does not expose http.Hijacker")
	}
	connection, rw, err := hijacker.Hijack()
	if err != nil || connection != serverSide || rw != buffered {
		t.Fatalf("Hijack() = %v, %v, %v", connection, rw, err)
	}
}

func TestRouterMiddlewarePreservesWebSocketHijacking(t *testing.T) {
	server := newRouteDriftServer(t)
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	server.Router.Get("/test-websocket", func(w http.ResponseWriter, r *http.Request) {
		connection, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = connection.Close() }()
		_ = connection.WriteMessage(websocket.TextMessage, []byte("ready"))
	})
	httpServer := httptest.NewServer(server.Router)
	defer httpServer.Close()
	wsURL := "ws" + strings.TrimPrefix(httpServer.URL, "http") + "/test-websocket"
	connection, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("WebSocket handshake through router middleware: %v", err)
	}
	defer func() { _ = connection.Close() }()
	_, message, err := connection.ReadMessage()
	if err != nil || string(message) != "ready" {
		t.Fatalf("WebSocket message = %q, %v", message, err)
	}
}

func TestHeadMiddlewareUsesGetRepresentationWithoutBodyOrCookies(t *testing.T) {
	called := false
	handler := (&Server{}).headMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		if r.Method != http.MethodGet || !requestutil.IsHeadRequest(r.Context()) {
			t.Errorf("handler request method/context = %q/%v", r.Method, requestutil.IsHeadRequest(r.Context()))
		}
		w.Header().Set("Content-Type", "text/plain")
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "sensitive"})
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte("representation"))
	}))
	request := httptest.NewRequest(http.MethodHead, "http://example.test/page", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if !called {
		t.Fatal("GET route handler was not called")
	}
	if response.Code != http.StatusCreated || response.Header().Get("Content-Type") != "text/plain" {
		t.Fatalf("response = %d, %v", response.Code, response.Header())
	}
	if response.Body.Len() != 0 {
		t.Fatalf("HEAD response body = %q", response.Body.String())
	}
	if contentLength := response.Header().Get("Content-Length"); contentLength != "" && contentLength != "14" {
		t.Fatalf("Content-Length = %q, want omitted or 14", contentLength)
	}
	if response.Header().Get("Set-Cookie") != "" {
		t.Fatal("HEAD response exposed or changed a cookie")
	}
}

func TestRouterServesHeadThroughGetPageRoute(t *testing.T) {
	server := newRouteDriftServer(t)
	getRequest := httptest.NewRequest(http.MethodGet, "http://casspeed.example/server/about", nil)
	getRequest.RemoteAddr = "127.0.0.1:1234"
	getResponse := httptest.NewRecorder()
	server.Router.ServeHTTP(getResponse, getRequest)
	headRequest := httptest.NewRequest(http.MethodHead, "http://casspeed.example/server/about", nil)
	headRequest.RemoteAddr = "127.0.0.1:1234"
	headResponse := httptest.NewRecorder()
	server.Router.ServeHTTP(headResponse, headRequest)
	if headResponse.Code != getResponse.Code {
		t.Fatalf("GET/HEAD status = %d/%d", getResponse.Code, headResponse.Code)
	}
	if headResponse.Body.Len() != 0 {
		t.Fatalf("HEAD body has %d bytes", headResponse.Body.Len())
	}
	if headResponse.Header().Get("Content-Type") != getResponse.Header().Get("Content-Type") {
		t.Fatalf("GET/HEAD content type = %q/%q", getResponse.Header().Get("Content-Type"), headResponse.Header().Get("Content-Type"))
	}
	if headResponse.Header().Get("Content-Length") != "" && headResponse.Header().Get("Content-Length") != getResponse.Header().Get("Content-Length") {
		t.Fatalf("GET/HEAD content length = %q/%q", getResponse.Header().Get("Content-Length"), headResponse.Header().Get("Content-Length"))
	}
}

func TestLLMSRoutesUseImplicitHeadWithoutExplicitRegistrations(t *testing.T) {
	server := newRouteDriftServer(t)
	for _, path := range []string{"/llms.txt", "/.well-known/llms.txt"} {
		for _, route := range server.routeRegistry.routes {
			if route.Method == http.MethodHead && route.RuntimePath == path {
				t.Fatalf("%s has an explicit HEAD route registration", path)
			}
		}
		getResponse := httptest.NewRecorder()
		server.Router.ServeHTTP(getResponse, httptest.NewRequest(http.MethodGet, "http://casspeed.example"+path, nil))
		headResponse := httptest.NewRecorder()
		server.Router.ServeHTTP(headResponse, httptest.NewRequest(http.MethodHead, "http://casspeed.example"+path, nil))
		if headResponse.Code != getResponse.Code || headResponse.Code != http.StatusOK {
			t.Fatalf("GET/HEAD %s status = %d/%d", path, getResponse.Code, headResponse.Code)
		}
		if headResponse.Body.Len() != 0 {
			t.Fatalf("HEAD %s body has %d bytes", path, headResponse.Body.Len())
		}
		if headResponse.Header().Get("Content-Type") != getResponse.Header().Get("Content-Type") {
			t.Fatalf("GET/HEAD %s content type = %q/%q", path, getResponse.Header().Get("Content-Type"), headResponse.Header().Get("Content-Type"))
		}
	}
}

func TestHeadDoesNotSetSessionOrCSRFState(t *testing.T) {
	server := newRouteDriftServer(t)
	request := httptest.NewRequest(http.MethodHead, "http://casspeed.example/", nil)
	request.RemoteAddr = "127.0.0.1:1234"
	response := httptest.NewRecorder()
	server.Router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("HEAD / status = %d", response.Code)
	}
	if response.Header().Get("Set-Cookie") != "" {
		t.Fatalf("HEAD issued or refreshed a cookie: %v", response.Header().Values("Set-Cookie"))
	}
}

func TestMethodNotAllowedIncludesHeadWhenGetIsAllowed(t *testing.T) {
	handler := (&Server{}).headMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Allow", "GET, POST")
		w.WriteHeader(http.StatusMethodNotAllowed)
	}))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodDelete, "http://example.test/page", nil))
	if response.Header().Get("Allow") != "GET, POST, HEAD" {
		t.Fatalf("Allow = %q", response.Header().Get("Allow"))
	}
}
