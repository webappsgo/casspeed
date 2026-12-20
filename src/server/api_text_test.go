package server

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/swagger"
)

func TestSerializeAPIResponse(t *testing.T) {
	tests := []struct {
		name    string
		body    string
		status  int
		method  string
		primary string
		want    string
	}{
		{name: "ordered nested object", body: `{"message":"Loaded","id":7,"stats":{"requests":4},"tags":["a","b"]}`, method: http.MethodGet, want: "OK: Loaded\nid: 7\nstats.requests: 4\ntags: a, b\n"},
		{name: "primary scalar", body: `{"text":"hello","id":7}`, method: http.MethodGet, primary: "text", want: "hello\n"},
		{name: "scalar list", body: `["one","two"]`, method: http.MethodGet, want: "OK: 2 items found\none\ntwo\n"},
		{name: "object list", body: `[{"id":1,"name":"one"},{"id":2,"name":"two"}]`, method: http.MethodGet, want: "OK: 2 items found\nid: 1\nname: one\n\nid: 2\nname: two\n"},
		{name: "empty response", body: `{}`, method: http.MethodDelete, want: "OK: Deleted successfully\n"},
		{name: "no response body", method: http.MethodDelete, status: http.StatusNoContent, want: "OK: Deleted successfully\n"},
		{name: "empty error body", status: http.StatusInternalServerError, method: http.MethodGet, want: "ERROR: INTERNAL_SERVER_ERROR: Internal Server Error\n"},
		{name: "error", body: `{"ok":false,"error":"INVALID","message":"bad input"}`, status: http.StatusBadRequest, method: http.MethodPost, want: "ERROR: INVALID: bad input\n"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			status := test.status
			if status == 0 {
				status = http.StatusOK
			}
			got := string(serializeAPIResponse([]byte(test.body), status, test.method, test.primary, ""))
			if got != test.want {
				t.Fatalf("serialized body = %q, want %q", got, test.want)
			}
		})
	}
}

func TestDecodeOrderedJSONRejectsTrailingValues(t *testing.T) {
	for _, body := range []string{`{"status":"ok"} {"status":"hidden"}`, `{"status":"ok"} trailing`} {
		if _, err := decodeOrderedJSON([]byte(body)); err == nil {
			t.Errorf("decodeOrderedJSON(%q) accepted trailing data", body)
		}
	}
}

func TestAPITextContentNegotiation(t *testing.T) {
	server := &Server{
		Config:        config.Default(),
		routeRegistry: &routeRegistry{apiBasePath: "/api/v1"},
	}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/items" {
			t.Errorf("downstream path = %q, want stripped API path", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"id":4,"name":"item"}`)
	})
	handler := server.apiTextMiddleware(next)
	tests := []struct {
		name      string
		path      string
		accept    string
		userAgent string
		wantType  string
		wantBody  string
	}{
		{name: "accept text", path: "/api/v1/items", accept: "text/plain", wantType: "text/plain; charset=utf-8", wantBody: "OK: Retrieved successfully\nid: 4\nname: item\n"},
		{name: "json wins", path: "/api/v1/items", accept: "application/json, text/plain", userAgent: "curl/8.0", wantType: "application/json", wantBody: `{"id":4,"name":"item"}`},
		{name: "higher text quality wins", path: "/api/v1/items", accept: "application/json;q=0.4, text/plain;q=0.8", wantType: "text/plain; charset=utf-8", wantBody: "OK: Retrieved successfully\nid: 4\nname: item\n"},
		{name: "zero text quality stays json", path: "/api/v1/items", accept: "text/plain;q=0, application/json;q=0.5", userAgent: "curl/8.0", wantType: "application/json", wantBody: `{"id":4,"name":"item"}`},
		{name: "unsupported accept stays json", path: "/api/v1/items", accept: "application/xml", userAgent: "curl/8.0", wantType: "application/json", wantBody: `{"id":4,"name":"item"}`},
		{name: "http tool default", path: "/api/v1/items", userAgent: "curl/8.0", wantType: "text/plain; charset=utf-8", wantBody: "OK: Retrieved successfully\nid: 4\nname: item\n"},
		{name: "missing user agent defaults to JSON", path: "/api/v1/items", wantType: "application/json", wantBody: `{"id":4,"name":"item"}`},
		{name: "project cli remains json", path: "/api/v1/items", userAgent: "casspeed-cli/1.2.3", wantType: "application/json", wantBody: `{"id":4,"name":"item"}`},
		{name: "txt suffix wins", path: "/api/v1/items.txt", accept: "application/json", wantType: "text/plain; charset=utf-8", wantBody: "OK: Retrieved successfully\nid: 4\nname: item\n"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, test.path, nil)
			request.Header.Set("Accept", test.accept)
			request.Header.Set("User-Agent", test.userAgent)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if got := response.Header().Get("Content-Type"); got != test.wantType {
				t.Errorf("Content-Type = %q, want %q", got, test.wantType)
			}
			if got := response.Body.String(); got != test.wantBody {
				t.Errorf("body = %q, want %q", got, test.wantBody)
			}
		})
	}
}

func TestAcceptsAPIContentTypeValidatesQuality(t *testing.T) {
	for _, test := range []struct {
		accept string
		want   bool
	}{
		{accept: "text/plain", want: true},
		{accept: "text/plain;q=0.7", want: true},
		{accept: "text/plain;q=0", want: false},
		{accept: "text/plain;q=1.1", want: false},
		{accept: "text/plain;q=invalid", want: false},
		{accept: "text/plain;q=0.123", want: true},
		{accept: "text/plain;q=0.1234", want: false},
		{accept: "text/plain;q=0.", want: false},
	} {
		if got := acceptsAPIContentType(test.accept, "text/plain"); got != test.want {
			t.Errorf("acceptsAPIContentType(%q) = %t, want %t", test.accept, got, test.want)
		}
	}
}

func TestAPIClientTypeDetection(t *testing.T) {
	for _, test := range []struct {
		userAgent string
		wantHTTP  bool
		wantText  bool
	}{
		{userAgent: "curl/8.0", wantHTTP: true},
		{userAgent: "Wget/1.21", wantHTTP: true},
		{userAgent: "HTTPie/3.2", wantHTTP: true},
		{userAgent: "", wantHTTP: false},
		{userAgent: "casspeed-cli/1.2.3", wantHTTP: false},
		{userAgent: "Lynx/2.9", wantText: true},
		{userAgent: "Mozilla/5.0 Chrome/120", wantHTTP: false},
	} {
		if got := isHTTPToolUserAgent(strings.ToLower(test.userAgent)); got != test.wantHTTP {
			t.Errorf("isHTTPToolUserAgent(%q) = %t, want %t", test.userAgent, got, test.wantHTTP)
		}
		if got := isTextBrowserUserAgent(test.userAgent); got != test.wantText {
			t.Errorf("isTextBrowserUserAgent(%q) = %t, want %t", test.userAgent, got, test.wantText)
		}
	}
}

func TestAPITextBinaryAndStreamingResponses(t *testing.T) {
	server := &Server{
		Config: config.Default(),
		routeRegistry: &routeRegistry{
			apiBasePath: "/api/v1",
			routes:      []swagger.Route{{Method: http.MethodGet, Path: "/api/v1/files/{id}", Binary: "application/octet-stream"}},
		},
	}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/files/1") {
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write([]byte("file"))
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("data: ready\n\n"))
		w.(http.Flusher).Flush()
		_, _ = w.Write([]byte("data: complete\n\n"))
	})
	handler := server.apiTextMiddleware(next)
	binary := httptest.NewRecorder()
	handler.ServeHTTP(binary, httptest.NewRequest(http.MethodGet, "/api/v1/files/1.txt", nil))
	if binary.Code != http.StatusNotFound || !strings.HasPrefix(binary.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("binary .txt response = %d %q", binary.Code, binary.Header().Get("Content-Type"))
	}
	binary = httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/files/1", nil)
	request.Header.Set("Accept", "text/plain")
	handler.ServeHTTP(binary, request)
	if binary.Header().Get("Content-Type") != "application/octet-stream" || binary.Body.String() != "file" {
		t.Fatalf("binary text negotiation changed response: %q %q", binary.Header().Get("Content-Type"), binary.Body.String())
	}
	stream := httptest.NewRecorder()
	request = httptest.NewRequest(http.MethodGet, "/api/v1/progress", nil)
	request.Header.Set("Accept", "text/plain")
	handler.ServeHTTP(stream, request)
	if stream.Header().Get("Content-Type") != "text/event-stream" || stream.Body.String() != "data: ready\n\ndata: complete\n\n" {
		t.Fatalf("stream response changed: %q %q", stream.Header().Get("Content-Type"), stream.Body.String())
	}
}
