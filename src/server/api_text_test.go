package server

import (
	"encoding/json"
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
		{name: "nested object list", body: `{"items":[{"id":7,"stats":{"requests":4}}]}`, method: http.MethodGet, want: "OK: Retrieved successfully\nitems[0].id: 7\nitems[0].stats.requests: 4\n"},
		{name: "primary scalar", body: `{"text":"hello","id":7}`, method: http.MethodGet, primary: "text", want: "hello\n"},
		{name: "scalar list", body: `["one","two"]`, method: http.MethodGet, want: "OK: 2 items found\none\ntwo\n"},
		{name: "object list", body: `[{"id":1,"name":"one"},{"id":2,"name":"two"}]`, method: http.MethodGet, want: "OK: 2 items found\nid: 1\nname: one\n\nid: 2\nname: two\n"},
		{name: "empty response", body: `{}`, method: http.MethodDelete, want: "OK: Deleted successfully\n"},
		{name: "no response body", method: http.MethodDelete, status: http.StatusNoContent, want: "OK: Deleted successfully\n"},
		{name: "created POST default", body: `{"id":7}`, status: http.StatusCreated, method: http.MethodPost, want: "OK: Created successfully\nid: 7\n"},
		{name: "non-create POST default", body: `{}`, status: http.StatusAccepted, method: http.MethodPost, want: "OK: OK\n"},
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
		{name: "explicit JSON wins over text quality", path: "/api/v1/items", accept: "application/json;q=0.4, text/plain;q=0.8", userAgent: "curl/8.0", wantType: "application/json", wantBody: `{"id":4,"name":"item"}`},
		{name: "zero text quality stays json", path: "/api/v1/items", accept: "text/plain;q=0, application/json;q=0.5", userAgent: "curl/8.0", wantType: "application/json", wantBody: `{"id":4,"name":"item"}`},
		{name: "unsupported accept defaults graphical browser to json", path: "/api/v1/items", accept: "application/xml", userAgent: "Mozilla/5.0 Chrome/120", wantType: "application/json", wantBody: `{"id":4,"name":"item"}`},
		{name: "unsupported accept falls back to HTTP tool", path: "/api/v1/items", accept: "text/html", userAgent: "curl/8.0", wantType: "text/plain; charset=utf-8", wantBody: "OK: Retrieved successfully\nid: 4\nname: item\n"},
		{name: "unsupported accept falls back to text browser", path: "/api/v1/items", accept: "text/html", userAgent: "Lynx/2.9", wantType: "text/plain; charset=utf-8", wantBody: "OK: Retrieved successfully\nid: 4\nname: item\n"},
		{name: "wildcard accept falls back to HTTP tool", path: "/api/v1/items", accept: "text/*", userAgent: "curl/8.0", wantType: "text/plain; charset=utf-8", wantBody: "OK: Retrieved successfully\nid: 4\nname: item\n"},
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

func TestAPITextSerializerUsesDeclaredResponseModelOrder(t *testing.T) {
	type statsModel struct {
		Last  int `json:"last"`
		First int `json:"first"`
	}
	type responseModel struct {
		Second string       `json:"second"`
		Stats  statsModel   `json:"stats"`
		Items  []statsModel `json:"items"`
		First  string       `json:"first"`
	}
	registry := &routeRegistry{apiBasePath: "/api/v1"}
	registry.Add(swagger.Route{Method: http.MethodGet, Path: "/api/v1/items", Response: responseModel{}})
	server := &Server{Config: config.Default(), routeRegistry: registry}
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"first":"a","stats":{"first":1,"last":2},"items":[{"first":3,"last":4}],"second":"b"}`)
	})
	request := httptest.NewRequest(http.MethodGet, "/api/v1/items", nil)
	request.Header.Set("Accept", "text/plain")
	response := httptest.NewRecorder()
	server.apiTextMiddleware(next).ServeHTTP(response, request)
	want := "OK: Retrieved successfully\nsecond: b\nstats.last: 2\nstats.first: 1\nitems[0].last: 4\nitems[0].first: 3\nfirst: a\n"
	if response.Code != http.StatusOK || response.Body.String() != want {
		t.Fatalf("declared model text response = (%d, %q), want (%d, %q)", response.Code, response.Body.String(), http.StatusOK, want)
	}
}

func TestAPITextSerializerAcceptsEveryRegisteredResponseModel(t *testing.T) {
	for _, route := range swagger.OperationRegistry() {
		if route.Response == nil || route.Binary != "" {
			continue
		}
		route := route
		t.Run(route.Method+" "+route.Path, func(t *testing.T) {
			body, err := json.Marshal(route.Response)
			if err != nil {
				t.Fatalf("marshal response model %T: %v", route.Response, err)
			}
			text := serializeAPIResponse(body, http.StatusOK, route.Method, route.Primary, route.Message, route.Response)
			if len(text) == 0 || text[len(text)-1] != '\n' || (len(text) > 1 && text[len(text)-2] == '\n') {
				t.Fatalf("text response must end in exactly one newline: %q", text)
			}
			if route.Primary == "" && !strings.HasPrefix(string(text), "OK: ") {
				t.Fatalf("object response must start with its success message: %q", text)
			}
		})
	}
}

func TestAPITextSerializerSortsDeclaredMapResponseKeys(t *testing.T) {
	registry := &routeRegistry{apiBasePath: "/api/v1"}
	registry.Add(swagger.Route{Method: http.MethodGet, Path: "/api/v1/items", Response: map[string]any{}})
	server := &Server{Config: config.Default(), routeRegistry: registry}
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"zebra":1,"alpha":2}`)
	})
	request := httptest.NewRequest(http.MethodGet, "/api/v1/items", nil)
	request.Header.Set("Accept", "text/plain")
	response := httptest.NewRecorder()
	server.apiTextMiddleware(next).ServeHTTP(response, request)
	want := "OK: Retrieved successfully\nalpha: 2\nzebra: 1\n"
	if response.Code != http.StatusOK || response.Body.String() != want {
		t.Fatalf("declared map text response = (%d, %q), want (%d, %q)", response.Code, response.Body.String(), http.StatusOK, want)
	}
}

func TestAPIHealthTextFormatUsesCanonicalFieldsAndStatusBody(t *testing.T) {
	server := &Server{Config: config.Default(), routeRegistry: &routeRegistry{apiBasePath: "/api/v1"}}
	body := `{"project":{"name":"CasSpeed"},"status":"degraded","features":{"tor":{"enabled":true,"running":false,"state":"error","status":"unavailable","hostname":"","provider":"none"},"i2p":{"enabled":true,"running":true,"state":"running","status":"healthy","hostname":"node.b32.i2p","provider":"i2pd"},"geoip":"active","multi_user":false},"checks":{"database":"ok"},"stats":{"requests_total":5}}`
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = fmt.Fprint(w, body)
	})
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil)
	request.Header.Set("Accept", "text/plain")
	response := httptest.NewRecorder()
	server.apiTextMiddleware(next).ServeHTTP(response, request)
	want := "project.name: CasSpeed\nstatus: degraded\nfeatures.tor: unavailable state=error provider=none\nfeatures.i2p: healthy node.b32.i2p state=running provider=i2pd\nfeatures.geoip: active\nfeatures.multi_user: false\nchecks.database: ok\nstats.requests_total: 5\n"
	if response.Code != http.StatusServiceUnavailable || response.Header().Get("Content-Type") != "text/plain; charset=utf-8" || response.Body.String() != want {
		t.Fatalf("health text response = (%d, %q, %q), want (%d, %q, %q)", response.Code, response.Header().Get("Content-Type"), response.Body.String(), http.StatusServiceUnavailable, "text/plain; charset=utf-8", want)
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
		{accept: "text/plain;q=1.", want: false},
		{accept: "text/plain;q=1.000", want: true},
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
