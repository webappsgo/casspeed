package server

import (
	"bytes"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5/middleware"
	"github.com/google/uuid"
)

func TestRequestIDHeaderMiddlewareUsesValidUUIDHeaders(t *testing.T) {
	requestID := "550e8400-e29b-41d4-a716-446655440000"
	tests := []struct {
		name    string
		header  string
		want    string
		wantNew bool
	}{
		{name: "request ID has priority", header: "X-Request-ID", want: requestID},
		{name: "correlation ID fallback", header: "X-Correlation-ID", want: requestID},
		{name: "trace ID fallback", header: "X-Trace-ID", want: requestID},
		{name: "missing ID", wantNew: true},
		{name: "invalid ID", header: "X-Request-ID", want: "bad-request-id", wantNew: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var responseID, contextID string
			inner := middleware.RequestID(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				contextID = middleware.GetReqID(r.Context())
			}))
			handler := requestIDHeaderMiddleware(log.New(io.Discard, "", 0))(inner)
			request := httptest.NewRequest(http.MethodGet, "/", nil)
			if test.header != "" {
				request.Header.Set(test.header, test.want)
			}
			if test.name == "request ID has priority" {
				request.Header.Set("X-Correlation-ID", "550e8400-e29b-41d4-a716-446655440001")
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			responseID = response.Header().Get("X-Request-ID")
			if responseID != contextID {
				t.Fatalf("response request ID = %q, context request ID = %q", responseID, contextID)
			}
			if test.wantNew {
				parsed, err := uuid.Parse(responseID)
				if err != nil || parsed.Version() != uuid.Version(4) {
					t.Fatalf("generated request ID = %q, want UUID v4", responseID)
				}
				if test.name == "invalid ID" && responseID == test.want {
					t.Fatal("invalid request ID was reused")
				}
				return
			}
			if responseID != test.want {
				t.Fatalf("request ID = %q, want %q", responseID, test.want)
			}
		})
	}
}

func TestServerRequestIDAndAccessLogWrapNormalizationAndPathSecurity(t *testing.T) {
	server := newRouteDriftServer(t)
	var accessLog bytes.Buffer
	server.Logger.Access.SetOutput(&accessLog)
	for _, test := range []struct {
		name   string
		path   string
		raw    string
		status int
	}{
		{name: "normalization redirect", path: "/server/about/", status: http.StatusMovedPermanently},
		{name: "path traversal", path: "/foo/../server/about", raw: "/foo/%2e%2e/server/about", status: http.StatusBadRequest},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "http://casspeed.test"+test.path, nil)
			if test.raw != "" {
				request.URL.RawPath = test.raw
				request.RequestURI = test.raw
			}
			response := httptest.NewRecorder()
			server.Router.ServeHTTP(response, request)
			if response.Code != test.status {
				t.Fatalf("GET %s returned %d, want %d", test.path, response.Code, test.status)
			}
			requestID := response.Header().Get("X-Request-ID")
			parsed, err := uuid.Parse(requestID)
			if err != nil || parsed.Version() != 4 {
				t.Fatalf("request ID response header = %q, want UUID v4", requestID)
			}
			if !strings.Contains(accessLog.String(), `request_id="`+requestID+`"`) {
				t.Fatalf("access log did not include request ID %q: %s", requestID, accessLog.String())
			}
		})
	}
}
