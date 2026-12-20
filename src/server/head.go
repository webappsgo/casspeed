package server

import (
	"bufio"
	"bytes"
	"net"
	"net/http"
	"strings"

	requestutil "github.com/casapps/casspeed/src/common/httputil"
)

type headResponse struct {
	header http.Header
	status int
	body   bytes.Buffer
}

type allowHeadResponseWriter struct {
	http.ResponseWriter
}

func (w allowHeadResponseWriter) WriteHeader(status int) {
	addHeadToAllow(w.Header())
	w.ResponseWriter.WriteHeader(status)
}

func (w allowHeadResponseWriter) Write(body []byte) (int, error) {
	addHeadToAllow(w.Header())
	return w.ResponseWriter.Write(body)
}

func (w allowHeadResponseWriter) Flush() {
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (w allowHeadResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hijacker, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, http.ErrNotSupported
	}
	return hijacker.Hijack()
}

func (w allowHeadResponseWriter) Push(target string, options *http.PushOptions) error {
	pusher, ok := w.ResponseWriter.(http.Pusher)
	if !ok {
		return http.ErrNotSupported
	}
	return pusher.Push(target, options)
}

func (w allowHeadResponseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func addHeadToAllow(header http.Header) {
	methods := strings.Split(header.Get("Allow"), ",")
	containsGet, containsHead := false, false
	for _, method := range methods {
		switch strings.TrimSpace(method) {
		case http.MethodGet:
			containsGet = true
		case http.MethodHead:
			containsHead = true
		}
	}
	if containsGet && !containsHead {
		header.Set("Allow", strings.TrimSpace(header.Get("Allow"))+", HEAD")
	}
}

func newHeadResponse() *headResponse {
	return &headResponse{header: make(http.Header)}
}

func (w *headResponse) Header() http.Header { return w.header }

func (w *headResponse) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}

func (w *headResponse) Write(body []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	return w.body.Write(body)
}

func (s *Server) headMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodHead {
			next.ServeHTTP(allowHeadResponseWriter{ResponseWriter: w}, r)
			return
		}
		request := r.Clone(requestutil.WithHeadRequest(r.Context()))
		request.Method = http.MethodGet
		response := newHeadResponse()
		next.ServeHTTP(response, request)
		addHeadToAllow(response.header)
		for key := range w.Header() {
			delete(w.Header(), key)
		}
		for key, values := range response.header {
			if http.CanonicalHeaderKey(key) == "Set-Cookie" {
				continue
			}
			for _, value := range values {
				w.Header().Add(key, value)
			}
		}
		status := response.status
		if status == 0 {
			status = http.StatusOK
		}
		w.Header().Del("Content-Length")
		w.WriteHeader(status)
	})
}
