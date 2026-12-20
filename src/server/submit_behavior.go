package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

const submitGuardLifetime = 5 * time.Second

type submitGuardResponse struct {
	header http.Header
	status int
	body   []byte
}

type submitGuardEntry struct {
	done      chan struct{}
	response  submitGuardResponse
	expiresAt time.Time
}

type submitGuardWriter struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func newSubmitGuardWriter() *submitGuardWriter {
	return &submitGuardWriter{header: make(http.Header)}
}

func (w *submitGuardWriter) Header() http.Header { return w.header }

func (w *submitGuardWriter) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}

func (w *submitGuardWriter) Write(body []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.body.Write(body)
}

func (w *submitGuardWriter) response() submitGuardResponse {
	status := w.status
	if status == 0 {
		status = http.StatusOK
	}
	return submitGuardResponse{header: w.header.Clone(), status: status, body: append([]byte(nil), w.body.Bytes()...)}
}

func (s *Server) submitIdempotencyMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			next.ServeHTTP(w, r)
			return
		}
		var source io.Reader = r.Body
		if r.Body == nil {
			source = strings.NewReader("")
		}
		body, err := io.ReadAll(source)
		if err != nil {
			var sizeError *http.MaxBytesError
			if errors.As(err, &sizeError) {
				respondError(w, http.StatusRequestEntityTooLarge, http.StatusText(http.StatusRequestEntityTooLarge))
				return
			}
			http.Error(w, "unable to read request body", http.StatusBadRequest)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		key := submitGuardKey(r, body, s.submitGuardIdentity(r))

		s.submitMu.Lock()
		if s.submitGuard == nil {
			s.submitGuard = make(map[string]*submitGuardEntry)
		}
		entry := s.submitGuard[key]
		if entry != nil && !entry.expiresAt.IsZero() && !time.Now().Before(entry.expiresAt) {
			delete(s.submitGuard, key)
			entry = nil
		}
		if entry == nil {
			entry = &submitGuardEntry{done: make(chan struct{})}
			s.submitGuard[key] = entry
			s.submitMu.Unlock()

			capture := newSubmitGuardWriter()
			next.ServeHTTP(capture, r)
			response := capture.response()
			s.submitMu.Lock()
			entry.response = response
			entry.expiresAt = time.Now().Add(submitGuardLifetime)
			close(entry.done)
			time.AfterFunc(submitGuardLifetime, func() {
				s.submitMu.Lock()
				if s.submitGuard[key] == entry {
					delete(s.submitGuard, key)
				}
				s.submitMu.Unlock()
			})
			s.submitMu.Unlock()
			writeSubmitGuardResponse(w, response)
			return
		}
		done := entry.done
		s.submitMu.Unlock()
		select {
		case <-r.Context().Done():
			http.Error(w, "request canceled", http.StatusRequestTimeout)
			return
		case <-done:
			s.submitMu.Lock()
			response := entry.response
			s.submitMu.Unlock()
			writeSubmitGuardResponse(w, response)
		}
	})
}

func (s *Server) submitGuardIdentity(r *http.Request) string {
	for _, name := range []string{"admin_session", "user_session", "partial_session", "casspeed_owner"} {
		cookie, err := r.Cookie(name)
		if err == nil && cookie.Value != "" {
			return name + "\x00" + cookie.Value
		}
	}
	if authorization := strings.TrimSpace(r.Header.Get("Authorization")); strings.HasPrefix(strings.ToLower(authorization), "bearer ") {
		return "bearer\x00" + strings.TrimSpace(authorization[len("Bearer "):])
	}
	remoteIP := peerIP(r.RemoteAddr)
	if s != nil && s.Config != nil {
		if resolved := resolveClientIP(r, s.Config.Server.TrustedProxies); resolved != "" {
			remoteIP = resolved
		}
	}
	if remoteIP == "" {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err == nil {
			remoteIP = host
		}
	}
	return "ip\x00" + remoteIP
}

func submitGuardKey(r *http.Request, body []byte, identity string) string {
	bodyHash := sha256.Sum256(body)
	material := strings.Join([]string{identity, r.Method, r.URL.RequestURI(), hex.EncodeToString(bodyHash[:])}, "\x00")
	key := sha256.Sum256([]byte(material))
	return hex.EncodeToString(key[:])
}

func writeSubmitGuardResponse(w http.ResponseWriter, response submitGuardResponse) {
	for key, values := range response.header {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
	w.WriteHeader(response.status)
	_, _ = w.Write(response.body)
}
