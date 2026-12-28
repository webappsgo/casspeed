package server

import (
	"log"
	"net/http"
	"strings"

	"github.com/google/uuid"
)

func requestIDHeaderMiddleware(warningLog *log.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requestID := ""
			for _, name := range []string{"X-Request-ID", "X-Correlation-ID", "X-Trace-ID"} {
				value := strings.TrimSpace(r.Header.Get(name))
				if value == "" {
					continue
				}
				parsed, err := uuid.Parse(value)
				if err != nil || parsed.Version() != uuid.Version(4) {
					requestID = uuid.NewString()
					if warningLog != nil {
						warningLog.Printf("invalid request ID header; generated request_id=%s", requestID)
					}
				} else {
					requestID = parsed.String()
				}
				break
			}
			if requestID == "" {
				requestID = uuid.NewString()
			}
			r = r.Clone(r.Context())
			r.Header.Set("X-Request-ID", requestID)
			w.Header().Set("X-Request-ID", requestID)
			next.ServeHTTP(w, r)
		})
	}
}
