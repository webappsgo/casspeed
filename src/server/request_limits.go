package server

import (
	"net/http"
	"runtime"
	"time"

	"github.com/casapps/casspeed/src/config"
)

type httpTimeoutSettings struct {
	read  time.Duration
	write time.Duration
	idle  time.Duration
}

func (s *Server) requestLimitsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		limits := s.requestLimitsConfig()
		maxBodySize, err := config.ParseRestoreSize(limits.MaxBodySize)
		if err != nil {
			maxBodySize = 10 << 20
		}
		if r.ContentLength > maxBodySize {
			respondError(w, http.StatusRequestEntityTooLarge, http.StatusText(http.StatusRequestEntityTooLarge))
			return
		}
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, maxBodySize)
		}
		limit := effectiveActiveRequestLimit(limits.MaxActiveRequests)
		if s.activeRequests.Add(1) > int64(limit) {
			s.activeRequests.Add(-1)
			w.Header().Set("Retry-After", "1")
			respondError(w, http.StatusServiceUnavailable, "Server is at its active request limit")
			return
		}
		defer s.activeRequests.Add(-1)
		next.ServeHTTP(w, r)
	})
}

func (s *Server) requestLimitsConfig() config.RequestLimitsConfig {
	if s == nil {
		return config.Default().Server.Limits
	}
	s.configMu.RLock()
	defer s.configMu.RUnlock()
	if s.Config == nil {
		return config.Default().Server.Limits
	}
	return s.Config.Server.Limits
}

func effectiveActiveRequestLimit(override *int) int {
	if override != nil && *override >= 1 && *override <= 65536 {
		return *override
	}
	limit := runtime.NumCPU() * 64
	if limit < 32 {
		return 32
	}
	if limit > 4096 {
		return 4096
	}
	return limit
}

func (s *Server) httpTimeouts() httpTimeoutSettings {
	limits := s.requestLimitsConfig()
	return httpTimeoutSettings{
		read:  configuredHTTPTimeout(limits.ReadTimeout, 30*time.Second),
		write: configuredHTTPTimeout(limits.WriteTimeout, 30*time.Second),
		idle:  configuredHTTPTimeout(limits.IdleTimeout, 120*time.Second),
	}
}

func configuredHTTPTimeout(value string, fallback time.Duration) time.Duration {
	duration, err := time.ParseDuration(value)
	if err != nil || duration <= 0 {
		return fallback
	}
	return duration
}
