package server

import (
	"net/http"
	"net/url"
	"strings"
	"time"
)

// debugLog logs detailed request information (--debug/DEBUG=true only).
func (s *Server) debugLog(r *http.Request, status int, duration time.Duration, size int) {
	if !s.Mode.IsDebugEnabled() || s.Logger == nil || s.Logger.Debug == nil {
		return
	}

	s.Logger.Debug.Printf("request method=%q path=%q query=%q status=%d duration_ms=%d size=%d remote_addr=%q user_agent=%q referer=%q request_id=%q",
		r.Method,
		r.URL.Path,
		redactDebugQuery(r.URL.RawQuery),
		status,
		duration.Milliseconds(),
		size,
		r.RemoteAddr,
		cleanLogField(r.UserAgent()),
		cleanLogField(r.Referer()),
		cleanLogField(r.Header.Get("X-Request-ID")),
	)
}

func redactDebugQuery(raw string) string {
	values, err := url.ParseQuery(raw)
	if err != nil {
		return "[redacted]"
	}
	sensitive := map[string]struct{}{
		"token": {}, "session": {}, "code": {}, "key": {}, "password": {},
		"secret": {}, "auth": {}, "pwd": {}, "api_key": {}, "apikey": {},
		"access_token": {}, "refresh_token": {},
	}
	for key := range values {
		if _, ok := sensitive[strings.ToLower(key)]; !ok {
			continue
		}
		for index := range values[key] {
			values[key][index] = "xxxxx"
		}
	}
	return values.Encode()
}
