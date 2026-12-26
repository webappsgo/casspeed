package server

import (
	"database/sql"
	"encoding/json"
	"expvar"
	"net/http"
	"net/http/pprof"
	"os"
	"path/filepath"
	"runtime"

	"github.com/go-chi/chi/v5"
)

// dbStatter is a narrow interface for stores that expose sql.DBStats.
type dbStatter interface {
	DBStats() sql.DBStats
}

// registerDebugRoutes registers debug endpoints (--debug/DEBUG=true only).
func (s *Server) registerDebugRoutes(r chi.Router) {
	if !s.Mode.IsDebugEnabled() {
		return
	}

	r.Route("/debug", func(r chi.Router) {
		r.Use(s.requireOperatorDebug)
		// pprof endpoints
		r.Get("/pprof", pprof.Index)
		r.Get("/pprof/cmdline", s.handleDebugCmdline)
		r.Get("/pprof/profile", pprof.Profile)
		r.Get("/pprof/symbol", pprof.Symbol)
		r.Post("/pprof/symbol", pprof.Symbol)
		r.Get("/pprof/trace", pprof.Trace)
		r.Method(http.MethodGet, "/pprof/heap", pprof.Handler("heap"))
		r.Method(http.MethodGet, "/pprof/goroutine", pprof.Handler("goroutine"))
		r.Method(http.MethodGet, "/pprof/allocs", pprof.Handler("allocs"))
		r.Method(http.MethodGet, "/pprof/block", pprof.Handler("block"))
		r.Method(http.MethodGet, "/pprof/mutex", pprof.Handler("mutex"))
		r.Method(http.MethodGet, "/pprof/threadcreate", pprof.Handler("threadcreate"))

		// expvar
		r.Get("/vars", s.handleDebugVars)

		// Custom debug endpoints
		r.Get("/config", s.handleDebugConfig)
		r.Get("/error500", func(w http.ResponseWriter, r *http.Request) {
			s.renderPrivatePageError(w, r, http.StatusInternalServerError)
		})
		r.Get("/routes", s.handleDebugRoutes)
		r.Get("/components", s.handleDebugComponents)
		r.Get("/cache", s.handleDebugCache)
		r.Get("/db", s.handleDebugDB)
		r.Get("/scheduler", s.handleDebugScheduler)
		r.Get("/memory", s.handleDebugMemory)
		r.Get("/goroutines", s.handleDebugGoroutines)
	})
}

// handleDebugCmdline returns only the executable name, never its arguments.
func (s *Server) handleDebugCmdline(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte(filepath.Base(os.Args[0])))
}

// handleDebugVars returns runtime variables without the process argument list.
func (s *Server) handleDebugVars(w http.ResponseWriter, _ *http.Request) {
	variables := make(map[string]json.RawMessage)
	expvar.Do(func(value expvar.KeyValue) {
		if value.Key == "cmdline" {
			return
		}
		variables[value.Key] = json.RawMessage(value.Value.String())
	})
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if err := json.NewEncoder(w).Encode(variables); err != nil {
		http.Error(w, "unable to encode runtime variables", http.StatusInternalServerError)
	}
}

// handleDebugConfig returns sanitized configuration.
func (s *Server) handleDebugConfig(w http.ResponseWriter, r *http.Request) {
	respondJSON(w, http.StatusOK, map[string]any{
		"mode":  s.Mode.GetAppModeString(),
		"debug": s.Mode.IsDebugEnabled(),
	})
}

// handleDebugRoutes returns all registered routes.
func (s *Server) handleDebugRoutes(w http.ResponseWriter, r *http.Request) {
	routes := []map[string]string{}

	walkFunc := func(method string, route string, handler http.Handler, middlewares ...func(http.Handler) http.Handler) error {
		routes = append(routes, map[string]string{
			"method": method,
			"route":  route,
		})
		return nil
	}

	if err := chi.Walk(s.currentRouter(), walkFunc); err != nil {
		respondError(w, r, http.StatusInternalServerError)
		return
	}

	respondJSON(w, http.StatusOK, map[string]any{
		"count":  len(routes),
		"routes": routes,
	})
}

// handleDebugMemory returns memory statistics.
func (s *Server) handleDebugMemory(w http.ResponseWriter, r *http.Request) {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)

	respondJSON(w, http.StatusOK, map[string]any{
		"alloc_mb":       m.Alloc / 1024 / 1024,
		"total_alloc_mb": m.TotalAlloc / 1024 / 1024,
		"sys_mb":         m.Sys / 1024 / 1024,
		"num_gc":         m.NumGC,
		"heap_objects":   m.HeapObjects,
		"goroutines":     runtime.NumGoroutine(),
	})
}

// handleDebugGoroutines returns goroutine count and stack traces.
func (s *Server) handleDebugGoroutines(w http.ResponseWriter, r *http.Request) {
	// 1 MB buffer for stack traces
	buf := make([]byte, 1024*1024)
	// true = include all goroutines
	n := runtime.Stack(buf, true)

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf[:n])
}

// handleDebugCache reports that this service does not retain a process cache.
func (s *Server) handleDebugCache(w http.ResponseWriter, r *http.Request) {
	respondJSON(w, http.StatusOK, map[string]any{
		"enabled": false,
		"entries": 0,
	})
}

// handleDebugDB returns database statistics.
func (s *Server) handleDebugDB(w http.ResponseWriter, r *http.Request) {
	if st, ok := s.Store.(dbStatter); ok {
		stats := st.DBStats()
		respondJSON(w, http.StatusOK, map[string]any{
			"open_connections":    stats.OpenConnections,
			"in_use":              stats.InUse,
			"idle":                stats.Idle,
			"wait_count":          stats.WaitCount,
			"wait_duration_ms":    stats.WaitDuration.Milliseconds(),
			"max_idle_closed":     stats.MaxIdleClosed,
			"max_lifetime_closed": stats.MaxLifetimeClosed,
		})
		return
	}

	respondJSON(w, http.StatusOK, map[string]any{
		"note": "store does not expose db stats",
	})
}

// handleDebugScheduler returns registered scheduler task state.
func (s *Server) handleDebugScheduler(w http.ResponseWriter, r *http.Request) {
	if s.Scheduler == nil {
		respondError(w, r, http.StatusServiceUnavailable)
		return
	}
	respondJSON(w, http.StatusOK, s.Scheduler.GetStatus())
}
