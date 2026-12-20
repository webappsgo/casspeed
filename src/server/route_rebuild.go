package server

import (
	"net/http"
	"strings"

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/swagger"
	"github.com/go-chi/chi/v5"
)

// buildRouterForConfig constructs a replacement route tree for a candidate
// configuration. The caller must hold configMu for writing. It restores the
// live configuration, router, and registry before returning; the caller is
// responsible for publishing the returned router and registry together.
func (s *Server) buildRouterForConfig(candidate *config.Config) (chi.Router, *routeRegistry) {
	if candidate == nil {
		return nil, nil
	}
	previousConfig, previousRouter, previousRegistry := s.Config, s.Router, s.routeRegistry
	adminPath := configuredAdminPath(candidate)
	registry := &routeRegistry{apiBasePath: candidate.APIBasePath(), adminPath: adminPath}
	router := newRouteRecorder(chi.NewRouter(), registry, "")

	s.Config = candidate
	s.Router = router
	s.routeRegistry = registry
	defer func() {
		s.Config, s.Router, s.routeRegistry = previousConfig, previousRouter, previousRegistry
	}()

	s.setupMiddleware()
	s.setupRoutes()
	s.registerI2PRoutes()
	s.registerTorRoutes()
	return router, registry
}

func (s *Server) serveCurrentRouter(w http.ResponseWriter, r *http.Request) {
	if s.restoreInProgress.Load() && !strings.HasSuffix(r.URL.Path, "/healthz") {
		w.Header().Set("Retry-After", "30")
		w.Header().Set("X-Maintenance-Mode", "true")
		w.Header().Set("X-Maintenance-Reason", "backup_restore")
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{
			"ok": false, "error": "MAINTENANCE", "message": "A verified backup is being restored",
		})
		return
	}
	router := s.currentRouter()
	if router == nil {
		http.Error(w, "Server routes are unavailable", http.StatusServiceUnavailable)
		return
	}
	router.ServeHTTP(w, r)
}

func (s *Server) currentRouter() chi.Router {
	s.routeMu.RLock()
	defer s.routeMu.RUnlock()
	return s.Router
}

func (s *Server) matchRegisteredRoute(method, path string) (swagger.Route, bool) {
	s.routeMu.RLock()
	defer s.routeMu.RUnlock()
	if s.routeRegistry == nil {
		return swagger.Route{}, false
	}
	return s.routeRegistry.Match(method, path)
}
