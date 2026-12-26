package server

import (
	"net/http"
	"sort"
	"strings"
	"sync"

	"github.com/casapps/casspeed/src/swagger"
	"github.com/go-chi/chi/v5"
)

type routeRegistry struct {
	routes      []swagger.Route
	pages       map[string]registeredPage
	apiBasePath string
	adminPath   string
}

const internalAPIBasePath = "/api/v1"

var (
	registeredOperationRegistryOnce sync.Once
	registeredOperationRegistry     []swagger.Operation
)

func registeredOperations() []swagger.Operation {
	registeredOperationRegistryOnce.Do(func() {
		registeredOperationRegistry = swagger.OperationRegistry()
	})
	return registeredOperationRegistry
}

func (registry *routeRegistry) Add(route swagger.Route) {
	if route.GraphQLExcluded == "" {
		route.GraphQLExcluded = swagger.GraphQLExclusion(swagger.Operation{Method: route.Method, Path: route.Path, Auth: route.Auth, Binary: route.Binary, Internal: route.Internal, Compatibility: route.Compatibility})
	}
	if route.Internal || swagger.MCPRouteExcluded(route.Method, route.Path) {
		route.MCPExcluded = true
	}
	if route.MountedWhen == "" {
		route.MountedWhen = providerRouteCondition(route.Path)
	}
	expectedKind := routeKind(route.Path, route.Internal)
	if route.Kind == "" {
		route.Kind = expectedKind
	}
	if route.Kind != expectedKind {
		panic("route kind contradicts its path or internal visibility: " + route.Method + " " + route.Path)
	}
	route.Internal = route.Kind == "internal"
	registry.routes = append(registry.routes, route)
	if registry.pages == nil {
		registry.pages = make(map[string]registeredPage)
	}
	if route.Method == http.MethodGet && isRenderedPageRoute(route.Path) {
		path := route.Path
		if route.RuntimePath != "" {
			path = route.RuntimePath
		}
		if path != "/" {
			path = strings.TrimSuffix(path, "/")
		}
		registry.pages[path] = registeredPage{
			Path: path, RouteSummary: route.Summary,
			Audience: pageAudience(path, registry.adminPath),
		}
	}
}

// Mount registers one declared route in the inventory and mounts that same
// declaration on the router. Route metadata is not reconstructed by the
// router recorder for declarations mounted through this helper.
func (registry *routeRegistry) Mount(router chi.Router, route swagger.Route, handler http.Handler) {
	recorder, ok := router.(*routeRecorder)
	if registry == nil || !ok || recorder == nil {
		panic("route registry and router are required")
	}
	if route.Method == "" {
		panic("declared route method is required")
	}
	route.Path = joinRegisteredPath(canonicalRoutePrefix(recorder.prefix, registry.adminPath), route.Path)
	if registry.apiBasePath != "" && (route.RuntimePath == registry.apiBasePath || strings.HasPrefix(route.RuntimePath, registry.apiBasePath+"/")) && route.Path != registry.apiBasePath && !strings.HasPrefix(route.Path, registry.apiBasePath+"/") {
		route.Path = joinRegisteredPath(registry.apiBasePath, route.Path)
	}
	route.Methods = []string{route.Method}
	route.Handler = handler
	mountPath := route.Path
	if route.RuntimePath != "" {
		mountPath = joinRegisteredPath(recorder.prefix, route.RuntimePath)
	}
	registry.Add(route)
	pattern := strings.TrimPrefix(mountPath, recorder.prefix)
	if pattern == "" {
		pattern = "/"
	}
	recorder.Router.Method(route.Method, pattern, handler)
}

// MountOperationID mounts the operation declared in the shared API registry.
func (registry *routeRegistry) MountOperationID(router chi.Router, operationID string, handler http.HandlerFunc) {
	for _, operation := range registeredOperations() {
		if operation.OperationID == operationID {
			registry.Mount(router, operation, handler)
			return
		}
	}
	panic("missing route declaration for operation " + operationID)
}

// MountOperation mounts an API route using its curated contract declaration.
func (registry *routeRegistry) MountOperation(router chi.Router, method, path string, handler http.HandlerFunc) {
	for _, operation := range registeredOperations() {
		if operation.Method == method && registeredPathMatches(operation.Path, path) {
			operation.RuntimePath = path
			registry.Mount(router, operation, handler)
			return
		}
	}
	panic("missing route declaration: " + method + " " + path)
}

func routeKind(path string, internal bool) string {
	if internal || isMetricsScrapeRoute(path) || strings.Contains(path, "/debug/") || strings.Contains(path, "/tor/control") || strings.Contains(path, "/cli/control") {
		return "internal"
	}
	if path == "/server/auth/oidc/{provider}/backchannel-logout" {
		return "api"
	}
	if strings.HasPrefix(path, "/api/") || path == "/mcp" || path == "/api/mcp" {
		return "api"
	}
	return "page"
}

func isMetricsScrapeRoute(path string) bool {
	path = strings.TrimSuffix(path, "/")
	if path == "/metrics" || strings.HasPrefix(path, "/metrics/") || path == "/server/metrics" || strings.HasPrefix(path, "/server/metrics/") {
		return true
	}
	if path == "/api/metrics" || strings.HasPrefix(path, "/api/metrics/") {
		return true
	}
	if !strings.HasPrefix(path, "/api/") {
		return false
	}
	versionedPath := strings.TrimPrefix(path, "/api/")
	_, routePath, found := strings.Cut(versionedPath, "/")
	return found && (routePath == "server/metrics" || strings.HasPrefix(routePath, "server/metrics/"))
}

func (registry *routeRegistry) Pages() []registeredPage {
	return registry.PagesWhen(nil)
}

// PagesWhen returns rendered routes whose mount predicate passes. A nil
// predicate preserves the complete registered page superset.
func (registry *routeRegistry) PagesWhen(enabled func(string) bool) []registeredPage {
	if registry == nil || len(registry.pages) == 0 {
		return nil
	}
	pages := make([]registeredPage, 0, len(registry.pages))
	for _, page := range registry.pages {
		condition := registry.pageCondition(page.Path)
		if condition != "" && enabled != nil && !enabled(condition) {
			continue
		}
		pages = append(pages, page)
	}
	sort.Slice(pages, func(i, j int) bool { return pages[i].Path < pages[j].Path })
	return pages
}

func (registry *routeRegistry) pageCondition(path string) string {
	for _, route := range registry.routes {
		if route.Method == http.MethodGet && (route.Path == path || route.RuntimePath == path) {
			return route.MountedWhen
		}
	}
	return ""
}

func isRenderedPageRoute(path string) bool {
	if path != "/" && path != "/healthz" && !strings.HasPrefix(path, "/server/") && !strings.HasPrefix(path, "/users") && !strings.HasPrefix(path, "/speed-tests/") && !strings.HasPrefix(path, "/shares/") && path != "/history" && path != "/devices" {
		return false
	}
	if strings.HasPrefix(path, "/api/") || path == "/mcp" || path == "/metrics" || strings.HasPrefix(path, "/metrics/") || strings.HasPrefix(path, "/server/metrics") || strings.Contains(path, "/debug/") || strings.Contains(path, "/tor/control") || path == "/server" {
		return false
	}
	if strings.HasPrefix(path, "/.well-known/") || strings.HasPrefix(path, "/static/") || strings.HasPrefix(path, "/locales/") || strings.HasPrefix(path, "/branding-assets/") || strings.HasPrefix(path, "/uploads/avatars/") {
		return false
	}
	if path == "/sw.js" || path == "/manifest.json" || path == "/favicon.ico" || path == "/robots.txt" || path == "/llms.txt" || path == "/sitemap.xml" || path == "/feed.xml" || path == "/rss.xml" || path == "/server/tracking.js" || path == "/server/preferences/sync/import" || path == "/server/auth/verify/resend" {
		return false
	}
	if strings.HasSuffix(path, ".json") || strings.HasSuffix(path, ".txt") || strings.HasSuffix(path, ".xml") || strings.HasSuffix(path, ".js") || strings.HasSuffix(path, ".css") || strings.HasSuffix(path, ".png") || strings.HasSuffix(path, ".svg") || strings.HasSuffix(path, ".ico") || strings.HasSuffix(path, ".asc") {
		return false
	}
	if strings.HasSuffix(path, "/notifications/ws") || strings.HasSuffix(path, "/notifications/unread-count") || strings.HasSuffix(path, "/data/export/{id}") || strings.Contains(path, "/images/") {
		return false
	}
	if strings.HasPrefix(path, "/server/auth/oidc/") || strings.HasPrefix(path, "/server/auth/saml/") {
		return false
	}
	return true
}

func pageAudience(path, adminPath string) string {
	path = strings.Replace(path, "/server/{adminPath}", "/server/"+strings.Trim(adminPath, "/"), 1)
	if path == "/server/preferences/tokens" || path == "/server/auth/password/change-required" {
		return "user"
	}
	if path == "/server/"+strings.Trim(adminPath, "/")+"/setup" {
		return "public"
	}
	adminRoot := "/server/" + strings.Trim(adminPath, "/")
	if path == adminRoot || strings.HasPrefix(path, adminRoot+"/") {
		return "admin"
	}
	if strings.HasPrefix(path, "/users") || path == "/history" || path == "/devices" {
		return "user"
	}
	return "public"
}

func (registry *routeRegistry) Match(method, path string) (swagger.Route, bool) {
	path = registry.internalPath(path)
	for _, route := range registry.routes {
		if route.Method != method && (method != http.MethodHead || route.Method != http.MethodGet) && route.Method != "*" {
			continue
		}
		if registeredPathMatches(route.Path, path) {
			return route, true
		}
	}
	return swagger.Route{}, false
}

// internalPath maps the configured versioned API prefix to the stable route
// prefix used by the router. Routes remain mounted internally at /api/v1 while
// apiVersionMiddleware exposes the configured prefix to clients.
func (registry *routeRegistry) internalPath(path string) string {
	if registry == nil || registry.apiBasePath == "" || registry.apiBasePath == internalAPIBasePath {
		return path
	}
	if path == registry.apiBasePath {
		return internalAPIBasePath
	}
	if strings.HasPrefix(path, registry.apiBasePath+"/") {
		return internalAPIBasePath + strings.TrimPrefix(path, registry.apiBasePath)
	}
	return path
}

func registeredPathMatches(pattern, path string) bool {
	patternParts := strings.Split(strings.Trim(pattern, "/"), "/")
	pathParts := strings.Split(strings.Trim(path, "/"), "/")
	for index, part := range patternParts {
		if part == "*" {
			return index < len(pathParts)
		}
		if index >= len(pathParts) {
			return false
		}
		if strings.HasPrefix(part, "{") && strings.HasSuffix(part, "}") {
			continue
		}
		if part != pathParts[index] {
			return false
		}
	}
	return len(patternParts) == len(pathParts)
}

func canonicalRoutePrefix(prefix, adminPath string) string {
	return replaceConfiguredAdminPath(prefix, adminPath)
}

func relativeRegisteredPath(fullPath, prefix, adminPath string) string {
	canonicalPath := replaceConfiguredAdminPath(fullPath, adminPath)
	canonicalPrefix := canonicalRoutePrefix(prefix, adminPath)
	if canonicalPrefix == "" {
		return canonicalPath
	}
	if canonicalPath == canonicalPrefix {
		return "/"
	}
	return strings.TrimPrefix(canonicalPath, strings.TrimRight(canonicalPrefix, "/"))
}

func replaceConfiguredAdminPath(path, adminPath string) string {
	adminPath = strings.Trim(adminPath, "/")
	if adminPath == "" {
		return path
	}
	return strings.Replace(path, "/server/"+adminPath, "/server/{adminPath}", 1)
}

func (registry *routeRegistry) OpenAPIRoutes() []swagger.Route {
	return registry.OpenAPIRoutesWhen(nil)
}

// OpenAPIRoutesWhen returns the API route superset filtered by the supplied
// runtime mount-condition predicate. A nil predicate retains optional routes.
func (registry *routeRegistry) OpenAPIRoutesWhen(enabled func(string) bool) []swagger.Route {
	registered := make(map[string]struct{})
	routes := make([]swagger.Route, 0, len(registry.routes))
	for _, route := range registry.routes {
		if route.Internal || route.Kind == "internal" {
			continue
		}
		if route.MountedWhen != "" && enabled != nil && !enabled(route.MountedWhen) {
			continue
		}
		path := route.Path
		if strings.HasPrefix(path, internalAPIBasePath+"/") {
			path = strings.TrimPrefix(path, internalAPIBasePath)
		} else if path == internalAPIBasePath {
			path = "/"
		} else if registry.apiBasePath != "" && registry.apiBasePath != internalAPIBasePath && strings.HasPrefix(path, registry.apiBasePath+"/") {
			path = strings.TrimPrefix(path, registry.apiBasePath)
		} else if path == registry.apiBasePath && registry.apiBasePath != "" {
			path = "/"
		} else if route.Kind != "api" {
			continue
		}
		route.Path = path
		for _, method := range route.Methods {
			routeMethod := strings.ToUpper(method)
			if routeMethod == "*" {
				continue
			}
			key := routeMethod + " " + path
			if _, exists := registered[key]; exists {
				continue
			}
			registered[key] = struct{}{}
			copy := route
			copy.Path = path
			copy.Method = routeMethod
			copy.Methods = []string{routeMethod}
			routes = append(routes, copy)
		}
	}
	return routes
}

func providerRouteCondition(path string) string {
	path = strings.TrimPrefix(path, internalAPIBasePath)
	switch {
	case path == "/server/auth/ldap":
		return "at least one LDAP provider is enabled"
	case strings.HasPrefix(path, "/server/auth/ldap/"):
		return "LDAP provider {provider} enabled"
	case path == "/server/auth/saml":
		return "at least one SAML provider is enabled"
	case strings.HasPrefix(path, "/server/auth/saml/"):
		return "SAML provider {provider} enabled"
	case strings.HasPrefix(path, "/server/auth/oidc/"):
		return "OIDC provider {provider} enabled"
	case path == "/server/auth/external/username":
		return "any OIDC, LDAP or SAML provider is enabled"
	default:
		return ""
	}
}

type routeRecorder struct {
	chi.Router
	registry *routeRegistry
	prefix   string
}

func newRouteRecorder(router chi.Router, registry *routeRegistry, prefix string) *routeRecorder {
	return &routeRecorder{Router: router, registry: registry, prefix: prefix}
}

func (router *routeRecorder) With(middlewares ...func(http.Handler) http.Handler) chi.Router {
	return newRouteRecorder(router.Router.With(middlewares...), router.registry, router.prefix)
}

func (router *routeRecorder) Group(fn func(chi.Router)) chi.Router {
	group := router.Router.Group(func(child chi.Router) {
		fn(newRouteRecorder(child, router.registry, router.prefix))
	})
	return newRouteRecorder(group, router.registry, router.prefix)
}

func (router *routeRecorder) Route(pattern string, fn func(chi.Router)) chi.Router {
	prefix := joinRegisteredPath(router.prefix, pattern)
	child := router.Router.Route(pattern, func(child chi.Router) {
		fn(newRouteRecorder(child, router.registry, prefix))
	})
	return newRouteRecorder(child, router.registry, prefix)
}

func (router *routeRecorder) Mount(pattern string, handler http.Handler) {
	panic("subrouter mounts must use an explicit route declaration")
}

func (router *routeRecorder) Handle(pattern string, handler http.Handler) {
	router.handle(pattern, handler)
}

func (router *routeRecorder) HandleFunc(pattern string, handler http.HandlerFunc) {
	router.handle(pattern, handler)
}

func (router *routeRecorder) Method(method, pattern string, handler http.Handler) {
	router.register(method, pattern, handler)
}

func (router *routeRecorder) MethodFunc(method, pattern string, handler http.HandlerFunc) {
	router.register(method, pattern, handler)
}

func (router *routeRecorder) Connect(pattern string, handler http.HandlerFunc) {
	router.register(http.MethodConnect, pattern, handler)
}

func (router *routeRecorder) Delete(pattern string, handler http.HandlerFunc) {
	router.register(http.MethodDelete, pattern, handler)
}

func (router *routeRecorder) Get(pattern string, handler http.HandlerFunc) {
	router.register(http.MethodGet, pattern, handler)
}

func (router *routeRecorder) Head(pattern string, handler http.HandlerFunc) {
	router.register(http.MethodHead, pattern, handler)
}

func (router *routeRecorder) Options(pattern string, handler http.HandlerFunc) {
	router.register(http.MethodOptions, pattern, handler)
}

func (router *routeRecorder) Patch(pattern string, handler http.HandlerFunc) {
	router.register(http.MethodPatch, pattern, handler)
}

func (router *routeRecorder) Post(pattern string, handler http.HandlerFunc) {
	router.register(http.MethodPost, pattern, handler)
}

func (router *routeRecorder) Put(pattern string, handler http.HandlerFunc) {
	router.register(http.MethodPut, pattern, handler)
}

func (router *routeRecorder) Trace(pattern string, handler http.HandlerFunc) {
	router.register(http.MethodTrace, pattern, handler)
}

func (router *routeRecorder) register(method, pattern string, handler http.Handler) {
	fullPath := joinRegisteredPath(router.prefix, pattern)
	route := routeRecord(method, fullPath, router.registry.apiBasePath, router.registry.adminPath, handler)
	if route.Kind == "api" && !route.Internal && route.OperationID == "" {
		panic("missing curated operation declaration for API route " + method + " " + fullPath)
	}
	if route.OperationID != "" {
		if operation, ok := registeredOperationID(route.OperationID); ok {
			operation.RuntimePath = pattern
			router.registry.Mount(router, operation, handler)
			return
		}
	}
	route.Path = relativeRegisteredPath(fullPath, router.prefix, router.registry.adminPath)
	route.RuntimePath = pattern
	router.registry.Mount(router, route, handler)
}

func (router *routeRecorder) handle(pattern string, handler http.Handler) {
	fullPath := joinRegisteredPath(router.prefix, pattern)
	methods := []string{http.MethodGet, http.MethodPost}
	if fullPath == "/mcp" || fullPath == "/api/mcp" || strings.HasSuffix(fullPath, "/server/mcp") || strings.HasSuffix(fullPath, "/server/auth/password/reset") || strings.Contains(fullPath, "/server/auth/password/reset/{") {
		methods = []string{http.MethodPost}
	}
	for _, method := range methods {
		router.register(method, pattern, handler)
	}
}

func routeRecord(method, path, apiBasePath, adminPath string, handler http.Handler) swagger.Route {
	internal := routeKind(path, false) == "internal"
	relativePath := path
	if strings.HasPrefix(relativePath, internalAPIBasePath+"/") {
		relativePath = strings.TrimPrefix(relativePath, internalAPIBasePath)
	} else if relativePath == internalAPIBasePath {
		relativePath = "/"
	} else if apiBasePath != "" && strings.HasPrefix(relativePath, apiBasePath+"/") {
		relativePath = strings.TrimPrefix(relativePath, apiBasePath)
	} else if apiBasePath != "" && relativePath == apiBasePath {
		relativePath = "/"
	}
	contractPath := relativePath
	if adminPath != "" {
		contractPath = strings.Replace(contractPath, "/server/"+strings.Trim(adminPath, "/"), "/server/{adminPath}", 1)
	}
	auth := routeAuthentication(relativePath, method, adminPath)
	listed := true
	switch {
	case isMetricsScrapeRoute(path):
		auth, listed = "service", false
	case strings.Contains(path, "/server/"+adminPath+"/"):
		auth, listed = "operator", false
	}
	if internal {
		listed = false
	}
	mountedWhen := ""
	if isMetricsScrapeRoute(path) {
		mountedWhen = "server.metrics.enabled"
	}
	if mountedWhen == "" {
		mountedWhen = providerRouteCondition(contractPath)
	}
	binary := ""
	for suffix, contentType := range map[string]string{
		"/images/png": "image/png", "/images/svg": "image/svg+xml", "/download": "application/octet-stream", "/cli/binaries/{filename}": "application/octet-stream",
	} {
		if strings.HasSuffix(path, suffix) {
			binary = contentType
			break
		}
	}
	route := swagger.Route{
		Method: method, Kind: routeKind(path, internal), Path: path, Methods: []string{method},
		Summary: method + " " + path, Auth: auth, Listed: listed, Internal: internal,
		Binary: binary, ResponseContentType: binary, MountedWhen: mountedWhen, Handler: handler,
		MCPExcluded: internal || swagger.MCPRouteExcluded(method, contractPath),
	}
	if operation, ok := registeredOperation(method, contractPath); ok {
		route.OperationID = operation.OperationID
		route.Summary = operation.Summary
		route.Description = operation.Description
		route.Auth = operation.Auth
		route.Listed = operation.Listed
		route.Internal = operation.Internal
		if route.Internal {
			route.Kind = "internal"
		} else {
			route.Kind = routeKind(path, false)
		}
		route.DebugOnly = operation.DebugOnly || operation.MountedWhen == "debug"
		if operation.RequestBody != nil {
			route.Request = operation.RequestBody
		} else {
			route.Request = operation.Request
		}
		if operation.Response != nil {
			route.Response = operation.Response
		} else {
			route.Response = operation.Responses
		}
		route.ResponseCode = operation.ResponseCode
		route.Primary = operation.Primary
		route.Message = operation.Message
		route.MCPExcluded = route.MCPExcluded || operation.MCPExcluded
		if route.Message == "" {
			route.Message = defaultOperationMessage(operation.Method, operation.OperationID)
		}
		if operation.Binary != "" {
			route.Binary = operation.Binary
			route.ResponseContentType = operation.Binary
		}
		if operation.MountedWhen != "" {
			route.MountedWhen = operation.MountedWhen
		}
	}
	if route.Message == "" {
		route.Message = defaultOperationMessage(method, "")
	}
	return route
}

func defaultOperationMessage(method, operationID string) string {
	return swagger.DefaultResponseMessage(method, operationID)
}

func registeredOperation(method, path string) (swagger.Operation, bool) {
	if method == "*" {
		return swagger.Operation{}, false
	}
	for _, operation := range registeredOperations() {
		if operation.Method == method && registeredPathMatches(operation.Path, path) {
			return operation, true
		}
	}
	return swagger.Operation{}, false
}

func registeredOperationID(operationID string) (swagger.Operation, bool) {
	for _, operation := range registeredOperations() {
		if operation.OperationID == operationID {
			return operation, true
		}
	}
	return swagger.Operation{}, false
}

func routeAuthentication(path, method, adminPath string) string {
	switch {
	case isMetricsScrapeRoute(path):
		return "service"
	case path == "/server/auth/oidc/{provider}/backchannel-logout":
		return "signed"
	case path == "/server/mcp" || path == "/api/mcp" || path == "/mcp":
		return "token"
	case strings.HasPrefix(path, "/server/"+adminPath+"/setup/"):
		return "operator"
	case path == "/server/"+adminPath+"/setup":
		return "none"
	case strings.Contains(path, "/server/"+adminPath+"/"):
		return "operator"
	case path == "/" || path == "/server/healthz" || strings.HasPrefix(path, "/server/auth/") || path == "/server/contact" || strings.HasPrefix(path, "/shares/") || strings.HasPrefix(path, "/cli/binaries/") || path == "/api/autodiscover" || path == "/api/swagger" || path == "/api/graphql" || path == "/api/healthz":
		return "none"
	case path == "/speed-tests" && method == http.MethodPost:
		return "owner"
	case strings.HasPrefix(path, "/speed-tests"):
		return "owner"
	case strings.HasPrefix(path, "/users"):
		return "owner"
	default:
		return "token"
	}
}

func joinRegisteredPath(prefix, path string) string {
	if prefix == "" {
		if path == "" {
			return "/"
		}
		return "/" + strings.TrimLeft(path, "/")
	}
	if path == "" || path == "/" {
		return prefix
	}
	return strings.TrimRight(prefix, "/") + "/" + strings.TrimLeft(path, "/")
}
