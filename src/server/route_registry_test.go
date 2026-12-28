package server

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/swagger"
	"github.com/go-chi/chi/v5"
)

func TestRouteRegistryMountOperationUsesOneDeclarationForMountAndInventory(t *testing.T) {
	registry := &routeRegistry{apiBasePath: "/api/v1"}
	root := chi.NewRouter()
	root.Route("/api/v1", func(api chi.Router) {
		router := newRouteRecorder(api, registry, "/api/v1")
		registry.MountOperation(router, http.MethodGet, "/server/healthz", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		})
	})

	registered, ok := registry.Match(http.MethodGet, "/api/v1/server/healthz")
	if !ok || registered.OperationID != "getHealth" || registered.Summary != "Health status" {
		t.Fatalf("mounted route did not retain its declaration metadata: %#v, %t", registered, ok)
	}
	response := httptest.NewRecorder()
	root.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil))
	if response.Code != http.StatusNoContent {
		t.Fatalf("mounted route status = %d, want %d", response.Code, http.StatusNoContent)
	}
}

func TestRouteRecorderMountsCuratedOperationsFromTheirSharedDeclarations(t *testing.T) {
	registry := &routeRegistry{apiBasePath: "/api/v1", adminPath: "administration"}
	root := chi.NewRouter()
	root.Route("/api/v1", func(api chi.Router) {
		router := newRouteRecorder(api, registry, "/api/v1")
		router.Get("/server/administration/network/tor", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		})
	})

	registered, ok := registry.Match(http.MethodGet, "/api/v1/server/administration/network/tor")
	if !ok || registered.Path != "/api/v1/server/{adminPath}/network/tor" || registered.OperationID != "getTorStatus" {
		t.Fatalf("route recorder did not mount the curated declaration: %#v, %t", registered, ok)
	}
	if registered.RuntimePath != "/server/administration/network/tor" {
		t.Fatalf("runtime route path = %q, want configured admin path", registered.RuntimePath)
	}
	response := httptest.NewRecorder()
	root.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/network/tor", nil))
	if response.Code != http.StatusNoContent {
		t.Fatalf("mounted curated route returned %d, want %d", response.Code, http.StatusNoContent)
	}
	openAPIRoutes := registry.OpenAPIRoutes()
	for _, route := range openAPIRoutes {
		if route.Method == http.MethodGet && route.Path == "/server/{adminPath}/network/tor" {
			return
		}
	}
	t.Fatal("curated Tor route is missing from the canonical OpenAPI inventory")
}

func TestRouteRecorderRejectsUndeclaredAPIRoutes(t *testing.T) {
	registry := &routeRegistry{apiBasePath: "/api/v1", adminPath: "administration"}
	root := chi.NewRouter()
	router := newRouteRecorder(root, registry, "")
	defer func() {
		if recover() == nil {
			t.Fatal("undeclared API route was accepted")
		}
		if len(registry.routes) != 0 {
			t.Fatalf("undeclared API route mutated the registry: %#v", registry.routes)
		}
	}()
	router.Get("/api/v1/server/administration/custom", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
}

func TestRouteRecorderRejectsUndeclaredSubrouterMounts(t *testing.T) {
	registry := &routeRegistry{apiBasePath: "/api/v1"}
	root := chi.NewRouter()
	router := newRouteRecorder(root, registry, "")
	defer func() {
		if recover() == nil {
			t.Fatal("undeclared subrouter mount was accepted")
		}
		if len(registry.routes) != 0 {
			t.Fatalf("undeclared subrouter mount registered routes: %#v", registry.routes)
		}
	}()
	router.Mount("/static/*", http.NotFoundHandler())
}

func TestMountedStaticAssetRoutePreservesGETAndContentType(t *testing.T) {
	registry := &routeRegistry{apiBasePath: "/api/v1"}
	root := chi.NewRouter()
	server := &Server{Router: newRouteRecorder(root, registry, ""), routeRegistry: registry}
	staticRoot, err := fs.Sub(staticFS, "static")
	if err != nil {
		t.Fatalf("open embedded static root: %v", err)
	}
	server.mountStaticAssets(http.StripPrefix("/static", http.FileServer(http.FS(staticRoot))))

	route, ok := registry.Match(http.MethodGet, "/static/css/common.css")
	if !ok || route.Kind != "page" || route.OperationID != "getStaticAsset" {
		t.Fatalf("static route declaration = %#v, matched=%t", route, ok)
	}
	if _, ok := registry.Match(http.MethodPost, "/static/*"); ok {
		t.Fatal("static asset route unexpectedly declares POST")
	}

	response := httptest.NewRecorder()
	root.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/static/css/common.css", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("static asset status = %d, want %d", response.Code, http.StatusOK)
	}
	if contentType := response.Header().Get("Content-Type"); !strings.HasPrefix(contentType, "text/css") {
		t.Fatalf("static asset Content-Type = %q, want text/css", contentType)
	}

	response = httptest.NewRecorder()
	root.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/static/css/common.css", nil))
	if response.Code != http.StatusMethodNotAllowed {
		t.Fatalf("static POST status = %d, want %d", response.Code, http.StatusMethodNotAllowed)
	}
}

func TestRegisteredAPIRoutesUseCuratedOperations(t *testing.T) {
	server := newRouteDriftServer(t)
	candidate := *server.Config
	candidate.Server.Auth.OIDC.Enabled = true
	candidate.Server.Auth.OIDC.Providers = []config.OIDCProviderConfig{{Name: "oidc", Enabled: true}}
	candidate.Server.Auth.LDAP.Enabled = true
	candidate.Server.Auth.LDAP.Providers = []config.LDAPProviderConfig{{Name: "ldap", Enabled: true}}
	candidate.Server.Auth.SAML.Enabled = true
	candidate.Server.Auth.SAML.Providers = []config.SAMLProviderConfig{{Name: "saml", Enabled: true}}
	if _, err := server.ApplyConfigReload(&candidate); err != nil {
		t.Fatalf("enable external auth routes for operation registry check: %v", err)
	}
	var missing []string
	for _, route := range server.routeRegistry.routes {
		if route.Kind != "api" || route.Internal || route.OperationID != "" {
			continue
		}
		missing = append(missing, route.Method+" "+route.Path)
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		t.Fatalf("API routes lack curated operation declarations:\n%s", strings.Join(missing, "\n"))
	}
}

func TestMountedPageRouteKeepsTemplateInventoryAndConcretePageAudience(t *testing.T) {
	registry := &routeRegistry{apiBasePath: "/api/v1", adminPath: "administration"}
	root := chi.NewRouter()
	router := newRouteRecorder(root, registry, "")
	registry.Mount(router, swagger.Route{
		Method: http.MethodGet, Kind: "page", Path: "/server/{adminPath}/url",
		RuntimePath: "/server/administration/url", Summary: "Read URL detection settings",
		Auth: "operator", OperatorOnly: true,
	}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))

	route, ok := registry.Match(http.MethodGet, "/server/administration/url")
	if !ok || route.Path != "/server/{adminPath}/url" || route.RuntimePath != "/server/administration/url" {
		t.Fatalf("page route declaration = %#v, matched=%t", route, ok)
	}
	pages := registry.Pages()
	if len(pages) != 1 || pages[0].Path != "/server/administration/url" || pages[0].Audience != "admin" {
		t.Fatalf("registered pages = %#v; want the concrete administrator page", pages)
	}
	for path, audience := range map[string]string{
		"/server/{adminPath}/setup": "public",
		"/server/{adminPath}/url":   "admin",
	} {
		if got := pageAudience(path, "administration"); got != audience {
			t.Errorf("pageAudience(%q) = %q, want %q", path, got, audience)
		}
	}
	response := httptest.NewRecorder()
	root.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/server/administration/url", nil))
	if response.Code != http.StatusNoContent {
		t.Fatalf("concrete page route returned %d, want %d", response.Code, http.StatusNoContent)
	}
}

func TestMountedGeoIPPageRoutesKeepDeclarationsAndPageInventory(t *testing.T) {
	registry := &routeRegistry{apiBasePath: "/api/v1", adminPath: "administration"}
	root := chi.NewRouter()
	router := newRouteRecorder(root, registry, "")
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	routes := []swagger.Route{
		{Method: http.MethodGet, Kind: "page", Path: "/server/{adminPath}/network/geoip", RuntimePath: "/server/administration/network/geoip", Summary: "View GeoIP settings and database status", Auth: "operator", OperatorOnly: true},
		{Method: http.MethodPost, Kind: "page", Path: "/server/{adminPath}/network/geoip", RuntimePath: "/server/administration/network/geoip", Summary: "Update GeoIP settings", Auth: "operator", OperatorOnly: true, Listed: false},
		{Method: http.MethodPost, Kind: "page", Path: "/server/{adminPath}/network/geoip/update", RuntimePath: "/server/administration/network/geoip/update", Summary: "Update GeoIP databases", Auth: "operator", OperatorOnly: true, Listed: false},
	}
	for _, route := range routes {
		registry.Mount(router, route, handler)
	}

	for _, want := range routes {
		registered, ok := registry.Match(want.Method, want.RuntimePath)
		if !ok || registered.Path != want.Path || registered.Summary != want.Summary || registered.Auth != want.Auth || !registered.OperatorOnly {
			t.Errorf("route %s %s did not retain its declaration: %#v, matched=%t", want.Method, want.RuntimePath, registered, ok)
		}
		response := httptest.NewRecorder()
		root.ServeHTTP(response, httptest.NewRequest(want.Method, want.RuntimePath, nil))
		if response.Code != http.StatusNoContent {
			t.Errorf("route %s %s returned %d, want %d", want.Method, want.RuntimePath, response.Code, http.StatusNoContent)
		}
	}
	pages := registry.Pages()
	if len(pages) != 1 || pages[0].Path != "/server/administration/network/geoip" || pages[0].Audience != "admin" {
		t.Fatalf("registered pages = %#v; want only the concrete GeoIP page", pages)
	}
}

func TestMountedAdminAgentEnrollmentRoutesKeepDeclarationsAndPageInventory(t *testing.T) {
	registry := &routeRegistry{apiBasePath: "/api/v1", adminPath: "administration"}
	root := chi.NewRouter()
	router := newRouteRecorder(root, registry, "")
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	routes := []swagger.Route{
		{Method: http.MethodGet, Kind: "page", Path: "/server/{adminPath}/agents/add", RuntimePath: "/server/administration/agents/add", Summary: "Render the administrator's agent enrollment form", Auth: "operator", OperatorOnly: true},
		{Method: http.MethodPost, Kind: "page", Path: "/server/{adminPath}/agents/add", RuntimePath: "/server/administration/agents/add", Summary: "Enroll an agent from the administrator interface", Auth: "operator", OperatorOnly: true, Listed: false},
	}
	for _, route := range routes {
		registry.Mount(router, route, handler)
	}

	for _, want := range routes {
		registered, ok := registry.Match(want.Method, want.RuntimePath)
		if !ok || registered.Path != want.Path || registered.Summary != want.Summary || registered.Auth != want.Auth || !registered.OperatorOnly {
			t.Errorf("route %s %s did not retain its declaration: %#v, matched=%t", want.Method, want.RuntimePath, registered, ok)
		}
		response := httptest.NewRecorder()
		root.ServeHTTP(response, httptest.NewRequest(want.Method, want.RuntimePath, nil))
		if response.Code != http.StatusNoContent {
			t.Errorf("route %s %s returned %d, want %d", want.Method, want.RuntimePath, response.Code, http.StatusNoContent)
		}
	}
	pages := registry.Pages()
	if len(pages) != 1 || pages[0].Path != "/server/administration/agents/add" || pages[0].Audience != "admin" {
		t.Fatalf("registered pages = %#v; want only the concrete administrator enrollment page", pages)
	}
}

func TestMountedContactRoutesKeepDeclarationsAndPageInventory(t *testing.T) {
	registry := &routeRegistry{apiBasePath: "/api/v1"}
	root := chi.NewRouter()
	pageRouter := newRouteRecorder(root, registry, "")
	pageHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	registry.Mount(pageRouter, swagger.Route{
		Method: http.MethodGet, Kind: "page", Path: "/server/contact",
		OperationID: "getContactPage", Summary: "Render the contact form", Auth: "none",
	}, pageHandler)
	registry.Mount(pageRouter, swagger.Route{
		Method: http.MethodPost, Kind: "page", Path: "/server/contact",
		OperationID: "submitContactPage", Summary: "Submit the contact form", Auth: "none", Listed: false,
	}, pageHandler)
	root.Route("/api/v1", func(api chi.Router) {
		router := newRouteRecorder(api, registry, "/api/v1")
		apiHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
		registry.MountOperationID(router, "getContactFormDescription", apiHandler)
		registry.MountOperationID(router, "submitContactForm", apiHandler)
	})

	for _, route := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/server/contact"},
		{http.MethodPost, "/server/contact"},
		{http.MethodGet, "/api/v1/server/contact"},
		{http.MethodPost, "/api/v1/server/contact"},
	} {
		registered, ok := registry.Match(route.method, route.path)
		if !ok {
			t.Errorf("route %s %s is not registered", route.method, route.path)
		} else if registered.Auth != "none" || registered.OperationID == "" {
			t.Errorf("route %s %s declaration = %#v", route.method, route.path, registered)
		}
		response := httptest.NewRecorder()
		root.ServeHTTP(response, httptest.NewRequest(route.method, route.path, nil))
		if response.Code != http.StatusNoContent {
			t.Errorf("route %s %s returned %d, want %d", route.method, route.path, response.Code, http.StatusNoContent)
		}
	}

	pages := registry.Pages()
	if len(pages) != 1 || pages[0].Path != "/server/contact" || pages[0].Audience != "public" {
		t.Fatalf("registered pages = %#v; want only the public contact form page", pages)
	}
}

func TestMountedGraphQLRoutesKeepDeclarationsAndDispatch(t *testing.T) {
	registry := &routeRegistry{apiBasePath: "/api/v1"}
	root := chi.NewRouter()
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	rootRouter := newRouteRecorder(root, registry, "")
	registry.MountOperationID(rootRouter, "executeGraphQLAlias", handler)
	registry.MountOperationID(rootRouter, "executeGraphQLQueryAlias", handler)
	root.Route("/api/v1", func(api chi.Router) {
		router := newRouteRecorder(api, registry, "/api/v1")
		registry.MountOperationID(router, "executeGraphQL", handler)
		registry.MountOperationID(router, "executeGraphQLQuery", handler)
	})

	for _, route := range []struct {
		method    string
		path      string
		operation string
	}{
		{http.MethodPost, "/api/v1/server/graphql", "executeGraphQL"},
		{http.MethodGet, "/api/v1/server/graphql", "executeGraphQLQuery"},
		{http.MethodPost, "/api/graphql", "executeGraphQLAlias"},
		{http.MethodGet, "/api/graphql", "executeGraphQLQueryAlias"},
	} {
		registered, ok := registry.Match(route.method, route.path)
		if !ok || registered.OperationID != route.operation || registered.Auth != "none" || !registered.MCPExcluded {
			t.Errorf("route %s %s declaration = %#v, matched=%t", route.method, route.path, registered, ok)
		}
		response := httptest.NewRecorder()
		root.ServeHTTP(response, httptest.NewRequest(route.method, route.path, nil))
		if response.Code != http.StatusNoContent {
			t.Errorf("route %s %s returned %d, want %d", route.method, route.path, response.Code, http.StatusNoContent)
		}
	}
}

func TestMountedMPCRoutesKeepDeclarationsAndDispatch(t *testing.T) {
	registry := &routeRegistry{apiBasePath: "/api/v1"}
	root := chi.NewRouter()
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	rootRouter := newRouteRecorder(root, registry, "")
	registry.MountOperationID(rootRouter, "mcpEndpointAlias", handler)
	registry.MountOperationID(rootRouter, "mcpEndpointRootAlias", handler)
	root.Route("/api/v1", func(api chi.Router) {
		router := newRouteRecorder(api, registry, "/api/v1")
		registry.MountOperationID(router, "mcpEndpoint", handler)
	})

	for _, route := range []struct {
		path      string
		operation string
	}{
		{"/api/v1/server/mcp", "mcpEndpoint"},
		{"/api/mcp", "mcpEndpointAlias"},
		{"/mcp", "mcpEndpointRootAlias"},
	} {
		registered, ok := registry.Match(http.MethodPost, route.path)
		if !ok || registered.OperationID != route.operation || registered.Auth != "token" || !registered.MCPExcluded {
			t.Errorf("route POST %s declaration = %#v, matched=%t", route.path, registered, ok)
		}
		response := httptest.NewRecorder()
		root.ServeHTTP(response, httptest.NewRequest(http.MethodPost, route.path, nil))
		if response.Code != http.StatusNoContent {
			t.Errorf("route POST %s returned %d, want %d", route.path, response.Code, http.StatusNoContent)
		}
	}
}

func TestMountedInternalRouteKeepsDeclarationAndStaysOutOfPublicInventories(t *testing.T) {
	registry := &routeRegistry{apiBasePath: "/api/v1", adminPath: "administration"}
	root := chi.NewRouter()
	router := newRouteRecorder(root, registry, "")
	declaration := swagger.Route{
		Method: http.MethodGet, Kind: "internal", Internal: true,
		Path: "/api/v1/server/metrics", RuntimePath: "/api/v1/server/metrics",
		Summary: "Internal metrics scrape", Auth: "service", Listed: false,
	}
	registry.Mount(router, declaration, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))

	registered, ok := registry.Match(http.MethodGet, "/api/v1/server/metrics")
	if !ok || registered.Kind != "internal" || !registered.Internal || registered.Summary != declaration.Summary || registered.Auth != declaration.Auth {
		t.Fatalf("mounted internal route did not retain its declaration: %#v, %t", registered, ok)
	}
	if routes := registry.OpenAPIRoutes(); len(routes) != 0 {
		t.Fatalf("internal route appeared in OpenAPI inventory: %#v", routes)
	}
	if pages := registry.Pages(); len(pages) != 0 {
		t.Fatalf("internal route appeared in rendered-page inventory: %#v", pages)
	}
	response := httptest.NewRecorder()
	root.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/server/metrics", nil))
	if response.Code != http.StatusNoContent {
		t.Fatalf("mounted internal route status = %d, want %d", response.Code, http.StatusNoContent)
	}
}

func TestRouteRegistryMountsDiscoveryAndHealthByOperationID(t *testing.T) {
	registry := &routeRegistry{apiBasePath: "/api/v1"}
	root := chi.NewRouter()
	rootRecorder := newRouteRecorder(root, registry, "")
	handler := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }
	registry.MountOperationID(rootRecorder, "getHealthAlias", handler)
	root.Route("/api/v1", func(api chi.Router) {
		router := newRouteRecorder(api, registry, "/api/v1")
		registry.MountOperationID(router, "getAPIRoot", handler)
		registry.MountOperationID(router, "getHealth", handler)
		registry.MountOperationID(router, "getHealthJSON", handler)
		registry.MountOperationID(router, "getHealthText", handler)
	})

	for _, path := range []string{"/api/healthz", "/api/v1/", "/api/v1/server/healthz", "/api/v1/server/healthz.json", "/api/v1/server/healthz.txt"} {
		response := httptest.NewRecorder()
		root.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		if response.Code != http.StatusNoContent {
			t.Errorf("GET %s status = %d, want %d", path, response.Code, http.StatusNoContent)
		}
	}
	registered := registry.OpenAPIRoutes()
	want := map[string]struct {
		operationID      string
		response         any
		graphqlExclusion string
	}{
		"GET /api/healthz":         {operationID: "getHealthAlias", response: model.HealthResponse{}, graphqlExclusion: "Health alias"},
		"GET /":                    {operationID: "getAPIRoot", response: model.APIDiscoveryEnvelope{}},
		"GET /server/healthz":      {operationID: "getHealth", response: model.HealthResponse{}, graphqlExclusion: "Health alias"},
		"GET /server/healthz.json": {operationID: "getHealthJSON", graphqlExclusion: "Health alias"},
		"GET /server/healthz.txt":  {operationID: "getHealthText", graphqlExclusion: "Health alias"},
	}
	for _, route := range registered {
		key := route.Method + " " + route.Path
		expected, ok := want[key]
		if !ok {
			continue
		}
		delete(want, key)
		if route.OperationID != expected.operationID || route.Auth != "none" || route.GraphQLExcluded != expected.graphqlExclusion || route.MCPExcluded {
			t.Errorf("%s registry metadata operation=%q auth=%q graphql_exclusion=%q want=%q mcp_excluded=%t", key, route.OperationID, route.Auth, route.GraphQLExcluded, expected.graphqlExclusion, route.MCPExcluded)
		}
		if expected.response != nil && reflect.TypeOf(route.Response) != reflect.TypeOf(expected.response) {
			t.Errorf("%s response model = %T, want %T", key, route.Response, expected.response)
		}
	}
	if len(want) != 0 {
		t.Errorf("operation-declared routes missing from OpenAPI inventory: %#v", want)
	}
}

func TestOverlayRoutesMountTheirCuratedOperationContractsOnce(t *testing.T) {
	registry := &routeRegistry{apiBasePath: "/api/v1", adminPath: "administration"}
	root := chi.NewRouter()
	root.Route("/api/v1", func(api chi.Router) {
		router := newRouteRecorder(api, registry, "/api/v1")
		for _, route := range []struct {
			method string
			path   string
		}{
			{http.MethodGet, "/server/administration/network/tor"},
			{http.MethodPatch, "/server/administration/network/tor"},
			{http.MethodPost, "/server/administration/network/tor/validate"},
			{http.MethodPost, "/server/administration/network/tor/regenerate"},
			{http.MethodPost, "/server/administration/network/tor/restart"},
			{http.MethodGet, "/server/administration/network/tor/vanity"},
			{http.MethodPost, "/server/administration/network/tor/vanity"},
			{http.MethodDelete, "/server/administration/network/tor/vanity"},
			{http.MethodPost, "/server/administration/network/tor/vanity/apply"},
			{http.MethodPost, "/server/administration/network/tor/import"},
			{http.MethodGet, "/server/administration/network/i2p"},
			{http.MethodPatch, "/server/administration/network/i2p"},
			{http.MethodPost, "/server/administration/network/i2p/validate"},
			{http.MethodPost, "/server/administration/network/i2p/regenerate"},
			{http.MethodPost, "/server/administration/network/i2p/restart"},
		} {
			registry.MountOperation(router, route.method, route.path, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			})
		}
	})

	want := map[string]string{
		"GET /api/v1/server/{adminPath}/network/tor":               "getTorStatus",
		"PATCH /api/v1/server/{adminPath}/network/tor":             "updateTorSettings",
		"POST /api/v1/server/{adminPath}/network/tor/validate":     "validateTorSettings",
		"POST /api/v1/server/{adminPath}/network/tor/regenerate":   "regenerateTorAddress",
		"POST /api/v1/server/{adminPath}/network/tor/restart":      "restartTor",
		"GET /api/v1/server/{adminPath}/network/tor/vanity":        "getTorVanityStatus",
		"POST /api/v1/server/{adminPath}/network/tor/vanity":       "startTorVanityGeneration",
		"DELETE /api/v1/server/{adminPath}/network/tor/vanity":     "cancelTorVanityGeneration",
		"POST /api/v1/server/{adminPath}/network/tor/vanity/apply": "applyTorVanityAddress",
		"POST /api/v1/server/{adminPath}/network/tor/import":       "importTorKeys",
		"GET /api/v1/server/{adminPath}/network/i2p":               "getI2PStatus",
		"PATCH /api/v1/server/{adminPath}/network/i2p":             "updateI2PSettings",
		"POST /api/v1/server/{adminPath}/network/i2p/validate":     "validateI2PSettings",
		"POST /api/v1/server/{adminPath}/network/i2p/regenerate":   "regenerateI2PAddress",
		"POST /api/v1/server/{adminPath}/network/i2p/restart":      "restartI2PProvider",
	}
	seen := make(map[string]bool)
	for _, route := range registry.routes {
		key := route.Method + " " + route.Path
		expectedID, mounted := want[key]
		if !mounted {
			continue
		}
		if seen[key] {
			t.Errorf("duplicate overlay API registration %s", key)
		}
		seen[key] = true
		if route.OperationID != expectedID || route.Auth != "operator" || !route.OperatorOnly || route.Listed {
			t.Errorf("%s metadata = operation:%q auth:%q operator_only:%t listed:%t", key, route.OperationID, route.Auth, route.OperatorOnly, route.Listed)
		}
		if route.RuntimePath == "" || !strings.Contains(route.RuntimePath, "/server/administration/") {
			t.Errorf("%s did not retain its concrete runtime path: %q", key, route.RuntimePath)
		}
		response := httptest.NewRecorder()
		root.ServeHTTP(response, httptest.NewRequest(route.Method, "/api/v1"+route.RuntimePath, nil))
		if response.Code != http.StatusNoContent {
			t.Errorf("mounted %s returned %d, want %d", key, response.Code, http.StatusNoContent)
		}
		delete(want, key)
	}
	if len(want) != 0 {
		t.Errorf("overlay API routes missing from registry: %#v", want)
	}
	openAPIRoutes := registry.OpenAPIRoutes()
	canonical := make(map[string]bool, len(openAPIRoutes))
	for _, route := range openAPIRoutes {
		canonical[route.Method+" "+route.Path] = true
	}
	for _, key := range []string{
		"GET /server/{adminPath}/network/tor",
		"PATCH /server/{adminPath}/network/tor",
		"GET /server/{adminPath}/network/i2p",
	} {
		if !canonical[key] {
			t.Errorf("canonical OpenAPI route %s is missing", key)
		}
	}
}

func TestRouteConditionEnabledTracksProviderFamilyAndProvider(t *testing.T) {
	cfg := config.Default()
	cfg.Server.Auth.OIDC.Enabled = true
	cfg.Server.Auth.OIDC.Providers = []config.OIDCProviderConfig{{Name: "active", Enabled: true}, {Name: "inactive"}}
	cfg.Server.Auth.LDAP.Providers = []config.LDAPProviderConfig{{Name: "inactive", Enabled: true}}
	server := &Server{Config: cfg}
	cases := []struct {
		condition string
		want      bool
	}{
		{"OIDC provider {provider} enabled", true},
		{"OIDC provider active enabled", true},
		{"OIDC provider inactive enabled", false},
		{"at least one LDAP provider is enabled", false},
		{"any OIDC, LDAP or SAML provider is enabled", true},
		{"server.reports.enabled", true},
	}
	for _, test := range cases {
		if got := server.routeConditionEnabled(test.condition); got != test.want {
			t.Errorf("routeConditionEnabled(%q) = %t, want %t", test.condition, got, test.want)
		}
	}
}

func TestRouteKindKeepsMetricsInternalAcrossAliases(t *testing.T) {
	for _, path := range []string{"/metrics", "/api/metrics", "/api/v1/server/metrics", "/api/v1/server/metrics/prometheus"} {
		if got := routeKind(path, false); got != "internal" {
			t.Errorf("routeKind(%q) = %q, want internal", path, got)
		}
	}
}

func TestRouteRegistryKeepsOIDCBackchannelLogoutInOpenAPI(t *testing.T) {
	registry := &routeRegistry{adminPath: "administration"}
	root := chi.NewRouter()
	router := newRouteRecorder(root, registry, "")
	router.Post("/server/auth/oidc/{provider}/backchannel-logout", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})

	registered, ok := registry.Match(http.MethodPost, "/server/auth/oidc/acme/backchannel-logout")
	if !ok || registered.Kind != "api" || registered.Auth != "signed" {
		t.Fatalf("back-channel route = %#v, %t; want signed API route", registered, ok)
	}
	if auth := routeAuthentication("/server/auth/oidc/{provider}/backchannel-logout", http.MethodPost, "administration"); auth != "signed" {
		t.Fatalf("back-channel fallback auth = %q, want signed", auth)
	}
	content, contentOK := registered.RequestBody["content"].(map[string]any)
	if !contentOK || content["application/x-www-form-urlencoded"] == nil {
		t.Fatalf("back-channel request body = %#v; want form-encoded logout_token", registered.RequestBody)
	}
	if !routeInventoryContains(registry.OpenAPIRoutes(), http.MethodPost, "/server/auth/oidc/{provider}/backchannel-logout") {
		t.Fatal("OIDC back-channel logout is missing from the runtime OpenAPI route inventory")
	}
	if routeInventoryContains(registry.OpenAPIRoutesWhen(func(string) bool { return false }), http.MethodPost, "/server/auth/oidc/{provider}/backchannel-logout") {
		t.Fatal("disabled OIDC back-channel logout remained in runtime OpenAPI")
	}
	if !routeInventoryContains(registry.OpenAPIRoutesWhen(func(condition string) bool { return condition == "provider.backchannel_logout == true" }), http.MethodPost, "/server/auth/oidc/{provider}/backchannel-logout") {
		t.Fatal("enabled OIDC back-channel logout is missing from runtime OpenAPI")
	}
}

func routeInventoryContains(routes []swagger.Route, method, path string) bool {
	for _, route := range routes {
		if route.Method == method && route.Path == path {
			return true
		}
	}
	return false
}

func TestAdminMetricsSettingsRoutesAreNotInternalScrapes(t *testing.T) {
	for _, path := range []string{"/server/administration/metrics", "/api/v1/server/administration/metrics"} {
		if got := routeKind(path, false); got == "internal" {
			t.Errorf("routeKind(%q) = internal, want page or API", path)
		}
		if isMetricsScrapeRoute(path) {
			t.Errorf("isMetricsScrapeRoute(%q) = true, want false", path)
		}
	}
}

func TestProviderRouteConditionsCoverBrowserAndAPIEndpoints(t *testing.T) {
	cases := []struct {
		path, want string
	}{
		{"/api/v1/server/auth/oidc/{provider}", "OIDC provider {provider} enabled"},
		{"/api/v1/server/auth/oidc/{provider}/callback", "OIDC provider {provider} enabled"},
		{"/server/auth/oidc/{provider}/callback", "OIDC provider {provider} enabled"},
		{"/api/v1/server/auth/ldap", "at least one LDAP provider is enabled"},
		{"/server/auth/ldap", "at least one LDAP provider is enabled"},
		{"/api/v1/server/auth/ldap/{provider}", "LDAP provider {provider} enabled"},
		{"/server/auth/ldap/{provider}", "LDAP provider {provider} enabled"},
		{"/api/v1/server/auth/ldap/{provider}/exchange", "LDAP provider {provider} enabled"},
		{"/api/v1/server/auth/saml", "at least one SAML provider is enabled"},
		{"/api/v1/server/auth/saml/{provider}", "SAML provider {provider} enabled"},
		{"/server/auth/saml/{provider}/acs", "SAML provider {provider} enabled"},
		{"/server/auth/saml/{provider}/slo/callback", "SAML provider {provider} enabled"},
		{"/server/auth/external/username", "any OIDC, LDAP or SAML provider is enabled"},
		{"/api/v1/server/auth/external/username", "any OIDC, LDAP or SAML provider is enabled"},
	}
	for _, test := range cases {
		route := routeRecord(http.MethodGet, test.path, "/api/v1", "administration", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		if route.MountedWhen != test.want {
			t.Errorf("route %s mount condition = %q, want %q", test.path, route.MountedWhen, test.want)
		}
	}
}

func TestProviderMountConditionsFilterOpenAPIAndPageInventories(t *testing.T) {
	registry := &routeRegistry{apiBasePath: "/api/v1", adminPath: "administration"}
	for _, route := range []swagger.Route{
		routeRecord(http.MethodGet, "/api/v1/server/auth/oidc/{provider}", "/api/v1", "administration", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})),
		routeRecord(http.MethodGet, "/api/v1/server/auth/ldap", "/api/v1", "administration", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})),
		routeRecord(http.MethodPost, "/api/v1/server/auth/saml/{provider}/exchange", "/api/v1", "administration", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})),
		routeRecord(http.MethodGet, "/server/auth/ldap/{provider}", "/api/v1", "administration", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})),
		routeRecord(http.MethodGet, "/server/auth/external/username", "/api/v1", "administration", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})),
	} {
		registry.Add(route)
	}

	if got := registry.OpenAPIRoutesWhen(func(string) bool { return false }); len(got) != 0 {
		t.Fatalf("disabled provider OpenAPI routes = %d, want 0", len(got))
	}
	enabledAPI := registry.OpenAPIRoutesWhen(func(condition string) bool {
		return condition == "OIDC provider {provider} enabled"
	})
	if len(enabledAPI) != 1 || enabledAPI[0].MountedWhen != "OIDC provider {provider} enabled" {
		t.Fatalf("filtered provider OpenAPI routes = %#v", enabledAPI)
	}
	if got := registry.PagesWhen(func(string) bool { return false }); len(got) != 0 {
		t.Fatalf("disabled provider pages = %#v, want none", got)
	}
	enabledPages := registry.PagesWhen(func(condition string) bool {
		return condition == "any OIDC, LDAP or SAML provider is enabled"
	})
	if len(enabledPages) != 1 || enabledPages[0].Path != "/server/auth/external/username" {
		t.Fatalf("filtered provider pages = %#v", enabledPages)
	}
}

func TestRouteRecordUsesCuratedOperationMetadata(t *testing.T) {
	route := routeRecord(http.MethodGet, "/api/v1/speed-tests", "/api/v1", "administration", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	if route.Kind != "api" || route.Internal {
		t.Fatalf("API route classification = kind:%q internal:%t", route.Kind, route.Internal)
	}
	if route.OperationID != "listSpeedTests" || route.Summary != "List speed tests" {
		t.Fatalf("route metadata = operation %q, summary %q", route.OperationID, route.Summary)
	}
	if route.Auth != "owner" || !route.Listed {
		t.Fatalf("route visibility/authentication = listed:%t auth:%q", route.Listed, route.Auth)
	}
	if _, ok := route.Response.(model.SpeedTestHistoryEnvelope); !ok {
		t.Fatalf("curated response model = %T, want model.SpeedTestHistoryEnvelope", route.Response)
	}
	if route.Message == "" {
		t.Fatal("curated route message is missing")
	}
}

func TestRouteRecordCarriesTypedUserRequestAndResponseModels(t *testing.T) {
	route := routeRecord(http.MethodPatch, "/api/v1/users", "/api/v1", "administration", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	if _, ok := route.Request.(model.UserProfilePatchRequest); !ok {
		t.Fatalf("curated request model = %T, want model.UserProfilePatchRequest", route.Request)
	}
	if _, ok := route.Response.(model.UserProfileEnvelope); !ok {
		t.Fatalf("curated response model = %T, want model.UserProfileEnvelope", route.Response)
	}
	device := routeRecord(http.MethodPost, "/api/v1/users/devices", "/api/v1", "administration", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	if _, ok := device.Request.(model.CreateUserDeviceRequest); !ok {
		t.Fatalf("device request model = %T, want model.CreateUserDeviceRequest", device.Request)
	}
	if _, ok := device.Response.(model.CreateUserDeviceEnvelope); !ok {
		t.Fatalf("device response model = %T, want model.CreateUserDeviceEnvelope", device.Response)
	}
	token := routeRecord(http.MethodGet, "/api/v1/users/tokens/example", "/api/v1", "administration", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	if _, ok := token.Response.(model.UserTokenEnvelope); !ok || !token.MCPExcluded || token.Auth != "owner" {
		t.Fatalf("token detail metadata = response:%T auth:%q MCPExcluded:%t", token.Response, token.Auth, token.MCPExcluded)
	}
}

func TestRouteRecordClassifiesInternalAndPageRoutes(t *testing.T) {
	internal := routeRecord(http.MethodGet, "/debug/components", "/api/v1", "administration", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	if internal.Kind != "internal" || !internal.Internal {
		t.Fatalf("internal route classification = kind:%q internal:%t", internal.Kind, internal.Internal)
	}
	page := routeRecord(http.MethodGet, "/server/about", "/api/v1", "administration", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	if page.Kind != "page" || page.Internal {
		t.Fatalf("page route classification = kind:%q internal:%t", page.Kind, page.Internal)
	}
}

func TestRouteRecordUsesAdminTemplateMetadata(t *testing.T) {
	route := routeRecord(http.MethodGet, "/api/v1/server/console/settings", "/api/v1", "console", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	if route.OperationID != "getServerSettings" || route.Summary != "Read server settings" {
		t.Fatalf("admin route metadata = operation %q, summary %q", route.OperationID, route.Summary)
	}
	if route.Auth != "operator" || route.Listed {
		t.Fatalf("admin route visibility/authentication = listed:%t auth:%q", route.Listed, route.Auth)
	}
}

func TestRouteRecordUsesCuratedBinaryContract(t *testing.T) {
	route := routeRecord(http.MethodGet, "/api/v1/speed-tests/example/download", "/api/v1", "administration", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	if route.Binary != "application/octet-stream" || route.ResponseContentType != "application/octet-stream" {
		t.Fatalf("binary route metadata = binary:%q content-type:%q", route.Binary, route.ResponseContentType)
	}
}

func TestRouteRecordUsesOperationSpecificTextMessages(t *testing.T) {
	create := routeRecord(http.MethodPost, "/api/v1/users/devices", "/api/v1", "administration", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	if create.Message != "Device created" {
		t.Fatalf("create message = %q, want Device created", create.Message)
	}
	login := routeRecord(http.MethodPost, "/api/v1/server/auth/login", "/api/v1", "administration", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	if login.Message != "OK" {
		t.Fatalf("login message = %q, want OK", login.Message)
	}
}

func TestRouteRegistryMatchesConfiguredAPIVersionAgainstInternalRoutes(t *testing.T) {
	registry := &routeRegistry{apiBasePath: "/api/v2", adminPath: "control"}
	route := swagger.Route{Method: http.MethodGet, Path: "/api/v1/server/control/status", Methods: []string{http.MethodGet}}
	registry.Add(route)

	if got, ok := registry.Match(http.MethodGet, "/api/v2/server/control/status"); !ok || got.Path != route.Path {
		t.Fatalf("configured API path match = %#v, %t; want internal route %#v", got, ok, route)
	}
}

func TestRouteRegistryRejectsContradictoryRouteKind(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("route registry accepted an API path classified as a page")
		}
	}()
	(&routeRegistry{}).Add(swagger.Route{Method: http.MethodGet, Kind: "page", Path: "/api/v1/speed-tests"})
}

func TestRouteRegistryOpenAPIPathsDoNotLeakInternalAPIVersion(t *testing.T) {
	registry := &routeRegistry{apiBasePath: "/api/v2", adminPath: "control"}
	registry.Add(swagger.Route{Method: http.MethodGet, Path: "/api/v1/server/control/status", Methods: []string{http.MethodGet}})

	routes := registry.OpenAPIRoutes()
	if len(routes) != 1 {
		t.Fatalf("OpenAPI route count = %d, want 1", len(routes))
	}
	if routes[0].Path != "/server/control/status" {
		t.Fatalf("OpenAPI route path = %q, want versionless external path", routes[0].Path)
	}
	if routes[0].Path == "/api/v1/server/control/status" {
		t.Fatal("OpenAPI route leaked the internal API version")
	}
}

func TestRouteRecordUsesInternalPrefixWithConfiguredVersion(t *testing.T) {
	route := routeRecord(http.MethodGet, "/api/v1/server/control/status", "/api/v2", "control", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	if route.Path != "/api/v1/server/control/status" {
		t.Fatalf("route path = %q, want internal router path", route.Path)
	}
	if route.Auth != "operator" {
		t.Fatalf("route auth = %q, want operator", route.Auth)
	}
}
