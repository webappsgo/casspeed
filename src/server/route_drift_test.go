package server

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/graphql"
	"github.com/casapps/casspeed/src/mode"
	"github.com/go-chi/chi/v5"
)

type routeContract struct {
	Method       string
	Path         string
	Class        string
	Internal     bool
	Prefix       bool
	MountedWhen  string
	OptionalPart int
}

var (
	contractPath            = regexp.MustCompile("`(/[^`]+)`")
	scopedAgentPath         = regexp.MustCompile("`(\\{base\\}[^`]*)`")
	contractParameter       = regexp.MustCompile(`\{[^{}]+\}`)
	contractVersionedPath   = regexp.MustCompile(`^/api/v[0-9]+(?:/|$)`)
	contractMountedWhen     = regexp.MustCompile(`server\.[A-Za-z0-9_.-]+`)
	contractVersionedMethod = regexp.MustCompile(`^(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)$`)
)

func TestProjectAPIRoutesMatchRouterAndOpenAPI(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if _, filename, _, ok := runtime.Caller(0); ok {
		root = filepath.Clean(filepath.Join(filepath.Dir(filename), "..", ".."))
	}
	ai, err := os.ReadFile(filepath.Join(root, "AI.md"))
	if err != nil {
		t.Fatalf("read AI.md route contract: %v", err)
	}
	idea, err := os.ReadFile(filepath.Join(root, "IDEA.md"))
	if err != nil {
		t.Fatalf("read IDEA.md route inventory: %v", err)
	}
	projectName := projectNameFromIDEA(string(idea))
	if projectName == "" {
		t.Fatal("IDEA.md must declare project_name for template route expansion")
	}
	templateAI := strings.ReplaceAll(string(ai), "{project_name}", projectName)
	spec, err := os.ReadFile(filepath.Join(root, "SPEC.md"))
	if err != nil {
		t.Fatalf("read SPEC.md feature overrides: %v", err)
	}
	enabledParts := parseEnabledTemplateParts(string(spec))
	templateRoutes, templateInternalRoutes := parseTemplateRoutes(templateAI, enabledParts)
	addUpdatePageAPIRoutes(templateAI, templateRoutes)
	addURLDetectionPageAPIRoutes(templateAI, templateRoutes)
	pageInventoryRoutes, pageInventoryPages := parseTemplatePageInventory(templateAI, enabledParts)
	if !ideaDeclaresAgentComponent(string(idea)) {
		for key, route := range templateRoutes {
			if isAgentManagementPage(route.Path) {
				delete(templateRoutes, key)
			}
		}
		for key, route := range pageInventoryRoutes {
			if isAgentManagementPage(route.Path) {
				delete(pageInventoryRoutes, key)
				delete(pageInventoryPages, key)
			}
		}
	}
	for key, route := range pageInventoryRoutes {
		if route.Path == "/server/auth/logout" && templateRouteHasPath(templateRoutes, route.Path) && !routeSetContains(templateRoutes, route.Method, route.Path) {
			delete(pageInventoryPages, key)
			continue
		}
		if (strings.HasSuffix(route.Path, "/moderation/users/{}/enable") || strings.HasSuffix(route.Path, "/moderation/users/{}/disable")) && templateRouteHasNonPageMethod(templateRoutes, route.Path) {
			delete(pageInventoryPages, key)
			continue
		}
		templateRoutes[key] = route
	}
	addImplicitHeadRoutes(templateRoutes)
	addImplicitHeadRoutes(templateInternalRoutes)
	projectRoutes, foundProjectInventory := parseIdeaAPIRoutes(string(idea))
	if !foundProjectInventory {
		t.Fatal("IDEA.md must contain a ### API routes subsection; route drift test cannot pass vacuously")
	}
	s := newRouteDriftServer(t)
	routerRoutes := make(map[string]routeContract)
	pageRouterRoutes := make(map[string]routeContract)
	internalRouterRoutes := make(map[string]routeContract)
	if err := chi.Walk(s.Router, func(method, path string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		base := s.Config.APIBasePath()
		relative := path
		if path == base {
			relative = "/"
		} else if strings.HasPrefix(path, base+"/") {
			relative = strings.TrimPrefix(path, base)
		}
		methods := []string{strings.ToUpper(method)}
		if method == "*" {
			switch relative {
			case "/server/contact", "/server/graphql", "/api/graphql":
				methods = []string{http.MethodGet, http.MethodPost}
			case "/server/mcp", "/mcp", "/api/mcp":
				methods = []string{http.MethodPost}
			default:
				return nil
			}
		}
		for _, routeMethod := range methods {
			if !isContractHTTPMethod(routeMethod) || routeMethod == http.MethodOptions {
				continue
			}
			route := routeContract{Method: routeMethod, Path: canonicalContractPath(relative)}
			key := contractKey(route.Method, route.Path)
			if isInternalContractPath(route.Path) {
				route.Class = "INTERNAL"
				internalRouterRoutes[key] = route
				continue
			}
			if strings.HasPrefix(path, "/api/") || path == "/mcp" || route.Path == "/server/auth/oidc/{}/backchannel-logout" {
				route.Class = "API"
				routerRoutes[key] = route
			} else {
				route.Class = "PAGE"
				pageRouterRoutes[key] = route
			}
		}
		if strings.EqualFold(method, http.MethodGet) {
			route := routeContract{Method: http.MethodHead, Path: canonicalContractPath(relative)}
			key := contractKey(route.Method, route.Path)
			if isInternalContractPath(route.Path) {
				route.Class = "INTERNAL"
				internalRouterRoutes[key] = route
			} else if strings.HasPrefix(path, "/api/") || path == "/mcp" {
				route.Class = "API"
				routerRoutes[key] = route
			} else {
				route.Class = "PAGE"
				pageRouterRoutes[key] = route
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("walk registered API routes: %v", err)
	}

	openAPIResponse := httptest.NewRecorder()
	s.handleSwaggerSpec(openAPIResponse, httptest.NewRequest(http.MethodGet, "http://casspeed.example/api/v1/server/swagger", nil))
	if openAPIResponse.Code != http.StatusOK {
		t.Fatalf("generated OpenAPI response = %d", openAPIResponse.Code)
	}
	var document struct {
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(openAPIResponse.Body.Bytes(), &document); err != nil {
		t.Fatalf("decode generated OpenAPI: %v", err)
	}
	openAPIRoutes := make(map[string]routeContract)
	for path, methods := range document.Paths {
		for method := range methods {
			upper := strings.ToUpper(method)
			if !isContractHTTPMethod(upper) {
				continue
			}
			if upper == http.MethodOptions {
				continue
			}
			route := routeContract{Method: upper, Path: canonicalContractPath(path)}
			route.Path = strings.Replace(route.Path, "/server/{}/", "/server/administration/", 1)
			openAPIRoutes[contractKey(route.Method, route.Path)] = route
		}
	}
	for key, route := range openAPIRoutes {
		if route.Method == http.MethodGet {
			head := route
			head.Method = http.MethodHead
			openAPIRoutes[contractKey(head.Method, head.Path)] = head
		}
		_ = key
	}
	assertRouteSetEqual(t, "OpenAPI", routerRoutes, openAPIRoutes)
	for key, route := range templateRoutes {
		if route.Prefix {
			continue
		}
		if !templateRouteMounted(route, s.Config, enabledParts) {
			continue
		}
		switch route.Class {
		case "API":
			if !routeSetContains(routerRoutes, route.Method, route.Path) {
				t.Errorf("router is missing AI.md template API route %s", key)
			}
			if !routeSetContains(openAPIRoutes, route.Method, route.Path) {
				t.Errorf("OpenAPI is missing AI.md template API route %s", key)
			}
		case "PAGE":
			if !routeSetContains(pageRouterRoutes, route.Method, route.Path) {
				t.Errorf("router is missing AI.md template PAGE route %s", key)
			}
		}
	}
	for _, prefixRoute := range templateRoutes {
		if !prefixRoute.Prefix {
			continue
		}
		prefix := strings.TrimSuffix(prefixRoute.Path, "*")
		registered := 0
		registeredRoutes := routerRoutes
		if prefixRoute.Class == "PAGE" {
			registeredRoutes = pageRouterRoutes
		}
		for routeKey, route := range registeredRoutes {
			if !strings.HasPrefix(route.Path, prefix) {
				continue
			}
			if route.Method == http.MethodPost && strings.HasSuffix(route.Path, "/logs/{}/clear") {
				continue
			}
			registered++
			if !routeSetContains(templateRoutes, route.Method, route.Path) {
				t.Errorf("AI.md prefix %s has unlisted router route %s", prefixRoute.Path, routeKey)
			}
		}
		if registered == 0 {
			t.Errorf("AI.md API prefix %s has no registered routes", prefixRoute.Path)
		}
	}
	logClearPath := "/server/" + configuredAdminPath(s.Config) + "/logs/{}/clear"
	if !routeSetContains(pageRouterRoutes, http.MethodPost, logClearPath) {
		t.Errorf("AI.md log viewer clear form route is missing: %s", logClearPath)
	}
	apiLogPath := "/server/" + configuredAdminPath(s.Config) + "/logs/{}"
	if !routeSetContains(openAPIRoutes, http.MethodDelete, apiLogPath) {
		t.Errorf("AI.md log clear API route is missing from OpenAPI: DELETE %s", apiLogPath)
	}
	if routeSetContains(openAPIRoutes, http.MethodPost, logClearPath) {
		t.Errorf("HTML log clear form route leaked into OpenAPI: POST %s", logClearPath)
	}
	for key, route := range templateInternalRoutes {
		if strings.HasPrefix(route.Path, "/debug/") && !s.Mode.IsDebugEnabled() {
			continue
		}
		if !templateRouteMounted(route, s.Config, enabledParts) {
			continue
		}
		if !routeSetContains(internalRouterRoutes, route.Method, route.Path) {
			t.Errorf("router is missing AI.md template INTERNAL route %s", key)
		}
		if _, found := openAPIRoutes[key]; found {
			t.Errorf("INTERNAL AI.md template route %s leaked into OpenAPI", key)
		}
	}
	for _, route := range projectRoutes {
		key := contractKey(route.Method, route.Path)
		if !routeSetContains(routerRoutes, route.Method, route.Path) {
			t.Errorf("router is missing IDEA.md project route %s", key)
		}
		if !routeSetContains(openAPIRoutes, route.Method, route.Path) {
			t.Errorf("OpenAPI is missing IDEA.md project route %s", key)
		}
	}
	projectPages := parseIdeaPageRoutes(string(idea))
	registeredPages := make(map[string]routeContract)
	for _, page := range s.PageRegistry() {
		key := contractKey(http.MethodGet, canonicalContractPath(page.Path))
		if _, found := pageRouterRoutes[key]; !found {
			t.Errorf("page registry route %s is missing from the router", key)
		}
		if page.Hub != "" {
			registeredPages[key] = routeContract{Method: http.MethodGet, Path: canonicalContractPath(page.Path), Class: "PAGE"}
		}
	}
	aiPageRegistry := make(map[string]routeContract)
	for key, route := range templateRoutes {
		if route.Class != "PAGE" || route.Prefix || route.Method != http.MethodGet {
			continue
		}
		if !templateRouteMounted(route, s.Config, enabledParts) || !routeRendersPage(route.Path) {
			continue
		}
		if strings.HasPrefix(route.Path, "/server/preferences/") || strings.HasPrefix(route.Path, "/server/help/") {
			aiPageRegistry[key] = route
		}
	}
	for key, route := range pageInventoryPages {
		if templateRouteMounted(route, s.Config, enabledParts) && (strings.HasPrefix(route.Path, "/server/preferences/") || strings.HasPrefix(route.Path, "/server/help/")) {
			aiPageRegistry[key] = route
		}
	}
	for _, route := range projectPages {
		if strings.HasPrefix(route.Path, "/server/preferences/") || strings.HasPrefix(route.Path, "/server/help/") {
			aiPageRegistry[contractKey(route.Method, route.Path)] = route
		}
	}
	assertRouteSetEqual(t, "PageRegistry", aiPageRegistry, registeredPages)
	registeredHubPages := make(map[string]struct{})
	for _, page := range s.PageRegistry() {
		if page.Hub != "" {
			registeredHubPages[contractKey(http.MethodGet, canonicalContractPath(page.Path))] = struct{}{}
		}
	}
	for key, route := range templateRoutes {
		if route.Class != "PAGE" || route.Prefix || route.Method != http.MethodGet {
			continue
		}
		if route.Path == "/server/preferences" || route.Path == "/server/help" || route.Path == "/server/preferences/sync/import" {
			continue
		}
		if strings.HasPrefix(route.Path, "/server/preferences/") || strings.HasPrefix(route.Path, "/server/help/") {
			if _, found := registeredHubPages[key]; !found {
				t.Errorf("AI.md hub page route %s is missing from the page registry", key)
			}
		}
	}
	for _, servicePath := range []string{"/server/metrics", "/server/metrics/{}"} {
		if _, found := internalRouterRoutes[contractKey(http.MethodGet, servicePath)]; !found {
			t.Errorf("internal metrics route GET %s is missing from router", servicePath)
		}
		if _, found := openAPIRoutes[contractKey(http.MethodGet, servicePath)]; found {
			t.Errorf("internal metrics route GET %s leaked into OpenAPI", servicePath)
		}
		if strings.Contains(string(s.llmsDocument(httptest.NewRequest(http.MethodGet, "http://casspeed.example/llms.txt", nil))), "/server/metrics") {
			t.Error("internal metrics route leaked into llms.txt")
		}
		if strings.Contains(graphql.Schema, "metrics") {
			t.Error("internal metrics route leaked into GraphQL schema")
		}
		tools, err := s.mcpToolsFor(httptest.NewRequest(http.MethodPost, "http://casspeed.example/mcp", nil), "global", true)
		if err != nil {
			t.Fatalf("build MCP tool list for internal route check: %v", err)
		}
		for _, tool := range tools {
			if isMetricsScrapeRoute(tool.Path) {
				t.Errorf("internal metrics route leaked into MCP tool %s", tool.Name)
			}
		}
	}
}

func ideaDeclaresAgentComponent(idea string) bool {
	inProductScope := false
	for _, line := range strings.Split(idea, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "### Product scope & non-goals" {
			inProductScope = true
			continue
		}
		if inProductScope && strings.HasPrefix(trimmed, "### ") {
			inProductScope = false
		}
		if inProductScope && trimmed == "Component: agent" {
			return true
		}
		key, value, ok := strings.Cut(trimmed, ":")
		if ok && strings.EqualFold(strings.TrimSpace(key), "agent_component") {
			return strings.EqualFold(strings.TrimSpace(value), "true")
		}
	}
	return false
}

func projectNameFromIDEA(idea string) string {
	for _, line := range strings.Split(idea, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), ":")
		if ok && strings.EqualFold(strings.TrimSpace(key), "project_name") {
			return strings.Trim(strings.TrimSpace(value), "\"'")
		}
	}
	return ""
}

func isAgentManagementPage(path string) bool {
	return strings.Contains("/"+strings.Trim(path, "/")+"/", "/agents/")
}

func TestOptionalAgentPageInventoryRequiresComponent(t *testing.T) {
	if ideaDeclaresAgentComponent("CasSpeed does not declare an agent component.") {
		t.Fatal("project without src/agent was treated as having the optional agent component")
	}
	if !ideaDeclaresAgentComponent("agent_component: true") || ideaDeclaresAgentComponent("agent_component: false") {
		t.Fatal("IDEA agent-component declaration did not require an explicit true value")
	}
	if !ideaDeclaresAgentComponent("### Product scope & non-goals\n\nComponent: agent\n") || ideaDeclaresAgentComponent("### Other\n\nComponent: agent\n") {
		t.Fatal("IDEA product-scope component marker was not recognized exactly")
	}
	if !isAgentManagementPage("/server/administration/agents") || !isAgentManagementPage("/server/administration/agents/add") || isAgentManagementPage("/server/administration/users") {
		t.Fatal("agent management page classifier did not match the optional route family")
	}
}

func parseTemplatePageInventory(markdown string, enabledParts map[int]bool) (map[string]routeContract, map[string]routeContract) {
	routes := make(map[string]routeContract)
	pages := make(map[string]routeContract)
	var columns []string
	pathColumn := -1
	inFence := false
	for _, line := range strings.Split(markdown, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") {
			inFence = !inFence
			columns = nil
			continue
		}
		if inFence {
			continue
		}
		if strings.HasPrefix(trimmed, "#") {
			columns = nil
			continue
		}
		if !strings.HasPrefix(trimmed, "|") {
			columns = nil
			continue
		}
		cells := splitMarkdownRow(trimmed)
		if columns == nil {
			columns = make([]string, len(cells))
			pathColumn = -1
			methodColumn := -1
			for index, cell := range cells {
				columns[index] = strings.ToLower(strings.Trim(strings.TrimSpace(cell), " `"))
				switch columns[index] {
				case "path", "route", "endpoint", "page":
					pathColumn = index
				case "method", "methods":
					methodColumn = index
				}
			}
			if pathColumn < 0 || methodColumn >= 0 {
				columns = nil
				continue
			}
			continue
		}
		if pathColumn < 0 || len(cells) <= pathColumn || strings.Trim(cells[0], "-: ") == "" {
			continue
		}
		matches := contractPath.FindAllStringSubmatch(cells[pathColumn], -1)
		if len(matches) != 1 || strings.TrimSpace(cells[pathColumn]) != "`"+matches[0][1]+"`" {
			continue
		}
		path, ok := templateAPIContractPath(matches[0][1])
		if !ok || templateRouteClass(matches[0][1], path) != "PAGE" || !routeRendersPage(path) || strings.HasSuffix(path, "*") {
			continue
		}
		optionalPart := 0
		if isOrganizationContractPath(path) {
			optionalPart = 35
			if !enabledParts[optionalPart] {
				continue
			}
		}
		if strings.Contains(path, "/domains") {
			optionalPart = 36
			if !enabledParts[optionalPart] {
				continue
			}
		}
		for _, method := range []string{http.MethodGet, http.MethodHead} {
			route := routeContract{Method: method, Path: path, Class: "PAGE", OptionalPart: optionalPart}
			if path == "/server/administration/notifications" {
				route.MountedWhen = "server.notifications.push.enabled"
			}
			if strings.Contains(path, "/nodes") {
				route.MountedWhen = "server.cluster.enabled"
			}
			key := contractKey(method, path)
			routes[key] = route
			if method == http.MethodGet {
				pages[key] = route
			}
			if path == "/healthz" {
				route.MountedWhen = "server.healthz.root.enabled"
				routes[key] = route
				delete(pages, key)
			}
		}
	}
	return routes, pages
}

func templateRouteHasPath(routes map[string]routeContract, path string) bool {
	for _, route := range routes {
		if contractPathsMatch(route.Path, path) {
			return true
		}
	}
	return false
}

func routeRendersPage(path string) bool {
	return isFrontendContractPath(path) && path != "/server" && path != "/healthz" &&
		!strings.HasSuffix(path, "/notifications/ws") &&
		!strings.HasPrefix(path, "/server/metrics") && path != "/server/auth/refresh" &&
		!strings.HasPrefix(path, "/users/tokens/") && !strings.HasPrefix(path, "/users/sessions/") &&
		!strings.HasPrefix(path, "/users/security/sessions/") &&
		!strings.HasPrefix(path, "/.well-known/") &&
		!strings.HasSuffix(path, ".txt") && !strings.HasSuffix(path, ".asc") &&
		path != "/server/preferences/sync/import" &&
		!strings.HasPrefix(path, "/server/auth/oidc/") && !strings.HasPrefix(path, "/server/auth/saml/") &&
		!strings.HasSuffix(path, "/metadata")
}

func isFrontendContractPath(path string) bool {
	return path == "/" || path == "/healthz" || path == "/history" || path == "/devices" ||
		path == "/server" || strings.HasPrefix(path, "/server/") || path == "/users" ||
		strings.HasPrefix(path, "/users/") || path == "/orgs" || strings.HasPrefix(path, "/orgs/") ||
		strings.HasPrefix(path, "/speed-tests/") || strings.HasPrefix(path, "/shares/")
}

func TestTemplateAPIRouteParserUsesDocumentedTableGrammar(t *testing.T) {
	enabledParts := parseEnabledTemplateParts("PART 34 (Multi-User) is enabled. PARTS 35 and 36 remain disabled.")
	if !enabledParts[34] || enabledParts[35] || enabledParts[36] {
		t.Fatalf("project feature overrides parsed incorrectly: %#v", enabledParts)
	}
	markdown := strings.Join([]string{
		"## Routes",
		"| Method | Path | Visibility |",
		"|--------|------|------------|",
		"| GET/HEAD | `/api/{api_version}/items[/{id}]` | Public |",
		"| GET | `/api/{api_version}/metrics` | INTERNAL |",
		"| GET | `/api/metrics[/{service}]` | Service |",
		"| GET | `/healthz` | Root API alias, when `server.healthz.root.enabled` is true |",
		"| POST | `/mcp` | Root API alias |",
		"| GET | `/api/healthz` | API route |",
		"| GET | `/api/swagger` | API route |",
		"| ALL | `/api/{api_version}/server/{admin_path}/*` | API prefix |",
		"```text",
		"| GET | `/api/{api_version}/example` | Public |",
		"```",
		"",
		"## Optional route family (OPTIONAL)",
		"| Path | Method |",
		"|------|--------|",
		"| `/api/{api_version}/optional` | GET |",
	}, "\n")
	public, internal := parseTemplateAPIRoutes(markdown)
	if _, found := public[contractKey(http.MethodGet, "/items")]; !found {
		t.Fatal("parser missed required GET route")
	}
	if _, found := public[contractKey(http.MethodHead, "/items")]; !found {
		t.Fatal("parser missed explicit HEAD route")
	}
	if _, found := public[contractKey(http.MethodGet, "/items/{}")]; !found {
		t.Fatal("parser did not expand the optional path segment")
	}
	if _, found := internal[contractKey(http.MethodGet, "/metrics")]; !found {
		t.Fatal("parser missed INTERNAL route classification")
	}
	if _, found := internal[contractKey(http.MethodGet, "/api/metrics/{}")]; !found {
		t.Fatal("parser did not classify metrics aliases as INTERNAL by path")
	}
	if _, found := internal[contractKey(http.MethodGet, "/api/metrics")]; !found {
		t.Fatal("parser missed the unqualified metrics alias")
	}
	if route, found := public[contractKey(http.MethodGet, "/healthz")]; !found || route.Class != "PAGE" {
		t.Fatal("parser did not classify the root health alias as a PAGE route")
	}
	if route := public[contractKey(http.MethodGet, "/healthz")]; route.MountedWhen != "server.healthz.root.enabled" {
		t.Fatalf("parser lost route mount condition: %q", route.MountedWhen)
	}
	if _, found := public[contractKey(http.MethodPost, "/mcp")]; !found {
		t.Fatal("parser missed the root MCP API alias")
	}
	if _, found := public[contractKey(http.MethodGet, "/api/healthz")]; !found {
		t.Fatal("parser rewrote a non-root API route alias")
	}
	if _, found := public[contractKey(http.MethodGet, "/api/swagger")]; !found {
		t.Fatal("parser rewrote the API Swagger route")
	}
	if prefix, found := public[contractKey("ALL", "/server/administration/*")]; !found || !prefix.Prefix {
		t.Fatal("parser missed the API prefix declaration")
	}
	routeTable := strings.Join([]string{
		"## Route header",
		"| Method | Route | Class |",
		"|--------|-------|-------|",
		"| GET | `/server/example` | Page |",
	}, "\n")
	pageRoutes, _ := parseTemplateAPIRoutes(routeTable)
	if route, found := pageRoutes[contractKey(http.MethodGet, "/server/example")]; !found || route.Class != "PAGE" {
		t.Fatal("parser did not accept the Route header and classify a PAGE route")
	}
	if _, found := public[contractKey(http.MethodGet, "/example")]; found {
		t.Fatal("parser included a route inside a fenced example")
	}
	if _, found := public[contractKey(http.MethodGet, "/optional")]; found {
		t.Fatal("parser included a route under an OPTIONAL section")
	}
}

func TestScopedAgentRouteParserExpandsBaseEndpoints(t *testing.T) {
	markdown := strings.Join([]string{
		"### Scoped Agents API",
		"**OPTIONAL — PART 33 Agent feature.**",
		"| Endpoint | Method | Token | Description |",
		"|----------|--------|-------|-------------|",
		"| `{base}` | GET | Account | List agents |",
		"| `{base}/register` | POST | Agent | Register an agent |",
	}, "\n")
	routes, _ := parseTemplateRoutes(markdown, map[int]bool{34: true})
	for _, key := range []string{
		contractKey(http.MethodGet, "/server/administration/agents"),
		contractKey(http.MethodPost, "/server/administration/agents/register"),
		contractKey(http.MethodGet, "/users/agents"),
		contractKey(http.MethodPost, "/users/agents/register"),
	} {
		if _, found := routes[key]; !found {
			t.Errorf("scoped endpoint %q was not expanded", key)
		}
	}
}

func TestScopedAgentRouteParserReadsAISection(t *testing.T) {
	_, filename, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("locate route contract test source")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(filename), "..", ".."))
	ai, err := os.ReadFile(filepath.Join(root, "AI.md"))
	if err != nil {
		t.Fatal(err)
	}
	idea, err := os.ReadFile(filepath.Join(root, "IDEA.md"))
	if err != nil {
		t.Fatal(err)
	}
	markdown := strings.ReplaceAll(string(ai), "{project_name}", projectNameFromIDEA(string(idea)))
	routes, _ := parseScopedAgentAPIRoutes(markdown, map[int]bool{34: true})
	if !routeSetContains(routes, http.MethodPost, "/server/administration/agents/register") {
		var keys []string
		for key := range routes {
			keys = append(keys, key)
		}
		t.Fatalf("AI scoped agent routes did not expand the API base: %v", keys)
	}
}

func TestTemplateAPIRouteParserReadsInlineOptionalPart(t *testing.T) {
	markdown := strings.Join([]string{
		"## Organization audit",
		"This subsection belongs to the OPTIONAL Organizations feature (PART 35).",
		"| Path | Method | Description |",
		"|------|--------|-------------|",
		"| `/api/{api_version}/orgs/{slug}/security/audit` | GET | List events |",
	}, "\n")
	public, _ := parseTemplateAPIRoutes(markdown)
	route, found := public[contractKey(http.MethodGet, "/orgs/{}/security/audit")]
	if !found || route.OptionalPart != 35 {
		t.Fatalf("optional organization route = %#v, found %t", route, found)
	}
	if templateRouteMounted(route, config.Default(), parseEnabledTemplateParts("PARTS 35 and 36 remain disabled")) {
		t.Fatal("route from a disabled optional PART was treated as mounted")
	}
	orgRoutes, _ := parseTemplateAPIRoutes(strings.Join([]string{
		"### Orgs (`/api/{api_version}/orgs/`)",
		"Organizations - only for projects with multi-user collaboration.",
		"| Endpoint | Method | Description |",
		"|----------|--------|-------------|",
		"| `/api/{api_version}/orgs` | GET | List organizations |",
	}, "\n"))
	orgRoute, found := orgRoutes[contractKey(http.MethodGet, "/orgs")]
	if !found || orgRoute.OptionalPart != 35 || templateRouteMounted(orgRoute, config.Default(), parseEnabledTemplateParts("PARTS 35 and 36 remain disabled")) {
		t.Fatalf("disabled organization route = %#v, found=%t", orgRoute, found)
	}
}

func TestTemplateAPIRouteParserReadsUnheadedAPIContinuationRows(t *testing.T) {
	markdown := strings.Join([]string{
		"## Cluster API",
		"| Endpoint | Method | Description |",
		"|----------|--------|-------------|",
		"| `/api/{api_version}/server/{admin_path}/nodes` | GET | List nodes |",
		"",
		"**Node web actions.**",
		"| Web action | Form fields | Paired API route |",
		"|------------|-------------|------------------|",
		"| `POST /server/{admin_path}/nodes/add` | `label` | `POST /api/{api_version}/server/{admin_path}/nodes/tokens` |",
		"",
		"| `/api/{api_version}/server/{admin_path}/nodes/leave` | POST | Remove this node |",
	}, "\n")
	public, _ := parseTemplateAPIRoutes(markdown)
	if _, found := public[contractKey(http.MethodPost, "/server/administration/nodes/leave")]; !found {
		t.Fatal("parser missed an API route row resumed without its table header")
	}
}

func newRouteDriftServer(t *testing.T) *Server {
	t.Helper()
	root := t.TempDir()
	configDir, dataDir, logDir := filepath.Join(root, "config"), filepath.Join(root, "data"), filepath.Join(root, "logs")
	if err := os.MkdirAll(filepath.Join(dataDir, "db"), 0700); err != nil {
		t.Fatal(err)
	}
	secret := "server:\n  token: adm_0123456789abcdefghijklmnopqrstuv\nsecurity:\n  encryption_key: " + base64.StdEncoding.EncodeToString(make([]byte, 32)) + "\n  encryption_key_version: 1\n"
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "secrets.yml"), []byte(secret), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Server.Auth.OIDC.Enabled = true
	cfg.Server.Auth.OIDC.Providers = []config.OIDCProviderConfig{{Name: "oidc", Enabled: true, BackchannelLogout: true}}
	cfg.Server.Auth.LDAP.Enabled = true
	cfg.Server.Auth.LDAP.Providers = []config.LDAPProviderConfig{{Name: "ldap", Enabled: true}}
	cfg.Server.Auth.SAML.Enabled = true
	cfg.Server.Auth.SAML.Providers = []config.SAMLProviderConfig{{Name: "saml", Enabled: true, IDPMetadataXML: routeDriftSAMLMetadata(t), SPEntityID: "https://sp.example.test/entity", ACSURL: "https://sp.example.test/acs", AutoGenerateCert: true}}
	server, err := New(cfg, &mode.State{Mode: mode.AppModeProduction}, configDir, dataDir, logDir, "1.2.3", "abcdef0", "2026-01-01")
	if err != nil {
		t.Fatalf("create route drift test server: %v", err)
	}
	t.Cleanup(func() {
		_ = server.Shutdown()
		if closer, ok := server.Store.(interface{ Close() error }); ok {
			_ = closer.Close()
		}
	})
	return server
}

func TestOIDCBackchannelLogoutIsMountedOnlyOutsideVersionedAPI(t *testing.T) {
	server := newRouteDriftServer(t)
	path := "/server/auth/oidc/oidc/backchannel-logout"
	versionedPath := "/api/v1" + path

	rootResponse := httptest.NewRecorder()
	server.Router.ServeHTTP(rootResponse, httptest.NewRequest(http.MethodPost, path, nil))
	if rootResponse.Code == http.StatusNotFound {
		t.Fatal("root OIDC back-channel logout route is not mounted")
	}

	versionedResponse := httptest.NewRecorder()
	server.Router.ServeHTTP(versionedResponse, httptest.NewRequest(http.MethodPost, versionedPath, nil))
	if versionedResponse.Code != http.StatusNotFound {
		t.Fatalf("versioned OIDC back-channel route status = %d, want %d", versionedResponse.Code, http.StatusNotFound)
	}

	rootMount, versionedMount := false, false
	for _, route := range server.routeRegistry.routes {
		if route.Method != http.MethodPost || route.Path != "/server/auth/oidc/{provider}/backchannel-logout" {
			continue
		}
		rootMount = rootMount || route.RuntimePath == "/server/auth/oidc/{provider}/backchannel-logout"
		versionedMount = versionedMount || route.RuntimePath == "/api/v1/server/auth/oidc/{provider}/backchannel-logout"
	}
	if !rootMount || versionedMount {
		t.Fatalf("back-channel route mounts: root=%t versioned=%t", rootMount, versionedMount)
	}
}

func routeDriftSAMLMetadata(t *testing.T) string {
	t.Helper()
	certificatePEM, _, err := generateExternalSAMLKeypair(time.Now().UTC(), 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(certificatePEM)
	if block == nil {
		t.Fatal("generated SAML test certificate is not PEM encoded")
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	encoded := base64.StdEncoding.EncodeToString(certificate.Raw)
	return `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="https://idp.example.test/entity"><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>` + encoded + `</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.test/sso"/></md:IDPSSODescriptor></md:EntityDescriptor>`
}

func parseTemplateAPIRoutes(markdown string) (map[string]routeContract, map[string]routeContract) {
	return parseTemplateRoutes(markdown, nil)
}

func parseTemplateRoutes(markdown string, enabledParts map[int]bool) (map[string]routeContract, map[string]routeContract) {
	publicRoutes := make(map[string]routeContract)
	internalRoutes := make(map[string]routeContract)
	type heading struct {
		level        int
		optional     bool
		optionalPart int
	}
	var headings []heading
	var columns []string
	var pathColumn, methodColumn int
	inFence := false
	inlineOptionalPart := 0
	for _, line := range strings.Split(markdown, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") {
			inFence = !inFence
			columns = nil
			continue
		}
		if inFence {
			continue
		}
		if strings.HasPrefix(trimmed, "#") {
			headingText := strings.TrimSpace(strings.TrimLeft(trimmed, "#"))
			level := len(trimmed) - len(strings.TrimLeft(trimmed, "#"))
			for len(headings) >= level {
				headings = headings[:len(headings)-1]
			}
			optional := strings.Contains(strings.ToUpper(headingText), "OPTIONAL")
			optionalPart := 0
			if match := regexp.MustCompile(`(?i)PART\s+(\d+)`).FindStringSubmatch(headingText); len(match) == 2 {
				optionalPart, _ = strconv.Atoi(match[1])
			}
			if len(headings) > 0 && headings[len(headings)-1].optional {
				optional = true
				if optionalPart == 0 {
					optionalPart = headings[len(headings)-1].optionalPart
				}
			}
			headings = append(headings, heading{level: level, optional: optional, optionalPart: optionalPart})
			inlineOptionalPart = 0
			columns = nil
			continue
		}
		if !strings.HasPrefix(trimmed, "|") {
			columns = nil
			if match := regexp.MustCompile(`(?i)OPTIONAL[^\n]*PART\s+(\d+)`).FindStringSubmatch(trimmed); len(match) == 2 {
				inlineOptionalPart, _ = strconv.Atoi(match[1])
			}
			continue
		}
		cells := splitMarkdownRow(trimmed)
		if columns == nil {
			if route, ok := parseUnheadedAPIRouteRow(cells); ok {
				key := contractKey(route.Method, route.Path)
				if route.Class == "INTERNAL" {
					internalRoutes[key] = route
				} else {
					publicRoutes[key] = route
				}
			}
			columns = make([]string, len(cells))
			for index, cell := range cells {
				columns[index] = strings.ToLower(strings.Trim(strings.TrimSpace(cell), " `"))
			}
			pathColumn, methodColumn = -1, -1
			for index, name := range columns {
				if name == "endpoint" || name == "path" || name == "route" {
					pathColumn = index
				}
				if name == "method" || name == "methods" {
					methodColumn = index
				}
			}
			if pathColumn < 0 || methodColumn < 0 {
				columns = nil
			}
			continue
		}
		if len(cells) <= max(pathColumn, methodColumn) || strings.Trim(cells[0], "-: ") == "" {
			continue
		}
		optionalPart := inlineOptionalPart
		if len(headings) > 0 && headings[len(headings)-1].optional {
			if headings[len(headings)-1].optionalPart > 0 {
				optionalPart = headings[len(headings)-1].optionalPart
			}
			if optionalPart == 0 {
				continue
			}
		}
		paths := contractPath.FindAllStringSubmatch(cells[pathColumn], -1)
		if len(paths) == 0 {
			paths = scopedAgentPath.FindAllStringSubmatch(cells[pathColumn], -1)
		}
		methodCell := strings.ToUpper(strings.TrimSpace(cells[methodColumn]))
		methods := parseContractMethods(methodCell)
		if len(paths) != 1 || !strings.EqualFold(strings.TrimSpace(cells[pathColumn]), "`"+paths[0][1]+"`") {
			continue
		}
		for _, path := range paths {
			if methodCell == "ALL" {
				if !strings.HasSuffix(path[1], "/*") {
					continue
				}
				prefix, ok := templateAPIContractPath(path[1])
				if !ok {
					continue
				}
				class := templateRouteClass(path[1], prefix)
				route := routeContract{Method: "ALL", Path: prefix, Class: class, Prefix: true, OptionalPart: optionalPart}
				publicRoutes[contractKey(route.Method, route.Path)] = route
				continue
			}
			if len(methods) == 0 {
				continue
			}
			for _, scopedPath := range expandScopedAgentBase(path[1], enabledParts) {
				if isOrganizationContractPath(scopedPath) {
					optionalPart = 35
				}
				for _, expanded := range expandOptionalContractPath(scopedPath) {
					canonical, ok := templateAPIContractPath(expanded)
					if !ok || canonical == "/{resource}" {
						continue
					}
					class := templateRouteClass(expanded, canonical)
					if class == "PAGE" && !isFrontendContractPath(canonical) {
						continue
					}
					condition := contractMountedWhen.FindString(strings.Join(cells, " "))
					if strings.Contains(strings.ToLower(strings.Join(cells, " ")), "when billing is enabled") {
						condition = "billing.enabled"
					}
					for _, method := range methods {
						mountedWhen := condition
						if strings.Contains(canonical, "/nodes") {
							mountedWhen = "server.cluster.enabled"
						}
						if canonical == "/healthz" {
							mountedWhen = "server.healthz.root.enabled"
						}
						route := routeContract{Method: method, Path: canonical, Class: class, Internal: class == "INTERNAL", MountedWhen: mountedWhen, OptionalPart: optionalPart}
						key := contractKey(method, canonical)
						if class == "INTERNAL" {
							internalRoutes[key] = route
						} else {
							publicRoutes[key] = route
						}
					}
				}
			}
		}
	}
	addImplicitHeadRoutes(publicRoutes)
	addImplicitHeadRoutes(internalRoutes)
	if agentRoutes, agentInternal := parseScopedAgentAPIRoutes(markdown, enabledParts); len(agentRoutes) > 0 || len(agentInternal) > 0 {
		for key, route := range agentRoutes {
			publicRoutes[key] = route
		}
		for key, route := range agentInternal {
			internalRoutes[key] = route
		}
		addImplicitHeadRoutes(publicRoutes)
		addImplicitHeadRoutes(internalRoutes)
	}
	collapseRepresentationRoutes(publicRoutes)
	collapseRepresentationRoutes(internalRoutes)
	return publicRoutes, internalRoutes
}

func parseScopedAgentAPIRoutes(markdown string, enabledParts map[int]bool) (map[string]routeContract, map[string]routeContract) {
	const heading = "### Scoped Agents API"
	start := strings.Index(markdown, heading)
	if start < 0 {
		return nil, nil
	}
	sectionStart := start + len(heading)
	sectionEnd := strings.Index(markdown[sectionStart:], "\n### ")
	if sectionEnd >= 0 {
		sectionEnd += sectionStart
	} else {
		sectionEnd = len(markdown)
	}
	return parseTemplateRoutes(markdown[sectionStart:sectionEnd], enabledParts)
}

func addUpdatePageAPIRoutes(markdown string, routes map[string]routeContract) {
	routePattern := regexp.MustCompile("(?i)(GET|POST|PATCH)\\s+(`?)(/api/[^`| )]+)")
	inSection := false
	for _, line := range strings.Split(markdown, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "**Update page routes.**") {
			inSection = true
			continue
		}
		if inSection && strings.HasPrefix(trimmed, "#### ") {
			return
		}
		if !inSection {
			continue
		}
		for _, match := range routePattern.FindAllStringSubmatch(line, -1) {
			path, ok := templateAPIContractPath(match[3])
			if !ok {
				continue
			}
			method := strings.ToUpper(match[1])
			route := routeContract{Method: method, Path: path, Class: "API"}
			routes[contractKey(method, path)] = route
		}
	}
}

func addURLDetectionPageAPIRoutes(markdown string, routes map[string]routeContract) {
	if !strings.Contains(markdown, "#### URL Detection Section (`/server/{admin_path}/url`)") {
		return
	}
	path := canonicalContractPath("/server/{admin_path}/url")
	for _, route := range []routeContract{
		{Method: http.MethodGet, Path: path, Class: "PAGE"},
		{Method: http.MethodPost, Path: path, Class: "PAGE"},
	} {
		routes[contractKey(route.Method, route.Path)] = route
	}
}

func parseUnheadedAPIRouteRow(cells []string) (routeContract, bool) {
	if len(cells) < 3 {
		return routeContract{}, false
	}
	pathMatches := contractPath.FindAllStringSubmatch(strings.TrimSpace(cells[0]), -1)
	method := strings.ToUpper(strings.TrimSpace(cells[1]))
	if len(pathMatches) != 1 || !strings.HasPrefix(pathMatches[0][1], "/api/") ||
		strings.TrimSpace(cells[0]) != "`"+pathMatches[0][1]+"`" || !isContractHTTPMethod(method) {
		return routeContract{}, false
	}
	path, ok := templateAPIContractPath(pathMatches[0][1])
	if !ok {
		return routeContract{}, false
	}
	class := templateRouteClass(pathMatches[0][1], path)
	return routeContract{Method: method, Path: path, Class: class, Internal: class == "INTERNAL"}, true
}

func addImplicitHeadRoutes(routes map[string]routeContract) {
	for _, route := range routes {
		if route.Method != http.MethodGet {
			continue
		}
		route.Method = http.MethodHead
		routes[contractKey(route.Method, route.Path)] = route
	}
}

func isOrganizationContractPath(path string) bool {
	return strings.HasPrefix(path, "/orgs/") || strings.Contains(path, "/orgs/") || strings.HasSuffix(path, "/orgs")
}

func parseContractMethods(cell string) []string {
	if strings.EqualFold(strings.TrimSpace(cell), "ALL") {
		return nil
	}
	parts := strings.FieldsFunc(strings.ToUpper(strings.TrimSpace(cell)), func(r rune) bool { return r == '/' || r == ',' })
	methods := make([]string, 0, len(parts))
	for _, part := range parts {
		method := strings.TrimSpace(part)
		if method == "" || !contractVersionedMethod.MatchString(method) {
			return nil
		}
		methods = append(methods, method)
	}
	return methods
}

func templateRouteClass(originalPath, canonicalPath string) string {
	if isInternalContractPath(canonicalPath) {
		return "INTERNAL"
	}
	if strings.HasPrefix(originalPath, "/api/") || originalPath == "/mcp" || canonicalPath == "/server/auth/oidc/{}/backchannel-logout" {
		return "API"
	}
	return "PAGE"
}

func expandScopedAgentBase(path string, enabledParts map[int]bool) []string {
	if !strings.HasPrefix(path, "{base}") {
		return []string{path}
	}
	suffix := strings.TrimPrefix(path, "{base}")
	bases := []string{"/api/{api_version}/server/{admin_path}/agents"}
	if enabledParts[34] {
		bases = append(bases, "/api/{api_version}/users/agents")
	}
	if enabledParts[35] {
		bases = append(bases, "/api/{api_version}/orgs/{slug}/agents")
	}
	routes := make([]string, 0, len(bases))
	for _, base := range bases {
		routes = append(routes, strings.TrimSuffix(base, "/")+suffix)
	}
	return routes
}

func collapseRepresentationRoutes(routes map[string]routeContract) {
	for key, route := range routes {
		if !strings.HasSuffix(route.Path, ".txt") {
			continue
		}
		baseKey := contractKey(route.Method, strings.TrimSuffix(route.Path, ".txt"))
		if base, found := routes[baseKey]; found && base.Class == route.Class {
			delete(routes, key)
		}
	}
}

func parseIdeaAPIRoutes(markdown string) ([]routeContract, bool) {
	lines := strings.Split(markdown, "\n")
	inside, found := false, false
	routes := make([]routeContract, 0)
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			if strings.EqualFold(strings.TrimSpace(strings.TrimLeft(trimmed, "#")), "API routes") && strings.Count(trimmed, "#") == 3 {
				inside, found = true, true
				continue
			}
			if inside && strings.Count(trimmed, "#") <= 3 {
				break
			}
		}
		if !inside || !strings.HasPrefix(trimmed, "|") {
			continue
		}
		cells := splitMarkdownRow(trimmed)
		if len(cells) == 0 || strings.Contains(strings.ToLower(cells[0]), "method and route") || strings.Trim(cells[0], "-: ") == "" {
			continue
		}
		match := regexp.MustCompile("`(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)\\s+(/[^`]+)`").FindStringSubmatch(cells[0])
		if len(match) != 3 {
			continue
		}
		path, ok := templateAPIContractPath(match[2])
		if !ok {
			continue
		}
		routes = append(routes, routeContract{Method: match[1], Path: path})
	}
	return routes, found
}

func parseIdeaPageRoutes(markdown string) []routeContract {
	lines := strings.Split(markdown, "\n")
	inside := false
	routes := make([]routeContract, 0)
	pageReference := regexp.MustCompile(`(?i)\b(GET|HEAD)\s+(/[^\s` + "`" + `]*)`)
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			if strings.EqualFold(strings.TrimSpace(strings.TrimLeft(trimmed, "#")), "API routes") && strings.Count(trimmed, "#") == 3 {
				inside = true
				continue
			}
			if inside && strings.Count(trimmed, "#") <= 3 {
				break
			}
		}
		if !inside || !strings.HasPrefix(trimmed, "|") {
			continue
		}
		cells := splitMarkdownRow(trimmed)
		if len(cells) < 5 {
			continue
		}
		browserPages := strings.TrimSpace(cells[len(cells)-1])
		if strings.Contains(strings.ToLower(browserPages), "machine-only") {
			continue
		}
		for _, match := range pageReference.FindAllStringSubmatch(browserPages, -1) {
			path, ok := templateAPIContractPath(match[2])
			if ok && routeRendersPage(path) && (path == "/" || strings.HasPrefix(path, "/speed-tests/") || strings.HasPrefix(path, "/shares/") || path == "/history") {
				routes = append(routes, routeContract{Method: strings.ToUpper(match[1]), Path: path, Class: "PAGE"})
			}
		}
	}
	return routes
}

func splitMarkdownRow(row string) []string {
	return strings.Split(strings.Trim(row, "|"), "|")
}

func expandOptionalContractPath(path string) []string {
	start := strings.IndexByte(path, '[')
	if start < 0 {
		return []string{path}
	}
	end := strings.IndexByte(path[start+1:], ']')
	if end < 0 {
		return nil
	}
	end += start + 1
	without := path[:start] + path[end+1:]
	with := path[:start] + path[start+1:end] + path[end+1:]
	return append(expandOptionalContractPath(without), expandOptionalContractPath(with)...)
}

func templateAPIContractPath(path string) (string, bool) {
	path = strings.TrimSpace(path)
	path = strings.SplitN(path, "?", 2)[0]
	path = strings.SplitN(path, "#", 2)[0]
	if path == "/api/{api_version}" {
		path = "/"
	} else if strings.HasPrefix(path, "/api/{api_version}/") {
		path = strings.TrimPrefix(path, "/api/{api_version}")
	} else if contractVersionedPath.MatchString(path) {
		versionedPath := strings.TrimPrefix(path, "/api/")
		if slash := strings.IndexByte(versionedPath, '/'); slash >= 0 {
			path = versionedPath[slash:]
		} else {
			path = "/"
		}
	} else if !strings.HasPrefix(path, "/") {
		return "", false
	}
	path = strings.ReplaceAll(path, "{admin_path}", "administration")
	path = contractParameter.ReplaceAllString(path, "{}")
	if path != "/" {
		path = strings.TrimSuffix(path, "/")
	}
	return path, true
}

func canonicalContractPath(path string) string {
	return contractParameter.ReplaceAllString(path, "{}")
}

func isInternalContractPath(path string) bool {
	return isMetricsScrapeRoute(path) || strings.Contains(path, "/debug/") || strings.Contains(path, "/tor/control")
}

func templateRouteHasNonPageMethod(routes map[string]routeContract, path string) bool {
	for _, route := range routes {
		if route.Class == "API" && route.Method != http.MethodGet && route.Method != http.MethodHead && contractPathsMatch(route.Path, path) {
			return true
		}
	}
	return false
}

func templateRouteMounted(route routeContract, cfg *config.Config, enabledParts map[int]bool) bool {
	if cfg == nil {
		return true
	}
	if route.OptionalPart > 0 && !enabledParts[route.OptionalPart] {
		return false
	}
	switch route.MountedWhen {
	case "billing.enabled":
		return false
	case "server.cluster.enabled":
		driver := strings.ToLower(strings.TrimSpace(cfg.Server.Database.Driver))
		switch driver {
		case "postgres", "postgresql", "pgsql", "mysql", "mariadb", "mssql", "sqlserver":
			return true
		default:
			return cfg.Server.Cache.Cluster
		}
	case "server.healthz.root.enabled":
		return cfg.Server.Healthz.Root.Enabled
	case "server.metrics.enabled":
		return cfg.Server.Metrics.Enabled
	case "server.metrics.root.enabled":
		return cfg.Server.Metrics.Root.Enabled
	case "server.notifications.push.enabled":
		return false
	case "server.auth.oidc.backchannel_logout":
		for _, provider := range cfg.Server.Auth.OIDC.Providers {
			if provider.Enabled && provider.BackchannelLogout {
				return true
			}
		}
		return false
	default:
		return true
	}
}

func parseEnabledTemplateParts(spec string) map[int]bool {
	enabled := make(map[int]bool)
	for _, line := range strings.Split(spec, "\n") {
		if !regexp.MustCompile(`(?i)\benabled\b`).MatchString(line) {
			continue
		}
		for _, match := range regexp.MustCompile(`(?i)PART\s+(\d+)`).FindAllStringSubmatch(line, -1) {
			part, err := strconv.Atoi(match[1])
			if err == nil {
				enabled[part] = true
			}
		}
	}
	return enabled
}

func contractKey(method, path string) string { return method + " " + path }

func routeSetContains(routes map[string]routeContract, method, path string) bool {
	for _, route := range routes {
		if route.Method == method && contractPathsMatch(route.Path, path) {
			return true
		}
	}
	return false
}

func contractPathsMatch(left, right string) bool {
	leftParts := strings.Split(strings.Trim(left, "/"), "/")
	rightParts := strings.Split(strings.Trim(right, "/"), "/")
	if len(leftParts) != len(rightParts) {
		return false
	}
	for index := range leftParts {
		leftParam := strings.HasPrefix(leftParts[index], "{") && strings.HasSuffix(leftParts[index], "}")
		rightParam := strings.HasPrefix(rightParts[index], "{") && strings.HasSuffix(rightParts[index], "}")
		if !leftParam && !rightParam && leftParts[index] != rightParts[index] {
			return false
		}
	}
	return true
}

func isContractHTTPMethod(method string) bool {
	return method == "GET" || method == "HEAD" || method == "POST" || method == "PUT" || method == "PATCH" || method == "DELETE" || method == "OPTIONS"
}

func assertRouteSetEqual(t *testing.T, label string, expected, actual map[string]routeContract) {
	t.Helper()
	for key := range expected {
		if _, exists := actual[key]; !exists {
			t.Errorf("%s is missing route %s from AI.md + IDEA.md contract", label, key)
		}
	}
	for key := range actual {
		if _, exists := expected[key]; !exists {
			t.Errorf("%s contains undocumented route %s", label, key)
		}
	}
}
