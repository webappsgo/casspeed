package swagger

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/casapps/casspeed/src/server/model"
)

// ---- GetThemeCSS tests ---------------------------------------------------

func TestGetThemeCSS_Light(t *testing.T) {
	css := GetThemeCSS("light")
	if !strings.Contains(css, "#ffffff") {
		t.Error("light CSS should contain white background")
	}
}

func TestGetThemeCSS_Dark(t *testing.T) {
	css := GetThemeCSS("dark")
	if !strings.Contains(css, "#1a1a1a") {
		t.Error("dark CSS should contain dark background")
	}
}

func TestGetThemeCSS_Auto(t *testing.T) {
	css := GetThemeCSS("auto")
	if !strings.Contains(css, "prefers-color-scheme") {
		t.Error("auto CSS should contain media queries")
	}
}

func TestAdminProfileTokenOperationContract(t *testing.T) {
	operations := OperationRegistry()
	found := map[string]Operation{}
	for _, operation := range operations {
		if strings.Contains(operation.Path, "/profile/token") {
			found[operationKey(operation.Method, operation.Path)] = operation
		}
	}
	path := "/server/{adminPath}/{username}/profile/token"
	get, ok := found[operationKey(http.MethodGet, path)]
	if !ok || reflect.TypeOf(get.Response) != reflect.TypeOf(model.AdminProfileTokenEnvelope{}) || !get.OperatorOnly || !get.MCPExcluded || get.Responses["404"] == nil {
		t.Fatalf("profile-token GET metadata = %#v", get)
	}
	post, ok := found[operationKey(http.MethodPost, path)]
	if !ok || reflect.TypeOf(post.Response) != reflect.TypeOf(model.AdminProfileTokenOneTimeEnvelope{}) || post.ResponseCode != "201" || post.Responses["200"] == nil || !post.OperatorOnly || !post.MCPExcluded || post.RequestBody != nil {
		t.Fatalf("profile-token POST metadata = %#v", post)
	}
}

func TestUserConsentOperationsUseTypedResponseContract(t *testing.T) {
	want := map[string]string{
		"GET /users/consents":         "Consent history returned",
		"PATCH /users/consents":       "Consent history updated",
		"POST /users/consents/import": "Consent snapshot imported",
	}
	for _, operation := range OperationRegistry() {
		key := operation.Method + " " + operation.Path
		description, ok := want[key]
		if !ok {
			continue
		}
		response, ok := operation.Responses["200"].(map[string]any)
		if reflect.TypeOf(operation.Response) != reflect.TypeOf(model.UserConsentHistoryEnvelope{}) || !ok || response["description"] != description {
			t.Errorf("%s response contract = model:%T metadata:%#v", key, operation.Response, operation.Responses["200"])
		}
		if key == "GET /users/consents" {
			unauthorized, _ := operation.Responses["401"].(map[string]any)
			content, _ := unauthorized["content"].(map[string]any)
			jsonContent, _ := content["application/json"].(map[string]any)
			schema, _ := jsonContent["schema"].(map[string]any)
			required, _ := schema["required"].([]string)
			if !reflect.DeepEqual(required, []string{"ok", "error", "message"}) {
				t.Errorf("consent error response schema = %#v", schema)
			}
		}
		delete(want, key)
	}
	for key := range want {
		t.Errorf("missing consent operation %s", key)
	}
}

func TestOverlayOperationContracts(t *testing.T) {
	want := map[string]struct {
		operationID string
		request     reflect.Type
		response    reflect.Type
		status      string
	}{
		"GET /server/{adminPath}/network/tor":               {"getTorStatus", nil, reflect.TypeOf(model.TorStatusEnvelope{}), "200"},
		"PATCH /server/{adminPath}/network/tor":             {"updateTorSettings", reflect.TypeOf(model.TorSettings{}), reflect.TypeOf(model.TorSettingsPatchEnvelope{}), "200"},
		"POST /server/{adminPath}/network/tor/validate":     {"validateTorSettings", reflect.TypeOf(model.TorSettings{}), reflect.TypeOf(model.TorValidationEnvelope{}), "200"},
		"POST /server/{adminPath}/network/tor/regenerate":   {"regenerateTorAddress", nil, reflect.TypeOf(model.OverlayActionEnvelope{}), "202"},
		"POST /server/{adminPath}/network/tor/restart":      {"restartTor", nil, reflect.TypeOf(model.OverlayActionEnvelope{}), "202"},
		"GET /server/{adminPath}/network/tor/vanity":        {"getTorVanityStatus", nil, reflect.TypeOf(model.TorVanityStatusEnvelope{}), "200"},
		"POST /server/{adminPath}/network/tor/vanity":       {"startTorVanityGeneration", reflect.TypeOf(model.TorVanityStartRequest{}), reflect.TypeOf(model.TorVanityStatusEnvelope{}), "202"},
		"DELETE /server/{adminPath}/network/tor/vanity":     {"cancelTorVanityGeneration", nil, reflect.TypeOf(model.OverlayActionEnvelope{}), "202"},
		"POST /server/{adminPath}/network/tor/vanity/apply": {"applyTorVanityAddress", reflect.TypeOf(model.TorVanityApplyRequest{}), reflect.TypeOf(model.TorVanityApplyEnvelope{}), "202"},
		"POST /server/{adminPath}/network/tor/import":       {"importTorKeys", nil, reflect.TypeOf(model.TorVanityImportEnvelope{}), "201"},
		"GET /server/{adminPath}/network/i2p":               {"getI2PStatus", nil, reflect.TypeOf(model.I2PStatusEnvelope{}), "200"},
		"PATCH /server/{adminPath}/network/i2p":             {"updateI2PSettings", reflect.TypeOf(model.I2PSettings{}), reflect.TypeOf(model.I2PSettingsEnvelope{}), "200"},
		"POST /server/{adminPath}/network/i2p/validate":     {"validateI2PSettings", reflect.TypeOf(model.I2PSettings{}), reflect.TypeOf(model.OverlayValidationEnvelope{}), "200"},
		"POST /server/{adminPath}/network/i2p/regenerate":   {"regenerateI2PAddress", nil, reflect.TypeOf(model.OverlayActionEnvelope{}), "200"},
		"POST /server/{adminPath}/network/i2p/restart":      {"restartI2PProvider", nil, reflect.TypeOf(model.OverlayActionEnvelope{}), "202"},
	}
	seen := make(map[string]bool)
	for _, operation := range SpecWithRoutes(nil) {
		key := operation.Method + " " + operation.Path
		expected, ok := want[key]
		if !ok {
			continue
		}
		if seen[key] {
			t.Errorf("duplicate OpenAPI overlay operation %s", key)
		}
		seen[key] = true
		if operation.OperationID != expected.operationID || operation.Auth != "operator" || !operation.OperatorOnly || operation.Listed {
			t.Errorf("%s metadata = operation:%q auth:%q operator_only:%t listed:%t", key, operation.OperationID, operation.Auth, operation.OperatorOnly, operation.Listed)
		}
		if expected.request != nil && reflect.TypeOf(operation.Request) != expected.request {
			t.Errorf("%s request model = %T, want %v", key, operation.Request, expected.request)
		}
		if expected.response != reflect.TypeOf(operation.Response) {
			t.Errorf("%s response model = %T, want %v", key, operation.Response, expected.response)
		}
		if operation.ResponseCode != expected.status || operation.Responses[expected.status] == nil {
			t.Errorf("%s success response metadata = code:%q responses:%#v", key, operation.ResponseCode, operation.Responses)
		}
		if key == "POST /server/{adminPath}/network/tor/restart" && operation.Responses["502"] == nil {
			t.Error("Tor restart operation is missing its handler's 502 failure response")
		}
		if key == "POST /server/{adminPath}/network/i2p/restart" && operation.Responses["400"] == nil {
			t.Error("I2P restart operation is missing its handler's 400 settings response")
		}
		if key == "POST /server/{adminPath}/network/tor/validate" && operation.Responses["400"] == nil {
			t.Error("Tor validation operation is missing its handler's 400 malformed JSON response")
		}
		if len(operation.Parameters) == 0 {
			t.Errorf("%s is missing its admin path parameter", key)
		}
		if operation.Method == http.MethodPost && strings.HasSuffix(operation.Path, "/import") {
			if operation.RequestBody == nil {
				t.Errorf("%s is missing its multipart request body", key)
			}
		} else if operation.Request != nil && operation.RequestBody == nil {
			t.Errorf("%s typed request model has no generated JSON request body", key)
		}
		delete(want, key)
	}
	if len(want) != 0 {
		t.Errorf("overlay OpenAPI operations missing: %#v", want)
	}
	for _, operation := range SpecWithRoutes(nil) {
		if operation.Method != http.MethodGet || operation.Path != "/server/{adminPath}/network/tor" {
			continue
		}
		response, _ := operation.Responses["200"].(map[string]any)
		content, _ := response["content"].(map[string]any)
		media, _ := content["application/json"].(map[string]any)
		envelope, _ := media["schema"].(map[string]any)
		data, _ := envelope["properties"].(map[string]any)["data"].(map[string]any)
		status, _ := data["properties"].(map[string]any)["status"].(map[string]any)
		fields, _ := status["properties"].(map[string]any)
		for _, field := range []string{"binary_path", "binary_version", "onion_address", "uptime_seconds", "circuits_active"} {
			if fields[field] == nil {
				t.Errorf("Tor GET response schema is missing %q: %#v", field, fields)
			}
		}
		if fields["version"] != nil || fields["hostname"] != nil || fields["running"] != nil {
			t.Errorf("Tor GET response schema contains fields outside its DTO: %#v", fields)
		}
		return
	}
	t.Fatal("Tor GET operation schema is missing")
}

func TestAPIDiscoverySchemaContainsConfiguredPublicFields(t *testing.T) {
	schema, err := ModelSchema(model.APIDiscoveryEnvelope{})
	if err != nil {
		t.Fatal(err)
	}
	data, ok := schema["properties"].(map[string]any)["data"].(map[string]any)
	if !ok {
		t.Fatalf("API discovery envelope data schema = %#v", schema["properties"])
	}
	properties, ok := data["properties"].(map[string]any)
	if !ok {
		t.Fatalf("API discovery data schema = %#v", data)
	}
	for _, field := range []string{"name", "version", "api", "urls", "cli_versions", "cli_min_version", "agent_versions", "agent_min_version"} {
		if _, exists := properties[field]; !exists {
			t.Errorf("API discovery response schema is missing %q: %#v", field, properties)
		}
	}
	for _, operation := range SpecWithRoutes(nil) {
		if operation.Path != "/" || operation.Method != http.MethodGet {
			continue
		}
		response, _ := operation.Responses["200"].(map[string]any)
		content, _ := response["content"].(map[string]any)
		media, _ := content["application/json"].(map[string]any)
		envelope, _ := media["schema"].(map[string]any)
		data, _ := envelope["properties"].(map[string]any)["data"].(map[string]any)
		fields, _ := data["properties"].(map[string]any)
		if fields["name"] == nil || fields["status"] != nil {
			t.Fatalf("API discovery operation response fields = %#v", fields)
		}
		return
	}
	t.Fatal("API discovery operation is missing")
}

func TestDiscoveryAndHealthOperationsDeclarePublicContracts(t *testing.T) {
	want := map[string]struct {
		operationID string
		response    reflect.Type
	}{
		"/":                    {"getAPIRoot", reflect.TypeOf(model.APIDiscoveryEnvelope{})},
		"/server/healthz":      {"getHealth", reflect.TypeOf(model.HealthResponse{})},
		"/server/healthz.json": {"getHealthJSON", nil},
		"/server/healthz.txt":  {"getHealthText", nil},
	}
	for _, operation := range OperationRegistry() {
		expected, found := want[operation.Path]
		if !found {
			continue
		}
		delete(want, operation.Path)
		if operation.Method != http.MethodGet || operation.OperationID != expected.operationID || operation.Auth != "none" || !operation.Listed {
			t.Errorf("public operation %q metadata = %#v", operation.Path, operation)
		}
		if expected.response != nil && reflect.TypeOf(operation.Response) != expected.response {
			t.Errorf("public operation %q response = %T, want %v", operation.Path, operation.Response, expected.response)
		}
		if operation.Path != "/server/healthz" && operation.Path != "/" && operation.GraphQLExcluded != "Health alias" {
			t.Errorf("health representation alias %q GraphQL exclusion = %q", operation.Path, operation.GraphQLExcluded)
		}
	}
	if len(want) != 0 {
		t.Errorf("discovery/health operations missing from registry: %#v", want)
	}
}

func TestGetThemeCSS_Unknown(t *testing.T) {
	css := GetThemeCSS("unknown")
	if css != "" {
		t.Errorf("unknown theme should return empty string, got %q", css)
	}
}

// ---- Handler tests -------------------------------------------------------

func TestHandler_ReturnsHTML(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/docs", nil)
	rr := httptest.NewRecorder()
	Handler(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("Handler status = %d, want 200", rr.Code)
	}
	ct := rr.Header().Get("Content-Type")
	if !strings.Contains(ct, "text/html") {
		t.Errorf("Content-Type = %q, want text/html", ct)
	}
	body := rr.Body.String()
	if !strings.Contains(body, "swagger-ui") {
		t.Error("response body should contain swagger-ui")
	}
}

func TestHandler_ThemeFromQuery(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/docs?theme=light", nil)
	rr := httptest.NewRecorder()
	Handler(rr, req)

	body := rr.Body.String()
	if !strings.Contains(body, `data-theme="light"`) {
		t.Error("selected light theme should be applied to the page")
	}
	if strings.Contains(body, "unpkg.com") || strings.Contains(body, "<style") || strings.Contains(body, "<script>") {
		t.Error("Swagger page must use local assets without inline code")
	}
	if !strings.Contains(body, "/static/vendor/swagger-ui/swagger-ui.css") || !strings.Contains(body, "/static/js/swagger-init.js") {
		t.Error("Swagger page should reference its locally hosted assets")
	}
}

func TestHandler_LocalizesShellAndPrefixesRoutes(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/edge/server/docs/swagger?lang=fr", nil)
	rr := httptest.NewRecorder()
	Handler(rr, req)
	body := rr.Body.String()
	for _, want := range []string{`<html lang="fr" dir="ltr"`, "/edge/static/css/common.css", "/edge/static/css/components.css", "/edge/static/css/public.css", `data-spec-url="http://example.com/edge/api/v1/server/swagger"`, "Référence interactive de l’API"} {
		if !strings.Contains(body, want) {
			t.Errorf("localized Swagger shell missing %q", want)
		}
	}
}

// ---- SpecHandler tests ---------------------------------------------------

func TestSpecHandler_ReturnsJSON(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/openapi.json", nil)
	rr := httptest.NewRecorder()
	SpecHandler(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("SpecHandler status = %d, want 200", rr.Code)
	}
	ct := rr.Header().Get("Content-Type")
	if !strings.Contains(ct, "application/json") {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	body := rr.Body.String()
	if !strings.Contains(body, "openapi") {
		t.Error("spec should contain 'openapi' field")
	}
	if !strings.Contains(body, `"url":"http://example.com/api/v1"`) {
		t.Errorf("spec server URL should be resolved per request: %s", body)
	}
}

func TestEmbeddedOpenAPISnapshotMatchesOperationRegistry(t *testing.T) {
	var embedded any
	if err := json.Unmarshal(embeddedOpenAPISpec, &embedded); err != nil {
		t.Fatalf("decode embedded OpenAPI snapshot: %v", err)
	}
	generated, err := json.Marshal(SpecDocument(nil, "/api/v1"))
	if err != nil {
		t.Fatalf("marshal operation registry: %v", err)
	}
	var registry any
	if err := json.Unmarshal(generated, &registry); err != nil {
		t.Fatalf("decode operation registry document: %v", err)
	}
	if !reflect.DeepEqual(embedded, registry) {
		t.Fatal("embedded OpenAPI snapshot differs from the operation registry")
	}
}

func TestOperationRegistryDrivesOpenAPISpec(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/openapi.json", nil)
	response := httptest.NewRecorder()
	SpecHandler(response, req)
	var document struct {
		Paths map[string]map[string]map[string]any `json:"paths"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &document); err != nil {
		t.Fatal(err)
	}
	seen := make(map[string]bool)
	for _, operation := range OperationRegistry() {
		method := strings.ToLower(operation.Method)
		entry, ok := document.Paths[operation.Path][method]
		if !ok {
			t.Errorf("registry operation %s %s is missing from OpenAPI", operation.Method, operation.Path)
			continue
		}
		id, _ := entry["operationId"].(string)
		if id != operation.OperationID {
			t.Errorf("%s %s operationId = %q, want %q", operation.Method, operation.Path, id, operation.OperationID)
		}
		if seen[id] {
			t.Errorf("duplicate operationId %q", id)
		}
		seen[id] = true
	}
	if len(seen) != len(OperationRegistry()) {
		t.Errorf("OpenAPI has %d unique registry operation IDs, registry contains %d operations", len(seen), len(OperationRegistry()))
	}
}

func TestOperationAuthenticationUsesRouteContractClasses(t *testing.T) {
	allowed := map[string]bool{"none": true, "owner": true, "operator": true, "token": true, "service": true, "signed": true}
	for _, operation := range OperationRegistry() {
		if !allowed[operation.Auth] {
			t.Errorf("%s %s has unsupported auth class %q", operation.Method, operation.Path, operation.Auth)
		}
	}
}

func TestModerationSessionAndRoleOperationsAreDocumented(t *testing.T) {
	want := map[string]string{
		"POST /server/{adminPath}/moderation/users/{id}/sessions/revoke": "revokeModeratedUserSessions",
		"PUT /server/{adminPath}/moderation/users/{id}/role":             "changeModeratedUserRole",
	}
	for _, operation := range OperationRegistry() {
		key := operation.Method + " " + operation.Path
		if id, ok := want[key]; ok {
			if operation.OperationID != id || !operation.OperatorOnly {
				t.Errorf("operation %s has ID %q and OperatorOnly=%v", key, operation.OperationID, operation.OperatorOnly)
			}
			delete(want, key)
		}
	}
	for operation := range want {
		t.Errorf("missing operation %s", operation)
	}
}

func TestPersistedRoleOperationsAreDocumentedAsOperatorOnly(t *testing.T) {
	want := map[string]string{
		"GET /server/{adminPath}/roles":         "listServerRoles",
		"POST /server/{adminPath}/roles":        "createServerRole",
		"GET /server/{adminPath}/roles/{id}":    "getServerRole",
		"PATCH /server/{adminPath}/roles/{id}":  "updateServerRole",
		"DELETE /server/{adminPath}/roles/{id}": "deleteServerRole",
	}
	for _, operation := range OperationRegistry() {
		key := operation.Method + " " + operation.Path
		if id, ok := want[key]; ok {
			if operation.OperationID != id || !operation.OperatorOnly || operation.MCPExcluded {
				t.Errorf("operation %s has ID %q, OperatorOnly=%v, MCPExcluded=%v", key, operation.OperationID, operation.OperatorOnly, operation.MCPExcluded)
			}
			delete(want, key)
		}
	}
	for operation := range want {
		t.Errorf("missing operation %s", operation)
	}
}

func TestSpecWithRoutesMergesMetadataAndGeneratesSortedFallbacks(t *testing.T) {
	routes := []Route{
		{Path: "/reports/{reportID}", Methods: []string{"POST", "GET"}, MountedWhen: "server.reports.enabled"},
		{Path: "/reports/{reportID}", Methods: []string{"GET"}},
		{Path: "/speed-tests", Methods: []string{"GET"}},
	}
	operations := SpecWithRoutes(routes)
	if len(operations) != len(OperationRegistry())+2 {
		t.Fatalf("merged operations = %d, want registry %d plus two generated operations", len(operations), len(OperationRegistry()))
	}
	for index := 1; index < len(operations); index++ {
		previous, current := operations[index-1], operations[index]
		if previous.Path > current.Path || previous.Path == current.Path && previous.Method > current.Method {
			t.Fatalf("operations are not deterministically sorted: %#v then %#v", previous, current)
		}
	}
	var generated, annotated bool
	for _, operation := range operations {
		if operation.Path == "/reports/{reportID}" && operation.Method == http.MethodGet {
			generated = true
			if operation.MountedWhen != "server.reports.enabled" || operation.OperationID == "" || operation.Responses == nil {
				t.Fatalf("generated route metadata is incomplete: %#v", operation)
			}
		}
		if operation.Path == "/speed-tests" && operation.Method == http.MethodGet {
			annotated = operation.OperationID == "listSpeedTests"
		}
	}
	if !generated || !annotated {
		t.Fatalf("generated route present=%t, existing metadata preserved=%t", generated, annotated)
	}

	request := httptest.NewRequest(http.MethodGet, "/openapi.json", nil)
	response := httptest.NewRecorder()
	SpecHandlerWithRoutes(response, request, routes)
	var document map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &document); err != nil {
		t.Fatal(err)
	}
	paths := document["paths"].(map[string]any)
	reportPath, ok := paths["/reports/{reportID}"].(map[string]any)
	if !ok {
		directPaths, _ := SpecDocument(routes, "/api/v1")["paths"].(map[string]any)
		t.Fatalf("runtime route missing from OpenAPI document (direct=%t, paths=%d)", directPaths["/reports/{reportID}"] != nil, len(paths))
	}
	get, ok := reportPath["get"].(map[string]any)
	if !ok {
		t.Fatalf("runtime GET route missing from OpenAPI document; body: %s", response.Body.String())
	}
	if get["x-mounted-when"] != "server.reports.enabled" {
		t.Fatalf("runtime mount condition missing from OpenAPI operation: %#v", get)
	}
}

func TestSpecWithRoutesUsesRegisteredContractMetadata(t *testing.T) {
	requestBody := map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object", "required": []string{"id"}}}}}
	responses := map[string]any{"201": map[string]any{"description": "Created", "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object", "required": []string{"id"}}}}}}
	routes := []Route{
		{
			Method: http.MethodPost, Path: "/speed-tests", Methods: []string{http.MethodPost},
			OperationID: "startSpeedTestFromRoute", Summary: "Start a speed test from the mounted contract",
			Description: "The mounted route supplies the generated operation metadata.", Auth: "owner",
			Request: requestBody, Response: responses, Primary: "id", Message: "Test started",
		},
		{
			Method: http.MethodPost, Path: "/generated-contract", Methods: []string{http.MethodPost},
			OperationID: "createGeneratedContract", Summary: "Create generated contract",
			Description: "Generated route metadata stays complete.", Auth: "token", Listed: true,
			Request: requestBody, Response: responses, Message: "Generated",
		},
	}
	operations := SpecWithRoutes(routes)
	byPath := make(map[string]Operation, len(operations))
	for _, operation := range operations {
		if operation.Path == "/speed-tests" || operation.Path == "/generated-contract" {
			byPath[operation.Path] = operation
		}
	}
	for path, wantID := range map[string]string{"/speed-tests": "startSpeedTestFromRoute", "/generated-contract": "createGeneratedContract"} {
		operation, ok := byPath[path]
		if !ok {
			t.Fatalf("route contract %q missing from OpenAPI operations", path)
		}
		if operation.OperationID != wantID || operation.RequestBody == nil || operation.Responses["201"] == nil || operation.Auth == "" {
			t.Fatalf("route contract %q did not supply complete operation metadata: %#v", path, operation)
		}
	}
	if byPath["/speed-tests"].Primary != "id" || byPath["/speed-tests"].Message != "Test started" {
		t.Fatalf("text metadata did not flow from route contract: %#v", byPath["/speed-tests"])
	}

	request := httptest.NewRequest(http.MethodGet, "/openapi.json", nil)
	response := httptest.NewRecorder()
	SpecHandlerWithRoutes(response, request, routes)
	var document struct {
		Paths map[string]map[string]map[string]any `json:"paths"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &document); err != nil {
		t.Fatal(err)
	}
	entry := document.Paths["/generated-contract"]["post"]
	if entry["operationId"] != "createGeneratedContract" || entry["x-text-message"] != "Generated" {
		t.Fatalf("OpenAPI did not publish registered route metadata: %#v", entry)
	}
}

func TestSpecWithRoutesExcludesInternalAndDescribesAuthentication(t *testing.T) {
	operations := SpecWithRoutes([]Route{
		{Path: "/server/metrics/prometheus", Methods: []string{http.MethodGet}, Internal: true},
		{Path: "/reports", Methods: []string{http.MethodGet}},
	})
	for _, operation := range operations {
		if operation.Path == "/server/metrics/prometheus" {
			t.Fatal("internal metrics route was included in OpenAPI operations")
		}
		if operation.Path == "/reports" && (!operation.Listed || operation.Auth == "") {
			t.Fatalf("public route metadata is incomplete: %#v", operation)
		}
	}
}

func TestOperationRegistryDocumentsServerNotificationPolicy(t *testing.T) {
	operations := OperationRegistry()
	for _, method := range []string{http.MethodGet, http.MethodPatch} {
		var found bool
		for _, operation := range operations {
			if operation.Path != "/server/{adminPath}/notifications" || operation.Method != method {
				continue
			}
			found = true
			if !operation.OperatorOnly || operation.OperationID == "" || operation.Responses == nil {
				t.Errorf("%s notification-policy operation lacks privileged API metadata: %#v", method, operation)
			}
			if method == http.MethodPatch && operation.RequestBody == nil {
				t.Error("PATCH notification-policy operation is missing its request schema")
			}
		}
		if !found {
			t.Errorf("%s notification-policy operation is missing", method)
		}
	}
}

func TestGoModelsGenerateOpenAPISchemasFromJSONContracts(t *testing.T) {
	modelSchema, err := ModelSchema(struct {
		Name    string            `json:"name"`
		Enabled bool              `json:"enabled"`
		Labels  map[string]string `json:"labels"`
		Detail  *struct {
			Value string `json:"value"`
		} `json:"detail,omitempty"`
		Hidden string `json:"-"`
	}{})
	if err != nil {
		t.Fatal(err)
	}
	properties := modelSchema["properties"].(map[string]any)
	if modelSchema["type"] != "object" || len(properties) != 4 {
		t.Fatalf("model schema properties = %#v", properties)
	}
	if _, exists := properties["hidden"]; exists {
		t.Fatal("JSON-excluded field was included in the schema")
	}
	labels := properties["labels"].(map[string]any)
	if labels["additionalProperties"].(map[string]any)["type"] != "string" {
		t.Fatalf("map value schema = %#v", labels)
	}
	detail := properties["detail"].(map[string]any)
	if detail["nullable"] != true {
		t.Fatalf("optional pointer schema = %#v", detail)
	}
}

func TestPublicReadOperationsUseTypedResponseModels(t *testing.T) {
	for _, path := range []string{"/", "/shares/{code}"} {
		var found bool
		for _, operation := range OperationRegistry() {
			if operation.Path != path || operation.Method != http.MethodGet {
				continue
			}
			found = true
			if operation.Response == nil {
				t.Errorf("public read %s has no Go response model", path)
			}
			response, _ := operation.Responses["200"].(map[string]any)
			content, _ := response["content"].(map[string]any)
			jsonContent, _ := content["application/json"].(map[string]any)
			if _, ok := jsonContent["schema"].(map[string]any); !ok {
				t.Errorf("public read %s has no model-derived success schema", path)
			}
		}
		if !found {
			t.Errorf("public read %s missing from route contract", path)
		}
	}
}

func TestSpeedTestOperationContractsHaveTypedSchemasAndTransferMetadata(t *testing.T) {
	wantResponses := map[string]reflect.Type{
		"POST /speed-tests":              reflect.TypeOf(model.StartSpeedTestEnvelope{}),
		"GET /speed-tests":               reflect.TypeOf(model.SpeedTestHistoryEnvelope{}),
		"POST /speed-tests/{id}/uploads": reflect.TypeOf(model.UploadSpeedTestEnvelope{}),
		"GET /speed-tests/{id}":          reflect.TypeOf(model.SharedSpeedTestEnvelope{}),
		"POST /speed-tests/{id}/shares":  reflect.TypeOf(model.CreateSpeedTestShareEnvelope{}),
	}
	seen := make(map[string]bool, len(wantResponses))
	for _, operation := range OperationRegistry() {
		key := operation.Method + " " + operation.Path
		wantType, expected := wantResponses[key]
		if expected {
			seen[key] = true
			if reflect.TypeOf(operation.Response) != wantType || operation.Message == "" {
				t.Errorf("%s response model/message = %T/%q; want %s and a message", key, operation.Response, operation.Message, wantType)
			}
		}
		switch key {
		case "POST /speed-tests":
			if operation.RequestBody != nil {
				t.Error("start operation declares a request body although the client sends no options")
			}
		case "GET /speed-tests":
			if len(operation.Parameters) != 2 || operation.Auth != "owner" {
				t.Errorf("history contract lacks pagination or owner auth: %#v", operation)
			}
		case "GET /speed-tests/{id}/status":
			response, _ := operation.Responses["101"].(map[string]any)
			if _, ok := response["x-websocket-message-schema"].(map[string]any); !ok {
				t.Errorf("progress stream has no typed event schema: %#v", operation.Responses)
			}
		case "GET /speed-tests/{id}/download":
			if operation.Binary != "application/octet-stream" || len(operation.Parameters) != 2 {
				t.Errorf("download contract lacks byte bound parameter or binary type: %#v", operation)
			}
		case "POST /speed-tests/{id}/uploads":
			if operation.RequestBody == nil || operation.Message == "" {
				t.Errorf("upload contract lacks raw body or response message: %#v", operation)
			}
		}
	}
	for key := range wantResponses {
		if !seen[key] {
			t.Errorf("typed response contract %s is missing", key)
		}
	}
}

func TestUserProfileAndSettingsOperationsUseSharedRequestAndResponseModels(t *testing.T) {
	want := map[string]struct {
		request  reflect.Type
		response reflect.Type
	}{
		"GET /users":                                   {response: reflect.TypeOf(model.UserProfileEnvelope{})},
		"PATCH /users":                                 {request: reflect.TypeOf(model.UserProfilePatchRequest{}), response: reflect.TypeOf(model.UserProfileEnvelope{})},
		"GET /users/settings":                          {response: reflect.TypeOf(model.UserSettingsEnvelope{})},
		"PATCH /users/settings":                        {request: reflect.TypeOf(model.UserSettingsPatchRequest{}), response: reflect.TypeOf(model.UserSettingsEnvelope{})},
		"GET /users/devices":                           {response: reflect.TypeOf(model.UserDevicesEnvelope{})},
		"POST /users/devices":                          {request: reflect.TypeOf(model.CreateUserDeviceRequest{}), response: reflect.TypeOf(model.CreateUserDeviceEnvelope{})},
		"DELETE /users/devices/{device_id}":            {response: reflect.TypeOf(model.DeleteUserDeviceEnvelope{})},
		"GET /users/tokens":                            {response: reflect.TypeOf(model.UserTokenListEnvelope{})},
		"POST /users/tokens":                           {request: reflect.TypeOf(model.CreateUserTokenRequest{}), response: reflect.TypeOf(model.OneTimeUserTokenEnvelope{})},
		"GET /users/tokens/{token_id}":                 {response: reflect.TypeOf(model.UserTokenEnvelope{})},
		"POST /users/tokens/{token_id}/rotate":         {response: reflect.TypeOf(model.RotatedUserTokenEnvelope{})},
		"DELETE /users/tokens/{token_id}":              {response: reflect.TypeOf(model.RevokeUserTokenEnvelope{})},
		"GET /users/security":                          {response: reflect.TypeOf(model.UserSecurityEnvelope{})},
		"GET /users/security/sessions":                 {response: reflect.TypeOf(model.UserSessionsEnvelope{})},
		"DELETE /users/security/sessions/{session_id}": {response: reflect.TypeOf(model.RevokeUserSessionEnvelope{})},
	}
	for _, operation := range OperationRegistry() {
		key := operation.Method + " " + operation.Path
		expected, ok := want[key]
		if !ok {
			continue
		}
		if expected.request != nil && reflect.TypeOf(operation.Request) != expected.request {
			t.Errorf("%s request model = %T, want %s", key, operation.Request, expected.request)
		}
		if reflect.TypeOf(operation.Response) != expected.response {
			t.Errorf("%s response model = %T, want %s", key, operation.Response, expected.response)
		}
		if operation.Message == "" {
			t.Errorf("%s has no operation message", key)
		}
		if strings.Contains(key, "/users/tokens") {
			if operation.Auth != "owner" || !operation.MCPExcluded {
				t.Errorf("%s token auth/visibility = %q/%t, want owner-only and excluded from MCP", key, operation.Auth, operation.MCPExcluded)
			}
			if key == "POST /users/tokens" {
				response, _ := operation.Responses["201"].(map[string]any)
				content, _ := response["content"].(map[string]any)
				jsonContent, _ := content["application/json"].(map[string]any)
				if operation.ResponseCode != "201" || operation.Responses["200"] != nil || jsonContent["schema"] == nil {
					t.Errorf("token creation must document typed 201 only: %#v", operation.Responses)
				}
			}
			if key == "POST /users/tokens/{token_id}/rotate" && operation.Response != nil && reflect.TypeOf(operation.Response) != reflect.TypeOf(model.RotatedUserTokenEnvelope{}) {
				t.Errorf("token rotation response = %T, want the exact id/token envelope", operation.Response)
			}
			if operation.Responses["401"] == nil {
				t.Errorf("%s lacks its unauthenticated response", key)
			}
		}
		if strings.HasPrefix(key, "GET /users/security/sessions") || strings.HasPrefix(key, "DELETE /users/security/sessions/") {
			if operation.Auth != "owner" {
				t.Errorf("%s auth = %q, want owner", key, operation.Auth)
			}
			if key == "DELETE /users/security/sessions/{session_id}" && (operation.Responses["404"] == nil || operation.Responses["403"] == nil) {
				t.Errorf("session revoke metadata lacks ownership/security errors: %#v", operation.Responses)
			}
		}
		delete(want, key)
	}
	for key := range want {
		t.Errorf("typed user operation %s is missing", key)
	}
}

func TestUserSecurityOperationModelsAndPasskeyStatus(t *testing.T) {
	want := map[string]struct {
		request  reflect.Type
		response reflect.Type
	}{
		"GET /users/security/2fa":                             {response: reflect.TypeOf(model.UserTOTPStatusEnvelope{})},
		"GET /users/security/recovery":                        {response: reflect.TypeOf(model.UserTOTPStatusEnvelope{})},
		"POST /users/security/2fa/start":                      {request: reflect.TypeOf(model.UserTOTPStartRequest{}), response: reflect.TypeOf(model.UserTOTPStartEnvelope{})},
		"POST /users/security/2fa/verify":                     {request: reflect.TypeOf(model.UserTOTPVerifyRequest{}), response: reflect.TypeOf(model.UserTOTPVerificationEnvelope{})},
		"POST /users/security/recovery-keys/ack":              {request: reflect.TypeOf(model.UserRecoveryKeysAckRequest{}), response: reflect.TypeOf(model.UserRecoveryKeysAckEnvelope{})},
		"POST /users/security/2fa/disable":                    {request: reflect.TypeOf(model.UserTOTPDisableRequest{}), response: reflect.TypeOf(model.UserTOTPDisableEnvelope{})},
		"POST /users/security/recovery/regenerate":            {request: reflect.TypeOf(model.UserRecoveryKeysRegenerateRequest{}), response: reflect.TypeOf(model.UserRecoveryKeysRegeneratedEnvelope{})},
		"GET /users/security/passkeys":                        {response: reflect.TypeOf(model.UserPasskeysEnvelope{})},
		"POST /users/security/passkeys/registration/start":    {request: reflect.TypeOf(model.UserPasskeyRegistrationStartRequest{}), response: reflect.TypeOf(model.UserPasskeyRegistrationStartEnvelope{})},
		"POST /users/security/passkeys/registration/complete": {request: reflect.TypeOf(model.UserPasskeyRegistrationCompleteRequest{}), response: reflect.TypeOf(model.UserPasskeyRegistrationCompleteEnvelope{})},
	}
	for _, operation := range OperationRegistry() {
		key := operation.Method + " " + operation.Path
		if key == "DELETE /users/security/passkeys/{passkey_id}" {
			if operation.Responses["204"] == nil || operation.Responses["404"] == nil || operation.Response != nil {
				t.Errorf("passkey deletion contract should be bodyless 204 with a 404: %#v", operation)
			}
			continue
		}
		expected, ok := want[key]
		if !ok {
			continue
		}
		if expected.request != nil && reflect.TypeOf(operation.Request) != expected.request {
			t.Errorf("%s request model = %T, want %s", key, operation.Request, expected.request)
		}
		if reflect.TypeOf(operation.Response) != expected.response {
			t.Errorf("%s response model = %T, want %s", key, operation.Response, expected.response)
		}
		if key == "POST /users/security/passkeys/registration/complete" {
			response, _ := operation.Responses["201"].(map[string]any)
			content, _ := response["content"].(map[string]any)
			jsonContent, _ := content["application/json"].(map[string]any)
			if _, ok := jsonContent["schema"].(map[string]any); !ok || operation.Responses["200"] != nil {
				t.Errorf("passkey completion success schema must be under 201 only: %#v", operation.Responses)
			}
		}
		if operation.Message == "" {
			t.Errorf("%s has no operation message", key)
		}
		delete(want, key)
	}
	for key := range want {
		t.Errorf("typed user security operation %s is missing", key)
	}
}

func TestRegisteredTypedModelsPreserveDeclaredErrorResponses(t *testing.T) {
	operationRoutes := []Route{{
		Method: http.MethodGet, Path: "/shares/{code}", Methods: []string{http.MethodGet},
		Response: model.SharedSpeedTestEnvelope{},
	}}
	for _, operation := range SpecWithRoutes(operationRoutes) {
		if operation.Path != "/shares/{code}" || operation.Method != http.MethodGet {
			continue
		}
		if operation.Responses["404"] == nil || operation.Responses["500"] == nil {
			t.Fatalf("registered model replaced declared errors: %#v", operation.Responses)
		}
		success, _ := operation.Responses["200"].(map[string]any)
		content, _ := success["content"].(map[string]any)
		jsonBody, _ := content["application/json"].(map[string]any)
		if _, ok := jsonBody["schema"].(map[string]any); !ok {
			t.Fatalf("typed response schema missing after route merge: %#v", success)
		}
		return
	}
	t.Fatal("shared result route did not appear in generated OpenAPI operations")
}

func TestOperationRegistryTypedResponsesHaveRouteMessages(t *testing.T) {
	for _, operation := range OperationRegistry() {
		if operation.Response == nil {
			continue
		}
		if strings.TrimSpace(operation.Message) == "" {
			t.Errorf("typed response %s %s has no route message", operation.Method, operation.Path)
		}
	}
}
