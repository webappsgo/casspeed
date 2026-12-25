package server

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/casapps/casspeed/src/graphql"
	"github.com/casapps/casspeed/src/swagger"
)

var graphQLFieldPattern = regexp.MustCompile(`(?m)^\s{2}([a-z][A-Za-z0-9]*)\s*(?:\(([^\n)]*)\))?\s*:\s*([\[\]A-Za-z!]+)`)
var graphQLArgumentPattern = regexp.MustCompile(`([a-z][A-Za-z0-9]*):\s*([A-Za-z]+!?)(?:\s*=\s*[^,]+)?`)

func TestIDEAGraphQLFieldInventoryMatchesPublicReadDerivation(t *testing.T) {
	_, filename, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("locate route inventory test source")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(filename), "..", ".."))
	idea, err := os.ReadFile(filepath.Join(root, "IDEA.md"))
	if err != nil {
		t.Fatalf("read IDEA.md: %v", err)
	}
	declared, err := parseIdeaGraphQLInventory(string(idea))
	if err != nil {
		t.Fatal(err)
	}
	queryStart := strings.Index(graphql.Schema, "type Query {")
	if queryStart < 0 {
		t.Fatal("GraphQL schema has no Query type")
	}
	querySchema := graphql.Schema[queryStart:]
	queryEnd := strings.Index(querySchema, "\n}")
	if queryEnd < 0 {
		t.Fatal("GraphQL Query type is not closed")
	}
	queryFields := make(map[string]map[string]string)
	for _, match := range graphQLFieldPattern.FindAllStringSubmatch(querySchema[:queryEnd], -1) {
		arguments := make(map[string]string)
		for _, argument := range graphQLArgumentPattern.FindAllStringSubmatch(match[2], -1) {
			arguments[argument[1]] = argument[2]
		}
		queryFields[match[1]] = arguments
	}
	operations := make(map[string]swagger.Operation)
	for _, operation := range swagger.OperationRegistry() {
		path := strings.ReplaceAll(operation.Path, "{adminPath}", "administration")
		operations[strings.ToUpper(operation.Method)+" "+path] = operation
	}
	for _, route := range declared {
		methodPath := route.method + " " + strings.ReplaceAll(route.path, "{adminPath}", "administration")
		operation, found := operations[methodPath]
		if !found {
			t.Errorf("IDEA GraphQL route %s has no OpenAPI operation", methodPath)
			continue
		}
		field, reason := route.field, route.reason
		if route.method != "GET" {
			if field != "" || reason != "Write" {
				t.Errorf("non-GET operation %s must use `- Write` in IDEA.md", methodPath)
			}
			continue
		}
		publicJSON := operation.Auth == "none" && operation.Binary == "" && !operation.Internal && !operation.DebugOnly && operation.MountedWhen == "" && operation.GraphQLExcluded == ""
		if publicJSON {
			want := graphQLFieldName(operation.OperationID)
			if field != want {
				t.Errorf("public read %s GraphQL field = %q, want derived field %q", methodPath, field, want)
			}
			arguments, found := queryFields[field]
			if !found {
				t.Errorf("IDEA public read %s declares missing GraphQL field %q", methodPath, field)
			} else if expected := graphQLArguments(operation.Parameters); !sameStringMap(arguments, expected) {
				t.Errorf("GraphQL field %q arguments = %#v, want OpenAPI-derived %#v", field, arguments, expected)
			}
			continue
		}
		if field != "" || !validGraphQLExclusion(reason) {
			t.Errorf("non-public or non-JSON read %s must declare `- <reason>` in IDEA.md; got field=%q reason=%q", methodPath, field, reason)
		}
	}
	for field := range queryFields {
		if field != "health" && field != "apiRoot" && field != "sharedSpeedTest" {
			t.Errorf("GraphQL field %q has no public-read inventory contract", field)
		}
	}
}

func TestGraphQLFieldDerivationPreservesAcronymsAndVerbFallback(t *testing.T) {
	for operationID, expected := range map[string]string{
		"getAPIRoot": "apiRoot",
		"getHealth":  "health",
		"get":        "get",
	} {
		if actual := graphQLFieldName(operationID); actual != expected {
			t.Errorf("GraphQL field for %q = %q, want %q", operationID, actual, expected)
		}
	}
}

func TestGraphQLPublicReadSchemaMatchesOpenAPIRegistry(t *testing.T) {
	queryStart := strings.Index(graphql.Schema, "type Query {")
	if queryStart < 0 {
		t.Fatal("GraphQL schema has no Query type")
	}
	querySchema := graphql.Schema[queryStart:]
	queryEnd := strings.Index(querySchema, "\n}")
	queryFields := make(map[string]struct {
		arguments map[string]string
		result    string
	})
	for _, match := range graphQLFieldPattern.FindAllStringSubmatch(querySchema[:queryEnd], -1) {
		arguments := make(map[string]string)
		for _, argument := range graphQLArgumentPattern.FindAllStringSubmatch(match[2], -1) {
			arguments[argument[1]] = argument[2]
		}
		queryFields[match[1]] = struct {
			arguments map[string]string
			result    string
		}{arguments, match[3]}
	}
	seen := make(map[string]struct{})
	operations := swagger.OperationRegistry()
	for _, operation := range operations {
		if strings.ToUpper(operation.Method) != "GET" {
			continue
		}
		if operation.GraphQLExcluded != "" {
			if !validGraphQLExclusion(operation.GraphQLExcluded) {
				t.Errorf("GET %s has invalid GraphQL exclusion %q", operation.Path, operation.GraphQLExcluded)
			}
			continue
		}
		if operation.Auth != "none" || operation.Binary != "" || operation.Internal || operation.DebugOnly || operation.MountedWhen != "" {
			t.Errorf("GET %s is not a public JSON read and has no explicit GraphQL exclusion reason", operation.Path)
			continue
		}
		if strings.Contains(operation.Path, "healthz") {
			if operation.Path != "/server/healthz" {
				continue
			}
			field := "health"
			if _, duplicate := seen[field]; duplicate {
				t.Fatalf("duplicate canonical GraphQL public read field %q", field)
			}
			seen[field] = struct{}{}
			if _, ok := operationResponseSchema(operation); !ok {
				t.Errorf("public health operation %s has no typed OpenAPI success response", operation.OperationID)
			}
			got, ok := queryFields[field]
			if !ok || got.result != "Health!" || len(got.arguments) != 0 {
				t.Errorf("GraphQL health field = %#v, want Health! with no arguments", got)
			}
			continue
		}
		field := graphQLFieldName(operation.OperationID)
		if _, duplicate := seen[field]; duplicate {
			t.Errorf("public OpenAPI reads collide on GraphQL field %q", field)
			continue
		}
		seen[field] = struct{}{}
		responseSchema, ok := operationResponseSchema(operation)
		if !ok {
			t.Errorf("public read %s %s has no typed OpenAPI success response", operation.Method, operation.Path)
			continue
		}
		dataSchema := responseDataSchema(responseSchema)
		wantResult, err := graphQLTypeForSchema(dataSchema, operation.OperationID)
		if err != nil {
			t.Errorf("public read %s %s: %v", operation.Method, operation.Path, err)
			continue
		}
		wantArguments := graphQLArguments(operation.Parameters)
		got, exists := queryFields[field]
		if !exists {
			t.Errorf("public read %s %s has no GraphQL field %q", operation.Method, operation.Path, field)
			continue
		}
		if got.result != wantResult || !sameStringMap(got.arguments, wantArguments) {
			t.Errorf("GraphQL field %q = args %#v result %s, want args %#v result %s from OpenAPI", field, got.arguments, got.result, wantArguments, wantResult)
		}
	}
	for field := range queryFields {
		if _, ok := seen[field]; !ok {
			t.Errorf("GraphQL field %q has no eligible OpenAPI public read", field)
		}
	}
}

func TestGraphQLHealthDynamicMapsAreEntryLists(t *testing.T) {
	var health swagger.Operation
	for _, operation := range swagger.OperationRegistry() {
		if operation.Path == "/server/healthz" && operation.Method == "GET" {
			health = operation
			break
		}
	}
	schema, ok := operationResponseSchema(health)
	if !ok {
		t.Fatal("health response has no OpenAPI schema")
	}
	properties, _ := schema["properties"].(map[string]any)
	for _, name := range []string{"checks", "stats"} {
		mapSchema, _ := properties[name].(map[string]any)
		if mapSchema["type"] != "object" || mapSchema["additionalProperties"] == nil {
			t.Errorf("health %s must retain dynamic-map semantics in OpenAPI", name)
		}
	}
	healthTypeStart := strings.Index(graphql.Schema, "type Health {")
	healthTypeEnd := strings.Index(graphql.Schema[healthTypeStart:], "\n}")
	healthType := graphql.Schema[healthTypeStart : healthTypeStart+healthTypeEnd]
	for _, expected := range []string{"checks: [HealthCheck!]!", "stats: [HealthStat!]!"} {
		if !strings.Contains(healthType, expected) {
			t.Errorf("health dynamic map is not exposed as stable entry list %q", expected)
		}
	}
}

func operationResponseSchema(operation swagger.Operation) (map[string]any, bool) {
	response, _ := operation.Responses["200"].(map[string]any)
	content, _ := response["content"].(map[string]any)
	json, _ := content["application/json"].(map[string]any)
	schema, _ := json["schema"].(map[string]any)
	return schema, schema != nil
}

func responseDataSchema(schema map[string]any) map[string]any {
	properties, _ := schema["properties"].(map[string]any)
	data, _ := properties["data"].(map[string]any)
	return dataOrSchema(data, schema)
}

func dataOrSchema(data, fallback map[string]any) map[string]any {
	if data != nil {
		return data
	}
	return fallback
}

func graphQLTypeForSchema(schema map[string]any, operationID string) (string, error) {
	if schema == nil {
		return "", errors.New("OpenAPI result schema is missing")
	}
	if schema["type"] != "object" {
		return "", errors.New("public read result must be an object")
	}
	if operationID == "getSharedSpeedTest" {
		return "SpeedTest", nil
	}
	if operationID == "getAPIRoot" {
		return "ApiRootResult!", nil
	}
	return "", errors.New("eligible OpenAPI object has no generated GraphQL result type")
}

type ideaGraphQLRoute struct {
	method string
	path   string
	field  string
	reason string
}

func parseIdeaGraphQLInventory(markdown string) ([]ideaGraphQLRoute, error) {
	inside, found := false, false
	columns := map[string]int{}
	var routes []ideaGraphQLRoute
	methodPath := regexp.MustCompile("`(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)\\s+(/[^`]+)`")
	for _, line := range strings.Split(markdown, "\n") {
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
		if len(cells) == 0 || strings.Trim(cells[0], "-: ") == "" {
			continue
		}
		if strings.Contains(strings.ToLower(cells[0]), "method and route") {
			for index, cell := range cells {
				switch strings.ToLower(strings.TrimSpace(cell)) {
				case "graphql field":
					columns["field"] = index
				case "browser page":
					columns["browser"] = index
				}
			}
			continue
		}
		match := methodPath.FindStringSubmatch(cells[0])
		if len(match) != 3 {
			continue
		}
		if columns["field"] == 0 || columns["browser"] == 0 || len(cells) <= columns["field"] {
			return nil, errors.New("IDEA.md API route table must include GraphQL field and Browser page columns")
		}
		path := strings.TrimPrefix(match[2], "/api/v1")
		path = strings.ReplaceAll(path, "{admin_path}", "{adminPath}")
		annotation := strings.Trim(strings.TrimSpace(cells[columns["field"]]), "`")
		entry := ideaGraphQLRoute{method: match[1], path: path}
		if strings.HasPrefix(annotation, "-") {
			entry.reason = strings.TrimSpace(strings.TrimPrefix(annotation, "-"))
		} else {
			entry.field = annotation
		}
		routes = append(routes, entry)
	}
	if !found {
		return nil, errors.New("IDEA.md has no ### API routes inventory")
	}
	if columns["field"] == 0 || columns["browser"] == 0 {
		return nil, errors.New("IDEA.md API route table must include GraphQL field and Browser page columns")
	}
	return routes, nil
}

func graphQLFieldName(operationID string) string {
	field := operationID
	for _, prefix := range []string{"get", "list", "read", "fetch"} {
		if strings.HasPrefix(field, prefix) && len(field) > len(prefix) {
			field = field[len(prefix):]
			break
		}
	}
	return lowerCamelCase(field)
}

func graphQLArguments(parameters []map[string]any) map[string]string {
	arguments := make(map[string]string, len(parameters))
	for _, parameter := range parameters {
		name, _ := parameter["name"].(string)
		parameterType, _ := parameter["in"].(string)
		schema, _ := parameter["schema"].(map[string]any)
		valueType, _ := schema["type"].(string)
		if name == "" || valueType == "" {
			continue
		}
		graphQLType := map[string]string{"string": "String", "integer": "Int", "number": "Float", "boolean": "Boolean"}[valueType]
		if graphQLType == "" {
			continue
		}
		if required, _ := parameter["required"].(bool); required || parameterType == "path" {
			graphQLType += "!"
		}
		arguments[lowerCamelCase(name)] = graphQLType
	}
	return arguments
}

func lowerCamelCase(value string) string {
	parts := strings.Split(value, "_")
	for index := range parts {
		part := parts[index]
		if part == "" {
			continue
		}
		if index == 0 {
			upper := 0
			for upper < len(part) && part[upper] >= 'A' && part[upper] <= 'Z' {
				upper++
			}
			if upper > 1 && upper < len(part) {
				upper--
			}
			parts[index] = strings.ToLower(part[:upper]) + part[upper:]
		} else {
			parts[index] = strings.ToUpper(part[:1]) + part[1:]
		}
	}
	return strings.Join(parts, "")
}

func sameStringMap(left, right map[string]string) bool {
	if len(left) != len(right) {
		return false
	}
	for key, value := range left {
		if right[key] != value {
			return false
		}
	}
	return true
}

func validGraphQLExclusion(reason string) bool {
	switch reason {
	case "Authenticated", "Binary", "service", "Internal", "Transport", "Cookie write", "Personalized", "Redirect", "Document", "Compatibility", "Stateful", "Health alias", "Write":
		return true
	default:
		return false
	}
}
