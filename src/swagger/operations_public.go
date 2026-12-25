package swagger

import (
	"net/http"

	"github.com/casapps/casspeed/src/server/model"
)

func publicOperations() []Operation {
	jsonObject := map[string]any{"type": "object", "additionalProperties": true}
	jsonEnvelope := map[string]any{
		"type":     "object",
		"required": []string{"ok", "data"},
		"properties": map[string]any{
			"ok":   map[string]any{"type": "boolean"},
			"data": jsonObject,
		},
		"additionalProperties": false,
	}
	jsonResponse := func(description string, schema map[string]any) map[string]any {
		return map[string]any{"200": map[string]any{
			"description": description,
			"content":     map[string]any{"application/json": map[string]any{"schema": schema}},
		}}
	}
	operations := []Operation{
		{Path: "/api/autodiscover", Method: http.MethodGet, OperationID: "getAPIAutodiscover", Message: "API discovery information", Summary: "Discover API", Description: "Return the unversioned API discovery document, including public origins and supported CLI and agent versions. Overlay addresses are included only when exposure is enabled.", Auth: "none", Response: model.APIDiscoveryEnvelope{}, ResponseCode: "200", GraphQLExcluded: "Document"},
		{Path: "/server/about", Method: http.MethodGet, OperationID: "getPublicAbout", Summary: "Get about information", Description: "Return the public about page content as JSON.", Auth: "none", Responses: jsonResponse("About information returned", jsonEnvelope), GraphQLExcluded: "Document"},
		{Path: "/server/privacy", Method: http.MethodGet, OperationID: "getPublicPrivacy", Summary: "Get privacy policy", Description: "Return the public privacy policy and related privacy information as JSON.", Auth: "none", Responses: jsonResponse("Privacy information returned", jsonEnvelope), GraphQLExcluded: "Document"},
		{Path: "/server/help", Method: http.MethodGet, OperationID: "getPublicHelp", Summary: "Get public help", Description: "Return public help content and links to registered help pages as JSON.", Auth: "none", Responses: jsonResponse("Help content returned", jsonEnvelope), GraphQLExcluded: "Document"},
		{Path: "/server/terms", Method: http.MethodGet, OperationID: "getPublicTerms", Summary: "Get terms of service", Description: "Return the public terms of service as JSON.", Auth: "none", Responses: jsonResponse("Terms of service returned", jsonEnvelope), GraphQLExcluded: "Document"},
		{Path: "/server/dpo", Method: http.MethodGet, OperationID: "getPublicDPO", Summary: "Get data protection contact", Description: "Return the public data protection contact information as JSON.", Auth: "none", Responses: jsonResponse("Data protection contact returned", jsonEnvelope), GraphQLExcluded: "Document"},
		{Path: "/server/security", Method: http.MethodGet, OperationID: "getPublicSecurity", Summary: "Get security information", Description: "Return public security information as JSON.", Auth: "none", Responses: jsonResponse("Security information returned", jsonEnvelope), GraphQLExcluded: "Document"},
		{Path: "/server/security/policy", Method: http.MethodGet, OperationID: "getPublicSecurityPolicy", Summary: "Get disclosure policy", Description: "Return the public security disclosure policy as JSON.", Auth: "none", Responses: jsonResponse("Disclosure policy returned", jsonEnvelope), GraphQLExcluded: "Document"},
		{Path: "/server/security/thanks", Method: http.MethodGet, OperationID: "getPublicSecurityThanks", Summary: "Get security acknowledgments", Description: "Return public security acknowledgments as JSON.", Auth: "none", Responses: jsonResponse("Security acknowledgments returned", jsonEnvelope), GraphQLExcluded: "Document"},
		{Path: "/server/help/mcp", Method: http.MethodGet, OperationID: "getPublicMCPHelp", Summary: "Get MCP help", Description: "Return MCP endpoint, authentication, tool, and project discovery information as JSON.", Auth: "none", Responses: jsonResponse("MCP help returned", jsonEnvelope), MCPExcluded: true, GraphQLExcluded: "Document"},
		{Path: "/server/contact", Method: http.MethodGet, OperationID: "getContactFormDescription", Summary: "Describe contact form", Description: "Return the available contact form fields, CAPTCHA challenge, security URL, and abuse contact. A new challenge and form token are issued for each request.", Auth: "none", Responses: jsonResponse("Contact form description returned", jsonEnvelope), MCPExcluded: true, GraphQLExcluded: "Stateful"},
		{Path: "/server/contact", Method: http.MethodPost, OperationID: "submitContactForm", Summary: "Submit contact report", Description: "Submit a contact report using the two-step review flow. The confirmation request repeats the report fields and includes its review token and confirmed flag. Requests are rate limited.", Auth: "none", RequestBody: map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object", "additionalProperties": map[string]any{"oneOf": []any{map[string]any{"type": "string"}, map[string]any{"type": "boolean"}}}}}}}, Responses: map[string]any{
			"200": map[string]any{"description": "Report review prepared or confirmed report accepted", "content": map[string]any{"application/json": map[string]any{"schema": jsonEnvelope}}},
			"400": map[string]any{"description": "Invalid, incomplete, or unconfirmed report"},
			"413": map[string]any{"description": "Request body exceeds the size limit"},
			"429": map[string]any{"description": "Contact submission rate limit exceeded"},
		}, MCPExcluded: true},
		{Path: "/server/swagger", Method: http.MethodGet, OperationID: "getOpenAPISpec", Summary: "Get OpenAPI specification", Description: "Return the OpenAPI JSON document for this API version.", Auth: "none", Responses: map[string]any{"200": map[string]any{"description": "OpenAPI JSON document", "content": map[string]any{"application/json": map[string]any{"schema": jsonObject}}}}, GraphQLExcluded: "Document"},
		{Path: "/api/swagger", Method: http.MethodGet, OperationID: "getOpenAPISpecAlias", Summary: "Get current OpenAPI specification", Description: "Unversioned direct alias for the current version's OpenAPI JSON document.", Auth: "none", Responses: map[string]any{"200": map[string]any{"description": "OpenAPI JSON document", "content": map[string]any{"application/json": map[string]any{"schema": jsonObject}}}}, GraphQLExcluded: "Document"},
		{Path: "/server/graphql", Method: http.MethodPost, OperationID: "executeGraphQL", Summary: "Execute GraphQL query", Description: "Execute a GraphQL operation using the JSON request body. Query and mutation availability follows the published GraphQL schema.", Auth: "none", RequestBody: map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object", "properties": map[string]any{"query": map[string]any{"type": "string"}, "variables": jsonObject, "operationName": map[string]any{"type": "string"}}, "required": []string{"query"}, "additionalProperties": false}}}}, Responses: jsonResponse("GraphQL result returned", jsonObject), MCPExcluded: true},
		{Path: "/server/graphql", Method: http.MethodGet, OperationID: "executeGraphQLQuery", Summary: "Execute GraphQL query over GET", Description: "Execute a read-only GraphQL query with query, optional variables, and optional operationName query parameters. A request without query returns usage information.", Auth: "none", Parameters: []map[string]any{{"name": "query", "in": "query", "required": false, "schema": map[string]any{"type": "string"}}, {"name": "variables", "in": "query", "required": false, "schema": map[string]any{"type": "string"}}, {"name": "operationName", "in": "query", "required": false, "schema": map[string]any{"type": "string"}}}, Responses: jsonResponse("GraphQL result returned", jsonObject), MCPExcluded: true},
		{Path: "/api/graphql", Method: http.MethodPost, OperationID: "executeGraphQLAlias", Summary: "Execute GraphQL query", Description: "Unversioned direct alias for the current version's GraphQL endpoint.", Auth: "none", RequestBody: map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object", "properties": map[string]any{"query": map[string]any{"type": "string"}, "variables": jsonObject, "operationName": map[string]any{"type": "string"}}, "required": []string{"query"}, "additionalProperties": false}}}}, Responses: jsonResponse("GraphQL result returned", jsonObject), MCPExcluded: true},
		{Path: "/api/graphql", Method: http.MethodGet, OperationID: "executeGraphQLQueryAlias", Summary: "Execute GraphQL query over GET", Description: "Unversioned direct alias for read-only GraphQL queries using query, optional variables, and optional operationName parameters.", Auth: "none", Parameters: []map[string]any{{"name": "query", "in": "query", "required": false, "schema": map[string]any{"type": "string"}}, {"name": "variables", "in": "query", "required": false, "schema": map[string]any{"type": "string"}}, {"name": "operationName", "in": "query", "required": false, "schema": map[string]any{"type": "string"}}}, Responses: jsonResponse("GraphQL result returned", jsonObject), MCPExcluded: true},
		{Path: "/api/healthz", Method: http.MethodGet, OperationID: "getHealthAlias", Message: "Health status retrieved", Summary: "Get health status", Description: "Unversioned direct alias for the current version's JSON health endpoint.", Auth: "none", Response: model.HealthResponse{}, ResponseCode: "200", GraphQLExcluded: "Health alias"},
	}
	reportTypes := []struct {
		name, operationID, mediaType string
	}{
		{"csp", "submitCSPReport", "application/csp-report"},
		{"nel", "submitNELReport", "application/reports+json"},
		{"default", "submitDefaultReport", "application/reports+json"},
		{"deprecation", "submitDeprecationReport", "application/reports+json"},
		{"intervention", "submitInterventionReport", "application/reports+json"},
		{"crash", "submitCrashReport", "application/reports+json"},
		{"error", "submitErrorReport", "application/json"},
	}
	for _, report := range reportTypes {
		operations = append(operations, Operation{
			Path:        "/server/reports/" + report.name,
			Method:      http.MethodPost,
			OperationID: report.operationID,
			Summary:     "Submit " + report.name + " report",
			Description: "Accept the browser-emitted report without authentication. Requests are rate limited per IP and the body is not returned.",
			Auth:        "none",
			RequestBody: map[string]any{"required": true, "content": map[string]any{report.mediaType: map[string]any{"schema": map[string]any{"type": "object", "additionalProperties": true}}}},
			Responses: map[string]any{
				"204": map[string]any{"description": "Supported report accepted"},
				"400": map[string]any{"description": "Unsupported report media type or invalid request"},
				"413": map[string]any{"description": "Report body exceeds the size limit"},
				"429": map[string]any{"description": "Report rate limit exceeded"},
			},
			MCPExcluded:     true,
			GraphQLExcluded: "Authenticated",
		})
	}
	return operations
}
