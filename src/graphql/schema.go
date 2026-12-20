package graphql

import (
	_ "embed"
	"fmt"
	"sort"
	"strings"

	"github.com/casapps/casspeed/src/swagger"
)

// schemaTypes contains the object types backed by application resolvers.
const schemaTypes = `
"""Public server health, shaped from the same health snapshot as REST."""
type Health {
  project: HealthProject!
  status: String!
  version: String!
  goVersion: String!
  build: HealthBuild!
  uptime: String!
  mode: String!
  timestamp: String!
  cluster: HealthCluster!
  features: HealthFeatures!
  checks: [HealthCheck!]!
  stats: [HealthStat!]!
}

type HealthProject {
  name: String!
  tagline: String!
  description: String!
}

type HealthBuild {
  commit: String!
  date: String!
}

type HealthCluster {
  enabled: Boolean!
  status: String!
}

type HealthFeatures {
  geoip: Boolean!
  tor: HealthTor!
  i2p: HealthI2P!
}

type HealthTor {
  enabled: Boolean!
  running: Boolean!
  status: String!
  hostname: String!
}

type HealthI2P {
  enabled: Boolean!
  running: Boolean!
  state: String!
  status: String!
  hostname: String!
  provider: String!
}

type HealthCheck {
  name: String!
  status: String!
  message: String!
}

type HealthStat {
  name: String!
  value: Float!
}

"""A speed test with only the measurement fields exposed by the REST result API."""
type SpeedTest {
  id: ID!
  timestamp: String!
  downloadMbps: Float!
  uploadMbps: Float!
  pingMs: Float!
  jitterMs: Float!
  packetLoss: Float!
}

`

//go:embed schema.graphql
var embeddedSchema []byte

// Schema is the committed generated schema embedded into the executable.
var Schema = string(embeddedSchema)

// GeneratedSchema derives the schema candidate from the OpenAPI operation registry.
func GeneratedSchema() string {
	return schemaTypes + derivePublicQuerySchema()
}

func derivePublicQuerySchema() string {
	var fields strings.Builder
	var generatedTypes strings.Builder
	generatedTypeNames := make(map[string]struct{})
	fields.WriteString("\ntype Query {\n")
	seen := make(map[string]struct{})
	for _, operation := range swagger.OperationRegistry() {
		if strings.ToUpper(operation.Method) != "GET" {
			continue
		}
		if operation.GraphQLExcluded != "" {
			continue
		}
		if operation.Auth != "none" || operation.Binary != "" || operation.Internal || operation.DebugOnly || operation.MountedWhen != "" {
			panic("public GraphQL read has no explicit exclusion reason: " + operation.Method + " " + operation.Path)
		}
		field := derivedFieldName(operation.OperationID)
		if strings.Contains(operation.Path, "healthz") {
			field = "health"
		}
		if _, exists := seen[field]; exists {
			panic("duplicate public GraphQL field derived from OpenAPI operation " + operation.OperationID)
		}
		seen[field] = struct{}{}
		resultType, typeDefinitions, err := derivePublicResultType(operation, field)
		if err != nil {
			panic(fmt.Sprintf("cannot derive GraphQL field %q: %v", field, err))
		}
		for _, name := range sortedStringKeys(typeDefinitions) {
			if _, exists := generatedTypeNames[name]; exists {
				continue
			}
			generatedTypeNames[name] = struct{}{}
			generatedTypes.WriteString("\n")
			generatedTypes.WriteString(typeDefinitions[name])
		}
		fields.WriteString("  ")
		fields.WriteString(field)
		arguments := publicArguments(operation.Parameters)
		if arguments != "" {
			fields.WriteByte('(')
			fields.WriteString(arguments)
			fields.WriteByte(')')
		}
		fields.WriteString(": ")
		fields.WriteString(resultType)
		fields.WriteByte('\n')
	}
	fields.WriteString("}\n")
	return generatedTypes.String() + fields.String()
}

func derivedFieldName(operationID string) string {
	field := operationID
	for _, prefix := range []string{"get", "list", "read", "fetch"} {
		if strings.HasPrefix(field, prefix) && len(field) > len(prefix) {
			field = field[len(prefix):]
			break
		}
	}
	return derivedArgumentName(field)
}

func derivePublicResultType(operation swagger.Operation, field string) (string, map[string]string, error) {
	if field == "health" {
		if _, ok := responseSchema(operation); !ok {
			return "", nil, fmt.Errorf("health operation has no OpenAPI response schema")
		}
		return "Health!", nil, nil
	}
	if field == "sharedSpeedTest" {
		if _, ok := responseDataObject(operation); !ok {
			return "", nil, fmt.Errorf("shared result has no typed OpenAPI data object")
		}
		return "SpeedTest", nil, nil
	}
	schema, ok := responseDataSchema(operation)
	if !ok {
		return "", nil, fmt.Errorf("eligible public read has no typed OpenAPI data schema")
	}
	types := make(map[string]string)
	resultType, err := deriveGraphQLType(schema, graphqlTypeName(field)+"Result", types, true)
	if err != nil {
		return "", nil, err
	}
	return resultType, types, nil
}

func responseDataSchema(operation swagger.Operation) (map[string]any, bool) {
	schema, ok := responseSchema(operation)
	if !ok {
		return nil, false
	}
	properties, _ := schema["properties"].(map[string]any)
	if data, exists := properties["data"]; exists {
		dataSchema, valid := data.(map[string]any)
		return dataSchema, valid
	}
	return schema, true
}

func deriveGraphQLType(schema map[string]any, name string, generated map[string]string, nonNull bool) (string, error) {
	if schema["nullable"] == true {
		nonNull = false
	}
	schemaType, _ := schema["type"].(string)
	switch schemaType {
	case "string":
		return graphqlNonNull("String", nonNull), nil
	case "integer":
		return graphqlNonNull("Int", nonNull), nil
	case "number":
		return graphqlNonNull("Float", nonNull), nil
	case "boolean":
		return graphqlNonNull("Boolean", nonNull), nil
	case "array":
		item, ok := schema["items"].(map[string]any)
		if !ok {
			return "", fmt.Errorf("array schema has no items object")
		}
		itemType, err := deriveGraphQLType(item, name+"Item", generated, true)
		if err != nil {
			return "", err
		}
		return graphqlNonNull("["+itemType+"]", nonNull), nil
	case "object", "":
		properties, _ := schema["properties"].(map[string]any)
		if len(properties) > 0 {
			required := make(map[string]struct{})
			if names, ok := schema["required"].([]string); ok {
				for _, key := range names {
					required[key] = struct{}{}
				}
			} else if names, ok := schema["required"].([]any); ok {
				for _, value := range names {
					if key, ok := value.(string); ok {
						required[key] = struct{}{}
					}
				}
			}
			fieldLines := make([]string, 0, len(properties))
			keys := sortedSchemaKeys(properties)
			for _, key := range keys {
				property, ok := properties[key].(map[string]any)
				if !ok {
					return "", fmt.Errorf("property %q has no schema object", key)
				}
				_, isRequired := required[key]
				propertyType, err := deriveGraphQLType(property, name+graphqlTypeName(key), generated, isRequired)
				if err != nil {
					return "", fmt.Errorf("property %q: %w", key, err)
				}
				fieldLines = append(fieldLines, "  "+derivedArgumentName(key)+": "+propertyType)
			}
			typeName := graphqlTypeName(name)
			definition := "type " + typeName + " {\n" + strings.Join(fieldLines, "\n") + "\n}"
			if existing, exists := generated[typeName]; exists && existing != definition {
				return "", fmt.Errorf("OpenAPI schemas collide on GraphQL type %q", typeName)
			}
			generated[typeName] = definition
			return graphqlNonNull(typeName, nonNull), nil
		}
		if additional, ok := schema["additionalProperties"].(map[string]any); ok {
			valueType, err := deriveGraphQLType(additional, name+"Value", generated, true)
			if err != nil {
				return "", err
			}
			entryName := graphqlTypeName(name) + "Entry"
			definition := "type " + entryName + " {\n  key: String!\n  value: " + valueType + "\n}"
			if existing, exists := generated[entryName]; exists && existing != definition {
				return "", fmt.Errorf("OpenAPI schemas collide on GraphQL map type %q", entryName)
			}
			generated[entryName] = definition
			return graphqlNonNull("["+entryName+"!]", nonNull), nil
		}
		return "", fmt.Errorf("object schema has neither properties nor additionalProperties")
	default:
		return "", fmt.Errorf("unsupported OpenAPI schema type %q", schemaType)
	}
}

func graphqlNonNull(value string, required bool) string {
	if required {
		return value + "!"
	}
	return value
}

func graphqlTypeName(value string) string {
	parts := strings.FieldsFunc(value, func(character rune) bool {
		return (character < 'a' || character > 'z') && (character < 'A' || character > 'Z') && (character < '0' || character > '9')
	})
	for index, part := range parts {
		if part == "" {
			continue
		}
		parts[index] = strings.ToUpper(part[:1]) + part[1:]
	}
	return strings.Join(parts, "")
}

func sortedSchemaKeys(values map[string]any) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func sortedStringKeys(values map[string]string) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func convertOpenAPIValue(value any, schema map[string]any) any {
	schemaType, _ := schema["type"].(string)
	switch schemaType {
	case "array":
		items, _ := schema["items"].(map[string]any)
		values, ok := value.([]any)
		if !ok {
			return value
		}
		converted := make([]any, 0, len(values))
		for _, item := range values {
			converted = append(converted, convertOpenAPIValue(item, items))
		}
		return converted
	case "object", "":
		object, ok := value.(map[string]any)
		if !ok {
			return value
		}
		if properties, exists := schema["properties"].(map[string]any); exists {
			converted := make(map[string]any, len(properties))
			for key, property := range properties {
				propertySchema, ok := property.(map[string]any)
				if ok {
					if value, present := object[key]; present {
						converted[derivedArgumentName(key)] = convertOpenAPIValue(value, propertySchema)
					}
				}
			}
			return converted
		}
		if additional, exists := schema["additionalProperties"].(map[string]any); exists {
			keys := make([]string, 0, len(object))
			for key := range object {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			entries := make([]any, 0, len(keys))
			for _, key := range keys {
				entries = append(entries, map[string]any{"key": key, "value": convertOpenAPIValue(object[key], additional)})
			}
			return entries
		}
	}
	return value
}

func publicArguments(parameters []map[string]any) string {
	arguments := make([]string, 0, len(parameters))
	for _, parameter := range parameters {
		name, _ := parameter["name"].(string)
		schema, _ := parameter["schema"].(map[string]any)
		valueType, _ := schema["type"].(string)
		graphQLType := map[string]string{"string": "String", "integer": "Int", "number": "Float", "boolean": "Boolean"}[valueType]
		if name == "" || graphQLType == "" {
			panic("public GraphQL argument has an unsupported OpenAPI parameter schema")
		}
		if required, _ := parameter["required"].(bool); required || parameter["in"] == "path" {
			graphQLType += "!"
		}
		arguments = append(arguments, derivedArgumentName(name)+": "+graphQLType)
	}
	return strings.Join(arguments, ", ")
}

func derivedArgumentName(value string) string {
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

func responseSchema(operation swagger.Operation) (map[string]any, bool) {
	response, _ := operation.Responses["200"].(map[string]any)
	content, _ := response["content"].(map[string]any)
	json, _ := content["application/json"].(map[string]any)
	schema, _ := json["schema"].(map[string]any)
	return schema, schema != nil
}

func responseDataObject(operation swagger.Operation) (map[string]any, bool) {
	schema, ok := responseSchema(operation)
	if !ok {
		return nil, false
	}
	properties, _ := schema["properties"].(map[string]any)
	data, _ := properties["data"].(map[string]any)
	if data == nil {
		data = schema
	}
	return data, data["type"] == "object"
}
