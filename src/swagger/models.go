package swagger

import (
	"fmt"
	"reflect"
	"strings"
	"time"
)

var timeType = reflect.TypeOf(time.Time{})

type schemaProvider interface {
	OpenAPISchema() map[string]any
}

type ComplianceReport struct {
	ID          string                     `json:"id"`
	GeneratedAt time.Time                  `json:"generated_at"`
	Standards   []string                   `json:"standards"`
	Scores      map[string]ComplianceScore `json:"scores"`
	Findings    []ComplianceFinding        `json:"findings"`
}

type ComplianceScore struct {
	Score       *int `json:"score"`
	Pass        int  `json:"pass"`
	Partial     int  `json:"partial"`
	Fail        int  `json:"fail"`
	NotAssessed int  `json:"not_assessed"`
}

type ComplianceFinding struct {
	ControlID      string `json:"control_id"`
	Standard       string `json:"standard"`
	Requirement    string `json:"requirement"`
	Status         string `json:"status"`
	Severity       string `json:"severity"`
	EvidenceSource string `json:"evidence_source"`
	Evidence       string `json:"evidence"`
	Remediation    string `json:"remediation"`
}

// ModelSchema derives an OpenAPI schema from the JSON-visible fields of a Go model.
func ModelSchema(model any) (map[string]any, error) {
	if model == nil {
		return nil, fmt.Errorf("API model is nil")
	}
	return modelSchema(reflect.TypeOf(model), make(map[reflect.Type]bool))
}

func modelSchema(modelType reflect.Type, visiting map[reflect.Type]bool) (map[string]any, error) {
	nullable := false
	for modelType.Kind() == reflect.Pointer {
		nullable = true
		modelType = modelType.Elem()
	}
	if modelType == timeType {
		schema := map[string]any{"type": "string", "format": "date-time"}
		if nullable {
			schema["nullable"] = true
		}
		return schema, nil
	}
	if modelType.Kind() != reflect.Pointer {
		providerType := reflect.PointerTo(modelType)
		if providerType.Implements(reflect.TypeOf((*schemaProvider)(nil)).Elem()) {
			provider := reflect.New(modelType).Interface().(schemaProvider)
			return provider.OpenAPISchema(), nil
		}
	}
	schema := map[string]any{}
	switch modelType.Kind() {
	case reflect.Struct:
		if visiting[modelType] {
			return nil, fmt.Errorf("recursive API model %s is unsupported", modelType)
		}
		visiting[modelType] = true
		defer delete(visiting, modelType)
		properties := make(map[string]any)
		required := make([]string, 0, modelType.NumField())
		for index := 0; index < modelType.NumField(); index++ {
			field := modelType.Field(index)
			if field.PkgPath != "" {
				continue
			}
			name, optional := jsonField(field)
			if name == "" {
				continue
			}
			property, err := modelSchema(field.Type, visiting)
			if err != nil {
				return nil, fmt.Errorf("field %s: %w", field.Name, err)
			}
			if field.Type.Kind() == reflect.Pointer {
				property["nullable"] = true
			}
			properties[name] = property
			if !optional && field.Type.Kind() != reflect.Pointer {
				required = append(required, name)
			}
		}
		schema["type"] = "object"
		schema["properties"] = properties
		schema["additionalProperties"] = false
		if len(required) > 0 {
			schema["required"] = required
		}
	case reflect.Slice, reflect.Array:
		if modelType.Elem().Kind() == reflect.Uint8 {
			schema := map[string]any{"type": "string", "format": "byte"}
			if nullable {
				schema["nullable"] = true
			}
			return schema, nil
		}
		item, err := modelSchema(modelType.Elem(), visiting)
		if err != nil {
			return nil, err
		}
		schema["type"] = "array"
		schema["items"] = item
	case reflect.Map:
		if modelType.Key().Kind() != reflect.String {
			return nil, fmt.Errorf("map key type %s is not a string", modelType.Key())
		}
		additional, err := modelSchema(modelType.Elem(), visiting)
		if err != nil {
			return nil, err
		}
		schema["type"] = "object"
		schema["additionalProperties"] = additional
	case reflect.String:
		schema["type"] = "string"
	case reflect.Bool:
		schema["type"] = "boolean"
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		schema["type"] = "integer"
		schema["format"] = "int64"
	case reflect.Float32, reflect.Float64:
		schema["type"] = "number"
		schema["format"] = "double"
	case reflect.Interface:
		schema["type"] = "object"
		schema["additionalProperties"] = true
	default:
		return nil, fmt.Errorf("go type %s is unsupported", modelType)
	}
	if nullable {
		schema["nullable"] = true
	}
	return schema, nil
}

func jsonField(field reflect.StructField) (string, bool) {
	tag := field.Tag.Get("json")
	if tag == "-" {
		return "", true
	}
	parts := strings.Split(tag, ",")
	name := parts[0]
	if name == "" {
		name = lowerInitial(field.Name)
	}
	for _, option := range parts[1:] {
		if option == "omitempty" {
			return name, true
		}
	}
	return name, false
}

func lowerInitial(value string) string {
	if value == "" {
		return ""
	}
	return strings.ToLower(value[:1]) + value[1:]
}
